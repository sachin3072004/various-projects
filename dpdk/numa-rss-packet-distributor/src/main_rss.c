//sudo ./build/pktdist_rss -l 0,1,2,3,4 -n 4 --socket-mem=2048,0 -- -p 0 -w 4
//sudo ./build/pktdist_rss -l 24,25,26,27,28 -n 4 --socket-mem=0,2048 -- -p 0 -w 4
//sudo ./build/pktdist_rss -l 0,24,25,26,27 -n 4 --socket-mem=2048,2048 -- -p 0 -w 4
/*
 * Multi-Core Packet Distributor -- Hardware RSS variant
 * ------------------------------------------------------
 * Difference from src/main.c (the software-fanout version):
 *
 *   Uses REAL hardware RSS: the NIC is configured with N RX/TX queues
 *   and an RSS hash, so the NIC itself splits incoming flows across
 *   queues. No software RX fan-out core is needed - each worker lcore
 *   owns RX queue i and TX queue i directly and does receive -> toy
 *   process -> transmit entirely on its own core.
 *
 * This is the same pattern DPDK's l3fwd sample and most real
 * forwarding/routing/firewall data planes use: hardware does the
 * distribution, cores stay independent with no shared queues between
 * them (no locking, no ring contention).
 *
 * Use this alongside src/main.c to compare two designs:
 *   main.c            - 1 RX core + N workers + 1 TX core, software
 *                        hash fan-out via rte_ring, explicit
 *                        backpressure handling you can tune.
 *   main_rss.c (this)  - N workers, each owning a hardware queue pair,
 *                        no software fan-out core, no inter-core rings
 *                        at all in the hot path.
 *
 * Build / run: see README.md "Variant 2: Hardware RSS".
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <getopt.h>
#include <inttypes.h>

#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_lcore.h>
#include <rte_cycles.h>
#include <rte_malloc.h>
#include <rte_launch.h>
#include <rte_branch_prediction.h>

#define MAX_WORKERS       16
#define BURST_SIZE        32
#define MBUF_CACHE_SIZE   256
#define NUM_MBUFS         (16384 - 1)
#define RXTX_RING_DESC    1024
#define STATS_INTERVAL_S  1

struct app_config {
    uint16_t port_id;
    unsigned  num_workers;
} cfg = {
    .port_id     = 0,
    .num_workers = 4,
};

static struct rte_mempool *mbuf_pool;
static volatile int force_quit = 0;

struct lcore_stats {
    uint64_t rx_pkts;
    uint64_t tx_pkts;
    uint64_t dropped;
    char     _pad[64];
} __rte_cache_aligned;

static struct lcore_stats stats[RTE_MAX_LCORE];

static void
signal_handler(int signum)
{
    if (signum == SIGINT || signum == SIGTERM)
        force_quit = 1;
}

/* ---------------------------------------------------------------------
 * Toy processing: stand-in for L3 lookup / firewall ACL, same as the
 * base version - swap in rte_lpm / rte_hash for something realistic.
 * ------------------------------------------------------------------- */
static inline int
toy_l3_process(struct rte_mbuf *m)
{
    volatile uint32_t dummy = 0;
    uint8_t *data = rte_pktmbuf_mtod(m, uint8_t *);
    for (int i = 0; i < 8 && i < rte_pktmbuf_data_len(m); i++)
        dummy += data[i];

    /* toy firewall rule: drop if last byte is 0 */
    if (rte_pktmbuf_data_len(m) > 0 && data[rte_pktmbuf_data_len(m) - 1] == 0)
        return 0;

    (void)dummy;
    return 1;
}

/* ---------------------------------------------------------------------
 * Port init with real hardware RSS: nb_rx_q = nb_tx_q = num_workers.
 * The NIC's RSS hash decides which queue a given flow lands on.
 * ------------------------------------------------------------------- */
static int
port_init(uint16_t port, struct rte_mempool *pool, unsigned nb_queues)
{
    struct rte_eth_conf port_conf = {0};
    port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
    port_conf.rx_adv_conf.rss_conf.rss_key = NULL; /* let PMD pick default */
    port_conf.rx_adv_conf.rss_conf.rss_hf =
        RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP | RTE_ETH_RSS_UDP;

    if (!rte_eth_dev_is_valid_port(port))
        return -1;

    int retval = rte_eth_dev_configure(port, nb_queues, nb_queues, &port_conf);
    if (retval != 0)
        return retval;

    for (unsigned q = 0; q < nb_queues; q++) {
        retval = rte_eth_rx_queue_setup(port, q, RXTX_RING_DESC,
                        rte_eth_dev_socket_id(port), NULL, pool);
        if (retval < 0)
            return retval;
        retval = rte_eth_tx_queue_setup(port, q, RXTX_RING_DESC,
                        rte_eth_dev_socket_id(port), NULL);
        if (retval < 0)
            return retval;
    }

    retval = rte_eth_dev_start(port);
    if (retval < 0)
        return retval;

    struct rte_ether_addr addr;
    rte_eth_macaddr_get(port, &addr);
    printf("Port %u MAC: " RTE_ETHER_ADDR_PRT_FMT " | %u RX/TX queues (RSS) | NUMA socket %d\n",
           port, RTE_ETHER_ADDR_BYTES(&addr), nb_queues, rte_eth_dev_socket_id(port));

    rte_eth_promiscuous_enable(port);
    return 0;
}

/* ---------------------------------------------------------------------
 * Worker: owns RX queue == TX queue == worker id (true RSS - the NIC
 * already routed the right flows here). Receive -> toy process ->
 * transmit, entirely on this core, no rings to other cores involved.
 * ------------------------------------------------------------------- */
static int
worker_main_loop(void *arg)
{
    unsigned wid = *(unsigned *)arg;
    unsigned lcore_id = rte_lcore_id();
    struct rte_mbuf *bufs[BURST_SIZE];
    struct rte_mbuf *tx_bufs[BURST_SIZE];

    printf("Worker %u started on lcore %u (RX/TX queue %u, socket %d)\n",
           wid, lcore_id, wid, rte_socket_id());

    while (!force_quit) {
        uint16_t nb_rx = rte_eth_rx_burst(cfg.port_id, wid, bufs, BURST_SIZE);
        if (nb_rx == 0)
            continue;
        stats[lcore_id].rx_pkts += nb_rx;

        unsigned n_tx = 0;
        for (uint16_t i = 0; i < nb_rx; i++) {
            if (toy_l3_process(bufs[i]))
                tx_bufs[n_tx++] = bufs[i];
            else
                rte_pktmbuf_free(bufs[i]);
        }

        if (n_tx == 0)
            continue;

        uint16_t sent = rte_eth_tx_burst(cfg.port_id, wid, tx_bufs, n_tx);
        stats[lcore_id].tx_pkts += sent;
        if (unlikely(sent < n_tx)) {
            for (uint16_t i = sent; i < n_tx; i++)
                rte_pktmbuf_free(tx_bufs[i]);
            stats[lcore_id].dropped += (n_tx - sent);
        }
    }
    return 0;
}

static void
print_stats(void)
{
    printf("\033[2J\033[1;1H");
    printf("=== Hardware RSS Stats (%u workers, port %u) ===\n",
           cfg.num_workers, cfg.port_id);
    unsigned lcore_id;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (stats[lcore_id].rx_pkts == 0 && stats[lcore_id].tx_pkts == 0
            && stats[lcore_id].dropped == 0)
            continue;
        printf("worker lcore %2u socket %d | rx=%-10"PRIu64
               " tx=%-10"PRIu64" dropped=%-10"PRIu64"\n",
               lcore_id, rte_lcore_to_socket_id(lcore_id),
               stats[lcore_id].rx_pkts, stats[lcore_id].tx_pkts,
               stats[lcore_id].dropped);
    }
    fflush(stdout);
}

static void
parse_app_args(int argc, char **argv)
{
    int opt;
    while ((opt = getopt(argc, argv, "p:w:")) != -1) {
        switch (opt) {
        case 'p': cfg.port_id     = (uint16_t)strtol(optarg, NULL, 0); break;
        case 'w': cfg.num_workers = (unsigned)strtol(optarg, NULL, 0); break;
        default:
            fprintf(stderr,
                "Usage: %s [EAL args] -- -p <port> -w <num_workers>\n", argv[0]);
            exit(1);
        }
    }
    if (cfg.num_workers > MAX_WORKERS)
        rte_exit(EXIT_FAILURE, "num_workers capped at %d\n", MAX_WORKERS);
}

int
main(int argc, char **argv)
{
    int ret = rte_eal_init(argc, argv);
    if (ret < 0)
        rte_exit(EXIT_FAILURE, "EAL init failed\n");
    argc -= ret;
    argv += ret;

    parse_app_args(argc, argv);
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);

    if (rte_eth_dev_count_avail() == 0)
        rte_exit(EXIT_FAILURE, "No Ethernet ports available\n");

    int nic_socket = rte_eth_dev_socket_id(cfg.port_id);
    if (nic_socket < 0) nic_socket = SOCKET_ID_ANY;

    mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS,
                    MBUF_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE, nic_socket);
    if (mbuf_pool == NULL)
        rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

    if (port_init(cfg.port_id, mbuf_pool, cfg.num_workers) != 0)
        rte_exit(EXIT_FAILURE, "Port init failed\n");

    static unsigned worker_ids[MAX_WORKERS];
    unsigned idx = 0;
    unsigned lcore_id;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (idx >= cfg.num_workers)
            break;
        worker_ids[idx] = idx;
        rte_eal_remote_launch(worker_main_loop, &worker_ids[idx], lcore_id);
        idx++;
    }
    if (idx < cfg.num_workers)
        rte_exit(EXIT_FAILURE,
            "Need %u worker lcores, only %u available (adjust -l)\n",
            cfg.num_workers, idx);

    uint64_t hz = rte_get_timer_hz();
    uint64_t next_stats = rte_rdtsc() + hz * STATS_INTERVAL_S;
    while (!force_quit) {
        if (rte_rdtsc() >= next_stats) {
            print_stats();
            next_stats = rte_rdtsc() + hz * STATS_INTERVAL_S;
        }
        rte_delay_us_sleep(10000);
    }

    rte_eal_mp_wait_lcore();
    rte_eth_dev_stop(cfg.port_id);
    rte_eth_dev_close(cfg.port_id);
    rte_eal_cleanup();
    return 0;
}
