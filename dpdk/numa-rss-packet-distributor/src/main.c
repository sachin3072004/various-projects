/*
 * Multi-Core Packet Distributor
 * ------------------------------
 * One RX core polls a NIC queue, fans out mbufs to per-worker rte_ring
 * queues (hash-based on the RSS hash so a given flow always lands on the
 * same worker), workers do toy L3/firewall processing, then push results
 * to a shared TX ring drained by one TX core.
 *
 * Designed to be run with explicit NUMA placement:
 *   - Pin RX/workers/TX to the NIC's local NUMA node for the "baseline"
 *     config, then re-run with workers (or TX) pinned to the remote node
 *     to measure the cross-socket ring/memory cost.
 *   - Rings and mbuf pools are allocated with rte_socket_id() so each
 *     lcore's local structures live on its own node unless you override it.
 *
 * Build: see Makefile / meson.build in this directory.
 * Run example (4 workers, all local NUMA node, port 0):
 *   sudo ./build/pktdist -l 0-5 -n 4 --socket-mem=1024,0 -- \
 *        -p 0x1 -w 4 -r 1024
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
#include <rte_ring.h>
#include <rte_lcore.h>
#include <rte_cycles.h>
#include <rte_malloc.h>
#include <rte_launch.h>
#include <rte_branch_prediction.h>

#define MAX_WORKERS      16
#define BURST_SIZE       32
#define MBUF_CACHE_SIZE  256
#define NUM_MBUFS        (8192 - 1)
#define RX_RING_SIZE     1024
#define TX_RING_SIZE     1024
#define STATS_INTERVAL_S 1

/* ---- role assignment: which lcore does what ----
 * lcore 0 (or whatever core launches main()) = RX
 * next N lcores                              = workers
 * last lcore in the -l list                  = TX
 * This mapping is chosen at startup from rte_lcore list order, not
 * hardcoded, so you can control it purely via the -l EAL argument.
 */
enum core_role { ROLE_RX, ROLE_WORKER, ROLE_TX, ROLE_UNUSED };

struct app_config {
    uint16_t port_id;
    unsigned  num_workers;
    unsigned  ring_size;
    int       drop_on_full;   /* backpressure policy: 1 = drop, 0 = spin-retry */
} cfg = {
    .port_id      = 0,
    .num_workers  = 4,
    .ring_size    = RX_RING_SIZE,
    .drop_on_full = 1,
};

static struct rte_ring *worker_rings[MAX_WORKERS];
static struct rte_ring *tx_ring;
static struct rte_mempool *mbuf_pool;

static enum core_role lcore_roles[RTE_MAX_LCORE];
static int worker_lcore_idx[MAX_WORKERS]; /* maps worker slot -> lcore id, for logging */

/* ---- per-lcore stats, cache-line separated to avoid false sharing ---- */
struct lcore_stats {
    uint64_t rx_pkts;
    uint64_t tx_pkts;
    uint64_t worker_pkts;
    uint64_t enqueue_fail;   /* backpressure: ring was full */
    uint64_t dropped;        /* mbufs actually freed due to backpressure */
    char     _pad[64];
} __rte_cache_aligned;

static struct lcore_stats stats[RTE_MAX_LCORE];
static volatile int force_quit = 0;

static void
signal_handler(int signum)
{
    if (signum == SIGINT || signum == SIGTERM) {
        printf("\nSignal %d received, shutting down...\n", signum);
        force_quit = 1;
    }
}

/* ---------------------------------------------------------------------
 * Toy processing: stand-in for L3 lookup / firewall ACL.
 * Real version would use rte_lpm_lookup() or rte_hash for a 5-tuple ACL.
 * Here we just touch the packet (simulate work) and apply a trivial
 * "drop if lowest byte of dst IP is 0" rule so there's a visible filter
 * effect on packet counts.
 * ------------------------------------------------------------------- */
static inline int
toy_l3_process(struct rte_mbuf *m)
{
    /* Simulate a small amount of per-packet work so worker cost is
     * non-trivial (touch header bytes, do a fake hash-table-ish op). */
    volatile uint32_t dummy = 0;
    uint8_t *data = rte_pktmbuf_mtod(m, uint8_t *);
    for (int i = 0; i < 8 && i < rte_pktmbuf_data_len(m); i++)
        dummy += data[i];

    /* Toy firewall rule: drop if last byte of (fake) dst addr is 0.
     * In a real app you'd parse the IPv4 header properly. */
    if (rte_pktmbuf_data_len(m) > 0 && data[rte_pktmbuf_data_len(m) - 1] == 0)
        return 0; /* drop */

    (void)dummy;
    return 1; /* keep */
}

/* ---------------------------------------------------------------------
 * RX core: pulls bursts from the NIC and fans them out to worker rings.
 * Distribution key: RSS hash already computed by the NIC (mbuf->hash.rss),
 * so flow-to-worker affinity matches what the NIC's own RSS decided,
 * keeping per-flow ordering.
 * ------------------------------------------------------------------- */
/* NOTE: RX now runs inline on the main (application) lcore instead of
 * a dedicated rx_main_loop() function - see the loop at the bottom of
 * main(). This keeps the periodic stats printer and the RX hot path on
 * the same thread without an extra lcore or IPC mechanism. */

/* ---------------------------------------------------------------------
 * Worker core: dequeues from its own ring, does toy processing, pushes
 * survivors to the shared TX ring.
 * ------------------------------------------------------------------- */
struct worker_args {
    unsigned worker_id;
};

static int
worker_main_loop(void *arg)
{
    unsigned lcore_id = rte_lcore_id();
    unsigned wid = *(unsigned *)arg;
    struct rte_mbuf *bufs[BURST_SIZE];
    struct rte_mbuf *keep[BURST_SIZE];

    printf("Worker core %u started (worker slot %u, socket %d)\n",
           lcore_id, wid, rte_socket_id());

    while (!force_quit) {
        unsigned n = rte_ring_dequeue_burst(worker_rings[wid],
                        (void **)bufs, BURST_SIZE, NULL);
        if (n == 0)
            continue;

        stats[lcore_id].worker_pkts += n;
        unsigned nkeep = 0;
        for (unsigned i = 0; i < n; i++) {
            if (toy_l3_process(bufs[i]))
                keep[nkeep++] = bufs[i];
            else
                rte_pktmbuf_free(bufs[i]); /* filtered by toy firewall rule */
        }

        if (nkeep == 0)
            continue;

        unsigned sent = rte_ring_enqueue_burst(tx_ring, (void **)keep, nkeep, NULL);
        if (unlikely(sent < nkeep)) {
            stats[lcore_id].enqueue_fail++;
            for (unsigned k = sent; k < nkeep; k++)
                rte_pktmbuf_free(keep[k]);
            stats[lcore_id].dropped += (nkeep - sent);
        }
    }
    return 0;
}

/* ---------------------------------------------------------------------
 * TX core: drains the shared TX ring and transmits.
 * ------------------------------------------------------------------- */
static int
tx_main_loop(void)
{
    unsigned lcore_id = rte_lcore_id();
    struct rte_mbuf *bufs[BURST_SIZE];

    printf("TX core %u started (socket %d)\n", lcore_id, rte_socket_id());

    while (!force_quit) {
        unsigned n = rte_ring_dequeue_burst(tx_ring, (void **)bufs, BURST_SIZE, NULL);
        if (n == 0)
            continue;

        uint16_t sent = rte_eth_tx_burst(cfg.port_id, 0, bufs, n);
        stats[lcore_id].tx_pkts += sent;
        if (unlikely(sent < n)) {
            /* NIC TX ring full - drop rather than hold mbufs indefinitely */
            for (uint16_t k = sent; k < n; k++)
                rte_pktmbuf_free(bufs[k]);
            stats[lcore_id].dropped += (n - sent);
        }
    }
    return 0;
}

/* ---------------------------------------------------------------------
 * Generic lcore dispatcher launched via rte_eal_remote_launch()/rte_eal_mp_remote_launch()
 * ------------------------------------------------------------------- */
static unsigned g_worker_ids[MAX_WORKERS];

static int
lcore_dispatch(void *arg)
{
    unsigned lcore_id = rte_lcore_id();
    enum core_role role = lcore_roles[lcore_id];

    switch (role) {
    case ROLE_RX:
        /* Should not happen: RX runs inline on the main lcore. */
        return 0;
    case ROLE_TX:
        return tx_main_loop();
    case ROLE_WORKER:
        return worker_main_loop(arg);
    default:
        return 0;
    }
}

/* ---------------------------------------------------------------------
 * Port init: standard DPDK ethdev setup, one RX queue / one TX queue
 * (fan-out to workers happens in software here, not via multi-queue
 * RSS on the NIC - see README for the "NIC-RSS vs software-fanout"
 * variant if you want to compare the two).
 * ------------------------------------------------------------------- */
static int
port_init(uint16_t port, struct rte_mempool *pool)
{
    struct rte_eth_conf port_conf = {0};
    const uint16_t rx_rings = 1, tx_rings = 1;
    int retval;
    uint16_t q;

    if (!rte_eth_dev_is_valid_port(port))
        return -1;

    retval = rte_eth_dev_configure(port, rx_rings, tx_rings, &port_conf);
    if (retval != 0)
        return retval;

    for (q = 0; q < rx_rings; q++) {
        retval = rte_eth_rx_queue_setup(port, q, RX_RING_SIZE,
                        rte_eth_dev_socket_id(port), NULL, pool);
        if (retval < 0)
            return retval;
    }

    for (q = 0; q < tx_rings; q++) {
        retval = rte_eth_tx_queue_setup(port, q, TX_RING_SIZE,
                        rte_eth_dev_socket_id(port), NULL);
        if (retval < 0)
            return retval;
    }

    retval = rte_eth_dev_start(port);
    if (retval < 0)
        return retval;

    struct rte_ether_addr addr;
    rte_eth_macaddr_get(port, &addr);
    printf("Port %u MAC: " RTE_ETHER_ADDR_PRT_FMT " (NUMA socket %d)\n",
           port, RTE_ETHER_ADDR_BYTES(&addr), rte_eth_dev_socket_id(port));

    rte_eth_promiscuous_enable(port);
    return 0;
}

/* ---------------------------------------------------------------------
 * Stats printer - run from the main (RX) core's control thread via a
 * simple timed check inside main(), not a separate lcore, to keep this
 * skeleton simple.
 * ------------------------------------------------------------------- */
static void
print_stats(void)
{
    printf("\033[2J\033[1;1H"); /* clear screen */
    printf("=== Packet Distributor Stats ===\n");
    unsigned lcore_id;
    RTE_LCORE_FOREACH(lcore_id) {
        if (lcore_roles[lcore_id] == ROLE_UNUSED)
            continue;
        const char *role_str =
            lcore_roles[lcore_id] == ROLE_RX ? "RX    " :
            lcore_roles[lcore_id] == ROLE_TX ? "TX    " : "WORKER";
        printf("lcore %2u [%s] socket %d | rx=%-10"PRIu64" worker=%-10"PRIu64
               " tx=%-10"PRIu64" enq_fail=%-8"PRIu64" dropped=%-10"PRIu64"\n",
               lcore_id, role_str, rte_lcore_to_socket_id(lcore_id),
               stats[lcore_id].rx_pkts, stats[lcore_id].worker_pkts,
               stats[lcore_id].tx_pkts, stats[lcore_id].enqueue_fail,
               stats[lcore_id].dropped);
    }

    for (unsigned w = 0; w < cfg.num_workers; w++) {
        printf("worker_ring[%u] depth=%u/%u\n", w,
               rte_ring_count(worker_rings[w]), cfg.ring_size);
    }
    printf("tx_ring depth=%u/%u\n", rte_ring_count(tx_ring), cfg.ring_size);
    fflush(stdout);
}

/* ---------------------------------------------------------------------
 * Argument parsing (application-specific args, after the EAL "--")
 * ------------------------------------------------------------------- */
static void
parse_app_args(int argc, char **argv)
{
    int opt;
    while ((opt = getopt(argc, argv, "p:w:r:s:")) != -1) {
        switch (opt) {
        case 'p': cfg.port_id     = (uint16_t)strtol(optarg, NULL, 0); break;
        case 'w': cfg.num_workers = (unsigned)strtol(optarg, NULL, 0); break;
        case 'r': cfg.ring_size   = (unsigned)strtol(optarg, NULL, 0); break;
        case 's': cfg.drop_on_full = atoi(optarg);                    break;
        default:
            fprintf(stderr,
                "Usage: %s [EAL args] -- -p <port> -w <num_workers> "
                "-r <ring_size> -s <0|1 drop_on_full>\n", argv[0]);
            exit(1);
        }
    }
    if (cfg.num_workers > MAX_WORKERS) {
        fprintf(stderr, "num_workers capped at %d\n", MAX_WORKERS);
        cfg.num_workers = MAX_WORKERS;
    }
}

/* ---------------------------------------------------------------------
 * Role assignment from the lcore list order: first enabled lcore = RX,
 * last enabled lcore = TX, everything in between = workers (up to
 * cfg.num_workers of them). This means your -l EAL argument order
 * directly controls the RX/worker/TX -> physical core -> NUMA node
 * mapping, which is exactly the variable the accompanying benchmark
 * matrix manipulates.
 * ------------------------------------------------------------------- */
static void
assign_roles(void)
{
    unsigned lcore_id;
    unsigned idx = 0, total_enabled = 0;
    unsigned enabled[RTE_MAX_LCORE];

    RTE_LCORE_FOREACH(lcore_id) {
        enabled[total_enabled++] = lcore_id;
        lcore_roles[lcore_id] = ROLE_UNUSED;
    }

    if (total_enabled < cfg.num_workers + 2) {
        rte_exit(EXIT_FAILURE,
            "Need at least %u lcores (1 RX + %u workers + 1 TX), got %u. "
            "Adjust -l.\n", cfg.num_workers + 2, cfg.num_workers, total_enabled);
    }

    lcore_roles[enabled[0]] = ROLE_RX;
    lcore_roles[enabled[total_enabled - 1]] = ROLE_TX;
    for (idx = 0; idx < cfg.num_workers; idx++) {
        unsigned lc = enabled[1 + idx];
        lcore_roles[lc] = ROLE_WORKER;
        worker_lcore_idx[idx] = lc;
    }

    printf("Role assignment:\n");
    printf("  RX lcore : %u (socket %d)\n", enabled[0],
           rte_lcore_to_socket_id(enabled[0]));
    for (idx = 0; idx < cfg.num_workers; idx++)
        printf("  Worker %u lcore : %u (socket %d)\n", idx,
               worker_lcore_idx[idx], rte_lcore_to_socket_id(worker_lcore_idx[idx]));
    printf("  TX lcore : %u (socket %d)\n", enabled[total_enabled - 1],
           rte_lcore_to_socket_id(enabled[total_enabled - 1]));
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

    /* Mempool allocated on the NIC's local socket by default - override
     * cfg.port_id's socket lookup here if you deliberately want to test
     * a mismatched mempool placement. */
    int nic_socket = rte_eth_dev_socket_id(cfg.port_id);
    if (nic_socket < 0) nic_socket = SOCKET_ID_ANY;

    mbuf_pool = rte_pktmbuf_pool_create("MBUF_POOL", NUM_MBUFS,
                    MBUF_CACHE_SIZE, 0, RTE_MBUF_DEFAULT_BUF_SIZE, nic_socket);
    if (mbuf_pool == NULL)
        rte_exit(EXIT_FAILURE, "Cannot create mbuf pool\n");

    if (port_init(cfg.port_id, mbuf_pool) != 0)
        rte_exit(EXIT_FAILURE, "Port init failed\n");

    assign_roles();

    /* Create one ring per worker + one shared TX ring. Ring memory is
     * allocated on the socket of the lcore that will primarily consume
     * it (SOCKET_ID_ANY lets DPDK pick based on rte_socket_id() of the
     * calling core here; for strict placement, pass the worker's/TX's
     * actual socket id explicitly - see README "manual placement" note). */
    for (unsigned w = 0; w < cfg.num_workers; w++) {
        char name[32];
        snprintf(name, sizeof(name), "worker_ring_%u", w);
        int sock = rte_lcore_to_socket_id(worker_lcore_idx[w]);
        worker_rings[w] = rte_ring_create(name, cfg.ring_size, sock,
                                RING_F_SP_ENQ | RING_F_SC_DEQ);
        if (worker_rings[w] == NULL)
            rte_exit(EXIT_FAILURE, "Cannot create %s: %s\n", name, rte_strerror(rte_errno));
        g_worker_ids[w] = w;
    }

    tx_ring = rte_ring_create("tx_ring", cfg.ring_size, nic_socket,
                    RING_F_SC_DEQ); /* multi-producer is the default (no SP flag set) since multiple workers enqueue; single-consumer because only the TX core dequeues */
    if (tx_ring == NULL)
        rte_exit(EXIT_FAILURE, "Cannot create tx_ring: %s\n", rte_strerror(rte_errno));

    /* Launch worker + TX lcores */
    unsigned lcore_id;
    unsigned w_ptr = 0;
    RTE_LCORE_FOREACH_WORKER(lcore_id) {
        if (lcore_roles[lcore_id] == ROLE_WORKER) {
            rte_eal_remote_launch(lcore_dispatch, &g_worker_ids[w_ptr], lcore_id);
            w_ptr++;
        } else if (lcore_roles[lcore_id] == ROLE_TX) {
            rte_eal_remote_launch(lcore_dispatch, NULL, lcore_id);
        }
    }

    /* The main (application-launching) lcore is always the RX core
     * (enabled[0] in assign_roles()). It runs RX directly in this
     * thread; a lightweight timestamp check inside the loop below
     * triggers periodic stats printing without needing a dedicated
     * stats lcore. */
    uint64_t hz = rte_get_timer_hz();
    uint64_t next_stats = rte_rdtsc() + hz * STATS_INTERVAL_S;
    unsigned my_lcore = rte_lcore_id();

    if (lcore_roles[my_lcore] != ROLE_RX)
        rte_exit(EXIT_FAILURE,
            "Main lcore must be the RX core (launch with -l <rx>,<workers...>,<tx>)\n");

    printf("RX core %u started (port %u, socket %d)\n",
           my_lcore, cfg.port_id, rte_socket_id());

    struct rte_mbuf *bufs[BURST_SIZE];
    struct rte_mbuf *stage[MAX_WORKERS][BURST_SIZE];
    unsigned stage_n[MAX_WORKERS];

    while (!force_quit) {
        uint16_t nb_rx = rte_eth_rx_burst(cfg.port_id, 0, bufs, BURST_SIZE);
        if (nb_rx > 0) {
            stats[my_lcore].rx_pkts += nb_rx;
            memset(stage_n, 0, sizeof(stage_n));

            for (uint16_t i = 0; i < nb_rx; i++) {
                struct rte_mbuf *m = bufs[i];
                unsigned w = m->hash.rss % cfg.num_workers;
                if (stage_n[w] < BURST_SIZE) {
                    stage[w][stage_n[w]++] = m;
                } else {
                    rte_pktmbuf_free(m);
                    stats[my_lcore].dropped++;
                }
            }

            for (unsigned w = 0; w < cfg.num_workers; w++) {
                if (stage_n[w] == 0)
                    continue;
                unsigned sent = rte_ring_enqueue_burst(worker_rings[w],
                                    (void **)stage[w], stage_n[w], NULL);
                if (unlikely(sent < stage_n[w])) {
                    stats[my_lcore].enqueue_fail++;
                    if (cfg.drop_on_full) {
                        for (unsigned k = sent; k < stage_n[w]; k++)
                            rte_pktmbuf_free(stage[w][k]);
                        stats[my_lcore].dropped += (stage_n[w] - sent);
                    } else {
                        unsigned remaining = stage_n[w] - sent;
                        struct rte_mbuf **rem_ptr = &stage[w][sent];
                        while (remaining > 0 && !force_quit) {
                            unsigned more = rte_ring_enqueue_burst(worker_rings[w],
                                                (void **)rem_ptr, remaining, NULL);
                            rem_ptr   += more;
                            remaining -= more;
                        }
                    }
                }
            }
        }

        if (rte_rdtsc() >= next_stats) {
            print_stats();
            next_stats = rte_rdtsc() + hz * STATS_INTERVAL_S;
        }
    }

    rte_eal_mp_wait_lcore();
    rte_eth_dev_stop(cfg.port_id);
    rte_eth_dev_close(cfg.port_id);
    rte_eal_cleanup();
    return 0;
}
