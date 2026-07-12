# Fallback Makefile using pkg-config (libdpdk.pc), as an alternative to
# meson.build. Requires the dpdk-dev / libdpdk-dev package (provides
# pkg-config metadata) to be installed.
#
# Usage:
#   make
#   sudo ./build/pktdist -l 0-5 -n 4 --socket-mem=1024,0 -- -p 0x1 -w 4 -r 1024

APP := pktdist
APP2 := pktdist_rss
SRC := src/main.c
SRC2 := src/main_rss.c
BUILD_DIR := build

PKGCONF := pkg-config
CFLAGS := $(shell $(PKGCONF) --cflags libdpdk) -O3 -march=native -Wall -Wextra
LDFLAGS := $(shell $(PKGCONF) --libs libdpdk)

.PHONY: all clean

all: $(BUILD_DIR)/$(APP) $(BUILD_DIR)/$(APP2)

$(BUILD_DIR)/$(APP): $(SRC) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(SRC) -o $@ $(LDFLAGS)

$(BUILD_DIR)/$(APP2): $(SRC2) | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(SRC2) -o $@ $(LDFLAGS)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

clean:
	rm -rf $(BUILD_DIR)
