# SPDX-License-Identifier: Apache-2.0
# Standalone Makefile for open-batterysecret (Linux generic & HarmonyOS aarch64 musl PIE)

CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fPIE
LDFLAGS ?= -pie -Wl,-z,relro,-z,now,-z,noexecstack
BUILD_DIR ?= build

SRCS := src/obs_crypto.c src/obs_sysfs.c src/obs_engine.c src/obs_main.c
INC := -Iinclude

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/open-batterysecret

$(BUILD_DIR)/open-batterysecret: $(SRCS) include/obs_crypto.h include/obs_sysfs.h include/obs_engine.h
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INC) $(SRCS) $(LDFLAGS) -o $@

test:
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		src/obs_crypto.c src/obs_sysfs.c src/obs_engine.c tests/test_obs_unit.c -o $(BUILD_DIR)/test_obs_unit
	$(BUILD_DIR)/test_obs_unit $(BUILD_DIR)/ut_fs

clean:
	@rm -f $(BUILD_DIR)/open-batterysecret $(BUILD_DIR)/test_obs_unit
