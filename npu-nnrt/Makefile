# SPDX-License-Identifier: Apache-2.0 OR MIT
# Standalone Makefile for npu-nnrt (libxring_npu_nnrt static/shared + xring-npu-ctl)

CC ?= cc
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fvisibility=hidden -ffunction-sections -fdata-sections -pthread
LDFLAGS_COMMON ?= -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -pthread
BUILD_DIR ?= build

HDRS := include/xring_npu.h include/xring_npu_uapi.h include/xring_npu_nbg.h \
        include/xring_npu_vip_linker.h include/xring_npu_runtime.h \
        include/xring_npu_nnrt.h include/xring_npu_sandbox.h
LIB_SRCS := src/xring_npu_nbg.c src/xring_npu_vip_linker.c src/xring_npu_runtime.c \
            src/xring_npu_nnrt.c src/xring_npu_sandbox.c
LIB_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
CLI_OBJ  := $(BUILD_DIR)/xring_npu_ctl_main.o
INC := -Iinclude

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/libxring_npu_nnrt.a $(BUILD_DIR)/libxring_npu_nnrt.so $(BUILD_DIR)/xring-npu-ctl

$(BUILD_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/libxring_npu_nnrt.a: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(LIB_OBJS)

$(BUILD_DIR)/libxring_npu_nnrt.so: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-soname,libxring_npu_nnrt.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) $(LIB_OBJS) -o $@

$(BUILD_DIR)/xring-npu-ctl: $(CLI_OBJ) $(BUILD_DIR)/libxring_npu_nnrt.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -Wl,--build-id=none $(LDFLAGS_COMMON) $(CLI_OBJ) $(BUILD_DIR)/libxring_npu_nnrt.a -o $@

test: $(BUILD_DIR)/libxring_npu_nnrt.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		tests/test_npu_unit.c $(BUILD_DIR)/libxring_npu_nnrt.a -o $(BUILD_DIR)/test_npu_unit
	$(BUILD_DIR)/test_npu_unit $(abspath $(BUILD_DIR)/ut_tmp)

clean:
	@rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/libxring_npu_nnrt.a $(BUILD_DIR)/libxring_npu_nnrt.so \
	       $(BUILD_DIR)/xring-npu-ctl $(BUILD_DIR)/test_npu_unit
