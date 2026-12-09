# SPDX-License-Identifier: Apache-2.0 OR MIT
# Standalone Makefile for vpu-stateless (libxring_vpu_vcmd static/shared + xring-vpu-vcmd-ctl)

CC ?= cc
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fvisibility=hidden -ffunction-sections -fdata-sections -pthread
LDFLAGS_COMMON ?= -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -pthread
BUILD_DIR ?= build

HDRS := include/xring_vpu.h include/xring_vpu_uapi.h include/xring_vpu_vcmd.h \
        include/xring_vpu_pp0.h include/xring_vpu_codecs.h include/xring_vpu_rc.h \
        include/xring_vpu_device.h include/xring_vpu_h264_decode.h \
        include/xring_vpu_hevc_decode.h include/xring_vpu_vp9_decode.h \
        include/xring_vpu_av1_decode.h include/xring_vpu_h264_encode.h \
        include/xring_vpu_hevc_encode.h src/xring_vpu_h264_tables.h \
        src/xring_vpu_vp9_tables.h src/xring_vpu_av1_tables.h
LIB_SRCS := src/xring_vpu_vcmd.c src/xring_vpu_pp0.c src/xring_vpu_codecs.c \
            src/xring_vpu_rc.c src/xring_vpu_device.c src/xring_vpu_h264_decode.c \
            src/xring_vpu_hevc_decode.c src/xring_vpu_vp9_decode.c \
            src/xring_vpu_av1_decode.c src/xring_vpu_h264_encode.c \
            src/xring_vpu_hevc_encode.c
LIB_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
CLI_OBJ  := $(BUILD_DIR)/xring_vpu_vcmd_ctl_main.o
INC := -Iinclude

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/libxring_vpu_vcmd.a $(BUILD_DIR)/libxring_vpu_vcmd.so $(BUILD_DIR)/xring-vpu-vcmd-ctl

$(BUILD_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/libxring_vpu_vcmd.a: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(LIB_OBJS)

$(BUILD_DIR)/libxring_vpu_vcmd.so: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-soname,libxring_vpu_vcmd.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) $(LIB_OBJS) -o $@

$(BUILD_DIR)/xring-vpu-vcmd-ctl: $(CLI_OBJ) $(BUILD_DIR)/libxring_vpu_vcmd.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -Wl,--build-id=none $(LDFLAGS_COMMON) $(CLI_OBJ) $(BUILD_DIR)/libxring_vpu_vcmd.a -o $@

test: $(BUILD_DIR)/libxring_vpu_vcmd.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		tests/test_vpu_unit.c $(BUILD_DIR)/libxring_vpu_vcmd.a -o $(BUILD_DIR)/test_vpu_unit
	$(BUILD_DIR)/test_vpu_unit $(BUILD_DIR)/ut_tmp

clean:
	@rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/libxring_vpu_vcmd.a $(BUILD_DIR)/libxring_vpu_vcmd.so \
	       $(BUILD_DIR)/xring-vpu-vcmd-ctl $(BUILD_DIR)/test_vpu_unit
