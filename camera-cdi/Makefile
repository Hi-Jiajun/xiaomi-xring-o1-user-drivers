# SPDX-License-Identifier: Apache-2.0 OR MIT
# Standalone Makefile for camera-cdi (libxrisp_cdi static/shared + xrisp-raw-ctl)

CC ?= cc
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fvisibility=hidden -ffunction-sections -fdata-sections -pthread
LDFLAGS_COMMON ?= -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -pthread
BUILD_DIR ?= build

HDRS := include/xrisp_cdi.h include/xrisp_cdi_uapi.h include/xrisp_cdi_proto.h \
        include/xrisp_cdi_bypass.h include/xrisp_cdi_raw.h include/xrisp_cdi_session.h
LIB_SRCS := src/xrisp_cdi_proto.c src/xrisp_cdi_bypass.c src/xrisp_cdi_raw.c src/xrisp_cdi_session.c
LIB_OBJS := $(patsubst src/%.c,$(BUILD_DIR)/%.o,$(LIB_SRCS))
CLI_OBJ  := $(BUILD_DIR)/xrisp_raw_ctl_main.o
INC := -Iinclude

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/libxrisp_cdi.a $(BUILD_DIR)/libxrisp_cdi.so $(BUILD_DIR)/xrisp-raw-ctl

$(BUILD_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/libxrisp_cdi.a: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(LIB_OBJS)

$(BUILD_DIR)/libxrisp_cdi.so: $(LIB_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-soname,libxrisp_cdi.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) $(LIB_OBJS) -o $@

$(BUILD_DIR)/xrisp-raw-ctl: $(CLI_OBJ) $(BUILD_DIR)/libxrisp_cdi.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -Wl,--build-id=none $(LDFLAGS_COMMON) $(CLI_OBJ) $(BUILD_DIR)/libxrisp_cdi.a -o $@

test: $(BUILD_DIR)/libxrisp_cdi.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		tests/test_cdi_unit.c $(BUILD_DIR)/libxrisp_cdi.a -o $(BUILD_DIR)/test_cdi_unit
	$(BUILD_DIR)/test_cdi_unit $(BUILD_DIR)/ut_tmp
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		tests/test_cdi_v4l2_relorder.c $(BUILD_DIR)/libxrisp_cdi.a \
		-Wl,--wrap=openat,--wrap=__openat_2,--wrap=fstat,--wrap=ioctl,--wrap=mmap,--wrap=munmap,--wrap=poll,--wrap=__poll_chk,--wrap=close \
		-o $(BUILD_DIR)/test_cdi_v4l2_relorder
	$(BUILD_DIR)/test_cdi_v4l2_relorder $(BUILD_DIR)/ut_rel_tmp
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		-DXRISP_RAW_CTL_EMBED_TEST tests/test_cdi_step9_raw10.c src/xrisp_raw_ctl_main.c $(BUILD_DIR)/libxrisp_cdi.a \
		-Wl,--wrap=openat,--wrap=__openat_2,--wrap=fstat,--wrap=ioctl,--wrap=mmap,--wrap=munmap,--wrap=poll,--wrap=__poll_chk,--wrap=close \
		-o $(BUILD_DIR)/test_cdi_step9_raw10
	$(BUILD_DIR)/test_cdi_step9_raw10 $(BUILD_DIR)/ut_s9_tmp

clean:
	@rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/libxrisp_cdi.a $(BUILD_DIR)/libxrisp_cdi.so \
	       $(BUILD_DIR)/xrisp-raw-ctl $(BUILD_DIR)/test_cdi_unit \
	       $(BUILD_DIR)/test_cdi_v4l2_relorder $(BUILD_DIR)/test_cdi_step9_raw10
