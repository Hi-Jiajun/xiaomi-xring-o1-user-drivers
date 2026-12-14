# SPDX-License-Identifier: Apache-2.0 OR MIT
# Standalone Makefile for npu-timvx-aot (Dual-ABI zero-ioctl AOT sandbox + OHOS C++14 TIM-VX NNRT adapter)

CC ?= cc
CXX ?= c++
AR ?= ar
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
          -fvisibility=hidden -ffunction-sections -fdata-sections -pthread
CXXFLAGS ?= -std=c++14 -fno-exceptions -fno-rtti -O2 -Wall -Wextra -Werror \
            -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
            -fvisibility=hidden -fvisibility-inlines-hidden \
            -ffunction-sections -fdata-sections -pthread
LDFLAGS_COMMON ?= -Wl,--gc-sections -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--as-needed -pthread
BUILD_DIR ?= build
NPU_NNRT_DIR := ../npu-nnrt

HDRS := include/xring_aot_nbg_sidecar.h include/xring_aot_sandbox_seccomp.h \
        include/tim_vx_xring_nnrt_adapter.h
NPU_HDRS := $(wildcard $(NPU_NNRT_DIR)/include/*.h)
NPU_SRCS := $(NPU_NNRT_DIR)/src/xring_npu_nbg.c \
            $(NPU_NNRT_DIR)/src/xring_npu_vip_linker.c \
            $(NPU_NNRT_DIR)/src/xring_npu_runtime.c \
            $(NPU_NNRT_DIR)/src/xring_npu_nnrt.c \
            $(NPU_NNRT_DIR)/src/xring_npu_sandbox.c
NPU_OBJS := $(patsubst $(NPU_NNRT_DIR)/src/%.c,$(BUILD_DIR)/npu_%.o,$(NPU_SRCS))

SBX_OBJS := $(BUILD_DIR)/xring_aot_nbg_sidecar.o $(BUILD_DIR)/xring_aot_sandbox_seccomp.o
LAUNCHER_OBJ := $(BUILD_DIR)/xring_aot_sandbox_launcher.o
AOTC_OBJ := $(BUILD_DIR)/xring_timvx_aotc.o
ADAPTER_OBJ := $(BUILD_DIR)/tim_vx_xring_nnrt_adapter.o
INC := -Iinclude -I$(NPU_NNRT_DIR)/include

.PHONY: all host test clean

all: host

host: $(BUILD_DIR)/libxring_aot_sandbox.a \
      $(BUILD_DIR)/xring_aot_sandbox_launcher \
      $(BUILD_DIR)/libtim_vx_xring_nnrt.a \
      $(BUILD_DIR)/libtim_vx_xring_nnrt.so \
      $(BUILD_DIR)/xring-timvx-aotc

$(BUILD_DIR)/npu_%.o: $(NPU_NNRT_DIR)/src/%.c $(NPU_HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC -I$(NPU_NNRT_DIR)/include -c $< -o $@

$(BUILD_DIR)/libxring_npu_nnrt.a: $(NPU_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(NPU_OBJS)

$(BUILD_DIR)/libxring_npu_nnrt.so.1: $(NPU_OBJS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -shared -Wl,-soname,libxring_npu_nnrt.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) $(NPU_OBJS) -o $@

$(BUILD_DIR)/%.o: src/%.c $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/%.o: src/%.cc $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CXX) $(CXXFLAGS) -fPIC $(INC) -c $< -o $@

$(BUILD_DIR)/libxring_aot_sandbox.a: $(SBX_OBJS)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(SBX_OBJS)

$(BUILD_DIR)/xring_aot_sandbox_launcher: $(LAUNCHER_OBJ) $(BUILD_DIR)/libxring_aot_sandbox.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -Wl,--build-id=none $(LDFLAGS_COMMON) $(LAUNCHER_OBJ) $(BUILD_DIR)/libxring_aot_sandbox.a -o $@

$(BUILD_DIR)/xring-timvx-aotc: $(AOTC_OBJ) $(BUILD_DIR)/libxring_aot_sandbox.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -pie -rdynamic -Wl,--build-id=none $(LDFLAGS_COMMON) $(AOTC_OBJ) $(BUILD_DIR)/libxring_aot_sandbox.a -ldl -o $@

$(BUILD_DIR)/libtim_vx_xring_nnrt.a: $(ADAPTER_OBJ)
	@mkdir -p $(BUILD_DIR)
	ZERO_AR_DATE=1 $(AR) rcsD $@ $(ADAPTER_OBJ)

$(BUILD_DIR)/libtim_vx_xring_nnrt.so: $(ADAPTER_OBJ) $(BUILD_DIR)/libxring_npu_nnrt.so.1
	@mkdir -p $(BUILD_DIR)
	$(CXX) -shared -Wl,-soname,libtim_vx_xring_nnrt.so.1 -Wl,-z,defs -Wl,--build-id=none $(LDFLAGS_COMMON) \
		$(ADAPTER_OBJ) $(BUILD_DIR)/libxring_npu_nnrt.so.1 -o $@

test: $(BUILD_DIR)/libxring_aot_sandbox.a $(BUILD_DIR)/libtim_vx_xring_nnrt.a $(BUILD_DIR)/libxring_npu_nnrt.a
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 \
		tests/test_b4_mock_worker.c -o $(BUILD_DIR)/test_b4_mock_worker
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread \
		-DXRING_AOTC_NO_MAIN $(INC) \
		tests/test_u3b_seccomp_and_sidecar.c src/xring_timvx_aotc.c \
		$(BUILD_DIR)/libxring_aot_sandbox.a -o $(BUILD_DIR)/test_u3b_seccomp_and_sidecar
	$(BUILD_DIR)/test_u3b_seccomp_and_sidecar $(abspath $(BUILD_DIR)/ut_tmp) $(abspath $(BUILD_DIR)/test_b4_mock_worker)
	$(CXX) -std=c++14 -fno-exceptions -fno-rtti -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		tests/test_u3b_timvx_adapter.cc $(BUILD_DIR)/libtim_vx_xring_nnrt.a $(BUILD_DIR)/libxring_npu_nnrt.a -o $(BUILD_DIR)/test_u3b_timvx_adapter
	$(BUILD_DIR)/test_u3b_timvx_adapter

clean:
	@rm -f $(BUILD_DIR)/*.o $(BUILD_DIR)/*.a $(BUILD_DIR)/*.so $(BUILD_DIR)/*.so.1 \
	       $(BUILD_DIR)/xring_aot_sandbox_launcher $(BUILD_DIR)/xring-timvx-aotc \
	       $(BUILD_DIR)/test_b4_mock_worker $(BUILD_DIR)/test_u3b_seccomp_and_sidecar $(BUILD_DIR)/test_u3b_timvx_adapter
	@rmdir $(BUILD_DIR)/ut_tmp/work $(BUILD_DIR)/ut_tmp/ro $(BUILD_DIR)/ut_tmp 2>/dev/null || true
