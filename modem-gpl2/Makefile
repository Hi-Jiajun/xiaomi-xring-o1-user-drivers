# SPDX-License-Identifier: GPL-2.0-only
# Standalone Makefile for GPL-2.0-only MTK T800 host control daemons.
# Mere-aggregation policy: builds strictly standalone PIE executables only
# (never shared libraries or static archives).

CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -fPIE -pthread
LDFLAGS ?= -pie -Wl,-z,relro,-z,now,-z,noexecstack -pthread
BUILD_DIR ?= build
INC := -Iinclude

COMMON_SRC := src/modem_common.c
MIPC_SRCS := $(COMMON_SRC) src/mipc_codec.c src/openmipcd_main.c
THINMD_SRCS := $(COMMON_SRC) src/thinmd_rfs_core.c src/openthinmdd_main.c
SPEECH_SRCS := $(COMMON_SRC) src/mipc_codec.c src/speech_ccci_core.c src/openspeechcccid_main.c
WFC_XCAP_SRCS := $(COMMON_SRC) src/mipc_codec.c src/xcap_core.c src/vowifi_core.c src/xring_wfc_xcap_ctl_main.c
HRIL_BRIDGE_SRCS := $(COMMON_SRC) src/mipc_codec.c src/xcap_core.c src/vowifi_core.c src/openmipc_hril_adapter.c src/openmipc_hril_bridge_main.c
UNIT_SRCS := $(COMMON_SRC) src/mipc_codec.c src/thinmd_rfs_core.c src/speech_ccci_core.c tests/test_modem_unit.c
WFC_UNIT_SRCS := $(COMMON_SRC) src/mipc_codec.c src/xcap_core.c src/vowifi_core.c tests/test_wfc_xcap_unit.c
HRIL_UNIT_SRCS := $(COMMON_SRC) src/mipc_codec.c src/xcap_core.c src/vowifi_core.c src/openmipc_hril_adapter.c tests/test_hril_adapter_unit.c

HDRS := include/modem_common.h include/mipc_proto.h include/thinmd_rfs_proto.h include/speech_ccci_proto.h
WFC_HDRS := include/modem_common.h include/mipc_proto.h include/xcap_proto.h include/vowifi_proto.h
HRIL_HDRS := $(WFC_HDRS) include/openmipc_hril_adapter.h

DAEMONS := $(BUILD_DIR)/openmipcd $(BUILD_DIR)/openthinmdd $(BUILD_DIR)/openspeechcccid $(BUILD_DIR)/xring-wfc-xcap-ctl $(BUILD_DIR)/openmipc-hril-bridge

.PHONY: all host test clean

all: host

host: $(DAEMONS)

$(BUILD_DIR)/openmipcd: $(MIPC_SRCS) $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INC) $(MIPC_SRCS) $(LDFLAGS) -o $@

$(BUILD_DIR)/openthinmdd: $(THINMD_SRCS) $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INC) $(THINMD_SRCS) $(LDFLAGS) -o $@

$(BUILD_DIR)/openspeechcccid: $(SPEECH_SRCS) $(HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INC) $(SPEECH_SRCS) $(LDFLAGS) -o $@

$(BUILD_DIR)/xring-wfc-xcap-ctl: $(WFC_XCAP_SRCS) $(WFC_HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INC) $(WFC_XCAP_SRCS) $(LDFLAGS) -o $@

$(BUILD_DIR)/openmipc-hril-bridge: $(HRIL_BRIDGE_SRCS) $(HRIL_HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(INC) $(HRIL_BRIDGE_SRCS) $(LDFLAGS) -o $@

test: $(UNIT_SRCS) $(WFC_UNIT_SRCS) $(HRIL_UNIT_SRCS) $(HDRS) $(WFC_HDRS) $(HRIL_HDRS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		$(UNIT_SRCS) -o $(BUILD_DIR)/test_modem_unit
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		$(WFC_UNIT_SRCS) -o $(BUILD_DIR)/test_wfc_xcap_unit
	$(CC) -std=c11 -O2 -Wall -Wextra -Werror -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3 -pthread $(INC) \
		$(HRIL_UNIT_SRCS) -o $(BUILD_DIR)/test_hril_adapter_unit
	$(BUILD_DIR)/test_modem_unit $(BUILD_DIR)/ut_rfs
	$(BUILD_DIR)/test_wfc_xcap_unit
	$(BUILD_DIR)/test_hril_adapter_unit $(BUILD_DIR)/ut_hril

clean:
	@rm -f $(DAEMONS) $(BUILD_DIR)/test_modem_unit $(BUILD_DIR)/test_wfc_xcap_unit $(BUILD_DIR)/test_hril_adapter_unit
