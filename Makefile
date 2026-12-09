# SPDX-License-Identifier: Apache-2.0
# Top-level Makefile for xiaomi-xring-o1-user-drivers

PYTHON ?= python3
OUT_DIR ?= .build_tmp/out

# Note: standalone GPL-2.0-only executables live in their own isolated directory
# with an independent LICENSE and Makefile (mere aggregation; never built by 'all'/'host').

.PHONY: all host host-obs host-vpu host-npu host-timvx-aot host-cdi test-obs test-npu test-timvx-aot hygiene hygiene-dco hygiene-selftest verify verify-vpu verify-npu verify-timvx-aot verify-cdi clean

all: host

host:
	$(MAKE) -C open-batterysecret host
	$(MAKE) -C vpu-stateless host
	$(MAKE) -C npu-nnrt host
	$(MAKE) -C npu-timvx-aot host
	$(MAKE) -C camera-cdi host

host-obs:
	$(MAKE) -C open-batterysecret host

host-vpu:
	$(MAKE) -C vpu-stateless host

host-npu:
	$(MAKE) -C npu-nnrt host

host-timvx-aot:
	$(MAKE) -C npu-timvx-aot host

host-cdi:
	$(MAKE) -C camera-cdi host

test-obs:
	$(MAKE) -C open-batterysecret all test

test-npu:
	$(MAKE) -C npu-nnrt all test

test-timvx-aot:
	$(MAKE) -C npu-timvx-aot all test

hygiene:
	$(PYTHON) -B scripts/check_repo_hygiene.py --root .

hygiene-dco:
	$(PYTHON) -B scripts/check_repo_hygiene.py --root . --check-dco

hygiene-selftest:
	$(PYTHON) -B scripts/check_repo_hygiene.py --root . --check-dco --self-test --work-dir .build_tmp

verify: hygiene
	$(PYTHON) -B scripts/build_and_verify.py --out-dir $(OUT_DIR)

verify-vpu: hygiene
	$(PYTHON) -B vpu-stateless/scripts/build_and_verify_vpu.py --out-dir $(OUT_DIR)/vpu

verify-npu: hygiene
	$(PYTHON) -B npu-nnrt/scripts/build_and_verify_npu.py --out-dir $(OUT_DIR)/npu

verify-timvx-aot: hygiene
	$(PYTHON) -B npu-timvx-aot/scripts/build_and_verify_timvx_aot.py --out-dir $(OUT_DIR)/timvx-aot

verify-cdi: hygiene
	$(PYTHON) -B camera-cdi/scripts/build_and_verify_cdi.py --out-dir $(OUT_DIR)/cdi

clean:
	$(MAKE) -C open-batterysecret clean
	$(MAKE) -C vpu-stateless clean
	$(MAKE) -C npu-nnrt clean
	$(MAKE) -C npu-timvx-aot clean
	$(MAKE) -C camera-cdi clean
