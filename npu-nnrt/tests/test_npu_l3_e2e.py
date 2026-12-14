#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""L3 end-to-end replay, golden NBG roundtrip, and ctypes .so verification for npu-nnrt."""
from __future__ import annotations

import argparse
import ctypes
import errno
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import zlib
from pathlib import Path

sys.dont_write_bytecode = True


def check(cond: bool, msg: object = "") -> None:
    if not cond:
        raise RuntimeError(f"L3 check failed: {msg}")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cli(bin_path: Path, args: list[str], *, env: dict[str, str],
            expect_rc: int = 0) -> str:
    proc = subprocess.run(
        [str(bin_path), *args],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=15,
    )
    if proc.returncode != expect_rc:
        raise AssertionError(
            f"CLI rc mismatch (got {proc.returncode}, want {expect_rc}): "
            f"{' '.join(args)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
        )
    return proc.stdout


def test_ctypes_shared_lib(so_path: Path) -> dict:
    lib = ctypes.CDLL(str(so_path))

    lib.xring_npu_version_string.restype = ctypes.c_char_p
    ver = lib.xring_npu_version_string().decode("ascii")
    check(ver == "0.1.0", f"unexpected version {ver!r}")

    lib.xring_npu_crc32.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    lib.xring_npu_crc32.restype = ctypes.c_uint32
    check(lib.xring_npu_crc32(b"123456789", 9) == 0xCBF43926, 'lib.xring_npu_crc32(b"123456789", 9) == 0xCBF43926')

    lib.xring_npu_sha256.argtypes = [ctypes.c_char_p, ctypes.c_size_t, ctypes.c_char_p]
    lib.xring_npu_sha256.restype = None
    digest = ctypes.create_string_buffer(32)
    lib.xring_npu_sha256(b"abc", 3, digest)
    check(digest.raw.hex() == hashlib.sha256(b"abc").hexdigest(), 'digest.raw.hex() == hashlib.sha256(b"abc").hexdigest()')

    lib.xring_npu_vip_sram_quota_for_cores.argtypes = [ctypes.c_uint32]
    lib.xring_npu_vip_sram_quota_for_cores.restype = ctypes.c_uint32
    quotas = [lib.xring_npu_vip_sram_quota_for_cores(c) for c in range(0, 8)]
    mib = 1024 * 1024
    check(quotas == [0, 2 * mib, 4 * mib, 6 * mib, 8 * mib, 9 * mib, 10 * mib, 0], quotas)

    lib.xring_npu_nnrt_get_supported_ops.argtypes = [
        ctypes.POINTER(ctypes.c_uint32), ctypes.c_size_t, ctypes.POINTER(ctypes.c_bool),
    ]
    lib.xring_npu_nnrt_get_supported_ops.restype = ctypes.c_int
    ids = (ctypes.c_uint32 * 5)(0, 202, 203, 211, 212)
    sup = (ctypes.c_bool * 5)()
    check(lib.xring_npu_nnrt_get_supported_ops(ids, 5, sup) == 0, 'lib.xring_npu_nnrt_get_supported_ops(ids, 5, sup) == 0')
    check(list(sup) == [True, True, True, True, False], list(sup))

    lib.xring_npu_ranges_overlap_u64.argtypes = [
        ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64, ctypes.c_uint64,
    ]
    lib.xring_npu_ranges_overlap_u64.restype = ctypes.c_bool
    check(lib.xring_npu_ranges_overlap_u64(0, 128, 127, 128) is True, 'lib.xring_npu_ranges_overlap_u64(0, 128, 127, 128) is True')
    check(lib.xring_npu_ranges_overlap_u64(0, 128, 128, 128) is False, 'lib.xring_npu_ranges_overlap_u64(0, 128, 128, 128) is False')
    check(lib.xring_npu_ranges_overlap_u64((1 << 64) - 16, 64, (1 << 64) - 4, 8) is True, 'lib.xring_npu_ranges_overlap_u64((1 << 64) - 16, 64, (1 << 64) - 4, 8) is True')

    # Virtual /dev/hpc-* session lifecycle via opaque byte buffers (oversized safely)
    mock_buf = ctypes.create_string_buffer(8192)
    ops_buf = ctypes.create_string_buffer(256)
    cfg_buf = ctypes.create_string_buffer(256)
    sess_ptr = ctypes.c_void_p()
    released = ctypes.c_bool(False)
    applied_hz = ctypes.c_uint32(0)

    lib.xring_npu_mock_dev_init.argtypes = [ctypes.c_void_p]
    lib.xring_npu_mock_dev_init.restype = ctypes.c_int
    lib.xring_npu_mock_dev_destroy.argtypes = [ctypes.c_void_p]
    lib.xring_npu_mock_dev_destroy.restype = None
    lib.xring_npu_mock_dev_ops.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    lib.xring_npu_mock_dev_ops.restype = None
    lib.xring_npu_mock_dev_advance_ms.argtypes = [ctypes.c_void_p, ctypes.c_uint64]
    lib.xring_npu_mock_dev_advance_ms.restype = None
    lib.xring_npu_session_create.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
    lib.xring_npu_session_create.restype = ctypes.c_int
    lib.xring_npu_session_power_up.argtypes = [ctypes.c_void_p]
    lib.xring_npu_session_power_up.restype = ctypes.c_int
    lib.xring_npu_session_set_freq.argtypes = [
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.xring_npu_session_set_freq.restype = ctypes.c_int
    lib.xring_npu_session_release_idle.argtypes = [
        ctypes.c_void_p, ctypes.c_bool, ctypes.POINTER(ctypes.c_bool),
    ]
    lib.xring_npu_session_release_idle.restype = ctypes.c_int
    lib.xring_npu_session_destroy.argtypes = [ctypes.c_void_p]
    lib.xring_npu_session_destroy.restype = ctypes.c_int

    check(lib.xring_npu_mock_dev_init(mock_buf) == 0, 'lib.xring_npu_mock_dev_init(mock_buf) == 0')
    lib.xring_npu_mock_dev_ops(mock_buf, ops_buf)
    ctypes.memmove(cfg_buf, ctypes.byref(ctypes.c_void_p(ctypes.addressof(ops_buf))), ctypes.sizeof(ctypes.c_void_p))
    check(lib.xring_npu_session_create(cfg_buf, ctypes.byref(sess_ptr)) == 0, 'lib.xring_npu_session_create(cfg_buf, ctypes.byref(sess_ptr)) == 0')
    check(lib.xring_npu_session_power_up(sess_ptr) == 0, 'lib.xring_npu_session_power_up(sess_ptr) == 0')
    check(lib.xring_npu_session_set_freq(sess_ptr, 4, 0, ctypes.byref(applied_hz)) == 0, 'lib.xring_npu_session_set_freq(sess_ptr, 4, 0, ctypes.byref(applied_hz)) == 0')
    check(applied_hz.value == 1200000000, 'applied_hz.value == 1200000000')
    lib.xring_npu_mock_dev_advance_ms(mock_buf, 1000)
    check(lib.xring_npu_session_release_idle(sess_ptr, False, ctypes.byref(released)) == 0, 'lib.xring_npu_session_release_idle(sess_ptr, False, ctypes.byref(released)) == 0')
    check(released.value is True, 'released.value is True')
    check(lib.xring_npu_session_destroy(sess_ptr) == 0, 'lib.xring_npu_session_destroy(sess_ptr) == 0')
    lib.xring_npu_mock_dev_destroy(mock_buf)

    # Verify real RPMSG / NTD / PatchIO / DMA-BUF / exec_hw_bundle exports & PatchIO round-trip
    for sym in (
        "xring_npu_dmabuf_alloc",
        "xring_npu_dmabuf_sync",
        "xring_npu_dmabuf_free",
        "xring_npu_ntd_serialize",
        "xring_npu_patchio_serialize",
        "xring_npu_session_set_power_mode",
        "xring_npu_session_release_freq",
        "xring_npu_session_release_all",
        "xring_npu_cmd_bundle_synth_simple",
        "xring_npu_session_exec_hw_bundle",
        "xring_npu_nbg_section_name",
        "xring_npu_vip_role_name",
        "xring_npu_vip_hw_cfg_o1_default",
        "xring_npu_vip_hw_cfg_validate",
        "xring_npu_vip_calc_sizes",
        "xring_npu_vip_partition_cmd_mem",
        "xring_npu_vip_emit_preamble",
        "xring_npu_vip_apply_patch_word",
        "xring_npu_vip_build_multivip_sync",
        "xring_npu_vip_emit_epilogue_and_nop",
        "xring_npu_vip_build_task_desc",
        "xring_npu_vip_link_nbg",
        "xring_npu_vip_link_result_free",
        "xring_npu_vip_export_xncb",
        "xring_npu_vip_parse_xncb_v2",
        "xring_npu_session_exec_hw_nbg",
    ):
        check(hasattr(lib, sym), f"missing exported symbol {sym}")

    class _PatchIoNet(ctypes.Structure):
        _fields_ = [
            ("in_cnt", ctypes.c_uint32),
            ("in_vip_da", ctypes.POINTER(ctypes.c_uint32)),
            ("out_cnt", ctypes.c_uint32),
            ("out_vip_da", ctypes.POINTER(ctypes.c_uint32)),
        ]

    lib.xring_npu_patchio_serialize.argtypes = [
        ctypes.POINTER(_PatchIoNet), ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_size_t,
        ctypes.POINTER(ctypes.c_uint32), ctypes.POINTER(ctypes.c_uint32),
    ]
    lib.xring_npu_patchio_serialize.restype = ctypes.c_int
    in_das = (ctypes.c_uint32 * 2)(0x00801000, 0x00802000)
    out_das = (ctypes.c_uint32 * 1)(0x00803000)
    pnet = _PatchIoNet(2, in_das, 1, out_das)
    raw_len = ctypes.c_uint32(0)
    aln_len = ctypes.c_uint32(0)
    pio_buf = ctypes.create_string_buffer(4096)
    check(lib.xring_npu_patchio_serialize(ctypes.byref(pnet), 1, pio_buf, 4096,
                                           ctypes.byref(raw_len), ctypes.byref(aln_len)) == 0, 'lib.xring_npu_patchio_serialize(ctypes.byref(pnet), 1, pio_buf, 4096,\n                                           ctypes.byref(raw_len), ctypes.byref(aln_len)) == 0')
    check(raw_len.value == 20 and aln_len.value == 4096, 'raw_len.value == 20 and aln_len.value == 4096')
    check(struct.unpack_from("<5I", pio_buf.raw, 0) == (2, 0x00801000, 0x00802000, 1, 0x00803000), 'struct.unpack_from("<5I", pio_buf.raw, 0) == (2, 0x00801000, 0x00802000, 1, 0x00803000)')

    return {"version": ver, "ctypes_virtual_session": True, "vip_sram_10mib_ok": True, "patchio_ctypes_ok": True}


def build_exec_vpmn_nbg(name: str = "l3_exec_v21", cores: int = 2) -> bytes:
    """Build an independent executable VPMN v0x00010021 NBG in Python for L3 link-nbg / auto-link run-hw."""
    sec_cnt = 36
    hdr_sz = 0x178 + sec_cnt * 8
    io_sz = 116
    op_sz = 4 * 32
    nn_sz = 192
    sh_op_sz = 8
    sh_tbl_sz = 8
    sh_code_sz = 64
    ch_tbl_sz = 8
    ch_dat_sz = 64
    lcd_tbl_sz = 8
    lcd_dat_sz = 64
    st_tbl_sz = 16
    nn_cmd_sz = 64
    sh_cmd_sz = 64
    st_dat_sz = nn_cmd_sz + sh_cmd_sz
    # 7 patches: NN(main_cmd<-nn, nn<-in, nn<-out, nn<-chdr, chdr<-lcd) + SH(main_cmd<-sh, main_cmd<-in)
    patch_cnt = 7
    patch_sz = patch_cnt * 40
    total = (hdr_sz + io_sz * 2 + op_sz + ch_tbl_sz + ch_dat_sz + nn_sz +
             sh_op_sz + patch_sz + sh_code_sz + st_dat_sz + lcd_tbl_sz +
             lcd_dat_sz + sh_tbl_sz + st_tbl_sz)
    buf = bytearray(total)

    def wr32(pos: int, val: int) -> None:
        struct.pack_into("<I", buf, pos, val & 0xFFFFFFFF)

    def wr_sec(idx: int, off: int, sz: int) -> None:
        wr32(0x178 + idx * 8, off)
        wr32(0x178 + idx * 8 + 4, sz)

    wr32(0x000, 0x4E4D5056)  # "VPMN"
    wr32(0x004, 0x00010021)
    wr32(0x008, 0x1000002B)
    nb = name.encode("ascii")[:63]
    buf[0x00C:0x00C + len(nb)] = nb
    wr32(0x04C, 0)
    wr32(0x050, 4)
    wr32(0x054, 1)
    wr32(0x058, 1)
    wr32(0x05C, 0x03F93027)
    wr32(0x060, 1)
    wr32(0x064, 0x00080200 | (cores & 0xFF))
    wr32(0x15C, 0)
    wr32(0x160, 64)
    wr32(0x174, 0x14800)

    off = hdr_sz
    # sec[0] INPUTS (1x64 UINT8 = 64 B)
    wr_sec(0, off, io_sz)
    wr32(off + 0x00, 2); wr32(off + 0x04, 1); wr32(off + 0x08, 64); wr32(off + 0x1C, 2)
    buf[off + 0x34:off + 0x37] = b"in0"
    off += io_sz
    # sec[1] OUTPUTS (1x64 UINT8 = 64 B)
    wr_sec(1, off, io_sz)
    wr32(off + 0x00, 2); wr32(off + 0x04, 1); wr32(off + 0x08, 64); wr32(off + 0x1C, 2)
    buf[off + 0x34:off + 0x38] = b"out0"
    off += io_sz
    # sec[3] OPERATIONS
    op_off = off; wr_sec(3, op_off, op_sz); off += op_sz
    # sec[4/5] COEFF_HEADER
    wr_sec(4, off, ch_tbl_sz); wr32(off, 0); wr32(off + 4, ch_dat_sz); off += ch_tbl_sz
    wr_sec(5, off, ch_dat_sz); wr32(off + 4, 0x88000000); off += ch_dat_sz
    # sec[6] NN_OP_DATA
    wr_sec(6, off, nn_sz)
    wr32(off + 0x18, 0x44000000); wr32(off + 0x1C, 0x88000000); wr32(off + 0x20, 0xC0000000)
    off += nn_sz
    # sec[8] SH_OP_DATA
    wr_sec(8, off, sh_op_sz); wr32(off, 0); wr32(off + 4, 0); off += sh_op_sz
    # sec[9] PATCH_DATA_TABLE
    pa_off = off; wr_sec(9, pa_off, patch_sz); off += patch_sz
    # sec[18] SH_INSTR_DATA
    wr_sec(18, off, sh_code_sz); buf[off:off + sh_code_sz] = bytes([0x2A] * sh_code_sz); off += sh_code_sz
    # sec[20] DYNA_STATES_DATA
    wr_sec(20, off, st_dat_sz)
    wr32(off + 0x00, 0x08010E00); wr32(off + 0x0C, 0x00000005)
    wr32(off + nn_cmd_sz + 0x00, 0x08010E04)
    off += st_dat_sz
    # sec[22/23] LCD
    wr_sec(22, off, lcd_tbl_sz); wr32(off, 0); wr32(off + 4, lcd_dat_sz); off += lcd_tbl_sz
    wr_sec(23, off, lcd_dat_sz); buf[off:off + lcd_dat_sz] = bytes([0x55] * lcd_dat_sz); off += lcd_dat_sz
    # sec[24] SH_INSTR_TABLE
    wr_sec(24, off, sh_tbl_sz); wr32(off, 0); wr32(off + 4, sh_code_sz); off += sh_tbl_sz
    # sec[26] STATES_TABLE
    wr_sec(26, off, st_tbl_sz)
    wr32(off + 0, 0); wr32(off + 4, nn_cmd_sz); wr32(off + 8, nn_cmd_sz); wr32(off + 12, sh_cmd_sz)
    off += st_tbl_sz
    check(off == total, 'off == total')

    patches = [
        (0, 0x0C, 0, 0, 0, 1),  # NN main_cmd <- nn_desc
        (1, 0x18, 1, 0, 0, 1),  # NN <- input[0] bfxil>>6
        (1, 0x1C, 2, 0, 0, 1),  # NN <- output[0] bfxil>>6
        (1, 0x20, 5, 0, 0, 1),  # NN <- coeff_hdr bfxil>>6
        (2, 0x04, 9, 0, 0, 1),  # coeff_hdr <- lcd bfxil>>6
        (0, 0x10, 0, 0, 0, 0),  # SH main_cmd <- sh_code
        (0, 0x18, 1, 0, 0, 0),  # SH main_cmd <- input[0] direct
    ]
    for idx, (dt, doff, st, si, soff, xfm) in enumerate(patches):
        p = pa_off + idx * 40
        wr32(p + 0x00, dt); wr32(p + 0x04, doff); wr32(p + 0x08, st)
        wr32(p + 0x0C, si); wr32(p + 0x10, soff); wr32(p + 0x14, xfm)

    # Operations: INIT, NN(5 patches), SH(2 patches), END
    wr32(op_off + 0 * 32 + 0x00, 0xFFFF)
    wr32(op_off + 1 * 32 + 0x00, 2); wr32(op_off + 1 * 32 + 0x0C, 0)
    wr32(op_off + 1 * 32 + 0x10, 0); wr32(op_off + 1 * 32 + 0x14, 5)
    wr32(op_off + 2 * 32 + 0x00, 1); wr32(op_off + 2 * 32 + 0x0C, 1)
    wr32(op_off + 2 * 32 + 0x10, 5); wr32(op_off + 2 * 32 + 0x14, 2)
    wr32(op_off + 3 * 32 + 0x00, 0xFFFE)
    return bytes(buf)


def build_xncb_bundle(core_count: int, vip_sram: int, n_in: int, n_out: int,
                      cmd_payload: bytes, flags: int = 1) -> bytes:
    """Build a deterministic independent XNCB v1 command bundle independently in Python."""
    check(len(cmd_payload) >= 16, 'len(cmd_payload) >= 16')
    patches = []
    for i in range(n_in):
        patches.append((3, i, 0, (len(patches) * 4) if (len(patches) * 4 + 4 <= len(cmd_payload)) else 0, 0))
    for i in range(n_out):
        patches.append((4, i, 0, (len(patches) * 4) if (len(patches) * 4 + 4 <= len(cmd_payload)) else 0, 1))
    hdr_sz, seg_sz, st_sz, ip_sz = 64, 16, 24, 20
    payload_off = hdr_sz + seg_sz + st_sz + len(patches) * ip_sz
    hdr = struct.pack(
        "<16I",
        0x42434E58, 1, flags, core_count, vip_sram, 5000, 0, 0,
        1, 1, len(patches), n_in, n_out, payload_off, len(cmd_payload), 0,
    )
    seg = struct.pack("<4I", 0, 7, 0, len(cmd_payload))
    st = struct.pack("<6I", 0, 0, 0xFFFFFFFF, 0xFFFFFFFF, 0, len(patches))
    ip_blob = b"".join(struct.pack("<5I", *p) for p in patches)
    raw = bytearray(hdr + seg + st + ip_blob + cmd_payload)
    crc = zlib.crc32(raw) & 0xFFFFFFFF
    struct.pack_into("<I", raw, 0x3C, crc)
    return bytes(raw)


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L3 E2E verification for xring-npu-ctl / libxring_npu_nnrt.")
    ap.add_argument("--bin", required=True, help="Path to xring-npu-ctl executable.")
    ap.add_argument("--shared-lib", help="Optional path to libxring_npu_nnrt.so for ctypes checks.")
    ap.add_argument("--ld-library-path", help="Optional LD_LIBRARY_PATH for dynamic CLI test.")
    ap.add_argument("--export-golden-dir", help="Optional dir to write deterministic golden .nb vectors.")
    ap.add_argument("--work-dir", required=True, help="Temporary scratch directory.")
    ap.add_argument("--probe-readonly-nb", help="Optional read-only plain OS4 VPMN .nb file to probe.")
    ap.add_argument("--probe-cipher-nb", help="Optional read-only encrypted .nb file expected to be rejected.")
    args = ap.parse_args()

    bin_path = Path(args.bin).resolve()
    work_dir = Path(args.work_dir).resolve()
    work_dir.mkdir(parents=True, exist_ok=True)

    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["TZ"] = "UTC"
    if args.ld_library_path:
        env["LD_LIBRARY_PATH"] = args.ld_library_path

    scenarios_passed = 0

    # S1: help / version / selftest / --self-test
    check("xring-npu-ctl" in run_cli(bin_path, ["--help"], env=env), '"xring-npu-ctl" in run_cli(bin_path, ["--help"], env=env)')
    check(run_cli(bin_path, ["--version"], env=env).strip() == "xring-npu-ctl 0.1.0", 'run_cli(bin_path, ["--version"], env=env).strip() == "xring-npu-ctl 0.1.0"')
    st_txt = run_cli(bin_path, ["--self-test"], env=env)
    check("XRING_NPU_SELFTEST_PASS" in st_txt, '"XRING_NPU_SELFTEST_PASS" in st_txt')
    st_js = json.loads(run_cli(bin_path, ["selftest", "--json"], env=env))
    check(st_js["passed"] is True and st_js["checks"] >= 8, 'st_js["passed"] is True and st_js["checks"] >= 8')
    scenarios_passed += 1

    # S2: strict CLI usage rejections (rc == 2)
    bad_argvs = [
        [],
        ["unknown-cmd"],
        ["nbg-inspect"],
        ["nbg-inspect", "--bogus"],
        ["nbg-validate"],
        ["nbg-validate", "a.nb", "--crc32", "not_hex"],
        ["nbg-validate", "a.nb", "--crc32", "0x"],
        ["nbg-validate", "a.nb", "--sha256", "deadbeef"],
        ["nbg-synth"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--cores", "0"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--cores", "7"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--cores", "-1"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--cores", "\n1"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--pool-size", "0"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--cmd-bytes", "0"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--cmd-bytes", "5"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--name", ""],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--quant", "none", "--scale", "1.0"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--quant", "none", "--zp", "7"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--dims", "1,0,4"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--format", "badfmt"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--quant", "badq"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--scale", "nan"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--scale", "inf"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--scale", "-0.5"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--scale", "+0.5"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--scale", "0x1p0"],
        ["nbg-synth", "--out", str(work_dir / "x.nb"), "--quant", "affine", "--scale", "0.5", "--zp", "+1"],
        ["run-mock", "--perf", "turbo"],
        ["run-mock", "--nbg", str(work_dir / "x.nb"), "--cores", "999"],
        ["run-hw"],
        ["run-hw", "--model", str(work_dir / "x.nb")],
        ["run-hw", "--model", str(work_dir / "x.nb"), "--in", str(work_dir / "i.bin"),
         "--out", str(work_dir / "o.bin"), "--perf", "0"],
        ["run-hw", "--model", str(work_dir / "x.nb"), "--in", str(work_dir / "i.bin"),
         "--out", str(work_dir / "o.bin"), "--perf", "5"],
        ["run-hw", "--model", "", "--in", str(work_dir / "i.bin"), "--out", str(work_dir / "o.bin")],
        ["run-hw", "--model", str(work_dir / "x.nb"), "--dev-root", "",
         "--in", str(work_dir / "i.bin"), "--out", str(work_dir / "o.bin")],
        ["run-hw", "--model", str(work_dir / "x.nb"), "--cmd-bundle", "",
         "--in", str(work_dir / "i.bin"), "--out", str(work_dir / "o.bin")],
        ["run-hw", "--model", str(work_dir / "x.nb"), "--in", "", "--out", str(work_dir / "o.bin")],
        ["run-hw", "--model", str(work_dir / "x.nb"), "--in", str(work_dir / "i.bin"), "--out", ""],
        ["run-hw", "--model", str(work_dir / "x.nb"), "--in", str(work_dir / "i.bin"),
         "--out", str(work_dir / "o.bin"), "--out", str(work_dir / "o.bin")],
        ["link-nbg"],
        ["link-nbg", "--model", ""],
        ["link-nbg", "--model", str(work_dir / "x.nb"), "--out-bundle", ""],
        ["link-nbg", "--model", str(work_dir / "x.nb"), "--bogus"],
        ["nnrt-caps", "--op-id", "abc"],
        ["sandbox-check", "--compiler", "/a"],
    ]
    for ba in bad_argvs:
        run_cli(bin_path, ba, env=env, expect_rc=2)
    scenarios_passed += 1

    # S3: 4 deterministic golden NBG profiles (dual-pass R1 == R2)
    profiles = [
        ("golden_int8_1c.nb", ["--name", "golden_int8_1c", "--cores", "1", "--vip-sram", "131072",
                               "--inputs", "1", "--outputs", "1", "--dims", "1,3,16,16",
                               "--format", "int8", "--quant", "affine", "--scale", "0.003921569", "--zp", "-128"]),
        ("golden_uint8_2c_2in2out.nb", ["--name", "golden_uint8_2c", "--cores", "2", "--vip-sram", "2097152",
                                        "--inputs", "2", "--outputs", "2", "--dims", "1,4,8,8",
                                        "--format", "uint8", "--quant", "affine", "--scale", "0.0078125", "--zp", "0"]),
        ("golden_fp16_4c.nb", ["--name", "golden_fp16_4c", "--cores", "4", "--vip-sram", "8388608",
                               "--inputs", "1", "--outputs", "1", "--dims", "1,16,8,8",
                               "--format", "fp16", "--quant", "none"]),
        ("golden_int4_6c_10mib.nb", ["--name", "golden_int4_6c_max", "--cores", "6", "--vip-sram", "10485760",
                                     "--inputs", "1", "--outputs", "1", "--dims", "1,1,128,63",
                                     "--format", "int4", "--quant", "dfp", "--zp", "4"]),
    ]
    gdir_out = Path(args.export_golden_dir).resolve() if args.export_golden_dir else None
    if gdir_out:
        gdir_out.mkdir(parents=True, exist_ok=True)
    golden_hashes: dict[str, str] = {}
    for fname, p_args in profiles:
        p1 = work_dir / f"r1_{fname}"
        p2 = work_dir / f"r2_{fname}"
        j1 = json.loads(run_cli(bin_path, ["nbg-synth", "--out", str(p1), *p_args, "--json"], env=env))
        j2 = json.loads(run_cli(bin_path, ["nbg-synth", "--out", str(p2), *p_args, "--json"], env=env))
        check(j1["valid"] is True and j1["has_xcrc"] is True, 'j1["valid"] is True and j1["has_xcrc"] is True')
        h1, h2 = sha256_file(p1), sha256_file(p2)
        check(h1 == h2 and h1 == j1["sha256"] and h2 == j2["sha256"], 'h1 == h2 and h1 == j1["sha256"] and h2 == j2["sha256"]')
        insp = json.loads(run_cli(bin_path, ["nbg-inspect", str(p1), "--json"], env=env))
        check(insp["valid"] is True and insp["sha256"] == h1, 'insp["valid"] is True and insp["sha256"] == h1')
        val = json.loads(run_cli(bin_path, [
            "nbg-validate", str(p1), "--require-integrity",
            "--crc32", j1["file_crc32"][2:], "--sha256", h1, "--json",
        ], env=env))
        check(val["valid"] is True, 'val["valid"] is True')
        if fname == "golden_int4_6c_10mib.nb":
            check(insp["inputs"][0]["scale_bits"] == "0x00000000", 'insp["inputs"][0]["scale_bits"] == "0x00000000"')
        if gdir_out:
            shutil.copy2(p1, gdir_out / fname)
        golden_hashes[fname] = h1
    scenarios_passed += 1

    # S4: Tamper rejection & --no-crc policy & VIP-SRAM > quota rejection
    sample = bytearray((work_dir / "r1_golden_int8_1c.nb").read_bytes())
    for flip_off in (0, 4, 8, 12, 0x60, 0x100, 0x148, 0x14C, 0x178, 0x288, len(sample) - 1):
        tampered = work_dir / f"tamper_{flip_off}.nb"
        bad = bytearray(sample)
        bad[flip_off] ^= 0x04
        tampered.write_bytes(bad)
        ej = json.loads(run_cli(bin_path, ["nbg-validate", str(tampered), "--json"], env=env, expect_rc=1))
        check(ej["valid"] is False, 'ej["valid"] is False')

    nocrc = work_dir / "nocrc.nb"
    run_cli(bin_path, ["nbg-synth", "--out", str(nocrc), "--no-crc", "--json"], env=env)
    check(json.loads(run_cli(bin_path, ["nbg-validate", str(nocrc), "--json"], env=env))["valid"] is True, 'json.loads(run_cli(bin_path, ["nbg-validate", str(nocrc), "--json"], env=env))["valid"] is True')
    check(json.loads(run_cli(bin_path, ["nbg-validate", str(nocrc), "--require-integrity", "--json"], env=env, expect_rc=1))["valid"] is False, 'json.loads(run_cli(bin_path, ["nbg-validate", str(nocrc), "--require-integrity", "--json"], env=env, expect_rc=1))["valid"] is False')
    check(json.loads(run_cli(bin_path, [
        "nbg-validate", str(nocrc), "--require-integrity", "--sha256", sha256_file(nocrc), "--json",
    ], env=env))["valid"] is True, 'json.loads(run_cli(bin_path, [\n        "nbg-validate", str(nocrc), "--require-integrity", "--sha256", sha256_file(nocrc), "--json",\n    ], env=env))["valid"] is True')
    # Over-quota synth rejected (1 core > 2 MiB)
    run_cli(bin_path, ["nbg-synth", "--out", str(work_dir / "over.nb"), "--cores", "1", "--vip-sram", "2097153", "--json"], env=env, expect_rc=1)
    scenarios_passed += 1

    # S5: Symlink target, symlink parent dir, and FIFO non-blocking rejection
    sdir = work_dir / "safe_real"
    sdir.mkdir(exist_ok=True)
    slnk_dir = work_dir / "safe_link_dir"
    if slnk_dir.exists() or slnk_dir.is_symlink():
        slnk_dir.unlink()
    slnk_dir.symlink_to(sdir)
    real_nb = sdir / "ok.nb"
    shutil.copy2(work_dir / "r1_golden_int8_1c.nb", real_nb)
    slnk_file = sdir / "link.nb"
    if slnk_file.exists() or slnk_file.is_symlink():
        slnk_file.unlink()
    slnk_file.symlink_to(real_nb)
    fifo = sdir / "pipe.nb"
    if fifo.exists():
        fifo.unlink()
    os.mkfifo(fifo, 0o644)

    for bad_p in (slnk_file, slnk_dir / "ok.nb", fifo):
        run_cli(bin_path, ["nbg-validate", str(bad_p), "--json"], env=env, expect_rc=1)
        run_cli(bin_path, ["nbg-synth", "--out", str(bad_p), "--json"], env=env, expect_rc=1)
    scenarios_passed += 1

    # S6: device-info with mock sysfs (direct + realistic Linux devfreq symlink + escape/leaf symlink rejection)
    sysfs = work_dir / "mock_sysfs"
    sysfs.mkdir(exist_ok=True)
    (sysfs / "cur_freq").write_text("855000000\n", encoding="utf-8")
    (sysfs / "min_freq").write_text("177000000\n", encoding="utf-8")
    (sysfs / "max_freq").write_text("1200000000\n", encoding="utf-8")
    di = json.loads(run_cli(bin_path, ["device-info", "--mock", "--sysfs-root", str(sysfs), "--json"], env=env))
    check(di["chip_id"] == "0x9000" and di["customer_id"] == "0x1000002b", 'di["chip_id"] == "0x9000" and di["customer_id"] == "0x1000002b"')
    check(di["vip_sram_total_bytes"] == 10485760 and di["axi_sram_bytes"] == 0, 'di["vip_sram_total_bytes"] == 10485760 and di["axi_sram_bytes"] == 0')
    check(di["ocm_usable_bytes"] == 258048, 'di["ocm_usable_bytes"] == 258048')
    check(di["sysfs_cur_freq_hz"] == 855000000 and di["powered_on"] is True, 'di["sysfs_cur_freq_hz"] == 855000000 and di["powered_on"] is True')

    # Realistic Linux sysfs devfreq symlink: sys/class/devfreq/npu_freq -> ../../devices/platform/npu_freq/devfreq/npu_freq
    sr_df = work_dir / "df_sr"
    df_real = sr_df / "sys/devices/platform/npu_freq/devfreq/npu_freq"
    df_real.mkdir(parents=True, exist_ok=True)
    (df_real / "cur_freq").write_text("355000000\n", encoding="utf-8")
    (df_real / "min_freq").write_text("177000000\n", encoding="utf-8")
    (df_real / "max_freq").write_text("1200000000\n", encoding="utf-8")
    df_cls = sr_df / "sys/class/devfreq"
    df_cls.mkdir(parents=True, exist_ok=True)
    df_lnk = df_cls / "npu_freq"
    if df_lnk.exists() or df_lnk.is_symlink():
        df_lnk.unlink()
    df_lnk.symlink_to("../../devices/platform/npu_freq/devfreq/npu_freq")
    di_sym = json.loads(run_cli(bin_path, ["device-info", "--mock", "--sysfs-root", str(df_lnk), "--json"], env=env))
    check(di_sym["sysfs_cur_freq_hz"] == 355000000 and di_sym["sysfs_min_freq_hz"] == 177000000, 'di_sym["sysfs_cur_freq_hz"] == 355000000 and di_sym["sysfs_min_freq_hz"] == 177000000')
    check(di_sym["sysfs_max_freq_hz"] == 1200000000 and di_sym["powered_on"] is True, 'di_sym["sysfs_max_freq_hz"] == 1200000000 and di_sym["powered_on"] is True')

    # Escaped devfreq symlink (-> /etc/passwd) MUST fail closed (-ELOOP)
    df_esc = df_cls / "npu_esc"
    if df_esc.exists() or df_esc.is_symlink():
        df_esc.unlink()
    df_esc.symlink_to("/etc/passwd")
    di_esc = json.loads(run_cli(bin_path, ["device-info", "--mock", "--sysfs-root", str(df_esc), "--json"], env=env, expect_rc=1))
    check(di_esc["valid"] is False and di_esc["error"] == -40, 'di_esc["valid"] is False and di_esc["error"] == -40')

    # Leaf attribute symlink inside valid devfreq dir MUST fail closed (-ELOOP)
    df_leaf_dir = sr_df / "sys/devices/platform/npu_leaf/devfreq/npu_leaf"
    df_leaf_dir.mkdir(parents=True, exist_ok=True)
    (df_leaf_dir / "real_cur").write_text("538000000\n", encoding="utf-8")
    leaf_cf = df_leaf_dir / "cur_freq"
    if leaf_cf.exists() or leaf_cf.is_symlink():
        leaf_cf.unlink()
    leaf_cf.symlink_to("real_cur")
    df_leaf_lnk = df_cls / "npu_leaf"
    if df_leaf_lnk.exists() or df_leaf_lnk.is_symlink():
        df_leaf_lnk.unlink()
    df_leaf_lnk.symlink_to("../../devices/platform/npu_leaf/devfreq/npu_leaf")
    di_leaf = json.loads(run_cli(bin_path, ["device-info", "--mock", "--sysfs-root", str(df_leaf_lnk), "--json"], env=env, expect_rc=1))
    check(di_leaf["valid"] is False and di_leaf["error"] == -40, 'di_leaf["valid"] is False and di_leaf["error"] == -40')

    # Linux devfreq uncapped ULONG_MAX on optional max_freq MUST succeed (max=0), while max_freq symlink -> -ELOOP
    df_ul_dir = sr_df / "sys/devices/platform/npu_ul/devfreq/npu_ul"
    df_ul_dir.mkdir(parents=True, exist_ok=True)
    (df_ul_dir / "cur_freq").write_text("355000000\n", encoding="utf-8")
    (df_ul_dir / "min_freq").write_text("177000000\n", encoding="utf-8")
    ul_max = df_ul_dir / "max_freq"
    if ul_max.exists() or ul_max.is_symlink():
        ul_max.unlink()
    ul_max.write_text("18446744073709551615\n", encoding="utf-8")
    df_ul_lnk = df_cls / "npu_ul"
    if df_ul_lnk.exists() or df_ul_lnk.is_symlink():
        df_ul_lnk.unlink()
    df_ul_lnk.symlink_to("../../devices/platform/npu_ul/devfreq/npu_ul")
    di_ul = json.loads(run_cli(bin_path, ["device-info", "--mock", "--sysfs-root", str(df_ul_lnk), "--json"], env=env))
    check(di_ul["sysfs_cur_freq_hz"] == 355000000 and di_ul["sysfs_min_freq_hz"] == 177000000, 'di_ul["sysfs_cur_freq_hz"] == 355000000 and di_ul["sysfs_min_freq_hz"] == 177000000')
    check(di_ul["sysfs_max_freq_hz"] == 0, 'di_ul["sysfs_max_freq_hz"] == 0')
    ul_max.unlink()
    ul_max.symlink_to("/etc/passwd")
    di_ul_bad = json.loads(run_cli(bin_path, ["device-info", "--mock", "--sysfs-root", str(df_ul_lnk), "--json"], env=env, expect_rc=1))
    check(di_ul_bad["valid"] is False and di_ul_bad["error"] == -40, 'di_ul_bad["valid"] is False and di_ul_bad["error"] == -40')

    # Explicit missing/arbitrary symlink sysfs-root and overlong dev-root must fail closed with JSON
    di_bad = json.loads(run_cli(
        bin_path, ["device-info", "--mock", "--sysfs-root", str(work_dir / "no_such_sysfs"), "--json"],
        env=env, expect_rc=1,
    ))
    check(di_bad["valid"] is False, 'di_bad["valid"] is False')
    di_arb = json.loads(run_cli(
        bin_path, ["device-info", "--mock", "--sysfs-root", str(slnk_dir), "--json"],
        env=env, expect_rc=1,
    ))
    check(di_arb["valid"] is False and di_arb["error"] == -40, 'di_arb["valid"] is False and di_arb["error"] == -40')
    di_long = json.loads(run_cli(
        bin_path, ["device-info", "--dev-root", "/" + ("a" * 300), "--json"],
        env=env, expect_rc=1,
    ))
    check(di_long["valid"] is False, 'di_long["valid"] is False')
    scenarios_passed += 1

    # S7: run-mock (built-in 8in/8out executable VPMN, non-executable .nb -> -ENOTSUP, executable .nb -> PASS)
    rm1 = json.loads(run_cli(bin_path, [
        "run-mock", "--inputs", "8", "--outputs", "8", "--perf", "max",
        "--overlap-test", "--cancel-test", "--json",
    ], env=env))
    check(rm1["passed"] is True and rm1["voted_freq_hz"] == 1200000000, 'rm1["passed"] is True and rm1["voted_freq_hz"] == 1200000000')
    check(rm1["final_freq_hz"] == 0 and rm1["idle_released"] is True and rm1["open_fds_after"] == 0, 'rm1["final_freq_hz"] == 0 and rm1["idle_released"] is True and rm1["open_fds_after"] == 0')
    check(rm1["overlap_rejected"] is True and rm1["cancel_ok"] is True, 'rm1["overlap_rejected"] is True and rm1["cancel_ok"] is True')
    # Non-executable nbg-synth container MUST Fail-Closed with -ENOTSUP (ALL-P0-17)
    rm_stub = json.loads(run_cli(bin_path, [
        "run-mock", "--nbg", str(work_dir / "r1_golden_uint8_2c_2in2out.nb"),
        "--perf", "balanced", "--json",
    ], env=env, expect_rc=1))
    check(rm_stub["passed"] is False and rm_stub["error"] == -errno.ENOTSUP, 'rm_stub["passed"] is False and rm_stub["error"] == -errno.ENOTSUP')
    rm_exec_nb = work_dir / "runmock_exec_v21.nb"
    rm_exec_nb.write_bytes(build_exec_vpmn_nbg("l3_runmock_v21", cores=2))
    rm2 = json.loads(run_cli(bin_path, [
        "run-mock", "--nbg", str(rm_exec_nb),
        "--perf", "balanced", "--overlap-test", "--cancel-test", "--json",
    ], env=env))
    check(rm2["passed"] is True and rm2["voted_freq_hz"] == 538000000 and rm2["open_fds_after"] == 0, 'rm2["passed"] is True and rm2["voted_freq_hz"] == 538000000 and rm2["open_fds_after"] == 0')
    check(rm2["overlap_rejected"] is True and rm2["cancel_ok"] is True, 'rm2["overlap_rejected"] is True and rm2["cancel_ok"] is True')
    scenarios_passed += 1

    # S8: nnrt-caps + TIM-VX 203+9 operator query
    nc_ok = json.loads(run_cli(bin_path, ["nnrt-caps", "--op-id", "203", "--json"], env=env))
    check(nc_ok["hdi_version"] == "2.1" and nc_ok["primary_ops"] == 203 and nc_ok["custom_ops"] == 9, 'nc_ok["hdi_version"] == "2.1" and nc_ok["primary_ops"] == 203 and nc_ok["custom_ops"] == 9')
    check(nc_ok["total_ops"] == 212 and nc_ok["queried_op_supported"] is True, 'nc_ok["total_ops"] == 212 and nc_ok["queried_op_supported"] is True')
    check(nc_ok["custom_op_name"] == "CUSTOM_RMSNORM", 'nc_ok["custom_op_name"] == "CUSTOM_RMSNORM"')
    nc_no = json.loads(run_cli(bin_path, ["nnrt-caps", "--op-id", "212", "--json"], env=env))
    check(nc_no["queried_op_supported"] is False and nc_no["custom_op_name"] is None, 'nc_no["queried_op_supported"] is False and nc_no["custom_op_name"] is None')
    scenarios_passed += 1

    # S9: sandbox-check allow & deny vectors
    sb_ok = json.loads(run_cli(bin_path, [
        "sandbox-check", "--compiler", "/opt/aot/vcompiler",
        "--input", "/opt/aot/model.onnx",
        "--work-dir", "/var/cache/aot/work",
        "--output", "/var/cache/aot/work/out.nb", "--json",
    ], env=env))
    check(sb_ok["compliant"] is True and sb_ok["violation_count"] == 0, 'sb_ok["compliant"] is True and sb_ok["violation_count"] == 0')
    for extra in (["--mem-mib", "16"], ["--mem-mib", "16384"], ["--mem-mib", "65536"]):
        sb_mem_ok = json.loads(run_cli(bin_path, [
            "sandbox-check", "--compiler", "/opt/aot/vcompiler",
            "--input", "/opt/aot/model.onnx",
            "--work-dir", "/var/cache/aot/work",
            "--output", "/var/cache/aot/work/out.nb", *extra, "--json",
        ], env=env))
        check(sb_mem_ok["compliant"] is True and sb_mem_ok["violation_count"] == 0, 'sb_mem_ok["compliant"] is True and sb_mem_ok["violation_count"] == 0')
    for extra in (["--allow-dev"], ["--allow-net"], ["--uid", "0"], ["--mem-mib", "0"], ["--mem-mib", "15"], ["--mem-mib", "65537"]):
        sb_bad = json.loads(run_cli(bin_path, [
            "sandbox-check", "--compiler", "/opt/aot/vcompiler",
            "--input", "/opt/aot/model.onnx",
            "--work-dir", "/var/cache/aot/work",
            "--output", "/var/cache/aot/work/out.nb", *extra, "--json",
        ], env=env, expect_rc=1))
        check(sb_bad["compliant"] is False, 'sb_bad["compliant"] is False')
    sb_sym = json.loads(run_cli(bin_path, [
        "sandbox-check", "--compiler", "/opt/aot/vcompiler",
        "--input", "/opt/aot/model.onnx",
        "--work-dir", str(slnk_dir),
        "--output", str(slnk_dir / "out.nb"), "--check-symlinks", "--json",
    ], env=env, expect_rc=1))
    check(sb_sym["compliant"] is False, 'sb_sym["compliant"] is False')
    sb_alias = json.loads(run_cli(bin_path, [
        "sandbox-check", "--compiler", "/opt/aot/vcompiler",
        "--input", "/var/cache/aot/work/out.nb",
        "--work-dir", "/var/cache/aot/work",
        "--output", "/var/cache/aot/work/out.nb", "--json",
    ], env=env, expect_rc=1))
    check(sb_alias["compliant"] is False, 'sb_alias["compliant"] is False')
    scenarios_passed += 1

    # S10: run-hw --mock (with --cmd-bundle roundtrip + raw .nb Fail-Closed -ENOTSUP + FORBID_XCRC)
    hw_dir = work_dir / "run_hw"
    hw_dir.mkdir(exist_ok=True)
    hw_nb = hw_dir / "hw_2in1out_nocrc.nb"
    run_cli(bin_path, [
        "nbg-synth", "--out", str(hw_nb), "--name", "hw_mock_net",
        "--cores", "2", "--vip-sram", "131072",
        "--inputs", "2", "--outputs", "1",
        "--dims", "1,2,4,4", "--format", "uint8", "--quant", "none",
        "--no-crc", "--json",
    ], env=env)
    hw_in0 = hw_dir / "in0.bin"
    hw_in1 = hw_dir / "in1.bin"
    hw_out0 = hw_dir / "out0.bin"
    hw_out_bare = hw_dir / "out_bare.bin"
    hw_in0.write_bytes(bytes(range(32)))
    hw_in1.write_bytes(bytes(range(32, 64)))
    if hw_out_bare.exists():
        hw_out_bare.unlink()

    # S10a: Bare .nb without --cmd-bundle MUST Fail-Closed with -ENOTSUP (-95) and never create output
    bare_j = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb),
        "--in", str(hw_in0), "--in", str(hw_in1),
        "--out", str(hw_out_bare), "--perf", "4", "--mock", "--json",
    ], env=env, expect_rc=1))
    check(bare_j["passed"] is False and bare_j["error"] == -errno.ENOTSUP, 'bare_j["passed"] is False and bare_j["error"] == -errno.ENOTSUP')
    check("cmd-bundle" in bare_j["message"], '"cmd-bundle" in bare_j["message"]')
    check(not hw_out_bare.exists(), 'not hw_out_bare.exists()')

    # S10b: XCRC-embedded .nb MUST be rejected by XRING_NPU_NBG_F_FORBID_XCRC (-EBADMSG)
    hw_nb_xcrc = hw_dir / "hw_xcrc.nb"
    run_cli(bin_path, [
        "nbg-synth", "--out", str(hw_nb_xcrc), "--name", "hw_xcrc_net",
        "--cores", "1", "--inputs", "1", "--outputs", "1",
        "--dims", "1,2,4,4", "--format", "uint8", "--quant", "none", "--json",
    ], env=env)
    xcrc_j = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb_xcrc),
        "--in", str(hw_in0), "--out", str(hw_out_bare), "--mock", "--json",
    ], env=env, expect_rc=1))
    check(xcrc_j["passed"] is False and xcrc_j["error"] == -errno.EBADMSG, 'xcrc_j["passed"] is False and xcrc_j["error"] == -errno.EBADMSG')
    check(not hw_out_bare.exists(), 'not hw_out_bare.exists()')

    # S10c: Input tensor byte size mismatch rejected (-EINVAL)
    hw_in_short = hw_dir / "in_short.bin"
    hw_in_short.write_bytes(b"\x01\x02\x03")
    short_j = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb),
        "--in", str(hw_in_short), "--in", str(hw_in1),
        "--out", str(hw_out_bare), "--mock", "--json",
    ], env=env, expect_rc=1))
    check(short_j["passed"] is False and short_j["error"] == -errno.EINVAL, 'short_j["passed"] is False and short_j["error"] == -errno.EINVAL')

    # S10d: Full 4-phase RPMSG run-hw --mock with Python-synthesized XNCB cmd-bundle
    bundle_p = hw_dir / "linked.xncb"
    bundle_p.write_bytes(build_xncb_bundle(2, 131072, 2, 1, bytes(range(0x80, 0xA0))))
    hw_r1 = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb), "--cmd-bundle", str(bundle_p),
        "--in", str(hw_in0), "--in", str(hw_in1), "--out", str(hw_out0),
        "--perf", "4", "--mock", "--json",
    ], env=env))
    check(hw_r1["passed"] is True and hw_r1["mock"] is True, 'hw_r1["passed"] is True and hw_r1["mock"] is True')
    check(hw_r1["stream_id"] >= 1 and hw_r1["task_id"] >= 1, 'hw_r1["stream_id"] >= 1 and hw_r1["task_id"] >= 1')
    check(hw_r1["fw_status"] == 0 and hw_r1["hw_time_us"] > 0, 'hw_r1["fw_status"] == 0 and hw_r1["hw_time_us"] > 0')
    check(hw_r1["voted_freq_hz"] == 1200000000 and hw_r1["open_fds_after"] == 0, 'hw_r1["voted_freq_hz"] == 1200000000 and hw_r1["open_fds_after"] == 0')
    check(hw_out0.is_file() and hw_out0.stat().st_size == 32, 'hw_out0.is_file() and hw_out0.stat().st_size == 32')
    check(sha256_file(hw_out0) == hw_r1["out_sha256"], 'sha256_file(hw_out0) == hw_r1["out_sha256"]')

    # Deterministic repeat + perf=2 OPP check
    hw_out0_r2 = hw_dir / "out0_r2.bin"
    hw_r2 = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb), "--cmd-bundle", str(bundle_p),
        "--in", str(hw_in0), "--in", str(hw_in1), "--out", str(hw_out0_r2),
        "--perf", "2", "--mock", "--json",
    ], env=env))
    check(hw_r2["passed"] is True and hw_r2["voted_freq_hz"] == 538000000, 'hw_r2["passed"] is True and hw_r2["voted_freq_hz"] == 538000000')
    check(hw_r2["out_sha256"] == hw_r1["out_sha256"], 'hw_r2["out_sha256"] == hw_r1["out_sha256"]')

    # Mutating 1 input byte changes output SHA-256 deterministically
    hw_in0_mut = hw_dir / "in0_mut.bin"
    hw_in0_mut.write_bytes(bytes([0xFF]) + bytes(range(1, 32)))
    hw_out_mut = hw_dir / "out0_mut.bin"
    hw_rm = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb), "--cmd-bundle", str(bundle_p),
        "--in", str(hw_in0_mut), "--in", str(hw_in1), "--out", str(hw_out_mut),
        "--perf", "3", "--mock", "--json",
    ], env=env))
    check(hw_rm["passed"] is True and hw_rm["out_sha256"] != hw_r1["out_sha256"], 'hw_rm["passed"] is True and hw_rm["out_sha256"] != hw_r1["out_sha256"]')

    # Corrupted cmd-bundle CRC rejected (-EBADMSG) and symlink --out rejected
    bad_bundle = bytearray(bundle_p.read_bytes())
    bad_bundle[-1] ^= 0x01
    bad_bundle_p = hw_dir / "bad.xncb"
    bad_bundle_p.write_bytes(bytes(bad_bundle))
    bad_bj = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb), "--cmd-bundle", str(bad_bundle_p),
        "--in", str(hw_in0), "--in", str(hw_in1), "--out", str(hw_out_bare),
        "--mock", "--json",
    ], env=env, expect_rc=1))
    check(bad_bj["passed"] is False and bad_bj["error"] == -errno.EBADMSG, 'bad_bj["passed"] is False and bad_bj["error"] == -errno.EBADMSG')
    check(not hw_out_bare.exists(), 'not hw_out_bare.exists()')

    run_cli(bin_path, [
        "run-hw", "--model", str(hw_nb), "--cmd-bundle", str(bundle_p),
        "--in", str(hw_in0), "--in", str(hw_in1), "--out", str(slnk_file),
        "--mock", "--json",
    ], env=env, expect_rc=1)
    scenarios_passed += 1

    # S11: Independent VIP9000 linker (link-nbg R1==R2 + bare .nb auto-link run-hw + XNCB v2)
    lk_dir = work_dir / "vip_linker"
    lk_dir.mkdir(exist_ok=True)
    exec_nb = lk_dir / "exec_v21.nb"
    exec_nb.write_bytes(build_exec_vpmn_nbg("l3_exec_v21", cores=2))
    exec_nb_other = lk_dir / "exec_v21_other.nb"
    exec_nb_other.write_bytes(build_exec_vpmn_nbg("l3_exec_alt", cores=2))
    lk_in0 = lk_dir / "in0.bin"
    lk_in0_mut = lk_dir / "in0_mut.bin"
    lk_in0.write_bytes(bytes(range(64)))
    lk_in0_mut.write_bytes(bytes([0xEE]) + bytes(range(1, 64)))

    # S11a: link-nbg R1 == R2 + dump-dir verification
    v2_r1 = lk_dir / "linked_r1.xncb"
    v2_r2 = lk_dir / "linked_r2.xncb"
    dump_d = lk_dir / "dump_bins"
    dump_d.mkdir(exist_ok=True)
    lj1 = json.loads(run_cli(bin_path, [
        "link-nbg", "--model", str(exec_nb), "--out-bundle", str(v2_r1),
        "--dump-dir", str(dump_d), "--json",
    ], env=env))
    lj2 = json.loads(run_cli(bin_path, [
        "link-nbg", "--model", str(exec_nb), "--out-bundle", str(v2_r2), "--json",
    ], env=env))
    check(lj1["passed"] is True and lj2["passed"] is True, 'lj1["passed"] is True and lj2["passed"] is True')
    check(lj1["bundle_version"] == 2 and lj1["core_count"] == 2, 'lj1["bundle_version"] == 2 and lj1["core_count"] == 2')
    check(lj1["io_patch_count"] == 2 and lj1["bundle_sha256"] == lj2["bundle_sha256"], 'lj1["io_patch_count"] == 2 and lj1["bundle_sha256"] == lj2["bundle_sha256"]')
    check(sha256_file(v2_r1) == sha256_file(v2_r2) == lj1["bundle_sha256"], 'sha256_file(v2_r1) == sha256_file(v2_r2) == lj1["bundle_sha256"]')
    check((dump_d / "cmd_mem.bin").is_file() and (dump_d / "init_states.bin").is_file(), '(dump_d / "cmd_mem.bin").is_file() and (dump_d / "init_states.bin").is_file()')
    check((dump_d / "coeff_hdr.bin").is_file() and (dump_d / "coeff_mem.bin").is_file(), '(dump_d / "coeff_hdr.bin").is_file() and (dump_d / "coeff_mem.bin").is_file()')

    # S11b: Bare executable .nb run-hw --mock (NO --cmd-bundle!) auto-links cleanly, R1 == R2
    lk_out1 = lk_dir / "bare_out1.bin"
    lk_out2 = lk_dir / "bare_out2.bin"
    lk_out_mut = lk_dir / "bare_out_mut.bin"
    ar1 = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(exec_nb), "--in", str(lk_in0),
        "--out", str(lk_out1), "--perf", "4", "--mock", "--json",
    ], env=env))
    ar2 = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(exec_nb), "--in", str(lk_in0),
        "--out", str(lk_out2), "--perf", "2", "--mock", "--json",
    ], env=env))
    check(ar1["passed"] is True and ar1["linked_auto"] is True, 'ar1["passed"] is True and ar1["linked_auto"] is True')
    check(ar1["fw_status"] == 0 and ar1["open_fds_after"] == 0, 'ar1["fw_status"] == 0 and ar1["open_fds_after"] == 0')
    check(ar1["voted_freq_hz"] == 1200000000 and ar2["voted_freq_hz"] == 538000000, 'ar1["voted_freq_hz"] == 1200000000 and ar2["voted_freq_hz"] == 538000000')
    check(sha256_file(lk_out1) == sha256_file(lk_out2) == ar1["out_sha256"], 'sha256_file(lk_out1) == sha256_file(lk_out2) == ar1["out_sha256"]')
    arm = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(exec_nb), "--in", str(lk_in0_mut),
        "--out", str(lk_out_mut), "--mock", "--json",
    ], env=env))
    check(arm["passed"] is True and arm["out_sha256"] != ar1["out_sha256"], 'arm["passed"] is True and arm["out_sha256"] != ar1["out_sha256"]')

    # S11c: run-hw --mock with XNCB v2 --cmd-bundle matches bare auto-link output; tamper & mismatch fail closed
    lk_out_v2 = lk_dir / "v2_out.bin"
    av2 = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(exec_nb), "--cmd-bundle", str(v2_r1),
        "--in", str(lk_in0), "--out", str(lk_out_v2), "--mock", "--json",
    ], env=env))
    check(av2["passed"] is True and av2["out_sha256"] == ar1["out_sha256"], 'av2["passed"] is True and av2["out_sha256"] == ar1["out_sha256"]')

    bad_v2 = bytearray(v2_r1.read_bytes())
    bad_v2[-1] ^= 0x01
    bad_v2_p = lk_dir / "bad_v2.xncb"
    bad_v2_p.write_bytes(bytes(bad_v2))
    lk_out_fail = lk_dir / "should_not_exist.bin"
    bv2 = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(exec_nb), "--cmd-bundle", str(bad_v2_p),
        "--in", str(lk_in0), "--out", str(lk_out_fail), "--mock", "--json",
    ], env=env, expect_rc=1))
    check(bv2["passed"] is False and bv2["error"] == -errno.EBADMSG and not lk_out_fail.exists(), 'bv2["passed"] is False and bv2["error"] == -errno.EBADMSG and not lk_out_fail.exists()')

    mm_v2 = json.loads(run_cli(bin_path, [
        "run-hw", "--model", str(exec_nb_other), "--cmd-bundle", str(v2_r1),
        "--in", str(lk_in0), "--out", str(lk_out_fail), "--mock", "--json",
    ], env=env, expect_rc=1))
    check(mm_v2["passed"] is False and mm_v2["error"] == -errno.EBADMSG and not lk_out_fail.exists(), 'mm_v2["passed"] is False and mm_v2["error"] == -errno.EBADMSG and not lk_out_fail.exists()')
    scenarios_passed += 1

    ctypes_rep = None
    if args.shared_lib:
        ctypes_rep = test_ctypes_shared_lib(Path(args.shared_lib).resolve())
        scenarios_passed += 1

    # S11: Optional read-only real OS4 .nb compatibility probe (zero copy into repo)
    ro_probe: dict[str, object] = {}
    if args.probe_readonly_nb:
        rp = Path(args.probe_readonly_nb).resolve()
        if rp.is_file():
            rj = json.loads(run_cli(bin_path, ["nbg-inspect", str(rp), "--json"], env=env))
            check(rj["valid"] is True and rj["version"] == "0x00010020" and rj["hw_target"] == "0x1000002b", 'rj["valid"] is True and rj["version"] == "0x00010020" and rj["hw_target"] == "0x1000002b"')
            rm_ro = json.loads(run_cli(bin_path, [
                "run-mock", "--nbg", str(rp), "--overlap-test", "--cancel-test", "--json",
            ], env=env))
            check(rm_ro["passed"] is True and rm_ro["open_fds_after"] == 0, 'rm_ro["passed"] is True and rm_ro["open_fds_after"] == 0')
            lk_ro_p = work_dir / "ro_os4_linked.xncb"
            lk_ro = json.loads(run_cli(bin_path, [
                "link-nbg", "--model", str(rp), "--out-bundle", str(lk_ro_p), "--json",
            ], env=env))
            check(lk_ro["passed"] is True and lk_ro["core_count"] >= 1 and lk_ro["io_patch_count"] >= 1, 'lk_ro["passed"] is True and lk_ro["core_count"] >= 1 and lk_ro["io_patch_count"] >= 1')
            ro_probe["plain_vpmn_ok"] = True
            ro_probe["plain_link_nbg_ok"] = True
            ro_probe["plain_link_cores"] = lk_ro["core_count"]
            ro_probe["plain_link_patch16"] = lk_ro["patch16_count"]
            ro_probe["plain_link_io_groups"] = lk_ro["io_patch_count"]
            ro_probe["plain_file_size"] = rj["file_size"]
            ro_probe["plain_inputs"] = rj["input_count"]
            ro_probe["plain_outputs"] = rj["output_count"]
            ro_probe["plain_vip_sram"] = rj["vip_sram_size"]
            ro_probe["plain_non_empty_sections"] = rj["non_empty_sections"]
            scenarios_passed += 1
    if args.probe_cipher_nb:
        cp = Path(args.probe_cipher_nb).resolve()
        if cp.is_file():
            cj = json.loads(run_cli(bin_path, ["nbg-validate", str(cp), "--json"], env=env, expect_rc=1))
            check(cj["valid"] is False, 'cj["valid"] is False')
            ro_probe["cipher_nb_rejected"] = True
            scenarios_passed += 1

    summary = {
        "status": "NPU_L3_E2E_ALL_PASS",
        "scenarios_passed": scenarios_passed,
        "bad_usage_cases_rc2": len(bad_argvs),
        "golden_nbg_count": len(golden_hashes),
        "golden_hashes": golden_hashes,
        "ctypes": ctypes_rep,
        "readonly_os4_probe": ro_probe if ro_probe else None,
    }
    print(json.dumps(summary, indent=2))
    print("NPU_L3_E2E_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
