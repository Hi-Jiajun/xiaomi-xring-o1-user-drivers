#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""L3 golden VCMD byte-stream roundtrip & virtual /dev/vdec E2E test suite."""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import shutil
import stat
import struct
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

OPCODE_MASK = 0x1F << 27
OPCODE_WREG = 0x01 << 27
OPCODE_END = 0x02 << 27
OPCODE_NOP = 0x03 << 27
OPCODE_STALL = 0x09 << 27
OPCODE_RREG = 0x16 << 27
OPCODE_INT = 0x18 << 27
OPCODE_JMP = 0x19 << 27
OPCODE_CLRINT = 0x1A << 27

MAIN_OFF_DEC = 0x0800
AXIFE_OFF_DEC = 0x0400
MAIN_OFF_ENC = 0x1000
AXIFE_OFF_ENC = 0x2000


def parse_vcmd_independent(raw: bytes) -> tuple[list[dict], dict[int, int]]:
    """Independent Python VCMD v1.5.0 parser cross-checking wire encoding."""
    assert len(raw) > 0 and len(raw) % 8 == 0, f"unaligned stream length {len(raw)}"
    words = struct.unpack(f"<{len(raw) // 4}I", raw)
    pos = 0
    insns: list[dict] = []
    reg_writes: dict[int, int] = {}
    terminated = False
    while pos < len(words):
        assert not terminated, f"trailing word after terminator at w{pos}"
        hdr = words[pos]
        op = hdr & OPCODE_MASK
        if op == OPCODE_WREG:
            mode = (hdr >> 26) & 1
            raw_len = (hdr >> 16) & 0x3FF
            cnt = (((raw_len - 1) & 0x3FF) + 1)
            addr = hdr & 0xFFFF
            assert addr % 4 == 0, f"misaligned WREG addr 0x{addr:x}"
            need = ((cnt + 2) >> 1) << 1
            assert pos + need <= len(words), "truncated WREG"
            vals = words[pos + 1: pos + 1 + cnt]
            if cnt % 2 == 0:
                assert words[pos + 1 + cnt] == 0, "non-zero WREG pad word"
            for idx, v in enumerate(vals):
                reg_writes[addr if mode == 1 else addr + idx * 4] = v
            insns.append({"op": "WREG", "mode": mode, "addr": addr, "cnt": cnt})
            pos += need
        elif op == OPCODE_RREG:
            assert pos + 4 <= len(words) and words[pos + 3] == 0
            raw_len = (hdr >> 16) & 0x3FF
            cnt = (((raw_len - 1) & 0x3FF) + 1)
            iova = words[pos + 1] | (words[pos + 2] << 32)
            assert iova != 0 and iova % 4 == 0, f"bad RREG dst IOVA 0x{iova:x}"
            insns.append({"op": "RREG", "addr": hdr & 0xFFFF, "cnt": cnt, "iova": iova})
            pos += 4
        elif op == OPCODE_STALL:
            assert pos + 2 <= len(words) and words[pos + 1] == 0
            insns.append({"op": "STALL", "im": (hdr >> 26) & 1, "mask": hdr & 0xFFFF})
            pos += 2
        elif op == OPCODE_CLRINT:
            assert pos + 2 <= len(words)
            optype = (hdr >> 25) & 3
            assert optype <= 2
            insns.append({"op": "CLRINT", "optype": optype, "addr": hdr & 0xFFFF, "mask": words[pos + 1]})
            pos += 2
        elif op == OPCODE_JMP:
            assert pos + 4 <= len(words)
            iova = words[pos + 1] | (words[pos + 2] << 32)
            insns.append({"op": "JMP", "rdy": (hdr >> 26) & 1, "ie": (hdr >> 25) & 1, "iova": iova})
            pos += 4
            terminated = True
        elif op == OPCODE_END:
            assert pos + 2 <= len(words) and hdr == OPCODE_END and words[pos + 1] == 0
            insns.append({"op": "END"})
            pos += 2
            terminated = True
        elif op == OPCODE_NOP:
            assert pos + 2 <= len(words) and hdr == OPCODE_NOP and words[pos + 1] == 0
            insns.append({"op": "NOP"})
            pos += 2
        else:
            raise AssertionError(f"unexpected opcode 0x{hdr:08x} at w{pos}")
    assert terminated, "missing END/JMP terminator"
    return insns, reg_writes


def run_cli(bin_path: Path, args: list[str], ld_lib: str | None = None,
            expect_rc: int = 0) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    if ld_lib:
        prev = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = f"{ld_lib}:{prev}" if prev else ld_lib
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
            f"CLI rc mismatch: got {proc.returncode}, want {expect_rc}\n"
            f"argv={[str(bin_path), *args]}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    if expect_rc != 0 and not proc.stderr.strip():
        raise AssertionError(f"CLI error exit rc={expect_rc} emitted empty stderr for {args}")
    return proc


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def test_ctypes_virtual_vdec(so_path: Path, golden_streams: dict[str, bytes], work_dir: Path) -> dict:
    """Drive real exported libxring_vpu_vcmd.so.1 C ABI against virtual /dev/vdec."""
    lib = ctypes.CDLL(str(so_path))

    OPEN_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_char_p)
    CLOSE_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int)
    IOCTL_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int,
                                ctypes.c_uint32, ctypes.c_void_p)
    READ_REG_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int,
                                   ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32))
    WRITE_CMD_CB = ctypes.CFUNCTYPE(ctypes.c_int, ctypes.c_void_p, ctypes.c_int,
                                    ctypes.c_uint16, ctypes.POINTER(ctypes.c_uint32),
                                    ctypes.c_size_t)

    class DevOps(ctypes.Structure):
        _fields_ = [
            ("open_fn", OPEN_CB),
            ("close_fn", CLOSE_CB),
            ("ioctl_fn", IOCTL_CB),
            ("read_regbuf_fn", READ_REG_CB),
            ("write_cmdbuf_fn", WRITE_CMD_CB),
            ("user_ctx", ctypes.c_void_p),
        ]

    class HealthReport(ctypes.Structure):
        _fields_ = [
            ("bid_status", ctypes.c_int),
            ("hw_build_id", ctypes.c_uint32),
            ("vcd_hw_id", ctypes.c_uint32),
            ("vcmd_hw_ver", ctypes.c_uint32),
            ("regbuf_bid_offset", ctypes.c_uint32),
            ("pool_bid_offset", ctypes.c_uint32),
            ("healthy", ctypes.c_bool),
        ]

    state = {
        "bid": 0x00001FDE,
        "vcd_id": 0x90010000,
        "reserve": 0,
        "link_run": 0,
        "release": 0,
        "release_owner_args": [],
        "captured": [],
        "next_id": 1,
    }

    @OPEN_CB
    def cb_open(_ctx, _path):
        return 7

    @CLOSE_CB
    def cb_close(_ctx, fd):
        return 0 if fd == 7 else -9

    @IOCTL_CB
    def cb_ioctl(_ctx, fd, req, arg):
        if fd != 7:
            return -9
        if req == 0xC0087614:  # GET_CMDBUF_PARAM (104 B)
            buf = (ctypes.c_ubyte * 104).from_address(arg)
            ctypes.memset(arg, 0, 104)
            struct.pack_into("<IH", buf, 20, 0xFE000, 8192)
            struct.pack_into("<IH", buf, 52, 0xFE000, 8192)
            struct.pack_into("<II", buf, 84, 0x4000, 4096)
            return 0
        if req == 0xC0087618:  # GET_VCMD_PARAM (20 B, pad0 at +14, hw_ver at +16)
            buf = (ctypes.c_ubyte * 20).from_address(arg)
            struct.pack_into("<HHHHHHHI", buf, 2, 1, 0x0800, 0xFFFF, 0xFFFF, 0xFFFF, 0x0400, 0, 0x43421500)
            return 0
        if req == 0xC0087619:  # RESERVE
            buf = (ctypes.c_ubyte * 40).from_address(arg)
            cid = state["next_id"]
            state["next_id"] += 1
            state["reserve"] += 1
            struct.pack_into("<H", buf, 14, cid)
            return 0
        if req == 0xC008761A:  # LINK_RUN
            state["link_run"] += 1
            return 0
        if req == 0xC008761B:  # WAIT
            buf = (ctypes.c_ubyte * 8).from_address(arg)
            struct.pack_into("<I", buf, 0, 0)  # EXE_OK
            return 0
        if req == 0x8008761C:  # RELEASE
            state["release"] += 1
            return 0
        if req == 0xC008762F:  # RELEASE_OWNER (arg passed by value per hantro_vcmd.c:5178)
            state["release_owner_args"].append(arg)
            return 0
        return -25

    @READ_REG_CB
    def cb_read(_ctx, fd, off, out_p):
        if fd != 7:
            return -9
        if off == 0x0800:
            out_p[0] = state["vcd_id"]
        elif off == 0x0800 + 0x4D4:
            out_p[0] = state["bid"]
        else:
            out_p[0] = 0
        return 0

    @WRITE_CMD_CB
    def cb_write(_ctx, fd, _cid, words_p, nwords):
        if fd != 7:
            return -9
        raw = ctypes.string_at(words_p, nwords * 4)
        state["captured"].append(raw)
        return 0

    ops = DevOps(cb_open, cb_close, cb_ioctl, cb_read, cb_write, None)
    sess_buf = (ctypes.c_ubyte * 1024)()  # oversized opaque storage for struct xring_vpu_session
    hrep = HealthReport()

    assert lib.xring_vpu_session_init(sess_buf, ctypes.byref(ops), ctypes.c_uint64(0x9001)) == 0
    assert lib.xring_vpu_session_open(sess_buf, b"/dev/vdec", ctypes.c_uint16(2), ctypes.byref(hrep)) == 0
    assert hrep.healthy and hrep.hw_build_id == 0x1FDE and hrep.pool_bid_offset == 0x1FCCD4

    dec_profiles = ["h264-1080p", "hevc-4k-p010", "hevc-1440x810", "vp9-1080x1920", "av1-1080x1920"]
    for pname in dec_profiles:
        raw = golden_streams[pname]
        nwords = len(raw) // 4
        arr = (ctypes.c_uint32 * nwords).from_buffer_copy(raw)
        exe = ctypes.c_uint32(99)
        rc = lib.xring_vpu_session_submit_and_wait(
            sess_buf, arr, ctypes.c_size_t(nwords), ctypes.c_uint16(0),
            ctypes.c_uint64(0x18E71F40), ctypes.byref(exe)
        )
        assert rc == 0 and exe.value == 0, f"virtual submit failed for {pname}: rc={rc}"
        assert state["captured"][-1] == raw, f"captured DMA stream drift for {pname}"

    # Inject 0x7d7d7d7d bus-error poison mid-session and confirm ZERO DMA submits afterward.
    before_res = state["reserve"]
    before_run = state["link_run"]
    state["bid"] = 0x7D7D7D7D
    raw0 = golden_streams["h264-1080p"]
    arr0 = (ctypes.c_uint32 * (len(raw0) // 4)).from_buffer_copy(raw0)
    exe = ctypes.c_uint32(0)
    rc = lib.xring_vpu_session_submit_and_wait(
        sess_buf, arr0, ctypes.c_size_t(len(raw0) // 4), ctypes.c_uint16(0),
        ctypes.c_uint64(0), ctypes.byref(exe)
    )
    assert rc == -5, f"expected -EIO (-5) on poisoned bid, got {rc}"
    assert state["reserve"] == before_res and state["link_run"] == before_run
    assert lib.xring_vpu_session_state(sess_buf) == 2  # XRING_VPU_DEV_POISONED
    lib.xring_vpu_session_destroy(sess_buf)

    # Also test 0x4d454144 poison rejected right at open().
    state["bid"] = 0x4D454144
    assert lib.xring_vpu_session_init(sess_buf, ctypes.byref(ops), ctypes.c_uint64(0x9002)) == 0
    assert lib.xring_vpu_session_open(sess_buf, b"/dev/vdec", ctypes.c_uint16(2), ctypes.byref(hrep)) == -5
    assert not hrep.healthy and lib.xring_vpu_session_state(sess_buf) == 2
    lib.xring_vpu_session_destroy(sess_buf)

    assert state["reserve"] == state["release"] == len(dec_profiles)
    assert state["release_owner_args"] == [0x9001], f"bad RELEASE_OWNER args: {state['release_owner_args']}"

    # Verify exported xring_vpu_vcmd_build_noop_v150 & xring_vpu_write_cmdbuf_mmap via ctypes C ABI
    class VcmdBuilder(ctypes.Structure):
        _fields_ = [
            ("words", ctypes.POINTER(ctypes.c_uint32)),
            ("cap_words", ctypes.c_size_t),
            ("len_words", ctypes.c_size_t),
            ("insn_count", ctypes.c_uint32),
            ("terminated", ctypes.c_bool),
        ]

    noop_arr = (ctypes.c_uint32 * 16)()
    vb = VcmdBuilder()
    assert lib.xring_vpu_vcmd_init(ctypes.byref(vb), noop_arr, ctypes.c_size_t(16)) == 0
    assert lib.xring_vpu_vcmd_emit_nop(ctypes.byref(vb)) == 0
    assert lib.xring_vpu_vcmd_build_noop_v150(ctypes.byref(vb), ctypes.c_uint64(0x000000018F000000)) == -22
    assert lib.xring_vpu_vcmd_init(ctypes.byref(vb), noop_arr, ctypes.c_size_t(16)) == 0
    assert lib.xring_vpu_vcmd_build_noop_v150(ctypes.byref(vb), ctypes.c_uint64(0x000000018F000000)) == 0
    assert vb.len_words == 12 and vb.insn_count == 4 and vb.terminated
    noop_bytes = ctypes.string_at(noop_arr, vb.len_words * 4)
    noop_insns, _ = parse_vcmd_independent(noop_bytes)
    assert [x["op"] for x in noop_insns] == ["RREG", "NOP", "RREG", "END"]
    assert noop_insns[0]["addr"] == 0x0068 and noop_insns[0]["cnt"] == 1
    assert noop_insns[2]["addr"] == 0x0000 and noop_insns[2]["cnt"] == 27

    pool_file = work_dir / "ctypes_mmap_pool_2m.bin"
    pool_file.write_bytes(b"\xA5" * 0x200000)
    pfd = os.open(str(pool_file), os.O_RDWR)
    try:
        rc = lib.xring_vpu_write_cmdbuf_mmap(
            ctypes.c_int(pfd), ctypes.c_uint16(7), noop_arr,
            ctypes.c_size_t(len(noop_bytes)), ctypes.c_size_t(8192)
        )
        assert rc == 0, f"ctypes xring_vpu_write_cmdbuf_mmap failed: rc={rc}"
        # Reject unaligned byte length and out-of-range cmdbuf_id
        assert lib.xring_vpu_write_cmdbuf_mmap(
            ctypes.c_int(pfd), ctypes.c_uint16(7), noop_arr,
            ctypes.c_size_t(6), ctypes.c_size_t(8192)
        ) == -22
        assert lib.xring_vpu_write_cmdbuf_mmap(
            ctypes.c_int(pfd), ctypes.c_uint16(127), noop_arr,
            ctypes.c_size_t(len(noop_bytes)), ctypes.c_size_t(8192)
        ) == -22
    finally:
        os.close(pfd)
    pool_raw = pool_file.read_bytes()
    slot_off = 7 * 8192
    assert pool_raw[slot_off:slot_off + len(noop_bytes)] == noop_bytes
    assert pool_raw[slot_off + len(noop_bytes):slot_off + 8192] == b"\x00" * (8192 - len(noop_bytes))
    assert pool_raw[slot_off - 1] == 0xA5 and pool_raw[slot_off + 8192] == 0xA5

    return {
        "replayed_profiles": len(dec_profiles),
        "reserve_eq_release": state["reserve"],
        "release_owner_by_value": True,
        "poison_blocked_0x7d7d7d7d": True,
        "poison_blocked_0x4d454144": True,
        "posix_mmap_write_slot7_verified": True,
        "noop_v150_bytes": len(noop_bytes),
        "dma_drift_bytes": 0,
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="Path to xring-vpu-vcmd-ctl executable.")
    ap.add_argument("--work-dir", required=True, help="Scratch directory for test artifacts.")
    ap.add_argument("--ld-library-path", help="Optional LD_LIBRARY_PATH for dynamic CLI.")
    ap.add_argument("--shared-lib", help="Optional libxring_vpu_vcmd.so path for ctypes virtual /dev/vdec E2E.")
    ap.add_argument("--export-golden-dir", help="Optional directory to save golden .bin streams.")
    args = ap.parse_args()

    cli = Path(args.bin).resolve()
    wd = Path(args.work_dir).resolve()
    wd.mkdir(parents=True, exist_ok=True)
    ld = args.ld_library_path

    # S1: --version, --help, --self-test (text & json), list-profiles
    v_out = run_cli(cli, ["--version"], ld).stdout.strip()
    assert "xring-vpu-vcmd-ctl 0.1.0" == v_out
    run_cli(cli, ["--help"], ld)
    st_out = run_cli(cli, ["--self-test"], ld).stdout.strip()
    assert "XRING_VPU_SELF_TEST_PASS" in st_out and "drift_bytes=0" in st_out
    st_j = json.loads(run_cli(cli, ["--self-test", "--json"], ld).stdout)
    assert st_j["status"] == "PASS" and st_j["drift_bytes"] == 0
    profs = json.loads(run_cli(cli, ["list-profiles", "--json"], ld).stdout)["profiles"]
    assert len(profs) == 7
    print("S1_PASS: version/help/self-test/list-profiles (7 profiles)")

    # S2: Golden VCMD stream generation, determinism (R1==R2), independent Python parse & 0 drift
    golden_specs = [
        ("h264-1080p", False, 0, 1920, 0, 0, True),
        ("hevc-4k-p010", False, 12, 7680, 1, 0, False),
        ("hevc-1440x810", False, 12, 1536, 0, 1, False),
        ("vp9-1080x1920", False, 13, 1152, 0, 0, False),
        ("av1-1080x1920", True, 17, 1152, 0, 0, False),
    ]
    golden_streams: dict[str, bytes] = {}
    golden_hashes: dict[str, str] = {}
    export_dir = Path(args.export_golden_dir).resolve() if args.export_golden_dir else None
    if export_dir:
        export_dir.mkdir(parents=True, exist_ok=True)

    for name, use_afbc, dec_mode, exp_sb, exp_p010, exp_cut8, expect_sw353 in golden_specs:
        f1 = wd / f"{name}_r1.bin"
        f2 = wd / f"{name}_r2.bin"
        pcfg = wd / f"{name}_ppu0.bin"
        extra = ["--afbc"] if use_afbc else []
        run_cli(cli, ["gen-golden", "--profile", name, "--out", str(f1), "--ppu0-out", str(pcfg), *extra, "--json"], ld)
        run_cli(cli, ["gen-golden", "--profile", name, "--out", str(f2), *extra], ld)
        b1, b2 = f1.read_bytes(), f2.read_bytes()
        assert b1 == b2, f"non-deterministic golden stream for {name}"
        ver = json.loads(run_cli(cli, ["verify", "--in", str(f1), "--golden", str(f2), "--expect-end", "--strict-iova", "--json"], ld).stdout)
        assert ver["valid"] and ver["drift_bytes"] == 0
        dmp = json.loads(run_cli(cli, ["dump", "--in", str(f1), "--json"], ld).stdout)
        assert len(dmp["instructions"]) == ver["insns"]
        # Independent Python verifier + kernel _set_rreg_addr() simulation
        insns, regs = parse_vcmd_independent(b1)
        assert insns[0]["op"] == "RREG" and insns[0]["addr"] == 0x0068 and insns[0]["cnt"] == 1
        assert insns[-2]["op"] == "RREG" and insns[-2]["addr"] == 0x0000 and insns[-2]["cnt"] == 27
        assert insns[-1]["op"] == "END"
        clrints = [x for x in insns if x["op"] == "CLRINT"]
        assert len(clrints) == 1 and clrints[0]["optype"] == 1 and clrints[0]["mask"] == 0x03FFFF00
        # Simulate hantro_vcmd.c::_set_rreg_addr() patching reg_mem_ba + 0x6C & reg_mem_ba
        patched = bytearray(b1)
        fake_reg_ba = 0x000000081FC00000
        struct.pack_into("<II", patched, 4, (fake_reg_ba + 0x6C) & 0xFFFFFFFF, (fake_reg_ba + 0x6C) >> 32)
        struct.pack_into("<II", patched, len(patched) - 20, fake_reg_ba & 0xFFFFFFFF, fake_reg_ba >> 32)
        _, pregs = parse_vcmd_independent(bytes(patched))
        assert pregs == regs, f"kernel _set_rreg_addr() corrupted payload registers for {name}!"
        assert regs[AXIFE_OFF_DEC + 0x74] == 0
        assert regs[AXIFE_OFF_DEC + 0x88] == 0xF
        assert regs[AXIFE_OFF_DEC + 0x2C] == 0
        assert regs[AXIFE_OFF_DEC + 0x28] == 2
        assert (regs[MAIN_OFF_DEC + 3 * 4] >> 27) == dec_mode
        # Confirm 64-bit MSB > 0 (never truncated to 32-bit!)
        assert regs[MAIN_OFF_DEC + 64 * 4] >= 1
        assert regs[MAIN_OFF_DEC + 168 * 4] >= 1
        assert regs[MAIN_OFF_DEC + 385 * 4] >= 2
        # Confirm PP0 stride encoded in swreg[393]
        assert ((regs[MAIN_OFF_DEC + 393 * 4] >> 16) & 0xFFFF) == exp_sb
        if expect_sw353:
            assert (MAIN_OFF_DEC + 353 * 4) in regs
        if name == "vp9-1080x1920":
            assert (MAIN_OFF_DEC + 172 * 4) in regs and (MAIN_OFF_DEC + 173 * 4) in regs
            assert regs[MAIN_OFF_DEC + 172 * 4] >= 1
            assert (MAIN_OFF_DEC + 178 * 4) not in regs
        # Confirm Layer A PpUnitConfig exact byte offsets
        pb = pcfg.read_bytes()
        assert len(pb) == 0x140
        assert struct.unpack_from("<I", pb, 0x034)[0] == exp_sb
        assert struct.unpack_from("<I", pb, 0x038)[0] == exp_sb
        assert struct.unpack_from("<I", pb, 0x03C)[0] == 1
        assert struct.unpack_from("<I", pb, 0x0C8)[0] == 0
        assert struct.unpack_from("<I", pb, 0x0CC)[0] == 0
        assert struct.unpack_from("<I", pb, 0x0F8)[0] == exp_p010
        assert struct.unpack_from("<I", pb, 0x100)[0] == 0
        assert struct.unpack_from("<I", pb, 0x114)[0] == exp_cut8
        golden_streams[name] = b1
        golden_hashes[name] = sha256_bytes(b1)
        if export_dir:
            (export_dir / f"golden-{name}.vcmd").write_bytes(b1)
    print(f"S2_PASS: 5 decoder golden vectors R1==R2, independent parse & drift_bytes==0")

    # S3: VC8000E/VC9000E encoder golden vectors + BT.709 VUI + secure AXIFE 3-reg mode
    for ename in ("venc-h264-bt709", "venc-hevc-bt709"):
        ef = wd / f"{ename}.bin"
        vf = wd / f"{ename}.vui"
        info = json.loads(run_cli(cli, ["gen-golden", "--profile", ename, "--out", str(ef), "--vui-out", str(vf), "--json"], ld).stdout)
        assert info["vui_bytes"] >= 13
        insns, regs = parse_vcmd_independent(ef.read_bytes())
        assert insns[0]["op"] == "RREG" and insns[0]["addr"] == 0x0068 and insns[0]["cnt"] == 1
        assert insns[-2]["op"] == "RREG" and insns[-2]["addr"] == 0x0000 and insns[-2]["cnt"] == 27
        assert insns[-1]["op"] == "END"
        assert regs[AXIFE_OFF_ENC + 0x88] == 0xF and regs[AXIFE_OFF_ENC + 0x28] == 2
        assert any(x["op"] == "STALL" and x["mask"] == 0x0001 for x in insns)
        vb = vf.read_bytes()
        # First byte: aspect=0, overscan=0, sig_present=1, vfmt=5 (101), full=0, color_desc=1 -> 0b00110101 = 0x35
        assert vb[0] == 0x35 and vb[1] == 1 and vb[2] == 1 and vb[3] == 1, f"bad BT.709 VUI bytes: {vb[:4].hex()}"
        if export_dir:
            (export_dir / f"golden-{ename}.vcmd").write_bytes(ef.read_bytes())
    sec_f = wd / "h264_sec.bin"
    run_cli(cli, ["gen-golden", "--profile", "h264-1080p", "--secure-axife", "--out", str(sec_f)], ld)
    _, sregs = parse_vcmd_independent(sec_f.read_bytes())
    assert sregs[AXIFE_OFF_DEC + 0x74] == 1 and (AXIFE_OFF_DEC + 0x2C) not in sregs
    print("S3_PASS: VENC H.264/HEVC BT.709 VUI (0x35,1,1,1) + secure AXIFE")

    # S4: gen-frame + calc-pp0 including 1440x810, 1080x1920, 1440x3200 AFBC 0x47000, 8K30
    c1 = json.loads(run_cli(cli, ["calc-pp0", "--width", "1440", "--height", "810", "--fmt", "nv12", "--json"], ld).stdout)
    assert c1["ystride"] == 1536 and c1["total_bytes"] == 1880064 and c1["stride_user"] == 1
    c2 = json.loads(run_cli(cli, ["calc-pp0", "--width", "1080", "--height", "1920", "--fmt", "nv12", "--json"], ld).stdout)
    assert c2["ystride"] == 1152 and c2["total_bytes"] == 3317760
    c3 = json.loads(run_cli(cli, ["calc-pp0", "--width", "1440", "--height", "3200", "--fmt", "nv12", "--afbc", "--json"], ld).stdout)
    assert c3["afbc_body_off"] == 0x47000
    gf = wd / ".hidden_frame.bin"
    run_cli(cli, ["gen-frame", "--codec", "hevc", "--width", "7680", "--height", "4320", "--fmt", "p010",
                  "--y-iova", "0x1000000000", "--c-iova", "0x1010000000", "--out", str(gf), "--json"], ld)
    run_cli(cli, ["verify", "--in", str(gf), "--expect-end", "--strict-iova"], ld)
    print("S4_PASS: calc-pp0 (1440x810/1080x1920/AFBC 0x47000) + gen-frame 8K P010 + hidden file")

    # S5: hw_build_id poison checks (CLI scalar & full 2 MiB pool tail 0x1fc000+0x800+0x4d4)
    ok_bid = json.loads(run_cli(cli, ["check-bid", "--bid", "0x1fde", "--vcd-id", "0x90010000", "--json"], ld).stdout)
    assert ok_bid["healthy"] is True
    for bad in ("0x7d7d7d7d", "0x4d454144", "0x44454144", "0x0", "0xffffffff", "0xdeadbeef", "0x12345678"):
        run_cli(cli, ["check-bid", "--bid", bad, "--json"], ld, expect_rc=1)
    pool_p = wd / "vdec_pool_2m.bin"
    pool = bytearray(0x200000)
    struct.pack_into("<I", pool, 0x1FC000, 0x43421500)
    struct.pack_into("<I", pool, 0x1FC800, 0x90010000)
    struct.pack_into("<I", pool, 0x1FCCD4, 0x00001FDE)
    pool_p.write_bytes(pool)
    pr = json.loads(run_cli(cli, ["check-bid", "--pool", str(pool_p), "--main-off", "0x800", "--json"], ld).stdout)
    assert pr["healthy"] is True and pr["pool_off"] == "0x1fccd4"
    struct.pack_into("<I", pool, 0x1FCCD4, 0x7D7D7D7D)
    pool_p.write_bytes(pool)
    run_cli(cli, ["check-bid", "--pool", str(pool_p), "--main-off", "0x800"], ld, expect_rc=1)
    struct.pack_into("<I", pool, 0x1FCCD4, 0x4D454144)
    pool_p.write_bytes(pool)
    run_cli(cli, ["check-bid", "--pool", str(pool_p), "--main-off", "0x800"], ld, expect_rc=1)
    print("S5_PASS: hw_build_id healthy 0x1fde + 7 poison sentinels + 2 MiB pool tail guard")

    # S6: Corrupt streams, truncated WREG, bad opcode, non-zero pad, 1-bit drift detection
    ref = bytearray(golden_streams["h264-1080p"])
    flipped = bytearray(ref)
    flipped[4] ^= 0x01
    ff = wd / "flipped.bin"
    ff.write_bytes(flipped)
    err = run_cli(cli, ["verify", "--in", str(ff), "--golden", str(wd / "h264-1080p_r1.bin")], ld, expect_rc=1)
    assert "drift_bytes=1" in err.stderr and "first_diff_off=4" in err.stderr

    bad_cases = {
        "odd_len.bin": ref[:-4],
        "trunc_wreg.bin": struct.pack("<II", OPCODE_WREG | (8 << 16) | 0x0800, 0),
        "bad_op.bin": struct.pack("<II", 0x1F << 27, 0),
        "bad_pad.bin": struct.pack("<IIII", OPCODE_WREG | (2 << 16) | 0x0800, 1, 2, 0xBAD),
        "bad_clrint.bin": struct.pack("<II", OPCODE_CLRINT | (3 << 25) | 0x0804, 1),
        "trailing.bin": struct.pack("<IIII", OPCODE_END, 0, OPCODE_NOP, 0),
        "no_end.bin": struct.pack("<II", OPCODE_NOP, 0),
    }
    for fn, content in bad_cases.items():
        bp = wd / fn
        bp.write_bytes(content)
        run_cli(cli, ["verify", "--in", str(bp), "--expect-end"], ld, expect_rc=1)
    run_cli(cli, ["verify", "--in", str(wd / "trailing.bin")], ld, expect_rc=1)
    run_cli(cli, ["dump", "--in", str(wd / "trailing.bin")], ld, expect_rc=1)
    print(f"S6_PASS: 1-bit drift + {len(bad_cases)} corrupt/truncated VCMD vectors rejected (incl. dump)")

    # S7: Security guards (FIFO non-blocking, symlink --in/--out, parent symlink --out, probe-dev non-chr)
    sec_dir = wd / "sec_real"
    sec_dir.mkdir(exist_ok=True)
    sec_link = wd / "sec_link"
    if not sec_link.exists() and not sec_link.is_symlink():
        sec_link.symlink_to(sec_dir)
    fifo_p = sec_dir / "in.fifo"
    if not fifo_p.exists():
        os.mkfifo(fifo_p, 0o644)
    assert stat.S_ISFIFO(os.lstat(fifo_p).st_mode)
    sym_in = sec_dir / "sym.bin"
    if not sym_in.is_symlink():
        sym_in.symlink_to(wd / "h264-1080p_r1.bin")
    run_cli(cli, ["verify", "--in", str(fifo_p)], ld, expect_rc=1)
    run_cli(cli, ["verify", "--in", str(sym_in)], ld, expect_rc=1)
    run_cli(cli, ["gen-golden", "--profile", "h264-1080p", "--out", str(sym_in)], ld, expect_rc=1)
    run_cli(cli, ["gen-golden", "--profile", "h264-1080p", "--out", str(sec_link / "esc.bin")], ld, expect_rc=1)
    run_cli(cli, ["gen-frame", "--codec", "h264", "--width", "640", "--height", "480", "--fmt", "nv12", "--out", str(fifo_p)], ld, expect_rc=1)
    run_cli(cli, ["probe-dev", "--dev", str(wd / "h264-1080p_r1.bin")], ld, expect_rc=1)
    run_cli(cli, ["probe-dev", "--dev", str(fifo_p)], ld, expect_rc=1)
    run_cli(cli, ["probe-dev", "--dev", str(sym_in)], ld, expect_rc=1)
    # submit-noop & submit-vcmd security guards (symlink leaf/parent, FIFO, empty, oversized, truncated, unframed, non-chardev)
    empty_vcmd = sec_dir / "empty.vcmd"
    empty_vcmd.write_bytes(b"")
    oversize_vcmd = sec_dir / "oversize.vcmd"
    oversize_vcmd.write_bytes(b"\x00" * 8200)
    short_vcmd = sec_dir / "short.vcmd"
    short_vcmd.write_bytes(struct.pack("<IIII", OPCODE_NOP, 0, OPCODE_END, 0))
    odd_vcmd = sec_dir / "odd_align.vcmd"
    odd_vcmd.write_bytes(golden_streams["h264-1080p"][:-4])
    unframed_vcmd = sec_dir / "unframed.vcmd"
    unframed_vcmd.write_bytes(struct.pack("<IIIIIIIIII",
                                          OPCODE_NOP, 0, OPCODE_NOP, 0, OPCODE_NOP, 0,
                                          OPCODE_NOP, 0, OPCODE_END, 0))
    valid_vcmd = sec_dir / "valid_h264.vcmd"
    valid_vcmd.write_bytes(golden_streams["h264-1080p"])
    run_cli(cli, ["submit-noop", "--dev", str(wd / "h264-1080p_r1.bin")], ld, expect_rc=1)
    run_cli(cli, ["submit-noop", "--dev", str(fifo_p)], ld, expect_rc=1)
    run_cli(cli, ["submit-noop", "--dev", str(sym_in)], ld, expect_rc=1)
    run_cli(cli, ["submit-noop", "--dev", "/dev/null", "--module", "dec", "--timeout-ms", "200", "--json"], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(sym_in)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(sec_link / "valid_h264.vcmd")], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(fifo_p)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(empty_vcmd)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(oversize_vcmd)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(short_vcmd)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(odd_vcmd)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(unframed_vcmd)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(sec_dir)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", "/dev/zero"], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", str(wd / "h264-1080p_r1.bin"), "--vcmd-file", str(valid_vcmd)], ld, expect_rc=1)
    run_cli(cli, ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(valid_vcmd), "--module", "enc", "--timeout-ms", "500"], ld, expect_rc=1)
    print("S7_PASS: FIFO/symlink/parent-symlink/non-chardev/submit-noop/submit-vcmd security guards")

    # S8: 26 strict CLI rc=2 argument validation cases (all must emit non-empty stderr)
    bad_cli = [
        [],
        ["unknown-cmd"],
        ["--version", "extra"],
        ["--help", "extra"],
        ["--self-test", "--bogus"],
        ["list-profiles", "--json", "--json"],
        ["gen-golden"],
        ["gen-golden", "--profile", "bad-name", "--out", str(wd / "x.bin")],
        ["gen-golden", "--profile", "h264-1080p", "--profile", "h264-1080p", "--out", str(wd / "x.bin")],
        ["gen-golden", "--profile", "h264-1080p", "--out", ""],
        ["gen-golden", "--profile", "venc-h264-bt709", "--out", str(wd / "x.bin"), "--ppu0-out", str(wd / "p.bin")],
        ["gen-golden", "--profile", "h264-1080p", "--out", str(wd / "x.bin"), "--vui-out", str(wd / "v.bin")],
        ["gen-frame", "--codec", "mpeg2", "--width", "640", "--height", "480", "--fmt", "nv12", "--out", str(wd / "x.bin")],
        ["gen-frame", "--codec", "h264", "--width", "-1", "--height", "480", "--fmt", "nv12", "--out", str(wd / "x.bin")],
        ["gen-frame", "--codec", "h264", "--width", "640abc", "--height", "480", "--fmt", "nv12", "--out", str(wd / "x.bin")],
        ["gen-frame", "--codec", "h264", "--width", "9999", "--height", "480", "--fmt", "nv12", "--out", str(wd / "x.bin")],
        ["gen-frame", "--codec", "h264", "--width", "640", "--height", "480", "--fmt", "rgb", "--out", str(wd / "x.bin")],
        ["gen-frame", "--codec", "h264", "--width", "640", "--height", "480", "--fmt", "nv12", "--main-off", "0", "--out", str(wd / "x.bin")],
        ["gen-frame", "--codec", "h264", "--width", "640", "--height", "480", "--fmt", "nv12", "--main-off", "0x400", "--axife-off", "0x400", "--out", str(wd / "x.bin")],
        ["verify"],
        ["verify", "--in", str(wd / "a"), "--in", str(wd / "b")],
        ["dump"],
        ["check-bid"],
        ["check-bid", "--bid", "0x1fde", "--pool", str(pool_p)],
        ["check-bid", "--bid", "0x1fde", "--tail-only"],
        ["check-bid", "--pool", str(pool_p), "--vcd-id", "0x90010000"],
        ["calc-pp0", "--width", "1920", "--height", "1080", "--fmt", "p010", "--cut-8bits"],
        ["probe-dev", "--dev", "/dev/null", "--module", "jpeg"],
        ["submit-noop"],
        ["submit-noop", "--dev", "/dev/null", "--dev", "/dev/null"],
        ["submit-noop", "--dev", "/dev/null", "--module", "jpeg"],
        ["submit-noop", "--dev", "/dev/null", "--timeout-ms", "0"],
        ["submit-noop", "--dev", "/dev/null", "--timeout-ms", "60001"],
        ["submit-noop", "--dev", "/dev/null", "--timeout-ms", "-5"],
        ["submit-noop", "--dev", "/dev/null", "--timeout-ms", "100ms"],
        ["submit-noop", "--dev", "/dev/null", "--timeout-ms", "100", "--timeout-ms", "200"],
        ["submit-vcmd"],
        ["submit-vcmd", "--dev", "/dev/null"],
        ["submit-vcmd", "--vcmd-file", str(valid_vcmd)],
        ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(valid_vcmd), "--vcmd-file", str(valid_vcmd)],
        ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(valid_vcmd), "--module", "jpeg"],
        ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(valid_vcmd), "--timeout-ms", "0"],
        ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(valid_vcmd), "--timeout-ms", "60001"],
        ["submit-vcmd", "--dev", "/dev/null", "--vcmd-file", str(valid_vcmd), "--bogus"],
        ["decode-h264-frame"],
        ["decode-h264-frame", "--in", str(wd / "x.h264")],
        ["decode-h264-frame", "--out", str(wd / "x.nv12")],
        ["decode-h264-frame", "--in", str(wd / "x.h264"), "--in", str(wd / "y.h264"), "--out", str(wd / "x.nv12")],
        ["decode-h264-frame", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--stride-align", "12"],
        ["decode-h264-frame", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--timeout-ms", "0"],
        ["decode-h264-frame", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--bogus"],
        ["decode-h264-stream"],
        ["decode-h264-stream", "--in", str(wd / "x.h264")],
        ["decode-h264-stream", "--out", str(wd / "x.nv12")],
        ["decode-h264-stream", "--in", str(wd / "x.h264"), "--in", str(wd / "y.h264"), "--out", str(wd / "x.nv12")],
        ["decode-h264-stream", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--stride-align", "12"],
        ["decode-h264-stream", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--max-frames", "0"],
        ["decode-h264-stream", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--max-frames", "257"],
        ["decode-h264-stream", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--max-frames", "1", "--max-frames", "2"],
        ["decode-h264-stream", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--timeout-ms", "0"],
        ["decode-h264-stream", "--in", str(wd / "x.h264"), "--out", str(wd / "x.nv12"), "--bogus"],
        ["decode-hevc-frame"],
        ["decode-hevc-frame", "--in", str(wd / "x.h265")],
        ["decode-hevc-frame", "--out", str(wd / "x.nv12")],
        ["decode-hevc-frame", "--in", str(wd / "x.h265"), "--in", str(wd / "y.h265"), "--out", str(wd / "x.nv12")],
        ["decode-hevc-frame", "--in", str(wd / "x.h265"), "--out", str(wd / "x.nv12"), "--fmt", "rgb"],
        ["decode-hevc-frame", "--in", str(wd / "x.h265"), "--out", str(wd / "x.nv12"), "--fmt", "nv12", "--fmt", "p010"],
        ["decode-hevc-frame", "--in", str(wd / "x.h265"), "--out", str(wd / "x.p010"), "--fmt", "p010", "--cut-8bits"],
        ["decode-hevc-frame", "--in", str(wd / "x.h265"), "--out", str(wd / "x.nv12"), "--stride-align", "12"],
        ["decode-hevc-frame", "--in", str(wd / "x.h265"), "--out", str(wd / "x.nv12"), "--timeout-ms", "0"],
        ["decode-hevc-frame", "--in", str(wd / "x.h265"), "--out", str(wd / "x.nv12"), "--bogus"],
        ["encode-h264-frame"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264")],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "63", "--height", "64"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "68"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "48", "--height", "64"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "4104", "--height", "64"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--qp", "52"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--qp", "-1"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--abi", "32"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--mock-abi", "dual"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--strm-swap", "16"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--roi-swap", "16"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--timeout-ms", "0"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--ab-half-ch-stride"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "128", "--height", "128", "--ch-stride", "96", "--ab-half-ch-stride"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "72", "--height", "64", "--ch-stride", "36"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "1920", "--height", "1080", "--height-align16", "--no-height-align16"],
        ["encode-h264-frame", "--in", str(wd / "x.nv12"), "--out", str(wd / "x.h264"), "--width", "64", "--height", "64", "--bogus"],
        ["probe-venc-gate", "--inject-bus-error"],
        ["probe-venc-gate", "--i-understand-fault-test"],
        ["probe-venc-gate", "--abi", "99"],
        ["probe-venc-gate", "--mock-abi", "64"],
        ["probe-venc-gate", "--timeout-ms", "0"],
        ["probe-venc-gate", "--bogus"],
        ["inspect-vp9"],
        ["inspect-vp9", "--in", "a", "--in", "b"],
        ["inspect-vp9", "--in", "a", "--bogus"],
        ["decode-vp9-frame"],
        ["decode-vp9-frame", "--in", "a"],
        ["decode-vp9-frame", "--in", "a", "--out", "b", "--fmt", "yuv444"],
        ["decode-vp9-frame", "--in", "a", "--out", "b", "--fmt", "p010", "--cut-8bits"],
        ["decode-vp9-frame", "--in", "a", "--out", "b", "--max-frames", "2"],
        ["decode-vp9-frame", "--in", "a", "--out", "b", "--stride-align", "12"],
        ["decode-vp9-frame", "--in", "a", "--out", "b", "--timeout-ms", "0"],
        ["decode-vp9-frame", "--in", "a", "--out", "b", "--mock", "--mock"],
        ["decode-vp9-stream"],
        ["decode-vp9-stream", "--in", "a", "--out", "b", "--strict-single-frame"],
        ["decode-vp9-stream", "--in", "a", "--out", "b", "--max-frames", "0"],
        ["decode-vp9-stream", "--in", "a", "--out", "b", "--max-frames", "9999"],
        ["decode-vp9-stream", "--in", "a", "--out", "b", "--bogus"],
        ["encode-hevc-frame"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "65", "--height", "64"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "62"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--qp", "52"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--fmt", "yuv444"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--hdr", "spatial_dap"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--fmt", "nv12", "--hdr", "vivid"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--fmt", "nv12", "--ab-p010-byte-stride"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--fmt", "p010", "--lu-stride", "129"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--fmt", "p010", "--lu-stride", "130"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--fmt", "p010", "--ch-stride", "130"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--ab-clk-format", "8"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--nal-type", "trail"],
        ["encode-hevc-frame", "--width", "64", "--height", "64", "--ab-pframe-dryrun", "--verify-loopback"],
        ["encode-hevc-frame", "--width", "64", "--height", "64", "--ab-pframe-dryrun", "--in", "a"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--ab-ds-a16", "--ref-ds-stride", "128"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "1920", "--height", "1080", "--fmt", "p010", "--ref-ds-stride", "64"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--mock-abi", "64"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--mock", "--mock"],
        ["encode-hevc-frame", "--in", "a", "--out", "b", "--width", "64", "--height", "64", "--bogus"],
        ["inspect-av1"],
        ["inspect-av1", "--in", "a", "--in", "b"],
        ["inspect-av1", "--in", "a", "--bogus"],
        ["decode-av1-frame"],
        ["decode-av1-frame", "--in", "a"],
        ["decode-av1-frame", "--in", "a", "--out", "b", "--fmt", "yuv444"],
        ["decode-av1-frame", "--in", "a", "--out", "b", "--fmt", "p010", "--cut-8bits"],
        ["decode-av1-frame", "--in", "a", "--out", "b", "--max-frames", "2"],
        ["decode-av1-frame", "--in", "a", "--out", "b", "--stride-align", "12"],
        ["decode-av1-frame", "--in", "a", "--out", "b", "--timeout-ms", "0"],
        ["decode-av1-frame", "--in", "a", "--out", "b", "--mock", "--mock"],
        ["decode-av1-frame", "--in", "a", "--out", "b", "--ab-lf-gt32-strict", "--ab-lf-gt32-strict"],
        ["decode-av1-stream"],
        ["decode-av1-stream", "--in", "a", "--out", "b", "--strict-single-frame"],
        ["decode-av1-stream", "--in", "a", "--out", "b", "--max-frames", "0"],
        ["decode-av1-stream", "--in", "a", "--out", "b", "--max-frames", "9999"],
        ["decode-av1-stream", "--in", "a", "--out", "b", "--bogus"],
    ]
    for argv in bad_cli:
        run_cli(cli, argv, ld, expect_rc=2)
    print(f"S8_PASS: {len(bad_cli)}/{len(bad_cli)} strict CLI rc=2 non-empty stderr cases")

    # S9: decode-h264-frame CLI E2E (mock VDEC + golden compare + security/corrupt guards)
    h264_in = wd / "test_64x64_idr.h264"
    nv12_out = wd / "test_64x64_out.nv12"
    nv12_ref = wd / "test_64x64_ref.nv12"
    if shutil.which("ffmpeg"):
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "smptebars=size=64x64:rate=30",
            "-frames:v", "1", "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", "baseline",
            "-level:v", "3.0",
            "-x264-params", "cabac=0:ref=1:bframes=0:deblock=0,0:weightp=0:8x8dct=0:slices=1:aud=0:repeat-headers=1:annexb=1:qp=24",
            "-bsf:v", "filter_units=remove_types=6", "-f", "h264", str(h264_in),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-i", str(h264_in), "-f", "rawvideo", "-pix_fmt", "nv12",
            str(nv12_ref),
        ], check=True)
    else:
        # Minimal self-contained valid 64x64 Constrained Baseline IDR (SPS+PPS+IDR)
        h264_in.write_bytes(bytes([
            0, 0, 0, 1, 0x67, 0x42, 0xC0, 0x1E, 0xDA, 0x10, 0x9B, 0x01, 0x6A, 0x04, 0x04, 0x0A,
            0x80, 0, 0, 3, 0, 0x80, 0, 0, 0x1E, 0x07, 0x8B, 0x17, 0x50,
            0, 0, 0, 1, 0x68, 0xCE, 0x0B, 0x2C, 0x80,
            0, 0, 1, 0x65, 0x88, 0x84, 0x3F, 0xFE, 0x1F, 0xF8, 0x6A, 0x28,
        ]))
        nv12_ref.write_bytes(b"\x80" * 6144)

    drep = json.loads(run_cli(cli, [
        "decode-h264-frame", "--in", str(h264_in), "--out", str(nv12_out),
        "--ref", str(nv12_ref), "--stride-align", "64", "--mock", "--json",
    ], ld).stdout)
    assert drep["status"] == "PASS" and drep["mode"] == "mock"
    assert drep["profile_idc"] == 66 and drep["width"] == 64 and drep["height"] == 64
    assert drep["vcmd_words"] == 820 and drep["hw_build_id"] == "0x00001fde"
    assert drep["swreg0_hw_id"] == "0x90011033" and drep["swreg1_irq_status"] == "0x00001100"
    assert drep["dec_rdy_int"] is True and drep["mock_audit_passed"] is True
    assert drep["mock_verified_regs"] >= 80 and drep["nv12_bytes"] == 6144
    for iova_k in ("stream_iova", "recon_y_iova", "dmv_iova", "aux_qtable_iova", "diff_mv_iova",
                   "strm_status_iova", "qp_out_iova", "pp0_y_iova", "pp0_c_iova",
                   "pp0_lanczos_iova"):
        assert iova_k in drep and drep[iova_k] != "0x0000000000000000", f"zero/missing {iova_k}: {drep}"
    assert nv12_out.is_file() and nv12_out.stat().st_size == 6144
    # Strict ref match against deterministic mock output itself
    drep2 = json.loads(run_cli(cli, [
        "decode-h264-frame", "--in", str(h264_in), "--out", str(wd / "test_64x64_out2.nv12"),
        "--ref", str(nv12_out), "--strict-ref", "--mock", "--json",
    ], ld).stdout)
    assert drep2["ref_check"]["exact_match"] is True and drep2["ref_check"]["mismatch_bytes"] == 0
    # Security & negative guards on decode-h264-frame
    corrupt_h264 = sec_dir / "corrupt.h264"
    corrupt_h264.write_bytes(b"\x00\x00\x00\x01\x67\xff\xff\xff\xff\xff")
    sym_h264 = sec_dir / "sym.h264"
    if not sym_h264.is_symlink():
        sym_h264.symlink_to(h264_in)
    run_cli(cli, ["decode-h264-frame", "--in", str(corrupt_h264), "--out", str(wd / "bad.nv12"), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-frame", "--in", str(sym_h264), "--out", str(wd / "bad.nv12"), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-frame", "--in", str(fifo_p), "--out", str(wd / "bad.nv12"), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-frame", "--in", str(h264_in), "--out", str(sym_in), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-frame", "--in", str(h264_in), "--out", str(wd / "bad.nv12"),
                  "--dev", "/dev/null", "--timeout-ms", "200"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-frame", "--in", str(h264_in), "--out", str(wd / "bad.nv12"),
                  "--dev", str(fifo_p), "--heap", str(fifo_p), "--memmap-dev", str(fifo_p),
                  "--timeout-ms", "200"], ld, expect_rc=1)
    print("S9_PASS: decode-h264-frame CLI E2E (mock VDEC 80+ regs, 9 DMA-BUFs, 820w VCMD, 64x64 NV12, ref diff, security guards)")

    # S9b: Phase 2 decode-h264-frame (High CABAC 320x240) + decode-h264-stream (multi-frame I+P+P CAVLC & High CABAC)
    if shutil.which("ffmpeg"):
        hi_idr = wd / "test_320x240_high_cabac.h264"
        hi_out = wd / "test_320x240_high_cabac.nv12"
        ip_cavlc = wd / "test_320x240_ip3_cavlc.h264"
        ip_cabac = wd / "test_320x240_ip3_cabac.h264"
        ip_out_cavlc = wd / "test_320x240_ip3_cavlc.nv12"
        ip_out_cabac = wd / "test_320x240_ip3_cabac.nv12"
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=30",
            "-frames:v", "1", "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", "high",
            "-x264-params", "cabac=1:ref=1:bframes=0:8x8dct=1:slices=1:aud=0:repeat-headers=1:annexb=1:qp=24",
            "-bsf:v", "filter_units=remove_types=6", "-f", "h264", str(hi_idr),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=30",
            "-frames:v", "3", "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", "baseline",
            "-x264-params", "cabac=0:ref=2:bframes=0:8x8dct=0:weightp=0:slices=1:aud=0:repeat-headers=1:annexb=1:qp=26:scenecut=0:keyint=30",
            "-bsf:v", "filter_units=remove_types=6", "-f", "h264", str(ip_cavlc),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=30",
            "-frames:v", "3", "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", "high",
            "-x264-params", "cabac=1:ref=2:bframes=0:8x8dct=1:weightp=2:slices=1:aud=0:repeat-headers=1:annexb=1:qp=26:scenecut=0:keyint=30",
            "-bsf:v", "filter_units=remove_types=6", "-f", "h264", str(ip_cabac),
        ], check=True)

        hrep = json.loads(run_cli(cli, [
            "decode-h264-frame", "--in", str(hi_idr), "--out", str(hi_out), "--mock", "--json",
        ], ld).stdout)
        assert hrep["status"] == "PASS" and hrep["profile_idc"] == 100
        assert hrep["width"] == 320 and hrep["height"] == 240 and hrep["nv12_bytes"] == 115200
        assert hrep["cabac"] is True and hrep["trans8x8"] is True and hrep["enable_dmv_and_poc"] is True
        assert hrep["swreg3"] == "0x7808130c" and hrep["mock_verified_regs"] >= 84

        srep_c = json.loads(run_cli(cli, [
            "decode-h264-stream", "--in", str(ip_cavlc), "--out", str(ip_out_cavlc), "--mock", "--json",
        ], ld).stdout)
        assert srep_c["status"] == "PASS" and srep_c["profile_idc"] == 66 and srep_c["frames_decoded"] == 3
        assert srep_c["dpb_pool_slots"] == 3 and srep_c["dmabufs_allocated"] == 13
        assert srep_c["mock_audit_passed"] is True and srep_c["min_mock_verified_regs"] >= 81
        assert [f["swreg39"] for f in srep_c["frames"]] == ["0x00000000", "0x80000000", "0xc0000000"]
        assert ip_out_cavlc.stat().st_size == 3 * 115200

        srep_h = json.loads(run_cli(cli, [
            "decode-h264-stream", "--in", str(ip_cabac), "--out", str(ip_out_cabac), "--mock", "--json",
        ], ld).stdout)
        assert srep_h["status"] == "PASS" and srep_h["profile_idc"] == 100 and srep_h["frames_decoded"] == 3
        assert srep_h["cabac"] is True and srep_h["trans8x8"] is True and srep_h["enable_dmv_and_poc"] is True
        assert srep_h["mock_audit_passed"] is True and srep_h["min_mock_verified_regs"] >= 84
        assert len({f["recon_y_iova"] for f in srep_h["frames"]}) == 3
        assert ip_out_cabac.stat().st_size == 3 * 115200

        # --max-frames 2 & --strict-ref self-match + mismatch failure
        srep_2 = json.loads(run_cli(cli, [
            "decode-h264-stream", "--in", str(ip_cabac), "--out", str(wd / "ip2.nv12"),
            "--max-frames", "2", "--mock", "--json",
        ], ld).stdout)
        assert srep_2["frames_decoded"] == 2 and (wd / "ip2.nv12").stat().st_size == 2 * 115200
        srep_ref = json.loads(run_cli(cli, [
            "decode-h264-stream", "--in", str(ip_cabac), "--out", str(wd / "ip3_dup.nv12"),
            "--ref", str(ip_out_cabac), "--strict-ref", "--mock", "--json",
        ], ld).stdout)
        assert srep_ref["ref_check"]["exact_match"] is True and srep_ref["ref_check"]["exact_frames"] == 3
        bad_ref = wd / "ip3_bad.nv12"
        raw_ref = bytearray(ip_out_cabac.read_bytes())
        raw_ref[115200] ^= 0x01
        bad_ref.write_bytes(bytes(raw_ref))
        m_res = run_cli(cli, [
            "decode-h264-stream", "--in", str(ip_cabac), "--out", str(wd / "ip3_m.nv12"),
            "--ref", str(bad_ref), "--strict-ref", "--mock", "--json",
        ], ld, expect_rc=1)
        mj = json.loads(m_res.stdout)
        assert mj["status"] == "FAIL" and mj["ref_check"]["exact_match"] is False
        assert mj["ref_check"]["mismatch_bytes"] == 1 and mj["ref_check"]["exact_frames"] == 2

        # Multi-slice stream must be rejected both with and without --max-frames 1
        ms_h264 = wd / "test_128x128_slices2.h264"
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=128x128:rate=30",
            "-frames:v", "2", "-pix_fmt", "yuv420p", "-c:v", "libx264", "-profile:v", "high",
            "-x264-params", "cabac=1:ref=1:bframes=0:8x8dct=1:slices=2:aud=0:repeat-headers=1:annexb=1:qp=26",
            "-bsf:v", "filter_units=remove_types=6", "-f", "h264", str(ms_h264),
        ], check=True)
        for extra_args in ([], ["--max-frames", "1"]):
            ms_r = run_cli(cli, [
                "decode-h264-stream", "--in", str(ms_h264), "--out", str(wd / "ms_out.nv12"),
                "--mock", "--json",
            ] + extra_args, ld, expect_rc=1)
            assert "unsupported" in ms_r.stderr.lower()
        fr_err = run_cli(cli, [
            "decode-h264-frame", "--in", str(ms_h264), "--out", str(wd / "ms_f.nv12"),
            "--mock", "--json",
        ], ld, expect_rc=1)
        assert len(fr_err.stderr.strip()) > 0 and "unsupported" in fr_err.stderr.lower()
    else:
        srep_f = json.loads(run_cli(cli, [
            "decode-h264-stream", "--in", str(h264_in), "--out", str(wd / "st1.nv12"), "--mock", "--json",
        ], ld).stdout)
        assert srep_f["status"] == "PASS" and srep_f["frames_decoded"] == 1 and srep_f["mock_audit_passed"] is True
    run_cli(cli, ["decode-h264-stream", "--in", str(corrupt_h264), "--out", str(wd / "sbad.nv12"), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-stream", "--in", str(sym_h264), "--out", str(wd / "sbad.nv12"), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-stream", "--in", str(fifo_p), "--out", str(wd / "sbad.nv12"), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-stream", "--in", str(h264_in), "--out", str(sym_in), "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-h264-stream", "--in", str(h264_in), "--out", str(wd / "sbad.nv12"),
                  "--dev", "/dev/null", "--timeout-ms", "200"], ld, expect_rc=1)
    print("S9b_PASS: decode-h264-stream Phase 2 E2E (High CABAC + 3f I+P+P CAVLC/CABAC + max-frames + strict-ref + security guards)")

    # S9c: HEVC Main (8-bit NV12) + Main10 (10-bit P010 + cut_8bits NV12) + multi-res + Fail-Closed E2E
    if shutil.which("ffmpeg"):
        h_m8 = wd / "hevc_64x64_main.h265"
        h_m10 = wd / "hevc_64x64_main10.h265"
        h_crop = wd / "hevc_854x480_main10.h265"
        h_ip = wd / "hevc_128x128_ip2.h265"
        h_rext = wd / "hevc_64x64_rext.h265"
        base_x265 = "keyint=25:bframes=0:qp=24:no-weightp=1:no-weightb=1:repeat-headers=1:info=0:aud=0:no-open-gop=1:ctu=64:min-cu-size=8:no-wpp=1"
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25:duration=0.04",
                        "-frames:v", "1", "-pix_fmt", "yuv420p", "-c:v", "libx265", "-profile:v", "main",
                        "-x265-params", base_x265, "-f", "hevc", str(h_m8)], check=True)
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25:duration=0.04",
                        "-frames:v", "1", "-pix_fmt", "yuv420p10le", "-c:v", "libx265", "-profile:v", "main10",
                        "-x265-params", base_x265, "-f", "hevc", str(h_m10)], check=True)
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=854x480:rate=25:duration=0.04",
                        "-frames:v", "1", "-pix_fmt", "yuv420p10le", "-c:v", "libx265", "-profile:v", "main10",
                        "-x265-params", base_x265, "-f", "hevc", str(h_crop)], check=True)
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=128x128:rate=25:duration=0.08",
                        "-frames:v", "2", "-pix_fmt", "yuv420p", "-c:v", "libx265", "-profile:v", "main",
                        "-x265-params", base_x265 + ":scenecut=0", "-f", "hevc", str(h_ip)], check=True)
        subprocess.run(["ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25:duration=0.04",
                        "-frames:v", "1", "-pix_fmt", "yuv420p", "-c:v", "libx265", "-profile:v", "main",
                        "-x265-params", base_x265.replace("keyint=25", "keyint=1"), "-f", "hevc", str(h_rext)], check=True)

        o_m8 = wd / "hevc_64x64_main.nv12"
        o_m10 = wd / "hevc_64x64_main10.p010"
        o_cut = wd / "hevc_64x64_main10_cut.nv12"
        o_crop = wd / "hevc_854x480_main10.p010"
        jm8 = json.loads(run_cli(cli, ["decode-hevc-frame", "--in", str(h_m8), "--out", str(o_m8), "--mock", "--json"], ld).stdout)
        assert jm8["status"] == "PASS" and jm8["profile_idc"] == 1 and jm8["out_fmt"] == "nv12"
        assert jm8["swreg2"] == "0x00003400" and jm8["swreg3"] == "0x6000110c" and jm8["swreg10"] == "0x00021000"
        assert jm8["swreg314"] == "0x01000100" and jm8["swreg384"] == "0x080c0004" and jm8["tile_info"] == [1, 1]
        assert jm8["out_bytes"] == 6144 and jm8["mock_audit_passed"] is True and jm8["mock_verified_regs"] >= 100

        jm10 = json.loads(run_cli(cli, ["decode-hevc-frame", "--in", str(h_m10), "--out", str(o_m10),
                                        "--strict-p010-low6", "--mock", "--json"], ld).stdout)
        assert jm10["status"] == "PASS" and jm10["profile_idc"] == 2 and jm10["out_fmt"] == "p010"
        assert jm10["swreg8"] == "0x000100a0" and jm10["swreg314"] == "0x01800180"
        assert jm10["swreg384"] == "0x08040004" and jm10["swreg391"] == "0x00800080"
        assert jm10["out_bytes"] == 12288 and jm10["p010_low6_nonzero"] == 0 and jm10["mock_audit_passed"] is True

        # Self strict-ref exact match + 1-byte low6 mismatch rejection
        jm10_eq = json.loads(run_cli(cli, ["decode-hevc-frame", "--in", str(h_m10), "--out", str(wd / "m10_eq.p010"),
                                           "--ref", str(o_m10), "--strict-ref", "--mock", "--json"], ld).stdout)
        assert jm10_eq["ref_check"]["exact_match"] is True and jm10_eq["ref_check"]["mismatch_bytes"] == 0
        bad_p010 = wd / "m10_bad_low6.p010"
        raw_p = bytearray(o_m10.read_bytes())
        raw_p[0] ^= 0x05
        bad_p010.write_bytes(bytes(raw_p))
        bm_r = run_cli(cli, ["decode-hevc-frame", "--in", str(h_m10), "--out", str(wd / "m10_bm.p010"),
                             "--ref", str(bad_p010), "--strict-ref", "--mock", "--json"], ld, expect_rc=1)
        bm_j = json.loads(bm_r.stdout)
        assert bm_j["status"] == "FAIL" and bm_j["ref_check"]["mismatch_bytes"] == 1 and bm_j["ref_check"]["max_abs_diff_y10"] == 0
        assert len(bm_r.stderr.strip()) > 0

        jcut = json.loads(run_cli(cli, ["decode-hevc-frame", "--in", str(h_m10), "--out", str(o_cut),
                                        "--cut-8bits", "--mock", "--json"], ld).stdout)
        assert jcut["status"] == "PASS" and jcut["cut_8bits"] is True and jcut["swreg314"] == "0x01800180"
        assert jcut["swreg384"] == "0x080c0004" and jcut["out_bytes"] == 6144

        jcr = json.loads(run_cli(cli, ["decode-hevc-frame", "--in", str(h_crop), "--out", str(o_crop), "--mock", "--json"], ld).stdout)
        assert jcr["status"] == "PASS" and jcr["width"] == 854 and jcr["coded_width"] == 856 and jcr["recon_stride"] == 4352
        assert jcr["tile_info"] == [14, 8]

        # Fail-Closed rejections: 8-bit->p010, IDR+P 2f, RExt profile_idc=4, symlink/FIFO/corrupt
        for neg_args in (
            ["--in", str(h_m8), "--out", str(wd / "hb.p010"), "--fmt", "p010", "--mock", "--json"],
            ["--in", str(h_ip), "--out", str(wd / "hb.nv12"), "--mock", "--json"],
            ["--in", str(h_rext), "--out", str(wd / "hb.nv12"), "--mock", "--json"],
        ):
            nr = run_cli(cli, ["decode-hevc-frame"] + neg_args, ld, expect_rc=1)
            assert "unsupported" in nr.stderr.lower() and json.loads(nr.stdout)["status"] == "FAIL"
        sym_h265 = sec_dir / "sym.h265"
        if not sym_h265.is_symlink():
            sym_h265.symlink_to(h_m8)
        run_cli(cli, ["decode-hevc-frame", "--in", str(sym_h265), "--out", str(wd / "hb.nv12"), "--mock"], ld, expect_rc=1)
        run_cli(cli, ["decode-hevc-frame", "--in", str(fifo_p), "--out", str(wd / "hb.nv12"), "--mock"], ld, expect_rc=1)
        run_cli(cli, ["decode-hevc-frame", "--in", str(h_m8), "--out", str(sym_in), "--mock"], ld, expect_rc=1)
        run_cli(cli, ["decode-hevc-frame", "--in", str(h_m8), "--out", str(wd / "hb.nv12"), "--dev", "/dev/null", "--timeout-ms", "200"], ld, expect_rc=1)
    print("S9c_PASS: decode-hevc-frame E2E (Main8 NV12 + Main10 P010 384B/fmt=1 + cut_8bits + 854x480 crop + P/RExt Fail-Closed + security guards)")

    # S9d: VC9000E encode-h264-frame + dual-ABI + loopback + ffmpeg check + probe-venc-gate Fail-Closed
    enc_nv64 = wd / "enc_64x64.nv12"
    enc_nv64.write_bytes(bytes((i * 19 + 16) % 235 for i in range(64 * 64)) + b"\x80" * (64 * 32))
    enc_h264_64 = wd / "enc_64x64.h264"
    enc_regs_64 = wd / "enc_64x64_regs.txt"
    enc_stat_64 = wd / "enc_64x64_status.bin"
    je64 = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv64), "--out", str(enc_h264_64),
        "--width", "64", "--height", "64", "--qp", "26",
        "--verify-loopback", "--dump-regs", str(enc_regs_64),
        "--dump-status", str(enc_stat_64), "--mock", "--json",
    ], ld).stdout)
    assert je64["status"] == "PASS" and je64["abi"] == "legacy-48b" and je64["vcmd_words"] == 556
    assert je64["sps_bytes"] == 11 and je64["pps_bytes"] == 8
    assert je64["sps_pps_hex"] == "000000016742c00af421320000000168ce3c80"
    assert je64["swreg1"] == "0x000009fd" and je64["swreg2"] == "0x000000f0"
    assert je64["swreg4"] == "0x4090000a" and je64["swreg5"] == "0x02004102"
    assert je64["swreg5_trigger"] == "0x02004103" and je64["swreg7"] == "0x68001a00"
    assert je64["swreg38"] == "0x10001000" and je64["swreg193"] == "0x00100108"
    assert je64["swreg212"] == "0x00100ff8"
    assert je64["dmabufs_allocated"] == 10 and je64["dmabufs_freed"] == 10
    assert je64["mock_audit_passed"] is True and je64["loopback_passed"] is True
    assert enc_stat_64.stat().st_size == 530 * 4
    assert "swreg[281] (0x464) = 0x00000004" in enc_regs_64.read_text(encoding="utf-8")

    # 64B OS4 auto-detection on 64B-only mock kernel + 64B-JMP (562w) + 1920x1080 multi-res
    je64_os4 = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv64), "--out", str(wd / "enc_64_os4.h264"),
        "--width", "64", "--height", "64", "--abi", "auto", "--mock", "--mock-abi", "64", "--json",
    ], ld).stdout)
    assert je64_os4["status"] == "PASS" and je64_os4["abi"] == "os4-64b" and je64_os4["vcmd_words"] == 556
    je64_jmp = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv64), "--out", str(wd / "enc_64_jmp.h264"),
        "--width", "64", "--height", "64", "--abi", "64-jmp", "--mock", "--json",
    ], ld).stdout)
    assert je64_jmp["status"] == "PASS" and je64_jmp["abi"] == "os4-64b-jmp" and je64_jmp["vcmd_words"] == 562
    je64_ab = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv64), "--out", str(wd / "enc_64_ab.h264"),
        "--width", "64", "--height", "64", "--ch-stride", "32", "--ab-half-ch-stride", "--mock", "--json",
    ], ld).stdout)
    assert je64_ab["status"] == "PASS" and je64_ab["input_ch_stride"] == 32 and je64_ab["swreg211"] == "0x00020ff8"
    enc_nv72 = wd / "enc_72x64.nv12"
    enc_nv72.write_bytes(b"\x80" * (72 * 64 * 3 // 2))
    je72_ab = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv72), "--out", str(wd / "enc_72_ab.h264"),
        "--width", "72", "--height", "64", "--ch-stride", "36", "--ab-half-ch-stride", "--mock", "--json",
    ], ld).stdout)
    assert je72_ab["status"] == "PASS" and je72_ab["input_ch_stride"] == 36 and je72_ab["crop_right"] == 4
    assert je72_ab["swreg193"] == "0x00100148"

    # R3: --roi-swap + --lu-stride rowlength + extreme aspect level_idc
    je64_sw = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv64), "--out", str(wd / "enc_64_sw.h264"),
        "--width", "64", "--height", "64", "--strm-swap", "0xf", "--pic-swap", "0xf",
        "--roi-swap", "0x0", "--lu-stride", "128", "--mock", "--json",
    ], ld).stdout)
    assert je64_sw["swreg2"] == "0x0000ff00" and je64_sw["swreg38"] == "0x10002000"
    enc_nv_wide = wd / "enc_4096x64.nv12"
    enc_nv_wide.write_bytes(b"\x80" * (4096 * 64 * 3 // 2))
    je_wide = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv_wide), "--out", str(wd / "enc_4096x64.h264"),
        "--width", "4096", "--height", "64", "--mock", "--json",
    ], ld).stdout)
    assert je_wide["status"] == "PASS" and je_wide["level_idc"] == 40

    enc_nv320 = wd / "enc_320x240.nv12"
    enc_nv320.write_bytes(b"\x80" * (320 * 240 * 3 // 2))
    enc_h264_320 = wd / "enc_320x240.h264"
    je320 = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv320), "--out", str(enc_h264_320),
        "--width", "320", "--height", "240", "--qp", "22", "--verify-loopback", "--mock", "--json",
    ], ld).stdout)
    assert je320["status"] == "PASS" and je320["level_idc"] == 20 and je320["loopback_passed"] is True

    enc_nv1080 = wd / "enc_1920x1080.nv12"
    enc_nv1080.write_bytes(b"\x80" * (1920 * 1080 * 3 // 2))
    enc_h264_1080 = wd / "enc_1920x1080.h264"
    je1080 = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv1080), "--out", str(enc_h264_1080),
        "--width", "1920", "--height", "1080", "--qp", "30", "--verify-loopback", "--mock", "--json",
    ], ld).stdout)
    assert je1080["status"] == "PASS" and je1080["coded_height"] == 1088 and je1080["crop_bottom"] == 4
    assert je1080["level_idc"] == 40 and je1080["ref_lu_stride"] == 7680 and je1080["loopback_passed"] is True
    assert je1080["swreg5"] == "0x3c044102" and je1080["swreg193"] == "0x00100118"
    je1080_noa16 = json.loads(run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv1080), "--out", str(wd / "enc_1920x1080_noa16.h264"),
        "--width", "1920", "--height", "1080", "--qp", "30", "--no-height-align16", "--mock", "--json",
    ], ld).stdout)
    assert je1080_noa16["status"] == "PASS" and je1080_noa16["swreg5"] == "0x3c043902"

    # R3: failure-path best-effort --dump-regs & --dump-status + extended FAIL JSON (SIM_BUFF_FULL)
    enc_nv_2k = wd / "enc_2048x2048.nv12"
    enc_nv_2k.write_bytes(b"\x80" * (2048 * 2048 * 3 // 2))
    fail_regs = wd / "fail_2k_regs.txt"
    fail_stat = wd / "fail_2k_stat.bin"
    fr = run_cli(cli, [
        "encode-h264-frame", "--in", str(enc_nv_2k), "--out", str(wd / "fail_2k.h264"),
        "--width", "2048", "--height", "2048", "--strm-buf-bytes", "16384",
        "--dump-regs", str(fail_regs), "--dump-status", str(fail_stat), "--mock", "--json",
    ], ld, expect_rc=1)
    frj = json.loads(fr.stdout)
    assert frj["status"] == "FAIL" and frj["status_swreg1"] == "0x00000021"
    assert "size_tbl0" in frj and "loopback_rc" in frj and frj["loopback_requested"] is False
    assert fail_regs.exists() and "swreg[  2] (0x008) = 0x000000f0" in fail_regs.read_text(encoding="utf-8")
    assert fail_stat.exists() and fail_stat.stat().st_size == 530 * 4

    if shutil.which("ffmpeg"):
        for fp, ew, eh in ((enc_h264_64, 64, 64), (enc_h264_320, 320, 240), (enc_h264_1080, 1920, 1080)):
            dec_raw = wd / f"ff_{ew}x{eh}.nv12"
            ff = subprocess.run([
                "ffmpeg", "-y", "-v", "error", "-err_detect", "explode",
                "-i", str(fp), "-pix_fmt", "nv12", "-f", "rawvideo", str(dec_raw),
            ], capture_output=True, text=True)
            assert ff.returncode == 0 and ff.stderr == "", f"ffmpeg failed {ew}x{eh}: {ff.stderr}"
            assert dec_raw.stat().st_size == ew * eh * 3 // 2

    # Feed encoded 64x64 directly into decode-h264-frame CLI (dual-core loopback)
    jlb = json.loads(run_cli(cli, [
        "decode-h264-frame", "--in", str(enc_h264_64), "--out", str(wd / "lb_64.nv12"), "--mock", "--json",
    ], ld).stdout)
    assert jlb["status"] == "PASS" and jlb["width"] == 64 and jlb["height"] == 64

    # probe-venc-gate: safe mock, mock #282 bus_error gate recovery, real HW Fail-Closed
    jpg = json.loads(run_cli(cli, ["probe-venc-gate", "--mock", "--json"], ld).stdout)
    assert jpg["status"] == "PASS" and jpg["supports_48b_abi"] is True and jpg["supports_64b_abi"] is True
    assert jpg["noop_passed"] is True and jpg["bus_error_hw_inject_safe"] is False
    jpg_inj = json.loads(run_cli(cli, [
        "probe-venc-gate", "--mock", "--inject-bus-error", "--i-understand-fault-test", "--json",
    ], ld).stdout)
    assert jpg_inj["status"] == "PASS" and jpg_inj["fault_test_recovered"] is True
    assert jpg_inj["fault_irq_delta"] == 1 and jpg_inj["fault_premature_releases"] == 0
    assert jpg_inj["gate_before"] == "0xeffeffff" and jpg_inj["gate_after_fault"] == "0xefffffff"
    assert jpg_inj["gate_after_recovery"] == "0xeffeffff"
    hw_inj = run_cli(cli, [
        "probe-venc-gate", "--dev", "/dev/null", "--inject-bus-error",
        "--i-understand-fault-test", "--json",
    ], ld, expect_rc=1)
    hw_inj_j = json.loads(hw_inj.stdout)
    assert hw_inj_j["status"] == "FAIL" and hw_inj_j["fault_test_executed"] is False
    assert hw_inj_j["bus_error_hw_inject_safe"] is False and len(hw_inj.stderr.strip()) > 0

    # Security & bad-size guards for encode-h264-frame
    short_nv = wd / "short.nv12"
    short_nv.write_bytes(b"\x00" * 100)
    sym_nv = sec_dir / "sym.nv12"
    if not sym_nv.is_symlink():
        sym_nv.symlink_to(enc_nv64)
    run_cli(cli, ["encode-h264-frame", "--in", str(short_nv), "--out", str(wd / "eb.h264"),
                  "--width", "64", "--height", "64", "--mock"], ld, expect_rc=1)
    run_cli(cli, ["encode-h264-frame", "--in", str(sym_nv), "--out", str(wd / "eb.h264"),
                  "--width", "64", "--height", "64", "--mock"], ld, expect_rc=1)
    run_cli(cli, ["encode-h264-frame", "--in", str(fifo_p), "--out", str(wd / "eb.h264"),
                  "--width", "64", "--height", "64", "--mock"], ld, expect_rc=1)
    run_cli(cli, ["encode-h264-frame", "--in", str(enc_nv64), "--out", str(sym_in),
                  "--width", "64", "--height", "64", "--mock"], ld, expect_rc=1)
    run_cli(cli, ["encode-h264-frame", "--in", str(enc_nv64), "--out", str(wd / "eb.h264"),
                  "--width", "64", "--height", "64", "--dev", "/dev/null", "--timeout-ms", "200"],
            ld, expect_rc=1)
    print("S9d_PASS: VC9000E encode-h264-frame + dual-ABI + loopback + ffmpeg + probe-venc-gate Fail-Closed E2E")

    # S9e: VC9000D VP9 Profile 0 (8-bit NV12) + Profile 2 (10-bit P010 + cut_8bits) + multi-tile + inter E2E
    vp9_p0 = wd / "vp9_64x64_p0.ivf"
    vp9_p2 = wd / "vp9_64x64_p2.ivf"
    vp9_ip = wd / "vp9_128x128_ip.ivf"
    if shutil.which("ffmpeg"):
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25",
            "-frames:v", "1", "-threads", "1", "-c:v", "libvpx-vp9",
            "-profile:v", "0", "-pix_fmt", "yuv420p", "-crf", "32", "-b:v", "0",
            "-f", "ivf", str(vp9_p0),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25",
            "-frames:v", "1", "-threads", "1", "-c:v", "libvpx-vp9",
            "-profile:v", "2", "-pix_fmt", "yuv420p10le", "-crf", "32", "-b:v", "0",
            "-f", "ivf", str(vp9_p2),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=128x128:rate=25",
            "-frames:v", "4", "-threads", "1", "-c:v", "libvpx-vp9",
            "-profile:v", "0", "-pix_fmt", "yuv420p", "-crf", "36", "-b:v", "0",
            "-f", "ivf", str(vp9_ip),
        ], check=True)
    else:
        # Minimal spec-valid raw VP9 P0/P2 keyframes wrapped in IVF if ffmpeg unavailable
        def _synth_ivf(p2: bool) -> bytes:
            bits = "10" + ("01" if p2 else "00") + "0010" + f"{0x498342:024b}"
            if p2:
                bits += "0"
            bits += "0100" + f"{63:016b}" + f"{63:016b}" + "0" + "1100" + f"{16:06b}" + "00010"
            bits += f"{128:08b}" + "0000" + "0" + f"{2:016b}"
            while len(bits) % 8:
                bits += "0"
            raw = bytes(int(bits[i:i+8], 2) for i in range(0, len(bits), 8)) + b"\x00\x00\x01\x02\x03\x04"
            hdr = b"DKIF" + struct.pack("<HH4sHHIIII", 0, 32, b"VP90", 64, 64, 25, 1, 1, 0)
            return hdr + struct.pack("<IQ", len(raw), 0) + raw
        vp9_p0.write_bytes(_synth_ivf(False))
        vp9_p2.write_bytes(_synth_ivf(True))
        vp9_ip.write_bytes(_synth_ivf(False))

    ji0 = json.loads(run_cli(cli, ["inspect-vp9", "--in", str(vp9_p0), "--json"], ld).stdout)
    assert ji0["status"] == "PASS" and ji0["container"] == "ivf" and ji0["keyframes"] == 1
    vp9_p0_out = wd / "vp9_p0.nv12"
    vp9_p0_regs = wd / "vp9_p0_regs.txt"
    vp9_p0_stat = wd / "vp9_p0_stat.bin"
    jv0 = json.loads(run_cli(cli, [
        "decode-vp9-frame", "--in", str(vp9_p0), "--out", str(vp9_p0_out),
        "--dump-regs", str(vp9_p0_regs), "--dump-status", str(vp9_p0_stat),
        "--zero-single-tile-aux", "--mock", "--json",
    ], ld).stdout)
    assert jv0["status"] == "PASS" and jv0["profile"] == 0 and jv0["bit_depth"] == 8
    assert jv0["out_fmt"] == "nv12" and jv0["out_bytes"] == 6144 and jv0["vcmd_words"] == 820
    assert jv0["swreg2"] == "0x00000400" and jv0["swreg10"] == "0x00021000"
    assert (int(jv0["swreg3"], 16) & (1 << 6)) == 0
    assert jv0["swreg297"] == "0x00402000" and jv0["swreg314"] == "0x01000100"
    assert jv0["swreg317"] == "0x00001812" and jv0["swreg384"] == "0x080c0004"
    assert jv0["tile_info0"][0] == 1 and jv0["tile_info0"][1] == 1 and jv0["tile_info0"][2] == 0
    assert jv0["mock_audit_passed"] is True and jv0["dmabufs_allocated"] == jv0["dmabufs_freed"]
    assert vp9_p0_regs.exists() and "swreg[297] (0x4a4) = 0x00402000" in vp9_p0_regs.read_text(encoding="utf-8")
    assert vp9_p0_stat.exists() and vp9_p0_stat.stat().st_size == 32

    # 8-bit -> P010 must Fail-Closed
    run_cli(cli, ["decode-vp9-frame", "--in", str(vp9_p0), "--out", str(wd / "vp9_bad.p010"),
                  "--fmt", "p010", "--mock"], ld, expect_rc=1)

    # P2 10-bit -> P010LE + cut_8bits NV12
    vp9_p2_out = wd / "vp9_p2.p010"
    jv2 = json.loads(run_cli(cli, [
        "decode-vp9-frame", "--in", str(vp9_p2), "--out", str(vp9_p2_out),
        "--strict-p010-low6", "--mock", "--json",
    ], ld).stdout)
    assert jv2["status"] == "PASS" and jv2["profile"] == 2 and jv2["bit_depth"] == 10
    assert jv2["out_fmt"] == "p010" and jv2["out_bytes"] == 12288 and jv2["p010_low6_nonzero"] == 0
    assert jv2["swreg314"] == "0x01800180" and jv2["swreg384"] == "0x08040004"
    jv2c = json.loads(run_cli(cli, [
        "decode-vp9-frame", "--in", str(vp9_p2), "--out", str(wd / "vp9_p2_cut8.nv12"),
        "--cut-8bits", "--mock", "--json",
    ], ld).stdout)
    assert jv2c["status"] == "PASS" and jv2c["out_fmt"] == "nv12" and jv2c["cut_8bits"] is True
    assert jv2c["out_bytes"] == 6144 and jv2c["swreg384"] == "0x080c0004"

    # Multi-frame I+P decode-vp9-stream + multi-tile 512x256 (tile_cols=2) PP colbuf check + symlink O_NOFOLLOW
    if shutil.which("ffmpeg"):
        vp9_mt = wd / "vp9_512x256_tile2x2.ivf"
        vp9_mt_regs = wd / "vp9_512x256_mt_regs.txt"
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=512x256:rate=25",
            "-frames:v", "1", "-threads", "1", "-c:v", "libvpx-vp9",
            "-profile:v", "0", "-pix_fmt", "yuv420p", "-tile-columns", "1", "-tile-rows", "1",
            "-crf", "32", "-b:v", "0", "-f", "ivf", str(vp9_mt),
        ], check=True)
        jvmt = json.loads(run_cli(cli, [
            "decode-vp9-frame", "--in", str(vp9_mt), "--out", str(wd / "vp9_mt.nv12"),
            "--dump-regs", str(vp9_mt_regs), "--mock", "--json",
        ], ld).stdout)
        assert jvmt["status"] == "PASS" and jvmt["tile_cols"] == 2 and jvmt["mock_audit_passed"] is True
        assert jvmt["dmabufs_allocated"] == jvmt["dmabufs_freed"]
        mt_txt = vp9_mt_regs.read_text(encoding="utf-8")
        assert "swreg[363] (0x5ac) = 0x00000000" not in mt_txt
        assert "swreg[404] (0x650) = 0x00000000" not in mt_txt
        assert "swreg[408] (0x660) = 0x00000000" not in mt_txt
    jvs = json.loads(run_cli(cli, [
        "decode-vp9-stream", "--in", str(vp9_ip), "--out", str(wd / "vp9_ip.nv12"),
        "--max-frames", "2", "--mock", "--json",
    ], ld).stdout)
    assert jvs["status"] == "PASS" and jvs["frames_output"] <= 2
    assert jvs["dmabufs_allocated"] == jvs["dmabufs_freed"]
    sym_vp9 = sec_dir / "sym.ivf"
    if not sym_vp9.is_symlink():
        sym_vp9.symlink_to(vp9_p0)
    run_cli(cli, ["decode-vp9-frame", "--in", str(sym_vp9), "--out", str(wd / "vp9_sym.nv12"),
                  "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-vp9-frame", "--in", str(vp9_p0), "--out", str(wd / "vp9_hw.nv12"),
                  "--dev", "/dev/null", "--timeout-ms", "200"], ld, expect_rc=1)
    print("S9e_PASS: VC9000D VP9 P0/P2 (8b NV12, 10b P010, cut_8bits) + stream + O_NOFOLLOW E2E")

    # S9f: VC9000E HEVC 8-bit Main (NV12) + 10-bit Main 10 (P010 / BT.2020 VUI / HDR10+HDR Vivid SEI)
    hevc_nv64 = wd / "hevc_in_64x64.nv12"
    hevc_nv64.write_bytes(bytes([0x80] * (64 * 64 * 3 // 2)))
    hevc_p010_64 = wd / "hevc_in_64x64.p010"
    hevc_p010_64.write_bytes(b"\x00\x80" * (64 * 64 * 3 // 2))
    hevc_nv854 = wd / "hevc_in_854x480.nv12"
    hevc_nv854.write_bytes(bytes([0x80] * (854 * 480 * 3 // 2)))
    hevc_p010_1080 = wd / "hevc_in_1920x1080.p010"
    hevc_p010_1080.write_bytes(b"\x00\x80" * (1920 * 1080 * 3 // 2))
    hevc_p010_1082 = wd / "hevc_in_1920x1082.p010"
    hevc_p010_1082.write_bytes(b"\x00\x80" * (1920 * 1082 * 3 // 2))

    # 1) 64x64 NV12 8-bit Main + loopback + regs/status dump
    h64_8_out = wd / "hevc_64x64_8b.h265"
    h64_8_regs = wd / "hevc_64x64_8b_regs.txt"
    h64_8_stat = wd / "hevc_64x64_8b_stat.bin"
    jh8 = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(h64_8_out),
        "--width", "64", "--height", "64", "--qp", "26", "--fmt", "nv12", "--hdr", "sdr",
        "--verify-loopback", "--dump-regs", str(h64_8_regs), "--dump-status", str(h64_8_stat),
        "--mock", "--json",
    ], ld).stdout)
    assert jh8["status"] == "PASS" and jh8["bit_depth"] == 8 and jh8["profile_idc"] == 1
    assert jh8["swreg2"] == "0x000000f0" and jh8["swreg4"] == "0x21900014"
    assert jh8["swreg5"] == "0x02004102" and jh8["swreg6"] == "0x00000002" and jh8["swreg27"] == "0xb1712ce0"
    assert jh8["swreg36"] == "0x00000000" and jh8["swreg38"] == "0x10001000"
    assert int(jh8["swreg46"], 16) != 0 or int(jh8["swreg47"], 16) != 0
    assert jh8["swreg118"] == "0x00c00007" and jh8["swreg121"] == "0x00004000"
    assert jh8["swreg135"] == "0x0000000d"
    assert jh8["swreg190"] == "0x00000000" and jh8["swreg191"] == "0x4c000000"
    assert jh8["swreg193"] == "0x00100101" and jh8["swreg194"] == "0x00100100" and jh8["swreg203"] == "0x00020002"
    assert jh8["swreg208"] == "0x79e01ff0" and jh8["swreg212"] == "0x00100ff8"
    assert jh8["swreg213"] == "0x00003fe0" and jh8["swreg224"] == "0x42800000"
    assert jh8["swreg237"] == "0x00100000" and jh8["swreg259"] == "0xfffffffe"
    assert jh8["swreg261"] == "0x00000400" and jh8["swreg320"] == "0x00000000" and jh8["swreg350"] == "0x00000000"
    assert jh8["tmp_coeff_bytes"] == 36864 and jh8["dmabufs_allocated"] == 9 and jh8["dmabufs_freed"] == 9
    assert jh8["loopback_passed"] is True and jh8["loopback_out_bytes"] == 6144
    h64_8_reg_txt = h64_8_regs.read_text(encoding="utf-8")
    assert h64_8_regs.exists() and "swreg[  4] (0x010) = 0x21900014" in h64_8_reg_txt
    assert "swreg[  6] (0x018) = 0x00000002" in h64_8_reg_txt
    assert "swreg[118] (0x1d8) = 0x00c00007" in h64_8_reg_txt
    assert "swreg[121] (0x1e4) = 0x00004000" in h64_8_reg_txt
    assert "swreg[135] (0x21c) = 0x0000000d" in h64_8_reg_txt
    assert "swreg[193] (0x304) = 0x00100101" in h64_8_reg_txt
    assert "swreg[194] (0x308) = 0x00100100" in h64_8_reg_txt
    assert "swreg[208] (0x340) = 0x79e01ff0" in h64_8_reg_txt
    assert "swreg[224] (0x380) = 0x42800000" in h64_8_reg_txt
    assert "swreg[250] (0x3e8) = 0x00000004" in h64_8_reg_txt
    assert "swreg[251] (0x3ec) = 0x00000004" in h64_8_reg_txt
    assert "swreg[259] (0x40c) = 0xfffffffe" in h64_8_reg_txt
    assert "swreg[261] (0x414) = 0x00000400" in h64_8_reg_txt
    assert "swreg[320] (0x500) = 0x00000000" in h64_8_reg_txt
    assert "swreg[350] (0x578) = 0x00000000" in h64_8_reg_txt
    assert h64_8_stat.exists() and h64_8_stat.stat().st_size == 530 * 4

    # 2) 64x64 P010 10-bit Main 10 HDR Vivid (BT.2020 PQ + HDR10 SEI + CUVA SEI) + OS4_64B_JMP + loopback
    h64_10_out = wd / "hevc_64x64_10b_vivid.h265"
    jh10 = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_p010_64), "--out", str(h64_10_out),
        "--width", "64", "--height", "64", "--qp", "26", "--fmt", "p010", "--hdr", "vivid",
        "--min-lum", "1", "--abi", "64-jmp", "--mock", "--mock-abi", "64",
        "--verify-loopback", "--json",
    ], ld).stdout)
    assert jh10["status"] == "PASS" and jh10["bit_depth"] == 10 and jh10["profile_idc"] == 2
    assert jh10["vcmd_words"] == 562 and jh10["sei_bytes"] > 0
    assert jh10["swreg2"] == "0x000000f0" and jh10["swreg4"] == "0x21900014"
    assert jh10["swreg36"] == "0x00000002"
    assert jh10["swreg38"] == "0xa2001000" and jh10["swreg210"] == "0x00040ff8"
    assert jh10["swreg135"] == "0x0000000d"
    assert jh10["swreg193"] == "0x00100101" and jh10["swreg194"] == "0x00100100"
    assert jh10["swreg118"] == "0x00c00007" and jh10["swreg121"] == "0x00004000"
    assert jh10["swreg212"] == "0x00140ff8" and jh10["swreg213"] == "0x00003fe0"
    assert jh10["swreg203"] == "0x00020002" and jh10["swreg208"] == "0x79e01ff0"
    assert jh10["swreg6"] == "0x00000002" and jh10["swreg224"] == "0x42800000"
    assert jh10["swreg261"] == "0x00000400" and jh10["swreg320"] == "0x00000000" and jh10["swreg350"] == "0x00000000"
    assert int(jh10["swreg46"], 16) != 0 or int(jh10["swreg47"], 16) != 0
    assert jh10["swreg259"] == "0xfffffffe" and jh10["dmabufs_allocated"] == 9 and jh10["dmabufs_freed"] == 9
    assert jh10["swreg237"] == "0x00140000" and jh10["loopback_passed"] is True
    assert jh10["loopback_p010_low6_nonzero"] == 0

    # Opt-in --ab-bind-tmp-coeff (explicit default 9-buf), --ab-swreg118-legacy, & conflict check
    jh_bt = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(wd / "hevc_64_bindtmp.h265"),
        "--width", "64", "--height", "64", "--qp", "26", "--fmt", "nv12",
        "--ab-bind-tmp-coeff", "--ab-swreg118-legacy", "--mock", "--json",
    ], ld).stdout)
    assert jh_bt["status"] == "PASS" and jh_bt["tmp_coeff_bytes"] == 36864
    assert jh_bt["swreg118"] == "0x00000001" and jh_bt["swreg121"] == "0x00000000"
    assert jh_bt["dmabufs_allocated"] == 9 and jh_bt["dmabufs_freed"] == 9
    assert int(jh_bt["swreg46"], 16) != 0 or int(jh_bt["swreg47"], 16) != 0
    run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(wd / "hevc_64_conf.h265"),
        "--width", "64", "--height", "64", "--ab-tmp-coeff-zero", "--ab-bind-tmp-coeff", "--mock",
    ], ld, expect_rc=2)

    # R6 H-1/H-2/H-3/H-4 single-variable A/B switches + mutual-exclusion checks
    jh_r6a = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(wd / "hevc_64_r6a.h265"),
        "--width", "64", "--height", "64", "--qp", "26", "--fmt", "nv12",
        "--ab-swreg320-clamp", "--ab-swreg261-tilew", "--ab-swreg224-zero", "--ab-swreg213-auto",
        "--mock", "--json",
    ], ld).stdout)
    assert jh_r6a["status"] == "PASS" and jh_r6a["mock_audit_passed"] is True
    assert jh_r6a["swreg213"] == "0x00103fe0" and jh_r6a["swreg224"] == "0x00000000"
    assert jh_r6a["swreg261"] == "0x00400400" and jh_r6a["swreg320"] == "0x77757777" and jh_r6a["swreg350"] == "0x00000000"
    jh_r6b = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_p010_64), "--out", str(wd / "hevc_64_r6b.h265"),
        "--width", "64", "--height", "64", "--qp", "26", "--fmt", "p010",
        "--ab-swreg320-raw7", "--ab-swreg213-zero", "--mock", "--json",
    ], ld).stdout)
    assert jh_r6b["status"] == "PASS" and jh_r6b["swreg320"] == "0x77777777" and jh_r6b["swreg213"] == "0x00003fe0"
    run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(wd / "hevc_64_conf2.h265"),
        "--width", "64", "--height", "64", "--ab-swreg320-clamp", "--ab-swreg320-raw7", "--mock",
    ], ld, expect_rc=2)
    run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(wd / "hevc_64_conf3.h265"),
        "--width", "64", "--height", "64", "--ab-swreg213-zero", "--ab-swreg213-auto", "--mock",
    ], ld, expect_rc=2)
    run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(wd / "hevc_64_conf4.h265"),
        "--width", "64", "--height", "64", "--ab-swreg213-auto", "--ref-ds-stride", "128", "--mock",
    ], ld, expect_rc=2)

    # 3) 854x480 NV12 (mod-8 xfill=1) + 1920x1080 P010 HLG + 1920x1082 P010 Vivid (yfill=6) + A/B switches
    h854_out = wd / "hevc_854x480_8b.h265"
    jh854 = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_nv854), "--out", str(h854_out),
        "--width", "854", "--height", "480", "--qp", "28", "--fmt", "nv12", "--hdr", "sdr",
        "--verify-loopback", "--mock", "--json",
    ], ld).stdout)
    assert jh854["status"] == "PASS" and jh854["xfill"] == 1 and jh854["conf_win_right"] == 1
    assert jh854["swreg5"] == "0x1ac1e102" and jh854["swreg38"] == "0x1000d590"
    assert jh854["swreg210"] == "0x00356ff8" and jh854["swreg212"] == "0x00e00ff8"
    assert jh854["loopback_passed"] is True and jh854["loopback_out_width"] == 854

    h1080_hlg = wd / "hevc_1920x1080_10b_hlg.h265"
    jh1080 = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_p010_1080), "--out", str(h1080_hlg),
        "--width", "1920", "--height", "1080", "--qp", "28", "--fmt", "p010", "--hdr", "vivid-hlg",
        "--ab-r4-trb32", "--ab-sao", "--depth-inter", "3", "--ab-r193-bit3", "--ab-swreg194-h264",
        "--ab-tmp-coeff-zero", "--ab-clk-format", "1", "--mock", "--json",
    ], ld).stdout)
    assert jh1080["status"] == "PASS" and jh1080["xfill"] == 0 and jh1080["yfill"] == 0
    assert jh1080["swreg4"] == "0x21980053" and jh1080["swreg5"] == "0x3c043902"
    assert jh1080["swreg259"] == "0xfffffffe"
    assert jh1080["swreg38"] == "0xa201e000" and jh1080["swreg193"] == "0x00100109" and jh1080["swreg194"] == "0x0010011c"
    assert jh1080["swreg46"] == "0x00000000" and jh1080["swreg47"] == "0x00000000"
    assert jh1080["dmabufs_allocated"] == 8 and jh1080["dmabufs_freed"] == 8

    h1082_out = wd / "hevc_1920x1082_10b_vivid.h265"
    jh1082 = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--in", str(hevc_p010_1082), "--out", str(h1082_out),
        "--width", "1920", "--height", "1082", "--qp", "28", "--fmt", "p010", "--hdr", "vivid",
        "--mock", "--json",
    ], ld).stdout)
    assert jh1082["status"] == "PASS" and jh1082["yfill"] == 6 and jh1082["conf_win_bottom"] == 3
    assert jh1082["swreg5"] == "0x3c044102" and jh1082["swreg38"] == "0xa201e00c"

    # A/B #7 P-frame dryrun
    jpf = json.loads(run_cli(cli, [
        "encode-hevc-frame", "--width", "128", "--height", "128", "--fmt", "p010",
        "--ab-pframe-dryrun", "--json",
    ], ld).stdout)
    assert jpf["status"] == "PASS" and jpf["nal_unit_type"] == 1 and jpf["swreg191"] == "0x04000000"
    assert jpf["swreg193"] == "0x00100101" and jpf["swreg194"] == "0x00100100"
    assert jpf["swreg213"] == "0x00003fe0" and jpf["swreg224"] == "0x42800000"
    assert jpf["swreg261"] == "0x00000400" and jpf["swreg320"] == "0x00000000" and jpf["swreg350"] == "0x00000000"

    # Host ffmpeg + ffprobe syntax & HDR/VUI/SEI validation
    if shutil.which("ffmpeg") and shutil.which("ffprobe"):
        ff_checks = [
            (h64_8_out, "Main", "yuv420p", 64, 64, 64, 64, "bt709", "bt709", "bt709", []),
            (h64_10_out, "Main 10", "yuv420p10le", 64, 64, 64, 64, "bt2020", "smpte2084", "bt2020nc",
             ["Mastering display metadata", "Content light level metadata", "HDR Dynamic Metadata CUVA 005.1 2021 (Vivid)"]),
            (h854_out, "Main", "yuv420p", 854, 480, 856, 480, "bt709", "bt709", "bt709", []),
            (h1080_hlg, "Main 10", "yuv420p10le", 1920, 1080, 1920, 1080, "bt2020", "arib-std-b67", "bt2020nc",
             ["HDR Dynamic Metadata CUVA 005.1 2021 (Vivid)"]),
            (h1082_out, "Main 10", "yuv420p10le", 1920, 1082, 1920, 1088, "bt2020", "smpte2084", "bt2020nc",
             ["Mastering display metadata", "Content light level metadata", "HDR Dynamic Metadata CUVA 005.1 2021 (Vivid)"]),
        ]
        for fpath, prof, pfmt, dw, dh, cw, ch, prim, trc, spc, req_sd in ff_checks:
            dec_p = subprocess.run(
                ["ffmpeg", "-v", "error", "-err_detect", "explode", "-f", "hevc", "-i", str(fpath), "-f", "null", "-"],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            assert dec_p.returncode == 0 and dec_p.stderr.strip() == "", f"ffmpeg failed {fpath.name}: {dec_p.stderr}"
            prb = subprocess.run(
                ["ffprobe", "-v", "error", "-show_streams", "-show_frames", "-of", "json", "-f", "hevc", str(fpath)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True,
            )
            pj = json.loads(prb.stdout)
            st = pj["streams"][0]
            fr = pj["frames"][0]
            assert st["profile"] == prof and st["pix_fmt"] == pfmt
            assert st["width"] == dw and st["height"] == dh
            assert st["coded_width"] == cw and st["coded_height"] == ch
            assert st["color_primaries"] == prim and st["color_transfer"] == trc and st["color_space"] == spc
            sd_types = [s.get("side_data_type") for s in fr.get("side_data_list", [])]
            for rsd in req_sd:
                assert rsd in sd_types, f"{fpath.name} missing side_data {rsd}: {sd_types}"

    # Security guards for encode-hevc-frame (short file, symlink, FIFO, real /dev/null)
    run_cli(cli, ["encode-hevc-frame", "--in", str(short_nv), "--out", str(wd / "ehb.h265"),
                  "--width", "64", "--height", "64", "--fmt", "p010", "--mock"], ld, expect_rc=1)
    run_cli(cli, ["encode-hevc-frame", "--in", str(sym_nv), "--out", str(wd / "ehb.h265"),
                  "--width", "64", "--height", "64", "--mock"], ld, expect_rc=1)
    run_cli(cli, ["encode-hevc-frame", "--in", str(fifo_p), "--out", str(wd / "ehb.h265"),
                  "--width", "64", "--height", "64", "--mock"], ld, expect_rc=1)
    run_cli(cli, ["encode-hevc-frame", "--in", str(hevc_nv64), "--out", str(wd / "ehb.h265"),
                  "--width", "64", "--height", "64", "--dev", "/dev/null", "--timeout-ms", "200"],
            ld, expect_rc=1)

    # R7.1 VC9000E swreg[5][9:8]=2'b01 implicit deblocking-override slice (0xAE 0xF0) CLI loopback E2E
    for src_bs, fmt_exp, extra_flags in (
        (h64_8_out, "nv12", []),
        (h64_10_out, "p010", ["--strict-p010-low6"]),
    ):
        raw_bs = src_bs.read_bytes()
        idr_pos = raw_bs.rfind(b"\x00\x00\x00\x01\x26\x01\xae\xc0")
        assert idr_pos > 0, f"missing expected IDR slice header in {src_bs.name}"
        sil_bs = bytearray(raw_bs)
        sil_bs[idr_pos + 7] = 0xF0
        sil_path = wd / f"sil_r7p1_{src_bs.name}"
        sil_path.write_bytes(bytes(sil_bs))
        jsil = json.loads(run_cli(cli, [
            "decode-hevc-frame", "--in", str(sil_path), "--out", str(wd / f"sil_{src_bs.name}.{fmt_exp}"),
            "--mock", *extra_flags, "--json",
        ], ld).stdout)
        assert jsil["status"] == "PASS" and jsil["out_fmt"] == fmt_exp
        assert jsil["vcmd_words"] == 820 and jsil["swreg1_irq_status"] == "0x00001100"
        assert jsil["mock_audit_passed"] is True and jsil["p010_low6_nonzero"] == 0
        # Corrupt alignment padding bit (0xAE 0xF1) must stay strictly Fail-Closed
        bad_sil = bytearray(sil_bs)
        bad_sil[idr_pos + 7] = 0xF1
        bad_sil_path = wd / f"bad_sil_r7p1_{src_bs.name}"
        bad_sil_path.write_bytes(bytes(bad_sil))
        run_cli(cli, [
            "decode-hevc-frame", "--in", str(bad_sil_path), "--out", str(wd / "bad_sil.yuv"),
            "--mock",
        ], ld, expect_rc=1)

    print("S9f_PASS: VC9000E HEVC 8b Main + 10b Main 10 HDR Vivid + 7 A/B switches + R7.1 implicit-override CLI + ffmpeg/ffprobe + loopback E2E")

    # S9g: VC9000D AV1 Main 8-bit (NV12) + 10-bit (P010 / cut_8bits) + Multi-Tile + Inter + Film Grain gate
    av1_8b = wd / "av1_64x64_8b.ivf"
    av1_10b = wd / "av1_64x64_10b.ivf"
    av1_raw = wd / "av1_64x64_8b.obu"
    av1_2x2 = wd / "av1_128x128_2x2.ivf"
    av1_gop = wd / "av1_128x128_gop4.ivf"
    av1_fgs = wd / "av1_64x64_fgs.ivf"
    has_aom = False
    if shutil.which("ffmpeg"):
        enc_chk = subprocess.run(
            ["ffmpeg", "-hide_banner", "-encoders"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        has_aom = ("libaom-av1" in enc_chk.stdout)
    if has_aom:
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25",
            "-frames:v", "1", "-c:v", "libaom-av1", "-pix_fmt", "yuv420p", "-crf", "32", "-b:v", "0",
            "-cpu-used", "8", "-aom-params", "enable-cdef=0:enable-restoration=0",
            "-f", "ivf", str(av1_8b),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-i", str(av1_8b), "-c:v", "copy", "-f", "obu", str(av1_raw),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25",
            "-frames:v", "1", "-c:v", "libaom-av1", "-pix_fmt", "yuv420p10le", "-crf", "32", "-b:v", "0",
            "-cpu-used", "8", "-aom-params", "enable-cdef=0:enable-restoration=0",
            "-f", "ivf", str(av1_10b),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=128x128:rate=25",
            "-frames:v", "1", "-c:v", "libaom-av1", "-pix_fmt", "yuv420p", "-crf", "30", "-b:v", "0",
            "-cpu-used", "8", "-tiles", "2x2", "-f", "ivf", str(av1_2x2),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=128x128:rate=25",
            "-frames:v", "4", "-c:v", "libaom-av1", "-pix_fmt", "yuv420p", "-crf", "34", "-b:v", "0",
            "-cpu-used", "8", "-g", "30", "-lag-in-frames", "0", "-f", "ivf", str(av1_gop),
        ], check=True)
        subprocess.run([
            "ffmpeg", "-y", "-v", "error", "-f", "lavfi", "-i", "testsrc2=size=64x64:rate=25",
            "-frames:v", "1", "-c:v", "libaom-av1", "-pix_fmt", "yuv420p", "-crf", "32", "-b:v", "0",
            "-cpu-used", "8", "-aom-params", "film-grain-test=1",
            "-f", "ivf", str(av1_fgs),
        ], check=True)
    else:
        # Fallback minimal spec-valid synthetic AV1 keyframes via ctypes if libaom-av1 unavailable
        assert args.shared_lib is not None, "Need ffmpeg libaom-av1 or --shared-lib for S9g"
        lib_av1 = ctypes.CDLL(str(Path(args.shared_lib).resolve()))
        buf_av1 = (ctypes.c_uint8 * 256)()
        ol_av1 = ctypes.c_size_t(0)
        assert lib_av1.xring_vpu_av1_synth_test_keyframe(64, 64, False, True, buf_av1, 256, ctypes.byref(ol_av1)) == 0
        av1_8b.write_bytes(bytes(buf_av1[:ol_av1.value]))
        assert lib_av1.xring_vpu_av1_synth_test_keyframe(64, 64, False, False, buf_av1, 256, ctypes.byref(ol_av1)) == 0
        av1_raw.write_bytes(bytes(buf_av1[:ol_av1.value]))
        assert lib_av1.xring_vpu_av1_synth_test_keyframe(64, 64, True, True, buf_av1, 256, ctypes.byref(ol_av1)) == 0
        av1_10b.write_bytes(bytes(buf_av1[:ol_av1.value]))
        av1_2x2.write_bytes(av1_8b.read_bytes())
        av1_gop.write_bytes(av1_8b.read_bytes())

    jai0 = json.loads(run_cli(cli, ["inspect-av1", "--in", str(av1_8b), "--json"], ld).stdout)
    assert jai0["status"] == "PASS" and jai0["container"] == "ivf" and jai0["keyframes"] == 1
    assert jai0["profile"] == 0 and jai0["bit_depth"] == 8

    av1_8b_out = wd / "av1_8b.nv12"
    av1_8b_regs = wd / "av1_8b_regs.txt"
    av1_8b_stat = wd / "av1_8b_stat.bin"
    p_ja8 = run_cli(cli, [
        "decode-av1-frame", "--in", str(av1_8b), "--out", str(av1_8b_out),
        "--dump-regs", str(av1_8b_regs), "--dump-status", str(av1_8b_stat),
        "--mock", "--json",
    ], ld)
    assert "WARN: AV1 frame < 72x72 (OS4 libvpudec.so min=72x72 floor)" in p_ja8.stderr
    ja8 = json.loads(p_ja8.stdout)
    assert ja8["status"] == "PASS" and ja8["codec"] == "av1" and ja8["profile"] == 0 and ja8["bit_depth"] == 8
    assert ja8["out_fmt"] == "nv12" and ja8["out_bytes"] == 6144 and ja8["vcmd_words"] == 820
    assert ja8["swreg2"] == "0x00000400" and ja8["swreg19"] == "0xfc000000"
    assert (int(ja8["swreg3"], 16) & ~0x04004000) == 0x8800114C
    assert (int(ja8["swreg5"], 16) & 1) == 0
    assert (int(ja8["swreg5"], 16) & (1 << 3)) == 0
    assert (int(ja8["swreg9"], 16) & 0x00003FE0) == 0
    assert ja8["swreg10"] == "0x00020401"
    assert ((int(ja8["swreg11"], 16) >> 30) & 3) == 3
    assert ((int(ja8["swreg11"], 16) >> 27) & 7) in (0, 3, 4)
    assert ja8["swreg266"] == "0x40000000"
    assert ja8["swreg51"] == "0x0003800e" and ja8["swreg297"] == "0x00402000"
    assert ja8["swreg298"] == "0x000e000e" and ja8["swreg314"] == "0x00000080"
    assert ja8["swreg317"] == "0x00001812" and ja8["swreg353"] == "0x08000001"
    assert ja8["swreg384"] == "0x080c0004"
    assert ja8["tile_info0"][0] == 1 and ja8["tile_info0"][1] == 1 and ja8["tile_info0"][2] == 0
    assert ja8["mock_audit_passed"] is True and ja8["mock_verified_regs"] == 768
    assert ja8["dmabufs_allocated"] == ja8["dmabufs_freed"]
    av1_8b_reg_txt = av1_8b_regs.read_text(encoding="utf-8")
    assert av1_8b_regs.exists() and "swreg[314] (0x4e8) = 0x00000080" in av1_8b_reg_txt
    assert "swreg[ 10] (0x028) = 0x00020401" in av1_8b_reg_txt
    assert "swreg[266] (0x428) = 0x40000000" in av1_8b_reg_txt
    assert "swreg[ 94] (0x178) = 0x00000000" in av1_8b_reg_txt
    assert "swreg[ 95] (0x17c) = 0x00000000" in av1_8b_reg_txt
    assert "swreg[179] (0x2cc) = 0x00000000" not in av1_8b_reg_txt
    assert "swreg[183] (0x2dc) = 0x00000000" not in av1_8b_reg_txt
    assert "swreg[ 85] (0x154) = 0x00000000" not in av1_8b_reg_txt
    assert "swreg[ 89] (0x164) = 0x00000000" not in av1_8b_reg_txt
    assert "swreg[ 91] (0x16c) = 0x00000000" not in av1_8b_reg_txt
    assert "swreg[272] (0x440) = 0x00000000" not in av1_8b_reg_txt
    assert av1_8b_stat.exists() and av1_8b_stat.stat().st_size == 32

    # Explicit R7 OS4 defaults vs opt-in zero A/B toggles (--ab-zero-single-tile-aux / --ab-swreg10-bit0-zero / --ab-swreg3-bit6-zero / --ab-swreg266-bit30-zero)
    av1_zero_regs = wd / "av1_zero_regs.txt"
    ja_raw = json.loads(run_cli(cli, [
        "decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_raw.nv12"),
        "--dump-regs", str(av1_zero_regs),
        "--ab-zero-single-tile-aux", "--ab-swreg10-bit0-zero",
        "--ab-swreg3-bit6-zero", "--ab-swreg266-bit30-zero", "--ab-swreg11-tilemag0",
        "--ref", str(av1_8b_out), "--strict-ref", "--mock", "--json",
    ], ld).stdout)
    assert ja_raw["status"] == "PASS" and ja_raw["container"] == "raw"
    assert (int(ja_raw["swreg3"], 16) & 0x40) == 0
    assert ja_raw["swreg10"] == "0x00020400" and ((int(ja_raw["swreg11"], 16) >> 30) & 3) == 0
    assert ja_raw["swreg266"] == "0x00000000"
    assert ja_raw["ref_check"]["exact_match"] is True and ja_raw["ref_check"]["mismatch_bytes"] == 0
    av1_zero_txt = av1_zero_regs.read_text(encoding="utf-8")
    assert "swreg[ 10] (0x028) = 0x00020400" in av1_zero_txt
    assert "swreg[266] (0x428) = 0x00000000" in av1_zero_txt
    assert "swreg[ 94] (0x178) = 0x00000000" in av1_zero_txt
    assert "swreg[ 95] (0x17c) = 0x00000000" in av1_zero_txt
    assert "swreg[178] (0x2c8) = 0x00000000" in av1_zero_txt
    assert "swreg[179] (0x2cc) = 0x00000000" in av1_zero_txt
    assert "swreg[182] (0x2d8) = 0x00000000" in av1_zero_txt
    assert "swreg[183] (0x2dc) = 0x00000000" in av1_zero_txt
    assert "swreg[ 85] (0x154) = 0x00000000" in av1_zero_txt
    assert "swreg[ 89] (0x164) = 0x00000000" in av1_zero_txt
    assert "swreg[ 91] (0x16c) = 0x00000000" in av1_zero_txt
    assert "swreg[272] (0x440) = 0x00000000" in av1_zero_txt
    ja_bind_def = json.loads(run_cli(cli, [
        "decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_bind_def.nv12"),
        "--ab-bind-single-tile-aux", "--ab-swreg10-bit0", "--ab-swreg3-bit6", "--ab-swreg266-bit30",
        "--mock", "--json",
    ], ld).stdout)
    assert ja_bind_def["status"] == "PASS" and ja_bind_def["swreg10"] == "0x00020401"
    assert (int(ja_bind_def["swreg3"], 16) & 0x40) == 0x40 and ja_bind_def["swreg266"] == "0x40000000"
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_conf.nv12"),
                  "--zero-single-tile-aux", "--ab-bind-single-tile-aux", "--mock"], ld, expect_rc=2)
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_conf2.nv12"),
                  "--ab-zero-single-tile-aux", "--ab-bind-single-tile-aux", "--mock"], ld, expect_rc=2)
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_conf3.nv12"),
                  "--ab-low-latency-tile-order", "--ab-tile-transpose-1x1", "--mock"], ld, expect_rc=2)
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_conf4.nv12"),
                  "--ab-swreg10-bit0", "--ab-swreg10-bit0-zero", "--mock"], ld, expect_rc=2)
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_conf5.nv12"),
                  "--ab-swreg3-bit6", "--ab-swreg3-bit6-zero", "--mock"], ld, expect_rc=2)
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_raw), "--out", str(wd / "av1_conf6.nv12"),
                  "--ab-swreg266-bit30", "--ab-swreg266-bit30-zero", "--mock"], ld, expect_rc=2)

    # 8-bit -> P010 MUST Fail-Closed
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_8b), "--out", str(wd / "av1_bad.p010"),
                  "--fmt", "p010", "--mock"], ld, expect_rc=1)

    # 10-bit -> P010LE (--strict-p010-low6) + cut_8bits NV12
    ja10 = json.loads(run_cli(cli, [
        "decode-av1-frame", "--in", str(av1_10b), "--out", str(wd / "av1_10b.p010"),
        "--strict-p010-low6", "--mock", "--json",
    ], ld).stdout)
    assert ja10["status"] == "PASS" and ja10["bit_depth"] == 10 and ja10["out_fmt"] == "p010"
    assert ja10["out_bytes"] == 12288 and ja10["p010_low6_nonzero"] == 0
    assert ja10["swreg8"].endswith("a0") and ja10["swreg314"] == "0x00000080"
    assert ja10["swreg384"] == "0x08040004"

    ja10c = json.loads(run_cli(cli, [
        "decode-av1-frame", "--in", str(av1_10b), "--out", str(wd / "av1_10b_cut8.nv12"),
        "--cut-8bits", "--mock", "--json",
    ], ld).stdout)
    assert ja10c["status"] == "PASS" and ja10c["out_fmt"] == "nv12" and ja10c["cut_8bits"] is True
    assert ja10c["out_bytes"] == 6144 and ja10c["swreg384"] == "0x080c0004"

    # Multi-tile 2x2 default zero-flag OS4 parity + --probe-av1-hwstate (no <72x72 warning on 128x128!)
    p_2x2_def = run_cli(cli, [
        "decode-av1-frame", "--in", str(av1_2x2), "--out", str(wd / "av1_2x2_def.nv12"),
        "--probe-av1-hwstate", "--mock", "--json",
    ], ld)
    ja2x2_def = json.loads(p_2x2_def.stdout)
    assert ja2x2_def["status"] == "PASS" and ja2x2_def["vcmd_words"] == 840
    assert (int(ja2x2_def["swreg3"], 16) & ~0x04004000) == 0x8800114C
    assert ja2x2_def["swreg266"] == "0x40000000"
    hp = ja2x2_def["hwstate_probe"]
    assert hp["requested"] is True and hp["valid"] is True and hp["degraded"] is False
    assert hp["readable_mask"] == "0x1f" and hp["swreg309"] == "0x00001fde"
    assert len(hp["axife"]) == 36 and len(hp["swreg_0_15"]) == 16
    assert len(hp["swreg_50_57"]) == 8 and len(hp["swreg_166_183"]) == 18
    if has_aom:
        assert "WARN: AV1 frame < 72x72" not in p_2x2_def.stderr
        assert ja2x2_def["tile_cols"] == 2 and ja2x2_def["tile_rows"] == 2
        assert ja2x2_def["swreg10"] == "0x00040803"

    # Multi-tile 2x2 + A/B switches + PP multi-tile buffers
    av1_2x2_regs = wd / "av1_2x2_regs.txt"
    ja2x2 = json.loads(run_cli(cli, [
        "decode-av1-frame", "--in", str(av1_2x2), "--out", str(wd / "av1_2x2.nv12"),
        "--dump-regs", str(av1_2x2_regs),
        "--ab-low-latency-tile-order", "--ab-lf-gt32-strict", "--ab-swreg353-bit0-zero",
        "--ab-swreg3-bit6", "--ab-swreg266-bit30",
        "--mock", "--json",
    ], ld).stdout)
    assert ja2x2["status"] == "PASS" and ja2x2["swreg353"] == "0x08000000"
    assert (int(ja2x2["swreg3"], 16) & 0x40) == 0x40
    assert ja2x2["swreg266"] == "0x40000000"
    if has_aom:
        assert ja2x2["tile_cols"] == 2 and ja2x2["tile_rows"] == 2
        mt_av1_txt = av1_2x2_regs.read_text(encoding="utf-8")
        assert "swreg[363] (0x5ac) = 0x00000000" not in mt_av1_txt
        assert "swreg[404] (0x650) = 0x00000000" not in mt_av1_txt
        assert "swreg[408] (0x660) = 0x00000000" not in mt_av1_txt

    # Multi-frame Inter decode-av1-stream + --max-frames
    jagop = json.loads(run_cli(cli, [
        "decode-av1-stream", "--in", str(av1_gop), "--out", str(wd / "av1_gop.nv12"),
        "--max-frames", "3", "--mock", "--json",
    ], ld).stdout)
    assert jagop["status"] == "PASS" and jagop["frames_output"] <= 3
    assert jagop["dmabufs_allocated"] == jagop["dmabufs_freed"]
    if has_aom:
        assert jagop["frames_output"] == 3 and jagop["inter_frames"] >= 2

    # Film Grain Fail-Closed default vs --ab-allow-film-grain opt-in
    if has_aom:
        run_cli(cli, ["decode-av1-frame", "--in", str(av1_fgs), "--out", str(wd / "av1_fgs_bad.nv12"),
                      "--mock"], ld, expect_rc=1)
        jafg = json.loads(run_cli(cli, [
            "decode-av1-frame", "--in", str(av1_fgs), "--out", str(wd / "av1_fgs_ok.nv12"),
            "--ab-allow-film-grain", "--mock", "--json",
        ], ld).stdout)
        assert jafg["status"] == "PASS" and jafg["mock_audit_passed"] is True

    # Security guards: symlink O_NOFOLLOW, FIFO, real /dev/null Fail-Closed
    sym_av1 = sec_dir / "sym_av1.ivf"
    if not sym_av1.is_symlink():
        sym_av1.symlink_to(av1_8b)
    run_cli(cli, ["decode-av1-frame", "--in", str(sym_av1), "--out", str(wd / "av1_sym.nv12"),
                  "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-av1-frame", "--in", str(fifo_p), "--out", str(wd / "av1_fifo.nv12"),
                  "--mock"], ld, expect_rc=1)
    run_cli(cli, ["decode-av1-frame", "--in", str(av1_8b), "--out", str(wd / "av1_hw.nv12"),
                  "--dev", "/dev/null", "--timeout-ms", "200"], ld, expect_rc=1)
    print("S9g_PASS: VC9000D AV1 Main 8b NV12 + 10b P010/cut_8bits + 2x2 tiles + Inter + Film Grain + O_NOFOLLOW E2E")

    scenarios = 15
    if args.shared_lib:
        vrep = test_ctypes_virtual_vdec(Path(args.shared_lib).resolve(), golden_streams, wd)
        scenarios += 1
        print(f"S10_PASS: virtual /dev/vdec ctypes E2E {json.dumps(vrep)}")

    print(f"VPU_L3_E2E_ALL_PASS scenarios={scenarios} golden_hashes={json.dumps(golden_hashes, sort_keys=True)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
