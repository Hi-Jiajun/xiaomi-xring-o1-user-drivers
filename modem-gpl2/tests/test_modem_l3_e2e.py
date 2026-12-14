#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""L3 golden-vector & virtual socketpair/FIFO/AF_UNIX E2E replay for modem-gpl2.

Tests all three standalone GPL-2.0-only daemons (openmipcd, openthinmdd,
openspeechcccid) across:
  1. OS4.0.5.0 byte-exact golden-vector round-trips (0-byte deviation)
  2. ThinMD 6-stage firmware staging (BROM + FWDownload + nv_preload 0xA5A5B4B4)
  3. MD_RFS (socketpair fd:N, >9KB multi-chunk 0x0D80 fragmentation + 15-bit seq)
     and SAP_RFS (FIFO pair, 0x12345678 TLV + nested type=0x10)
  4. RFS path-traversal, symlink-escape, RO-drive, and OP_CHMOD blocking
  5. Full 5G attach / data call / SMS / IMS IND / VoNR call + anti-silence
     bidirectional SpeechCCCI payload relay (AUD + Speech socketpair + MIPC6 FIFO)
  6. Modem reset (0xAFA0) recovery + disconnect/reconnect recovery with in-flight abort
  7. Steady-state poll(-1) zero busy-wait check (delta wakeups == 1 across 1.2s)
"""
from __future__ import annotations

import argparse
import os
import signal
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True

# Wire constants verified from OS4.0.5.0 vendor.img
MIPC_MAGIC = 0x24541984
MIPC_TXID_UNSOL = 0xFFFF

OPENMIPC_IPC_MAGIC = 0x4F4D4950
OPENTHINMD_IPC_MAGIC = 0x4F544D44
OPENSPEECH_IPC_MAGIC = 0x4F535043

IPC_FLAG_RESP = 0x0001
IPC_FLAG_EVENT = 0x0002
IPC_FLAG_ERROR = 0x0004

CCCI_MD_RFS_RX = 0x200E
CCCI_MD_RFS_TX = 0x200F
RFS_MD_CONT = 0x80000000
RFS_MD_MTU = 0x0D80
RFS_SAP_MAGIC = 0x12345678
RFS_PRELOAD_MAGIC = 0xA5A5B4B4

SPH_CH_TX = 0x2005
SPH_CH_RX = 0x2004
SPH_SYNC = 0xA2A2
BROM_STATUS_OK = 0x1000


def pad8(n: int) -> int:
    return (n + 7) & ~7


def build_mipc(sim_ps_id: int, msg_id: int, txid: int, tlvs: list[tuple[int, bytes, bool]]) -> bytes:
    """Independent Python MIPC reference encoder matching libmipc.so 0x11bd8..0x126e4."""
    body = bytearray()
    for ttype, val, is_zero_arr in tlvs:
        if is_zero_arr:
            assert len(val) == 12
            body += struct.pack("<HH", ttype | 0x8000, 0) + val
        else:
            raw = struct.pack("<HH", ttype, len(val)) + val
            body += raw + b"\x00" * (pad8(len(raw)) - len(raw))
    hdr = struct.pack("<IIBBHHH", MIPC_MAGIC, 0, sim_ps_id, 0, msg_id, txid, len(body))
    return hdr + bytes(body)


def preload_checksum(payload: bytes) -> int:
    acc = 0x5A5A3C3C
    for b in payload:
        acc = ((acc * 33) & 0xFFFFFFFF) ^ b
    return acc


def build_sap_rfs(opcode: int, items: list[tuple[int, int, bytes]]) -> bytes:
    out = bytearray(struct.pack("<III", RFS_SAP_MAGIC, len(items), opcode))
    for iid, itype, val in items:
        out += struct.pack("<HHI", iid, itype, len(val)) + val
    return bytes(out)


def parse_sap_rfs(data: bytes) -> tuple[int, dict[int, tuple[int, bytes]]]:
    magic, cnt, op = struct.unpack_from("<III", data, 0)
    assert magic == RFS_SAP_MAGIC, f"bad sap magic {magic:#x}"
    off = 12
    items: dict[int, tuple[int, bytes]] = {}
    for _ in range(cnt):
        iid, itype, vlen = struct.unpack_from("<HHI", data, off)
        off += 8
        items[iid] = (itype, data[off:off + vlen])
        off += vlen
    assert off == len(data)
    return op, items


def build_sph_mailbox(msg_id: int, p16: int = 0, p32: int = 0, ch: int = SPH_CH_RX) -> bytes:
    return struct.pack("<IHHII", 0xFFFFFFFF, p16, msg_id, ch, p32)


def build_sph_rx_payload(msg_id: int, dtype: int, payload: bytes, idx: int = 0, total: int = 1) -> bytes:
    meta_len = len(payload) + 10
    return struct.pack(
        "<IIIHHHHHHH",
        0, meta_len, SPH_CH_RX, meta_len, msg_id, SPH_SYNC, dtype, len(payload), idx, total
    ) + payload


def fifo_write_frame(fd: int, data: bytes) -> None:
    pkt = struct.pack("<I", len(data)) + data
    mv = memoryview(pkt)
    sent = 0
    while sent < len(pkt):
        n = os.write(fd, mv[sent:])
        sent += n


def fifo_read_frame(fd: int, timeout: float = 3.0) -> bytes:
    import select
    deadline = time.monotonic() + timeout

    def read_exact(n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("fifo read timeout")
            r, _, _ = select.select([fd], [], [], rem)
            if not r:
                raise TimeoutError("fifo read select timeout")
            chunk = os.read(fd, n - len(buf))
            if not chunk:
                raise EOFError("fifo EOF")
            buf += chunk
        return bytes(buf)

    flen = struct.unpack("<I", read_exact(4))[0]
    return read_exact(flen)


def wait_sock(path: Path, timeout: float = 4.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.01)
    raise TimeoutError(f"socket did not appear: {path}")


def ipc_connect(path: Path) -> socket.socket:
    wait_sock(path)
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.settimeout(3.0)
    s.connect(str(path))
    return s


def ipc_call(s: socket.socket, magic: int, op: int, seq: int, payload: bytes = b"") -> tuple[int, int, int, bytes]:
    hdr = struct.pack("<IHHII", magic, op, 0, seq, len(payload))
    s.sendall(hdr + payload)
    while True:
        raw = s.recv(65552)
        rm, rop, rfl, rseq, rlen = struct.unpack_from("<IHHII", raw, 0)
        assert rm == magic
        body = raw[16:]
        assert len(body) == rlen
        if rfl & IPC_FLAG_EVENT:
            continue
        return rop, rfl, rseq, body


def ipc_recv_event(s: socket.socket, magic: int, timeout: float = 3.0) -> tuple[int, bytes]:
    old = s.gettimeout()
    s.settimeout(timeout)
    try:
        raw = s.recv(65552)
        rm, rop, rfl, _, rlen = struct.unpack_from("<IHHII", raw, 0)
        assert rm == magic and (rfl & IPC_FLAG_EVENT)
        assert len(raw) == 16 + rlen
        return rop, raw[16:]
    finally:
        s.settimeout(old)


def read_kv_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def sample_wakeups(proc: subprocess.Popen, stats_path: Path) -> int:
    prev = stats_path.stat().st_mtime_ns if stats_path.exists() else 0
    prev_val = int(read_kv_file(stats_path).get("poll_wakeups", "-1")) if stats_path.exists() else -1
    proc.send_signal(signal.SIGUSR1)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if stats_path.exists():
            kv = read_kv_file(stats_path)
            cur = int(kv.get("poll_wakeups", "-1"))
            if cur > prev_val or stats_path.stat().st_mtime_ns > prev:
                return cur
        time.sleep(0.01)
    raise TimeoutError(f"stats file not refreshed on SIGUSR1: {stats_path}")


def stop_daemon(proc: subprocess.Popen, name: str) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    try:
        out, err = proc.communicate(timeout=4.0)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
        raise AssertionError(f"{name} hung on SIGTERM\nstdout={out}\nstderr={err}")
    if proc.returncode != 0:
        raise AssertionError(f"{name} exited rc={proc.returncode}\nstderr={err}")


def make_unix_server(path: Path) -> socket.socket:
    if path.exists():
        path.unlink()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    s.settimeout(4.0)
    s.bind(str(path))
    s.listen(4)
    return s


def test_thinmd_rfs_e2e(bin_thinmd: Path, wd: Path) -> dict:
    td = (wd / "t").resolve()
    td.mkdir(parents=True, exist_ok=True)
    orig_cwd = os.getcwd()
    os.chdir(td)
    try:
        return _run_thinmd_rfs_e2e(bin_thinmd.resolve(), td)
    finally:
        os.chdir(orig_cwd)


def _run_thinmd_rfs_e2e(bin_thinmd: Path, td: Path) -> dict:

    # Create mock firmware tree (6 stages including checksummed nv_preload.fw 0xA5A5B4B4)
    fw_root = td / "fw"
    (fw_root / "sap").mkdir(parents=True)
    (fw_root / "md").mkdir(parents=True)
    fw_blobs = {
        0: (fw_root / "sap/preloader.bin", b"PRELOADER_STAGE1_" * 400),
        1: (fw_root / "sap/efuse.img", b"EFUSE_DATA_64B!!" * 4),
        2: (fw_root / "sap/boot-bundle.img", b"OPENWRT_SAP_BOOT_" * 300),
        3: (fw_root / "sap/sys-bundle.img", b"OPENWRT_SAP_SYS__" * 300),
        4: (fw_root / "md/modem-bundle.img", b"MOLY_NR16_R2_T800" * 500),
    }
    for _, (fp, data) in fw_blobs.items():
        fp.write_bytes(data)

    pl_body = b"NV_PRELOAD_ENTRY_001_CALI_DATA!!" * 16
    pl_hdr = struct.pack("<IIII", RFS_PRELOAD_MAGIC, 1, 16 + len(pl_body), preload_checksum(pl_body))
    preload_path = td / "nv_preload.fw"
    preload_blob = pl_hdr + pl_body
    preload_path.write_bytes(preload_blob)
    fw_blobs[5] = (preload_path, preload_blob)

    # Create sandboxed RFS tree + outside secret + symlink escape
    secret = td / "outside_secret.txt"
    secret.write_bytes(b"SECRET_DO_NOT_LEAK")
    jail = td / "rfs_jail"
    for d in [
        "nvdata_md", "protect_f_md", "protect_s_md", "vendor_firmware",
        "nvdata_md_cmn", "mdlpm", "mdota", "nvcfg", "vendor_etc_md", "data_etc_md",
        "sap_aee", "sap_netlog", "sap_gnss", "sap_gnss_log", "sap_lbs",
        "sap_config", "sap_fwlog",
    ]:
        (jail / d).mkdir(parents=True)
    (jail / "nvdata_md/NVRAM").mkdir()
    (jail / "protect_f_md/MAP_TBL").write_bytes(b"T800_MAP_TBL_OK!")
    (jail / "vendor_firmware/ro.fw").write_bytes(b"RO_FW")
    os.symlink(str(secret), str(jail / "sap_aee/sym_escape.txt"))

    brom_sock = Path("brom.sock")
    fw_sock = Path("fw.sock")
    brom_srv = make_unix_server(brom_sock)
    fw_srv = make_unix_server(fw_sock)

    received_fw: dict[int, bytearray] = {}
    dl_errors: list[str] = []

    def serve_dl(srv: socket.socket, expected_magic: int) -> None:
        try:
            conn, _ = srv.accept()
            conn.settimeout(4.0)
            try:
                while True:
                    raw = conn.recv(8192)
                    if not raw:
                        break
                    magic, cmd, stage_id, total_sz, clen = struct.unpack_from("<IHHII", raw, 0)
                    assert magic == expected_magic and len(raw) == 16 + clen
                    if cmd == 1:
                        received_fw[stage_id] = bytearray()
                    elif cmd == 2:
                        received_fw[stage_id] += raw[16:]
                    elif cmd == 3:
                        assert len(received_fw[stage_id]) == total_sz
                    ack = struct.pack("<HHI", BROM_STATUS_OK, cmd, clen)
                    conn.sendall(ack)
                    if cmd == 4:
                        break
            finally:
                conn.close()
        except Exception as exc:
            dl_errors.append(repr(exc))

    tb = threading.Thread(target=serve_dl, args=(brom_srv, 0x42524F4D), daemon=True)
    tf = threading.Thread(target=serve_dl, args=(fw_srv, 0x4657444C), daemon=True)
    tb.start()
    tf.start()

    # MD_RFS over socketpair fd:N; SAP_RFS over FIFO pair!
    md_parent, md_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    md_parent.settimeout(3.0)
    os.set_inheritable(md_child.fileno(), True)

    fifo_d2p = td / "sap_d2p.fifo"
    fifo_p2d = td / "sap_p2d.fifo"
    os.mkfifo(fifo_d2p)
    os.mkfifo(fifo_p2d)
    # Open parent sides O_RDWR non-blocking so open() inside daemon never blocks
    fd_p_wr = os.open(fifo_p2d, os.O_RDWR | os.O_CLOEXEC)
    fd_p_rd = os.open(fifo_d2p, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)

    ipc_sock = Path("tm.sock")
    lock_f = td / "openthinmd.lock"
    stats_f = td / "openthinmd.status"

    proc = subprocess.Popen(
        [
            str(bin_thinmd),
            "--brom-dev", "unix:brom.sock",
            "--fw-dev", "unix:fw.sock",
            "--mdrfs-dev", f"fd:{md_child.fileno()}",
            "--saprfs-dev", f"fifo:{fifo_p2d},{fifo_d2p}",
            "--fw-root", str(fw_root),
            "--preload-path", str(preload_path),
            "--rfs-root", str(jail),
            "--ipc-sock", "tm.sock",
            "--lock-file", str(lock_f),
            "--stats-file", str(stats_f),
            "--auto-boot",
        ],
        cwd=str(td),
        pass_fds=(md_child.fileno(),),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    md_child.close()

    try:
        tb.join(timeout=5.0)
        tf.join(timeout=5.0)
        assert not dl_errors, f"dl_errors={dl_errors}"
        for sid, (_, expected_bytes) in fw_blobs.items():
            assert bytes(received_fw[sid]) == expected_bytes, f"stage {sid} mismatch"

        cli = ipc_connect(ipc_sock)
        try:
            _, fl, _, sbody = ipc_call(cli, OPENTHINMD_IPC_MAGIC, 2, 1)
            assert fl == IPC_FLAG_RESP
            st_txt = sbody.decode()
            assert "state=4 stages=6" in st_txt, st_txt

            # Helper for MD_RFS fragmented TX/RX (golden 20B raw CCCI+op_id header)
            md_seq = [0]

            def md_rpc(op: int, body: bytes) -> bytes:
                off = 0
                while True:
                    chunk = body[off:off + RFS_MD_MTU]
                    more = (off + len(chunk)) < len(body)
                    d0 = RFS_MD_CONT if more else 0
                    chseq = 0x80000000 | ((md_seq[0] & 0x7FFF) << 16) | CCCI_MD_RFS_RX
                    md_seq[0] = (md_seq[0] + 1) & 0x7FFF
                    hdr = struct.pack("<IIIII", d0, 20 + len(chunk), chseq, 0, op)
                    md_parent.sendall(hdr + chunk)
                    off += len(chunk)
                    if not more:
                        break
                acc = bytearray()
                while True:
                    pkt = md_parent.recv(20 + RFS_MD_MTU + 64)
                    d0, plen, chseq, _, rop = struct.unpack_from("<IIIII", pkt, 0)
                    assert plen == len(pkt)
                    assert (chseq & 0xFFFF) == CCCI_MD_RFS_TX
                    assert rop == (op | 0x80000000)
                    acc += pkt[20:]
                    if not (d0 & RFS_MD_CONT):
                        return bytes(acc)

            # 1. Read X:\MAP_TBL
            p = b"X:\\MAP_TBL"
            r = md_rpc(0x1001, struct.pack("<IH", 0, len(p)) + p)
            st_code, hid = struct.unpack("<iI", r)
            assert st_code == 0
            rr = md_rpc(0x1003, struct.pack("<III", hid, 0, 64))
            st_code, rlen = struct.unpack_from("<iI", rr, 0)
            assert st_code == 0 and rr[8:8 + rlen] == b"T800_MAP_TBL_OK!"
            assert struct.unpack("<i", md_rpc(0x1002, struct.pack("<I", hid)))[0] == 0

            # 2. Multi-chunk (>9000 B across 3 chunks) write & read on Z:\NVRAM\CALI_MERGE
            big_blob = bytes(((i * 37 + 11) & 0xFF) for i in range(9200))
            zp = b"Z:\\NVRAM\\CALI_MERGE"
            st_code, hid = struct.unpack("<iI", md_rpc(0x1001, struct.pack("<IH", 0x07, len(zp)) + zp))
            assert st_code == 0
            st_code, wlen = struct.unpack("<iI", md_rpc(0x1004, struct.pack("<III", hid, 0, len(big_blob)) + big_blob))
            assert st_code == 0 and wlen == len(big_blob)
            rr = md_rpc(0x1003, struct.pack("<III", hid, 0, len(big_blob)))
            st_code, rlen = struct.unpack_from("<iI", rr, 0)
            assert st_code == 0 and rlen == len(big_blob) and rr[8:] == big_blob
            assert struct.unpack("<i", md_rpc(0x1002, struct.pack("<I", hid)))[0] == 0

            # 3. Traversal, RO drive, O_RDONLY|O_TRUNC, cross-domain hijack & OP_CHMOD attacks
            badp = b"X:\\..\\..\\outside_secret.txt"
            assert struct.unpack("<i", md_rpc(0x1001, struct.pack("<IH", 0, len(badp)) + badp))[0] == -13  # -EACCES
            rop = b"W:\\evil.fw"
            assert struct.unpack("<i", md_rpc(0x1001, struct.pack("<IH", 0x03, len(rop)) + rop))[0] == -30  # -EROFS
            assert struct.unpack("<i", md_rpc(0x1001, struct.pack("<IH", 0x04, len(p)) + p))[0] == -22  # -EINVAL (no O_RDONLY|O_TRUNC)
            assert (jail / "protect_f_md/MAP_TBL").read_bytes() == b"T800_MAP_TBL_OK!"
            assert struct.unpack("<i", md_rpc(0x100A, b"\x00\x00\x00\x00"))[0] == -1  # -EPERM

            # Cross-domain handle isolation: MD opens X:\MAP_TBL, SAP must get -EBADF (-9)
            st_code, iso_hid = struct.unpack("<iI", md_rpc(0x1001, struct.pack("<IH", 0x01, len(p)) + p))
            assert st_code == 0
            fifo_write_frame(fd_p_wr, build_sap_rfs(3, [(3, 1, struct.pack("<I", iso_hid)), (6, 1, struct.pack("<I", 32))]))
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == -9  # -EBADF
            assert struct.unpack("<i", md_rpc(0x1002, struct.pack("<I", iso_hid)))[0] == 0

            # Malformed IPC frame to openthinmdd must receive error reply immediately (no hang!)
            cli.sendall(b"BAD_MAGIC_16BYTE")
            bad_rep = cli.recv(256)
            bm, _, bfl, _, blen = struct.unpack_from("<IHHII", bad_rep, 0)
            assert bm == OPENTHINMD_IPC_MAGIC and (bfl & IPC_FLAG_ERROR) != 0 and blen == 4
            assert struct.unpack("<i", bad_rep[16:20])[0] == -74  # -EBADMSG

            # Split-write FIFO test: 4B length prefix first, 25ms pause, then body (no desync!)
            chmod_pkt = build_sap_rfs(8, [])
            os.write(fd_p_wr, struct.pack("<I", len(chmod_pkt)))
            time.sleep(0.025)
            os.write(fd_p_wr, chmod_pkt)
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == -1  # -EPERM

            # 4. SAP_RFS over FIFO (0x12345678 TLV create/write/fsync/read/release + attacks)
            fifo_write_frame(fd_p_wr, build_sap_rfs(9, [(2, 4, b"/aee/boot.log")]))
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == 0
            sfd = struct.unpack("<I", ri[3][1])[0]

            payload_log = b"SAP_OPENWRT_BOOT_OK_5G_NR"
            fifo_write_frame(fd_p_wr, build_sap_rfs(4, [(3, 1, struct.pack("<I", sfd)), (5, 1, struct.pack("<I", 0)), (7, 3, payload_log)]))
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == 0 and struct.unpack("<I", ri[6][1])[0] == len(payload_log)

            fifo_write_frame(fd_p_wr, build_sap_rfs(10, [(3, 1, struct.pack("<I", sfd))]))
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == 0

            fifo_write_frame(fd_p_wr, build_sap_rfs(3, [(3, 1, struct.pack("<I", sfd)), (5, 1, struct.pack("<I", 0)), (6, 1, struct.pack("<I", 64))]))
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == 0 and ri[7][1] == payload_log

            fifo_write_frame(fd_p_wr, build_sap_rfs(5, [(3, 1, struct.pack("<I", sfd))]))
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == 0

            # Traversal + symlink escape + OP_CHMOD on SAP_RFS
            for bad_sap in [b"/aee/../../outside_secret.txt", b"/aee/sym_escape.txt"]:
                fifo_write_frame(fd_p_wr, build_sap_rfs(2, [(2, 4, bad_sap)]))
                _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
                assert struct.unpack("<i", ri[1][1])[0] == -13, f"expected -EACCES for {bad_sap!r}"

            fifo_write_frame(fd_p_wr, build_sap_rfs(8, []))
            _, ri = parse_sap_rfs(fifo_read_frame(fd_p_rd))
            assert struct.unpack("<i", ri[1][1])[0] == -1  # -EPERM

            # 5. Steady-state poll(-1) zero busy-wait check across 1.2s
            w0 = sample_wakeups(proc, stats_f)
            time.sleep(1.2)
            w1 = sample_wakeups(proc, stats_f)
            assert (w1 - w0) == 1, f"openthinmdd busy-wait detected: w0={w0} w1={w1}"

            kv = read_kv_file(stats_f)
            assert int(kv["traversal_blocked"]) >= 3
            assert int(kv["chmod_blocked"]) >= 2
            return {"stages": 6, "md_9200b_ok": True, "sap_fifo_ok": True, "idle_delta_wakeups": w1 - w0}
        finally:
            cli.close()
    finally:
        stop_daemon(proc, "openthinmdd")
        brom_srv.close()
        fw_srv.close()
        md_parent.close()
        os.close(fd_p_wr)
        os.close(fd_p_rd)
        assert not lock_f.exists() and not ipc_sock.exists()


def test_mipc_and_speech_e2e(bin_mipc: Path, bin_speech: Path, wd: Path) -> dict:
    td = (wd / "m").resolve()
    td.mkdir(parents=True, exist_ok=True)
    orig_cwd = os.getcwd()
    os.chdir(td)
    try:
        return _run_mipc_and_speech_e2e(bin_mipc.resolve(), bin_speech.resolve(), td)
    finally:
        os.chdir(orig_cwd)


def _run_mipc_and_speech_e2e(bin_mipc: Path, bin_speech: Path, td: Path) -> dict:
    # Virtual wwanD0MIPC4 server (relative names keep AF_UNIX sun_path < 108B)
    mipc_dev_sock = Path("m4.sock")
    mipc_srv = make_unix_server(mipc_dev_sock)
    mipc_ipc = Path("mi.sock")
    mipc_lock = td / "openmipc.lock"
    mipc_stats = td / "openmipc.status"

    # Virtual wwanD0AUD (unix: for reconnect test), wwanD0Speech (socketpair fd:N), wwanD0MIPC6 (FIFO pair)
    aud_dev_sock = Path("au.sock")
    aud_srv = make_unix_server(aud_dev_sock)
    sap_parent, sap_child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    sap_parent.settimeout(3.0)
    os.set_inheritable(sap_child.fileno(), True)

    m6_p2d = td / "mipc6_p2d.fifo"
    m6_d2p = td / "mipc6_d2p.fifo"
    os.mkfifo(m6_p2d)
    os.mkfifo(m6_d2p)
    m6_wr = os.open(m6_p2d, os.O_RDWR | os.O_CLOEXEC)
    m6_rd = os.open(m6_d2p, os.O_RDWR | os.O_NONBLOCK | os.O_CLOEXEC)

    sph_ipc = Path("sp.sock")
    sph_lock = td / "openspeech.lock"
    sph_stats = td / "openspeech.status"

    p_mipc = subprocess.Popen(
        [
            str(bin_mipc),
            "--dev", "unix:m4.sock",
            "--ipc-sock", "mi.sock",
            "--lock-file", str(mipc_lock),
            "--stats-file", str(mipc_stats),
            "--reconnect-ms", "40",
            "--tx-timeout-ms", "150",
        ],
        cwd=str(td),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    p_sph = subprocess.Popen(
        [
            str(bin_speech),
            "--aud-dev", "unix:au.sock",
            "--speech-dev", f"fd:{sap_child.fileno()}",
            "--mipc6-dev", f"fifo:{m6_p2d},{m6_d2p}",
            "--ipc-sock", "sp.sock",
            "--lock-file", str(sph_lock),
            "--stats-file", str(sph_stats),
            "--reconnect-ms", "40",
        ],
        cwd=str(td),
        pass_fds=(sap_child.fileno(),),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    sap_child.close()

    try:
        md_mipc, _ = mipc_srv.accept()
        md_mipc.settimeout(3.0)
        md_aud, _ = aud_srv.accept()
        md_aud.settimeout(3.0)

        c_mipc = ipc_connect(mipc_ipc)
        c_sph = ipc_connect(sph_ipc)
        try:
            # Subscribe to unsolicited events on both daemons
            _, fl, _, _ = ipc_call(c_mipc, OPENMIPC_IPC_MAGIC, 3, 1, b"\x01")
            assert fl == IPC_FLAG_RESP
            _, fl, _, _ = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 3, 1, b"\x01")
            assert fl == IPC_FLAG_RESP

            # Golden MIPC vector matrix: Multi-SIM, NW Reg, Signal, APN, Data Call, SMS, VoNR Dial + len==0 array TLV
            golden_msgs = [
                (0, 0x0059, [(1, struct.pack("<B", 2), False)]),                     # DSDS config
                (0, 0x0403, [(1, struct.pack("<B", 1), False)]),                     # 5G NR reg
                (0, 0x0407, [(1, struct.pack("<B", 1), False)]),                     # Signal RSRP
                (0, 0x0101, [(1, b"cbnet\x00", False)]),                             # APN IA
                (0, 0x0201, [(1, b"cbnet\x00", False), (2, struct.pack("<I", 1), False)]),  # Data act
                (0, 0x0605, [(1, b"001100049101000000AA02C834\x00", False)]),        # SMS send
                (0, 0x0901, [(1, b"10086\x00", False), (3, struct.pack("<B", 1), False)]),  # VoNR dial
                (0, 0x0003, [(1, b"AT+CGMR\x00", False), (9, struct.pack("<IIHH", 0, 0, 0x20, 2), True)]),
            ]
            seq = 10
            for sim_id, mid, tlvs in golden_msgs:
                req_wire = build_mipc(sim_id, mid, 0, tlvs)
                hdr = struct.pack("<IHHII", OPENMIPC_IPC_MAGIC, 0x0010, 0, seq, len(req_wire))
                c_mipc.sendall(hdr + req_wire)

                rx_md = md_mipc.recv(65536)
                rm, _, rsim, _, rmid, rtxid, rplen = struct.unpack_from("<IIBBHHH", rx_md, 0)
                assert rm == MIPC_MAGIC and rsim == sim_id and rmid == mid
                assert rtxid != 0 and rtxid != MIPC_TXID_UNSOL
                # 0-byte deviation vs golden payload!
                assert rx_md[16:] == req_wire[16:] and rplen == len(req_wire) - 16

                cnf_wire = build_mipc(sim_id, mid, rtxid, [(1, struct.pack("<I", 0), False)])
                md_mipc.sendall(cnf_wire)

                raw_rep = c_mipc.recv(65552)
                im, iop, ifl, iseq, ilen = struct.unpack_from("<IHHII", raw_rep, 0)
                assert im == OPENMIPC_IPC_MAGIC and iop == 0x0010 and ifl == IPC_FLAG_RESP and iseq == seq
                assert raw_rep[16:16 + ilen] == cnf_wire
                seq += 1

            # P1-30: Abnormal/mismatched MIPC responses MUST NOT consume valid pending transaction!
            p130_req = build_mipc(0, 0x0003, 0, [(1, b"AT+CGMR\x00", False)])
            c_mipc.sendall(struct.pack("<IHHII", OPENMIPC_IPC_MAGIC, 0x0010, 0, seq, len(p130_req)) + p130_req)
            rx_p130 = md_mipc.recv(1024)
            p130_txid = struct.unpack_from("<H", rx_p130, 12)[0]
            # 1) Wrong msg_id, same txid/slot
            md_mipc.sendall(build_mipc(0, 0x0407, p130_txid, [(1, struct.pack("<I", 0), False)]))
            # 2) Wrong SIM slot (1 instead of 0), same txid/msg_id
            md_mipc.sendall(build_mipc(1, 0x0003, p130_txid, [(1, b"OK\x00", False)]))
            # 3) Non-zero hdr_flags, same txid/msg_id/slot
            bad_fl = bytearray(build_mipc(0, 0x0003, p130_txid, [(1, b"OK\x00", False)]))
            bad_fl[9] = 1
            md_mipc.sendall(bytes(bad_fl))
            # 4) Finally send the exact matching response -> client must receive THIS exact CNF!
            p130_ok = build_mipc(0, 0x0003, p130_txid, [(1, b"OK\x00", False)])
            md_mipc.sendall(p130_ok)
            raw_p130_rep = c_mipc.recv(4096)
            im, iop, ifl, iseq, ilen = struct.unpack_from("<IHHII", raw_p130_rep, 0)
            assert im == OPENMIPC_IPC_MAGIC and iop == 0x0010 and ifl == IPC_FLAG_RESP and iseq == seq
            assert raw_p130_rep[16:16 + ilen] == p130_ok
            seq += 1

            # B6 (P1-30): openmipcd MUST reject missing result TLV, non-zero RESULT, and non-canonical AT strings
            b6_mipcd_negatives = [
                (0x0003, [(1, b"AT+CGMR\x00", False)], [(0x0012, b"T800-LEAK\x00", False)], -74),       # missing result TLV -> -EBADMSG
                (0x0003, [(1, b"AT+CGMR\x00", False)], [(1, b"NOT OK\x00", False)], -5),                # -EIO
                (0x0003, [(1, b"AT+CGMR\x00", False)], [(1, b"BROKEN_OK\x00", False)], -5),             # -EIO
                (0x0003, [(1, b"AT+CGMR\x00", False)], [(1, b"ERROR: OK\x00", False)], -5),             # -EIO
                (0x0003, [(1, b"AT+CGMR\x00", False)], [(1, b"NOOK\x00", False)], -5),                  # -EIO
                (0x0003, [(1, b"AT+CGMR\x00", False)], [(1, b"BROKEN\x00", False)], -5),                # -EIO
                (0x0003, [(1, b"AT+CGMR\x00", False)], [(1, b"+CME ERROR: 3\r\nOK\r\n\x00", False)], -5),
                (0x0407, [(1, struct.pack("<B", 1), False)], [(0x0031, struct.pack("<i", 20), False)], -74),  # missing RESULT -> -EBADMSG
                (0x0407, [(1, struct.pack("<B", 1), False)], [(1, struct.pack("<I", 7), False)], -5),   # non-zero RESULT -> -EIO
            ]
            for neg_mid, req_tlvs, rsp_tlvs, exp_err in b6_mipcd_negatives:
                nreq = build_mipc(0, neg_mid, 0, req_tlvs)
                c_mipc.sendall(struct.pack("<IHHII", OPENMIPC_IPC_MAGIC, 0x0010, 0, seq, len(nreq)) + nreq)
                nrx = md_mipc.recv(1024)
                ntxid = struct.unpack_from("<H", nrx, 12)[0]
                md_mipc.sendall(build_mipc(0, neg_mid, ntxid, rsp_tlvs))
                nrep = c_mipc.recv(4096)
                nim, niop, nifl, niseq, nilen = struct.unpack_from("<IHHII", nrep, 0)
                assert nim == OPENMIPC_IPC_MAGIC and niop == 0x0010 and niseq == seq
                assert (nifl & IPC_FLAG_ERROR) != 0 and nilen == 4
                assert struct.unpack("<i", nrep[16:20])[0] == exp_err
                seq += 1

            # Reject malformed truncated len==0 array TLV (OEM libmipc.so @ 0x127b4 OOB probe)
            oob_probe = struct.pack("<IIBBHHHHH", MIPC_MAGIC, 0, 0, 0, 0x0003, 1, 8, 0x8001, 0) + b"\x00\x00\x00\x00"
            _, fl, _, ebody = ipc_call(c_mipc, OPENMIPC_IPC_MAGIC, 0x0010, seq, oob_probe)
            assert (fl & IPC_FLAG_ERROR) != 0 and struct.unpack("<i", ebody)[0] == -74  # -EBADMSG
            seq += 1

            # Unsolicited IMS_REG_STATE_IND (0x4A05) & CALL_STATUS_IND (0x4901) multi-client fanout
            c_mipc2 = ipc_connect(mipc_ipc)
            try:
                _, fl2, _, _ = ipc_call(c_mipc2, OPENMIPC_IPC_MAGIC, 3, 1, b"\x01")
                assert fl2 == IPC_FLAG_RESP
                ind_wire = build_mipc(0, 0x4A05, MIPC_TXID_UNSOL, [(1, struct.pack("<I", 1), False)])
                md_mipc.sendall(ind_wire)
                eop, ebytes = ipc_recv_event(c_mipc, OPENMIPC_IPC_MAGIC)
                eop2, ebytes2 = ipc_recv_event(c_mipc2, OPENMIPC_IPC_MAGIC)
                assert eop == 0x8010 and ebytes == ind_wire and eop2 == 0x8010 and ebytes2 == ind_wire
            finally:
                c_mipc2.close()
            time.sleep(0.02)
            ind_wire = build_mipc(0, 0x4901, MIPC_TXID_UNSOL, [(1, struct.pack("<I", 1), False)])
            md_mipc.sendall(ind_wire)
            eop, ebytes = ipc_recv_event(c_mipc, OPENMIPC_IPC_MAGIC)
            assert eop == 0x8010 and ebytes == ind_wire

            # Live TX table saturation (64 in-flight OK, 65th -> -ENOSPC) + exact tx timeout (-ETIMEDOUT)
            probe_at = build_mipc(0, 0x0003, 0, [(1, b"AT\x00", False)])
            in_txids = []
            base_seq = seq
            for k in range(64):
                c_mipc.sendall(struct.pack("<IHHII", OPENMIPC_IPC_MAGIC, 0x0010, 0, base_seq + k, len(probe_at)) + probe_at)
                rx_k = md_mipc.recv(1024)
                in_txids.append(struct.unpack_from("<H", rx_k, 12)[0])
            seq = base_seq + 64
            _, fl65, _, eb65 = ipc_call(c_mipc, OPENMIPC_IPC_MAGIC, 0x0010, seq, probe_at)
            assert (fl65 & IPC_FLAG_ERROR) != 0 and struct.unpack("<i", eb65)[0] == -28  # -ENOSPC
            seq += 1
            for k in range(63):
                md_mipc.sendall(build_mipc(0, 0x0003, in_txids[k], [(1, b"OK\x00", False)]))
                raw_k = c_mipc.recv(1024)
                assert (struct.unpack_from("<H", raw_k, 6)[0] & IPC_FLAG_RESP) != 0
            # Leave 64th unanswered -> expires with -ETIMEDOUT (-110)
            raw_to = c_mipc.recv(1024)
            _, top, tfl, tseq, _ = struct.unpack_from("<IHHII", raw_to, 0)
            assert top == 0x0010 and (tfl & IPC_FLAG_ERROR) != 0 and tseq == base_seq + 63
            assert struct.unpack("<i", raw_to[16:20])[0] == -110  # -ETIMEDOUT

            # === OpenSpeechCCCI Anti-Silence Bidirectional Voice Path ===
            # 1. sAP 0xBABA alive over socketpair (/dev/wwanD0Speech)
            sap_parent.sendall(struct.pack("<BBH", 0xBA, 0xBA, 0xAF90))
            sap_ack = sap_parent.recv(64)
            assert sap_ack == struct.pack("<BBH", 0xBA, 0xBA, 0x2F90)

            # 2. MD 0xAF90 alive over /dev/wwanD0AUD
            md_aud.sendall(build_sph_mailbox(0xAF90))
            aud_ack = md_aud.recv(64)
            assert aud_ack == build_sph_mailbox(0x2F90, ch=SPH_CH_TX)

            # 3. Premature UL audio frame MUST be blocked before CALL_OPEN (-EPIPE)
            _, fl, _, ebody = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 0x0013, 2, b"\x55" * 160)
            assert (fl & IPC_FLAG_ERROR) != 0 and struct.unpack("<i", ebody)[0] == -32

            # 3b. P1-30: Spurious decodable MIPC6 frame before CALL_OPEN MUST NOT set mipc6_synced!
            fifo_write_frame(m6_wr, build_mipc(0, 0x0003, 99, [(1, b"OK\x00", False)]))
            time.sleep(0.03)
            _, st_fl, _, st_body = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 2, 20, b"")
            assert st_fl == IPC_FLAG_RESP and b"m6=0" in st_body

            # 3c. B6 (P1-30): False-positive AT strings, missing result TLV, and bare numeric result MUST NOT set mipc6_synced!
            b6_sph_negatives = [
                [(1, b"NOT OK\x00", False)],
                [(1, b"BROKEN_OK\x00", False)],
                [(1, b"ERROR: OK\x00", False)],
                [(1, b"NOOK\x00", False)],
                [(1, b"BROKEN\x00", False)],
                [(1, b"+CME ERROR: 3\r\nOK\r\n\x00", False)],
                [],  # missing result TLV
                [(1, struct.pack("<I", 0), False)],  # bare u32(0) without canonical AT OK line
            ]
            sph_seq = 30
            for neg_tlvs in b6_sph_negatives:
                _, fl, _, _ = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 0x0010, sph_seq, struct.pack("<H", 1))
                sph_seq += 1
                assert fl == IPC_FLAG_RESP
                assert md_aud.recv(64) == build_sph_mailbox(0x2F20, p16=1, ch=SPH_CH_TX)
                m6_nreq = fifo_read_frame(m6_rd)
                m6_ntxid = struct.unpack_from("<H", m6_nreq, 12)[0]
                fifo_write_frame(m6_wr, build_mipc(0, 0x0003, m6_ntxid, neg_tlvs))
                time.sleep(0.02)
                _, st_fl, _, st_body = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 2, sph_seq, b"")
                sph_seq += 1
                assert st_fl == IPC_FLAG_RESP and b"m6=0" in st_body
                # A follow-up valid OK on the same txid must still not advance m6 (pending already cleared fail-closed)
                fifo_write_frame(m6_wr, build_mipc(0, 0x0003, m6_ntxid, [(1, b"OK\x00", False)]))
                time.sleep(0.02)
                _, st_fl, _, st_body = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 2, sph_seq, b"")
                sph_seq += 1
                assert st_fl == IPC_FLAG_RESP and b"m6=0" in st_body
                # Reset speech state machine back to IDLE via modem reset 0xAFA0
                md_aud.sendall(build_sph_mailbox(0xAFA0))
                assert md_aud.recv(64) == build_sph_mailbox(0x2FA0, ch=SPH_CH_TX)
                eop_r, est_r = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
                assert eop_r == 0x8012 and est_r[0] == 0

            # 4. CALL_OPEN -> expect 0x2F20 on AUD + AT+ESPEECH=1 MIPC 0x0003 on MIPC6 FIFO!
            _, fl, _, _ = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 0x0010, 3, struct.pack("<H", 1))
            assert fl == IPC_FLAG_RESP
            sph_on = md_aud.recv(64)
            assert sph_on == build_sph_mailbox(0x2F20, p16=1, ch=SPH_CH_TX)

            m6_req = fifo_read_frame(m6_rd)
            assert struct.unpack_from("<I", m6_req, 0)[0] == MIPC_MAGIC
            assert struct.unpack_from("<H", m6_req, 10)[0] == 0x0003
            assert b"AT+ESPEECH=1\x00" in m6_req
            m6_txid = struct.unpack_from("<H", m6_req, 12)[0]
            # P1-30: Wrong msg_id, wrong SIM slot, wrong txid, or IND MUST NOT advance mipc6_synced!
            fifo_write_frame(m6_wr, build_mipc(0, 0x0407, m6_txid, [(1, struct.pack("<I", 0), False)]))
            fifo_write_frame(m6_wr, build_mipc(1, 0x0003, m6_txid, [(1, b"OK\x00", False)]))
            fifo_write_frame(m6_wr, build_mipc(0, 0x0003, m6_txid + 1, [(1, b"OK\x00", False)]))
            fifo_write_frame(m6_wr, build_mipc(0, 0x4901, MIPC_TXID_UNSOL, [(1, struct.pack("<I", 1), False)]))
            time.sleep(0.03)
            _, st_fl, _, st_body = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 2, 21, b"")
            assert st_fl == IPC_FLAG_RESP and b"m6=0" in st_body
            # Now send exact matching success frame -> mipc6_synced advances to 1!
            fifo_write_frame(m6_wr, build_mipc(0, 0x0003, m6_txid, [(1, b"OK\x00", False)]))
            time.sleep(0.03)
            _, st_fl, _, st_body = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 2, 22, b"")
            assert st_fl == IPC_FLAG_RESP and b"m6=1" in st_body

            # 5. Reply 0xAF20 -> daemon MUST auto-send UL unmute 0x2F08 param16=0!
            md_aud.sendall(build_sph_mailbox(0xAF20))
            unmute_cmd = md_aud.recv(64)
            assert unmute_cmd == build_sph_mailbox(0x2F08, p16=0, ch=SPH_CH_TX)
            eop, est = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8012 and est[0] == 2  # WAIT_UNMUTE_ACK (UL)

            # 6. Reply 0xAF08 -> daemon MUST auto-send DL unmute 0x2F0A param16=0!
            md_aud.sendall(build_sph_mailbox(0xAF08))
            dl_unmute_cmd = md_aud.recv(64)
            assert dl_unmute_cmd == build_sph_mailbox(0x2F0A, p16=0, ch=SPH_CH_TX)
            eop, est = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8012 and est == bytes([7, 0, 1, 0])  # WAIT_DL_UNMUTE_ACK

            # 6b. Reply 0xAF0A -> ACTIVE_UNMUTED with ul_m=0, dl_m=0, fk_incall=1!
            md_aud.sendall(build_sph_mailbox(0xAF0A))
            eop, est = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8012 and est == bytes([3, 0, 0, 1])

            # 7. Codec info 0xAF75 positive (32kHz SWB) & negative int16_t (0x8035 -> 48kHz FB)
            md_aud.sendall(build_sph_mailbox(0xAF75, p16=0x0013))
            eop, cbytes = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8011
            raw_p16, band, ctype, sr = struct.unpack("<IIII", cbytes)
            assert raw_p16 == 0x13 and band == 2 and ctype == 3 and sr == 32000

            md_aud.sendall(build_sph_mailbox(0xAF75, p16=0x8035))
            eop, cbytes = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8011
            raw_p16, band, ctype, sr = struct.unpack("<IIII", cbytes)
            assert raw_p16 == 0x8035 and band == 3 and ctype == 5 and sr == 48000

            # 7b. DL-only mute allows UL frames while suppressing DL broadcast
            _, fl, _, _ = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 0x0012, 90, bytes([0, 1]))
            assert fl == IPC_FLAG_RESP
            assert md_aud.recv(64) == build_sph_mailbox(0x2F08, p16=0, ch=SPH_CH_TX)
            assert md_aud.recv(64) == build_sph_mailbox(0x2F0A, p16=1, ch=SPH_CH_TX)
            eop, est = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8012 and est == bytes([4, 0, 1, 1])
            md_aud.sendall(build_sph_rx_payload(0xAF60, 1, b"\xEE" * 64, idx=0, total=1))
            _, fl, _, _ = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 0x0012, 91, bytes([0, 0]))
            assert fl == IPC_FLAG_RESP
            assert md_aud.recv(64) == build_sph_mailbox(0x2F08, p16=0, ch=SPH_CH_TX)
            assert md_aud.recv(64) == build_sph_mailbox(0x2F0A, p16=0, ch=SPH_CH_TX)
            eop, est = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8012 and est == bytes([3, 0, 0, 1])

            # 8. Stream 8 bidirectional non-zero speech frames (UL & DL byte-exact, NO SILENCE!)
            for idx in range(8):
                ul_pcm = bytes(((idx * 19 + j) & 0xFF) for j in range(320))
                assert any(b != 0 for b in ul_pcm)
                _, fl, _, _ = ipc_call(c_sph, OPENSPEECH_IPC_MAGIC, 0x0013, 100 + idx, ul_pcm)
                assert fl == IPC_FLAG_RESP
                rx_ul = md_aud.recv(4096)
                d0, d1, ch, rlen, mid, sync, dtype, dsz = struct.unpack_from("<IIIHHHHH", rx_ul, 0)
                assert d0 == 0 and ch == SPH_CH_TX and mid == 0x2F60 and sync == SPH_SYNC
                assert d1 == len(ul_pcm) + 6 and rlen == d1 and dsz == len(ul_pcm)
                assert rx_ul[22:] == ul_pcm

                dl_pcm = bytes(((idx * 31 + j + 7) & 0xFF) for j in range(320))
                md_aud.sendall(build_sph_rx_payload(0xAF60, 1, dl_pcm, idx=idx, total=8))
                eop, got_dl = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
                assert eop == 0x8010 and got_dl == dl_pcm

            # 9. Modem reset (0xAFA0) recovery + immediate clean re-open
            md_aud.sendall(build_sph_mailbox(0xAFA0))
            assert md_aud.recv(64) == build_sph_mailbox(0x2FA0, ch=SPH_CH_TX)
            eop, est = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            assert eop == 0x8012 and est[0] == 0 and est[3] == 0  # back to IDLE

            # === Disconnect / Reconnect Recovery ===
            # Send in-flight MIPC request then sever md_mipc before replying
            inflight = build_mipc(0, 0x0003, 0, [(1, b"AT\x00", False)])
            c_mipc.sendall(struct.pack("<IHHII", OPENMIPC_IPC_MAGIC, 0x0010, 0, seq, len(inflight)) + inflight)
            _ = md_mipc.recv(1024)
            md_mipc.close()

            # Client must receive -ECONNRESET immediately (no hang!) + LINK_EVENT(0)
            got_err = False
            got_down = False
            for _ in range(2):
                raw = c_mipc.recv(4096)
                _, rop, rfl, _, _ = struct.unpack_from("<IHHII", raw, 0)
                if (rfl & IPC_FLAG_ERROR) and rop == 0x0010:
                    assert struct.unpack("<i", raw[16:20])[0] == -104  # -ECONNRESET
                    got_err = True
                elif (rfl & IPC_FLAG_EVENT) and rop == 0x8011 and raw[16] == 0:
                    got_down = True
            assert got_err and got_down

            # Accept reconnect on wwanD0MIPC4 & verify LINK_EVENT(1) + live request works
            md_mipc, _ = mipc_srv.accept()
            md_mipc.settimeout(3.0)
            eop, eb = ipc_recv_event(c_mipc, OPENMIPC_IPC_MAGIC)
            assert eop == 0x8011 and eb == b"\x01"

            seq += 1
            c_mipc.sendall(struct.pack("<IHHII", OPENMIPC_IPC_MAGIC, 0x0010, 0, seq, len(inflight)) + inflight)
            rx_md = md_mipc.recv(1024)
            rtxid = struct.unpack_from("<H", rx_md, 12)[0]
            cnf_ok = build_mipc(0, 0x0003, rtxid, [(1, b"OK\x00", False)])
            md_mipc.sendall(cnf_ok)
            raw_rep = c_mipc.recv(4096)
            assert raw_rep[16:] == cnf_ok

            # Drop & reconnect wwanD0AUD
            md_aud.close()
            md_aud, _ = aud_srv.accept()
            md_aud.settimeout(3.0)
            # Drain state event emitted on link drop
            _ = ipc_recv_event(c_sph, OPENSPEECH_IPC_MAGIC)
            time.sleep(0.05)

            # Verify steady-state poll(-1) ZERO busy-wait on BOTH openmipcd and openspeechcccid!
            mw0 = sample_wakeups(p_mipc, mipc_stats)
            sw0 = sample_wakeups(p_sph, sph_stats)
            time.sleep(1.2)
            mw1 = sample_wakeups(p_mipc, mipc_stats)
            sw1 = sample_wakeups(p_sph, sph_stats)
            assert (mw1 - mw0) == 1, f"openmipcd busy-wait: {mw0} -> {mw1}"
            assert (sw1 - sw0) == 1, f"openspeechcccid busy-wait: {sw0} -> {sw1}"

            mkv = read_kv_file(mipc_stats)
            skv = read_kv_file(sph_stats)
            assert int(mkv["reconnects"]) >= 1
            assert int(skv["reconnects"]) >= 1
            assert int(skv["ul_frames_tx"]) == 8 and int(skv["dl_frames_rx"]) == 8
            assert int(skv["mipc6_synced"]) == 1 and int(skv["sap_alive"]) == 1
            return {
                "golden_mipc_vectors": len(golden_msgs),
                "speech_bidir_frames": 8,
                "mipc_reconnects": int(mkv["reconnects"]),
                "speech_reconnects": int(skv["reconnects"]),
                "mipc_idle_delta": mw1 - mw0,
                "speech_idle_delta": sw1 - sw0,
            }
        finally:
            c_mipc.close()
            c_sph.close()
            md_mipc.close()
            md_aud.close()
    finally:
        stop_daemon(p_mipc, "openmipcd")
        stop_daemon(p_sph, "openspeechcccid")
        mipc_srv.close()
        aud_srv.close()
        sap_parent.close()
        os.close(m6_wr)
        os.close(m6_rd)
        assert not mipc_lock.exists() and not mipc_ipc.exists()
        assert not sph_lock.exists() and not sph_ipc.exists()


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L3 golden-vector & E2E replay for modem-gpl2.")
    ap.add_argument("--openmipcd", required=True)
    ap.add_argument("--openthinmdd", required=True)
    ap.add_argument("--openspeechcccid", required=True)
    ap.add_argument("--work-dir", required=True)
    args = ap.parse_args()

    wd = Path(args.work_dir).resolve()
    wd.mkdir(parents=True, exist_ok=True)

    r_thin = test_thinmd_rfs_e2e(Path(args.openthinmdd), wd)
    print(f"PASS scenario_thinmd_rfs: {r_thin}")
    r_ms = test_mipc_and_speech_e2e(Path(args.openmipcd), Path(args.openspeechcccid), wd)
    print(f"PASS scenario_mipc_speech_vonr_reconnect_idle: {r_ms}")

    # Verify all 3 daemons reject malformed numeric CLI arguments with exit code 2
    for bpath, bad_argv in [
        (args.openmipcd, ["--allow-uid", "not_a_uid"]),
        (args.openmipcd, ["--reconnect-ms", "abc"]),
        (args.openmipcd, ["--tx-timeout-ms", "-5"]),
        (args.openthinmdd, ["--allow-uid", "4294967296"]),
        (args.openspeechcccid, ["--reconnect-ms", "999999"]),
    ]:
        rc = subprocess.run([str(bpath), *bad_argv], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode
        assert rc == 2, f"expected rc=2 for {bpath} {bad_argv}, got {rc}"

    # Verify stale MD_RFS fragment is reset on reconnect (unix:md.sock) + 0B nv_preload rejected
    tr = (wd / "rc").resolve()
    tr.mkdir(parents=True, exist_ok=True)
    rjail = tr / "j"
    for d in [
        "nvdata_md", "protect_f_md", "protect_s_md", "vendor_firmware",
        "nvdata_md_cmn", "mdlpm", "mdota", "nvcfg", "vendor_etc_md", "data_etc_md",
        "sap_aee", "sap_netlog", "sap_gnss", "sap_gnss_log", "sap_lbs",
        "sap_config", "sap_fwlog",
    ]:
        (rjail / d).mkdir(parents=True, exist_ok=True)
    (rjail / "nvdata_md/CALI").write_bytes(b"OK_CALI_1234")
    fw0 = tr / "fw0"
    (fw0 / "sap").mkdir(parents=True, exist_ok=True)
    (fw0 / "md").mkdir(parents=True, exist_ok=True)
    (fw0 / "sap/boot-bundle.img").write_bytes(b"BOOT")
    (fw0 / "sap/sys-bundle.img").write_bytes(b"SYS")
    (fw0 / "md/modem-bundle.img").write_bytes(b"MD")
    empty_pl = tr / "empty_preload.fw"
    empty_pl.write_bytes(b"")
    orig_cwd = os.getcwd()
    os.chdir(tr)
    try:
        msrv = make_unix_server(Path("md.sock"))
        fwsrv = make_unix_server(Path("fw0.sock"))

        def accept_fw0() -> None:
            conn, _ = fwsrv.accept()
            conn.settimeout(3.0)
            try:
                while True:
                    raw = conn.recv(8192)
                    if not raw:
                        break
                    _, cmd, _, _, clen = struct.unpack_from("<IHHII", raw, 0)
                    conn.sendall(struct.pack("<HHI", BROM_STATUS_OK, cmd, clen))
            finally:
                conn.close()

        tfw = threading.Thread(target=accept_fw0, daemon=True)
        tfw.start()
        pr = subprocess.Popen(
            [str(Path(args.openthinmdd).resolve()), "--fw-dev", "unix:fw0.sock",
             "--fw-root", str(fw0), "--preload-path", str(empty_pl),
             "--mdrfs-dev", "unix:md.sock", "--saprfs-dev", "none",
             "--rfs-root", str(rjail), "--ipc-sock", "ti.sock", "--reconnect-ms", "20", "--auto-boot"],
            cwd=str(tr), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            tfw.join(timeout=3.0)
            tcli = ipc_connect(Path("ti.sock"))
            try:
                _, fl, _, sb = ipc_call(tcli, OPENTHINMD_IPC_MAGIC, 2, 1)
                assert fl == IPC_FLAG_RESP and "state=5" in sb.decode(), f"0B nv_preload must fail boot: {sb!r}"
            finally:
                tcli.close()
            c1, _ = msrv.accept()
            c1.sendall(struct.pack("<IIIII", RFS_MD_CONT, 24, 0x80000000 | CCCI_MD_RFS_RX, 0, 0x1006) + b"JUNK")
            time.sleep(0.03)
            c1.close()
            c2, _ = msrv.accept()
            c2.settimeout(3.0)
            zp = b"Z:\\CALI"
            zb = struct.pack("<H", len(zp)) + zp
            c2.sendall(struct.pack("<IIIII", 0, 20 + len(zb), 0x80000000 | CCCI_MD_RFS_RX, 0, 0x1006) + zb)
            rsp = c2.recv(4096)
            st_c, fsz = struct.unpack_from("<iI", rsp, 20)
            assert st_c == 0 and fsz == 12, f"stale frag survived reconnect: st={st_c} fsz={fsz}"
            c2.close()
        finally:
            stop_daemon(pr, "openthinmdd_reconn")
            msrv.close()
            fwsrv.close()
    finally:
        os.chdir(orig_cwd)

    print("PASS scenario_cli_0b_preload_and_mdrfs_reconnect_reset")
    print("MODEM_L3_E2E_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
