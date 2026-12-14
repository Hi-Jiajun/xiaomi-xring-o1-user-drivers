#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""L3 golden-vector and virtual-device E2E replay harness for xrisp-raw-ctl."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import zlib
from pathlib import Path

sys.dont_write_bytecode = True

XCDI_MAGIC = 0x49444358  # "XCDI"
XCDI_VER = 1
XCDI_HDR = struct.Struct("<IHHIII")

KIND_PPM_AP = 1
KIND_PPM_ISP = 2
KIND_BYPASS_SLAB = 3
KIND_BYPASS_ACK = 4
KIND_RAW_REQ = 5
KIND_RAW_DATA = 6
KIND_ERROR = 0xFF

AP_WIRE_SIZE = 457
ISP_WIRE_SIZE = 76
NOTIFY_MSG_ID = 0x8000000000000000

OP_PROBE = 0x01
OP_OPEN = 0x02
OP_INIT = 0x03
OP_CREATE_PIPE = 0x04
OP_STREAM_ON = 0x05
OP_REQUEST = 0x06
OP_FLUSH = 0x07
OP_STREAM_OFF = 0x08
OP_DESTROY_PIPE = 0x09
OP_CLOSE = 0x0A
OP_FAST_MSG = 0x0B

PAIRED_RSP = {
    OP_PROBE: 0x100,
    OP_OPEN: 0x101,
    OP_INIT: 0x102,
    OP_CREATE_PIPE: 0x103,
    OP_STREAM_ON: 0x104,
    OP_FLUSH: 0x105,
    OP_STREAM_OFF: 0x106,
    OP_DESTROY_PIPE: 0x107,
    OP_CLOSE: 0x108,
    OP_FAST_MSG: 0x109,
}

META_SLOT_OFFS = [0x00C, 0x074, 0x0DC, 0x144, 0x1AC, 0x214]


def crc32_ieee(data: bytes) -> int:
    return zlib.crc32(data) & 0xFFFFFFFF


def pack_xcdi(kind: int, seq: int, payload: bytes) -> bytes:
    return XCDI_HDR.pack(XCDI_MAGIC, XCDI_VER, kind, seq, len(payload), crc32_ieee(payload)) + payload


def recv_exact(conn: socket.socket, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = conn.recv(n - len(out))
        if not chunk:
            raise EOFError("peer closed")
        out.extend(chunk)
    return bytes(out)


def recv_pkt(conn: socket.socket, is_seq: bool) -> tuple[int, int, bytes]:
    if is_seq:
        raw = conn.recv(65536)
        if not raw:
            raise EOFError("peer closed")
        magic, ver, kind, seq, plen, crc = XCDI_HDR.unpack_from(raw, 0)
        pay = raw[20:]
    else:
        hdr = recv_exact(conn, 20)
        magic, ver, kind, seq, plen, crc = XCDI_HDR.unpack(hdr)
        pay = recv_exact(conn, plen) if plen else b""
    assert magic == XCDI_MAGIC and ver == XCDI_VER, f"bad header {magic:#x} v{ver}"
    assert len(pay) == plen and crc32_ieee(pay) == crc, "bad len/crc"
    return kind, seq, pay


def send_pkt(conn: socket.socket, is_seq: bool, kind: int, seq: int, pay: bytes, split_stream: bool = False) -> None:
    pkt = pack_xcdi(kind, seq, pay)
    if is_seq:
        conn.sendall(pkt)
    elif split_stream:
        # Trickle 3 bytes at a time to prove split-read desync immunity.
        i = 0
        while i < len(pkt):
            step = 3 if i < 24 else 17
            conn.sendall(pkt[i:i + step])
            i += step
            time.sleep(0.0004)
    else:
        conn.sendall(pkt)


def verify_bypass_slab(iova: int, slab: bytes) -> dict:
    assert len(slab) == 1024, f"slab len {len(slab)}"
    magic, ver, bmask = struct.unpack_from("<III", slab, 0)
    assert magic == 0x50594258 and ver == 1 and 1 <= bmask <= 0xF
    stored_crc = struct.unpack_from("<I", slab, 1020)[0]
    assert stored_crc == crc32_ieee(slab[:1020]), "bypass slab CRC mismatch"
    for off in META_SLOT_OFFS:
        ptr = struct.unpack_from("<Q", slab, off)[0]
        assert iova + 0x280 <= ptr < iova + 0x3C0, f"bad metadata slot @ {off:#x}: {ptr:#x}"
    # Footer 4 non-null asserted handles: calib_handle, ae_info_meta, stripe, META_HAL_PPL_SENSOR_INFO
    cal, ae, strp, sen, base_echo = struct.unpack_from("<5Q", slab, 0x3C0 + 8)
    assert base_echo == iova
    assert cal == iova + 0x280 and ae == iova + 0x2C0 and strp == iova + 0x300 and sen == iova + 0x340
    pipe_id, cam_id, master_id, raw_bits, bayer = struct.unpack_from("<5B", slab, 0x340 + 8)
    width, height = struct.unpack_from("<II", slab, 0x340 + 16)
    req_id = struct.unpack_from("<Q", slab, 0x2C0 + 24)[0]
    assert cam_id == master_id
    return {
        "pipe_id": pipe_id, "cam_id": cam_id, "raw_bits": raw_bits, "bayer": bayer,
        "width": width, "height": height, "req_id": req_id, "bypass_mask": bmask,
    }


def make_test_pixels(width: int, height: int, bits: int, frame_id: int) -> list[int]:
    mask = (1 << bits) - 1
    out = []
    for y in range(height):
        for x in range(width):
            v = ((y * 173 + x * 97 + frame_id * 503) ^ (x << 5)) & mask
            out.append(v)
    if len(out) >= 4:
        out[0] = 0
        out[1] = 0x3F & mask
        out[2] = 0x40 & mask
        out[3] = mask
    return out


def pack_mipi_raw14(pixels: list[int], width: int, height: int, stride: int = 0) -> bytes:
    min_s = (width // 4) * 7
    st = stride if stride else min_s
    out = bytearray(st * height)
    for y in range(height):
        for x in range(0, width, 4):
            p0, p1, p2, p3 = pixels[y * width + x:y * width + x + 4]
            o = y * st + (x // 4) * 7
            out[o + 0] = (p0 >> 6) & 0xFF
            out[o + 1] = (p1 >> 6) & 0xFF
            out[o + 2] = (p2 >> 6) & 0xFF
            out[o + 3] = (p3 >> 6) & 0xFF
            out[o + 4] = (p0 & 0x3F) | ((p1 & 0x03) << 6)
            out[o + 5] = ((p1 >> 2) & 0x0F) | ((p2 & 0x0F) << 4)
            out[o + 6] = ((p2 >> 4) & 0x03) | ((p3 & 0x3F) << 2)
    return bytes(out)


def pack_mipi_raw10(pixels: list[int], width: int, height: int, stride: int = 0) -> bytes:
    min_s = (width // 4) * 5
    st = stride if stride else min_s
    out = bytearray(st * height)
    for y in range(height):
        for x in range(0, width, 4):
            p0, p1, p2, p3 = pixels[y * width + x:y * width + x + 4]
            o = y * st + (x // 4) * 5
            out[o + 0] = (p0 >> 2) & 0xFF
            out[o + 1] = (p1 >> 2) & 0xFF
            out[o + 2] = (p2 >> 2) & 0xFF
            out[o + 3] = (p3 >> 2) & 0xFF
            out[o + 4] = (p0 & 3) | ((p1 & 3) << 2) | ((p2 & 3) << 4) | ((p3 & 3) << 6)
    return bytes(out)


def make_isp_rsp(msg_id: int, opcode: int, status: int = 0) -> bytes:
    buf = bytearray(ISP_WIRE_SIZE)
    struct.pack_into("<QII", buf, 0, msg_id, opcode, status)
    return bytes(buf)


def make_shutter_ntf(cam_id: int, frame_id: int, ts_ns: int) -> bytes:
    buf = bytearray(ISP_WIRE_SIZE)
    struct.pack_into("<QII", buf, 0, NOTIFY_MSG_ID, 0x10000, 0x8001)
    buf[16] = cam_id
    struct.pack_into("<Q", buf, 17, ts_ns)
    struct.pack_into("<Q", buf, 25, frame_id)  # verified OS4 offset +0x19
    return bytes(buf)


class VirtualIspPeer:
    def __init__(self, *, sock_type: int, split_stream: bool = False, fault: str = "", stride: int = 0):
        self.sock_type = sock_type
        self.is_seq = (sock_type == socket.SOCK_SEQPACKET)
        self.split_stream = split_stream
        self.fault = fault
        self.stride = stride
        self.seen_ops: list[int] = []
        self.slabs: list[dict] = []
        self.pipe_meta_iova: int = 0
        self.err: BaseException | None = None

    def serve_conn(self, conn: socket.socket) -> None:
        seq = 0
        cur_cfg: dict = {}
        try:
            conn.settimeout(5.0)
            while True:
                try:
                    kind, _, pay = recv_pkt(conn, self.is_seq)
                except EOFError:
                    break
                if kind == KIND_BYPASS_SLAB:
                    iova = struct.unpack_from("<Q", pay, 0)[0]
                    info = verify_bypass_slab(iova, pay[8:])
                    self.slabs.append(info)
                    cur_cfg = info
                    seq += 1
                    send_pkt(conn, self.is_seq, KIND_BYPASS_ACK, seq, struct.pack("<I", 0), self.split_stream)
                elif kind == KIND_PPM_AP:
                    assert len(pay) == AP_WIRE_SIZE, f"expected fixed 457B frame, got {len(pay)}"
                    msg_id, opcode = struct.unpack_from("<QI", pay, 0)
                    self.seen_ops.append(opcode)
                    if opcode == OP_CREATE_PIPE:
                        self.pipe_meta_iova = struct.unpack_from("<Q", pay, 87)[0]
                        assert self.pipe_meta_iova != 0, "CREATE_PIPE missing meta_iova at +0x57"
                        assert pay[95:] == b"\x00" * (AP_WIRE_SIZE - 95), "CREATE_PIPE tail not zero-padded"
                    elif opcode == OP_FAST_MSG:
                        ftype = struct.unpack_from("<I", pay, 12)[0]
                        assert ftype in (1, 3, 5), f"unexpected fast_msg_type {ftype}"
                        assert pay[20:] == b"\x00" * (AP_WIRE_SIZE - 20), "FAST_MSG tail not zero-padded"
                    elif opcode in (OP_PROBE, OP_OPEN, OP_INIT, OP_STREAM_ON, OP_FLUSH, OP_STREAM_OFF, OP_DESTROY_PIPE, OP_CLOSE):
                        assert pay[13:] == b"\x00" * (AP_WIRE_SIZE - 13), f"op {opcode:#x} tail not zero-padded"
                    elif opcode == OP_REQUEST:
                        assert pay[60:] == b"\x00" * (AP_WIRE_SIZE - 60), "REQUEST tail not zero-padded"
                    if self.fault == "bad_magic":
                        conn.sendall(b"NOPE" + b"\x00" * 32)
                        break
                    if self.fault == "bad_crc":
                        raw = bytearray(pack_xcdi(KIND_PPM_ISP, 1, make_isp_rsp(msg_id, PAIRED_RSP[opcode])))
                        raw[-1] ^= 0xFF
                        conn.sendall(bytes(raw))
                        break
                    if self.fault == "wrong_msgid":
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id + 99, PAIRED_RSP[opcode]))
                        continue
                    if self.fault == "wrong_opcode":
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, 0x109))
                        continue
                    if self.fault == "truncated_isp":
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, b"\x01\x00\x00\x00")
                        continue
                    if self.fault == "hang":
                        time.sleep(0.5)
                        break
                    if self.fault == "drop_on_request" and opcode == OP_REQUEST:
                        break
                    if self.fault == "fail_create_pipe" and opcode == OP_CREATE_PIPE:
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, 0x103, status=7))
                        continue
                    if self.fault == "fail_stream_on" and opcode == OP_STREAM_ON:
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, 0x104, status=9))
                        continue
                    if self.fault == "fail_buff_done_trailing" and opcode == OP_REQUEST:
                        # Non-zero BUFF_DONE followed by trailing REQUEST_DONE must be drained cleanly.
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, 0x04, 0))
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, 0x01, 5))
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, 0x03, 5))
                        continue
                    if opcode == OP_REQUEST:
                        cam_id = pay[13]
                        frame_id = struct.unpack_from("<Q", pay, 16)[0]
                        ts = 5000000000 + frame_id * 33333333
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_shutter_ntf(cam_id, frame_id, ts), self.split_stream)
                        for rsp_op in (0x04, 0x02, 0x01, 0x03):
                            seq += 1
                            send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, rsp_op, 0), self.split_stream)
                    else:
                        seq += 1
                        send_pkt(conn, self.is_seq, KIND_PPM_ISP, seq, make_isp_rsp(msg_id, PAIRED_RSP[opcode], 0), self.split_stream)
                elif kind == KIND_RAW_REQ:
                    frame_id, _, _ = struct.unpack("<QQI", pay)
                    w, h, bits = cur_cfg["width"], cur_cfg["height"], cur_cfg["raw_bits"]
                    pix = make_test_pixels(w, h, bits, frame_id)
                    raw = pack_mipi_raw14(pix, w, h, self.stride) if bits == 14 else pack_mipi_raw10(pix, w, h, self.stride)
                    seq += 1
                    send_pkt(conn, self.is_seq, KIND_RAW_DATA, seq, raw, self.split_stream)
                else:
                    raise AssertionError(f"unexpected kind {kind}")
        except BaseException as exc:
            self.err = exc
        finally:
            conn.close()


def run_with_unix_peer(sock_path: Path, peer: VirtualIspPeer, cmd: list[str], extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    if sock_path.exists():
        sock_path.unlink()
    srv = socket.socket(socket.AF_UNIX, peer.sock_type)
    # Bind by short basename relative to cwd (work-dir) to stay within Linux 107B sun_path limit
    # while keeping all sockets on NVMe scratch storage (never /tmp).
    srv.bind(sock_path.name)
    srv.listen(1)
    srv.settimeout(5.0)

    def _accept() -> None:
        try:
            conn, _ = srv.accept()
            peer.serve_conn(conn)
        except BaseException as exc:
            peer.err = exc
        finally:
            srv.close()

    t = threading.Thread(target=_accept, daemon=True)
    t.start()
    env = dict(os.environ)
    if extra_env:
        env.update(extra_env)
    rel_cmd = [sock_path.name if c == str(sock_path) else c for c in cmd]
    try:
        proc = subprocess.run(rel_cmd, cwd=str(sock_path.parent), stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=10.0, env=env)
    finally:
        t.join(timeout=5.0)
        if sock_path.exists():
            sock_path.unlink()
    return proc


def verify_dng_pixels_py(path: Path, expected_pixels: list[int], width: int, height: int, wl: int, bl: int) -> None:
    b = path.read_bytes()
    assert b[:2] == b"II" and struct.unpack_from("<H", b, 2)[0] == 42
    ifd_off = struct.unpack_from("<I", b, 4)[0]
    cnt = struct.unpack_from("<H", b, ifd_off)[0]
    assert cnt == 27
    tags: dict[int, tuple[int, int, bytes]] = {}
    prev = -1
    for i in range(cnt):
        tag, typ, c = struct.unpack_from("<HHI", b, ifd_off + 2 + i * 12)
        assert tag > prev, f"unsorted TIFF tag {tag} <= {prev}"
        prev = tag
        tags[tag] = (typ, c, b[ifd_off + 10 + i * 12:ifd_off + 14 + i * 12])
    assert struct.unpack("<I", tags[256][2])[0] == width
    assert struct.unpack("<I", tags[257][2])[0] == height
    assert struct.unpack("<H", tags[258][2][:2])[0] == 16
    assert struct.unpack("<H", tags[262][2][:2])[0] == 32803
    assert tags[50706][2] == b"\x01\x04\x00\x00"
    assert struct.unpack("<I", tags[50714][2])[0] == bl
    assert struct.unpack("<I", tags[50717][2])[0] == wl
    soff = struct.unpack("<I", tags[273][2])[0]
    sbytes = struct.unpack("<I", tags[279][2])[0]
    assert sbytes == width * height * 2
    got = list(struct.unpack_from(f"<{width * height}H", b, soff))
    assert got == expected_pixels, "DNG pixel mismatch"


def verify_pgm16_py(path: Path, expected_pixels: list[int], width: int, height: int, maxval: int) -> None:
    b = path.read_bytes()
    hdr = f"P5\n{width} {height}\n{maxval}\n".encode("ascii")
    assert b.startswith(hdr), "bad PGM16 header"
    got = list(struct.unpack_from(f">{width * height}H", b, len(hdr)))
    assert got == expected_pixels, "PGM16 pixel mismatch"


def verify_raw16_py(path: Path, expected_pixels: list[int]) -> None:
    b = path.read_bytes()
    got = list(struct.unpack(f"<{len(expected_pixels)}H", b))
    assert got == expected_pixels, "RAW16 pixel mismatch"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True, help="Path to xrisp-raw-ctl binary")
    ap.add_argument("--work-dir", required=True, help="Scratch directory for sockets and temp outputs")
    ap.add_argument("--ld-library-path", default="", help="Optional LD_LIBRARY_PATH for .so validation")
    args = ap.parse_args()

    ctl = str(Path(args.bin).resolve())
    wd = Path(args.work_dir).resolve()
    wd.mkdir(parents=True, exist_ok=True)
    os.chdir(wd)
    extra_env = {"LD_LIBRARY_PATH": args.ld_library_path} if args.ld_library_path else None

    def run_ctl(cargs: list[str], pass_fds: tuple[int, ...] = ()) -> subprocess.CompletedProcess:
        env = dict(os.environ)
        if extra_env:
            env.update(extra_env)
        return subprocess.run([ctl, *cargs], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              text=True, timeout=10.0, pass_fds=pass_fds, env=env)

    # Scenario 1: list-opcodes JSON covers all 26 exact OS4 TOPIC_PPM opcodes.
    p = run_ctl(["list-opcodes", "--json"])
    assert p.returncode == 0, p.stderr
    j = json.loads(p.stdout)
    assert j["topic"] == 2 and j["count"] == 26
    ap_set = {x["opcode"] for x in j["opcodes"] if x["dir"] == "AP_TO_ISP"}
    isp_set = {x["opcode"] for x in j["opcodes"] if x["dir"] == "ISP_TO_AP"}
    assert ap_set == set(range(1, 12))
    assert isp_set == {1, 2, 3, 4, *range(0x100, 0x10A), 0x10000}
    print("[PASS] S1: list-opcodes 26/26 exact TOPIC_PPM 0x02 match")

    # Scenario 2: Full SEQPACKET lifecycle PROBE->OPEN->INIT->CREATE_PIPE->STREAM_ON->FAST->CAPTURE->FLUSH->OFF->DESTROY->CLOSE + DNG/PGM16/RAW16 R1==R2.
    w, h = 64, 32
    exp_pix = make_test_pixels(w, h, 14, 1)
    hashes = []
    for r in (1, 2):
        peer = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, stride=128)
        r16 = wd / f"cap_r{r}.raw16"
        pgm = wd / f"cap_r{r}.pgm"
        dng = wd / f"cap_r{r}.dng"
        sock_p = wd / f"isp_seq_{r}.sock"
        p = run_with_unix_peer(sock_p, peer, [
            ctl, "capture", "--unix", str(sock_p),
            "--cam-id", "0", "--pipe-id", "2", "--width", str(w), "--height", str(h),
            "--bits", "14", "--stride", "128", "--bayer", "grbg", "--black-level", "512",
            "--exposure-ns", "12500000", "--iso", "200", "--bypass-mask", "0xf",
            "--fast-msg-type", "3",
            "--out-raw16", str(r16), "--out-pgm", str(pgm), "--out-dng", str(dng), "--json",
        ], extra_env)
        assert p.returncode == 0 and peer.err is None, f"rc={p.returncode} err={p.stderr} peer={peer.err}"
        assert peer.seen_ops == [
            OP_PROBE, OP_OPEN, OP_INIT, OP_CREATE_PIPE, OP_STREAM_ON, OP_FAST_MSG,
            OP_REQUEST, OP_FLUSH, OP_STREAM_OFF, OP_DESTROY_PIPE, OP_CLOSE,
        ], f"unexpected ops {peer.seen_ops}"
        assert peer.pipe_meta_iova == 0x41000000
        assert len(peer.slabs) == 2 and peer.slabs[1]["req_id"] == 1
        cj = json.loads(p.stdout)
        assert cj["ok"] and cj["rx_notifies"] == 1 and cj["shutter_ts_ns"] == 5033333333
        verify_raw16_py(r16, exp_pix)
        verify_pgm16_py(pgm, exp_pix, w, h, 16383)
        verify_dng_pixels_py(dng, exp_pix, w, h, 16383, 512)
        pv = run_ctl(["validate-dng", "--in", str(dng), "--json"])
        assert pv.returncode == 0 and json.loads(pv.stdout)["dng_version"] == "1.4.0.0"
        hashes.append((
            hashlib.sha256(r16.read_bytes()).hexdigest(),
            hashlib.sha256(pgm.read_bytes()).hexdigest(),
            hashlib.sha256(dng.read_bytes()).hexdigest(),
        ))
    assert hashes[0] == hashes[1], "exported RAW16/PGM16/DNG not deterministic"
    print("[PASS] S2: SEQPACKET full 14-bit RAW lifecycle + padded stride + DNG/PGM16/RAW16 R1==R2")

    # Scenario 3: SOCK_STREAM split-write trickle (3B chunks) + 4-frame burst capture.
    peer3 = VirtualIspPeer(sock_type=socket.SOCK_STREAM, split_stream=True)
    sock3 = wd / "isp_stream.sock"
    burst_dng = wd / "burst.dng"
    p = run_with_unix_peer(sock3, peer3, [
        ctl, "capture", "--unix", str(sock3),
        "--cam-id", "0", "--width", "32", "--height", "16", "--bits", "14",
        "--frames", "4", "--out-dng", str(burst_dng), "--json",
    ], extra_env)
    assert p.returncode == 0 and peer3.err is None, f"{p.stderr} {peer3.err}"
    assert json.loads(p.stdout)["rx_notifies"] == 4
    for fi in range(4):
        fp = wd / f"burst_f{fi:04d}.dng"
        verify_dng_pixels_py(fp, make_test_pixels(32, 16, 14, fi + 1), 32, 16, 16383, 1024)
    # Hidden output basename (.dng) must keep leading dot during multi-frame suffixing.
    peer3h = VirtualIspPeer(sock_type=socket.SOCK_STREAM)
    sock3h = wd / "isp_hidden.sock"
    hid_dng = wd / ".rawcap"
    ph = run_with_unix_peer(sock3h, peer3h, [
        ctl, "capture", "--unix", str(sock3h),
        "--cam-id", "0", "--width", "16", "--height", "8", "--bits", "14",
        "--frames", "2", "--out-dng", str(hid_dng),
    ], extra_env)
    assert ph.returncode == 0 and (wd / ".rawcap_f0000").is_file() and (wd / ".rawcap_f0001").is_file()
    # Large RAW14 frame over SOCK_STREAM (512x256 = 229,376 B > typical 208 KB AF_UNIX wmem_max).
    peer3b = VirtualIspPeer(sock_type=socket.SOCK_STREAM)
    sock3b = wd / "isp_big.sock"
    big_dng = wd / "big512.dng"
    pb = run_with_unix_peer(sock3b, peer3b, [
        ctl, "capture", "--unix", str(sock3b),
        "--cam-id", "0", "--width", "512", "--height", "256", "--bits", "14",
        "--exposure-ns", "100000000", "--out-dng", str(big_dng), "--json",
    ], extra_env)
    assert pb.returncode == 0 and peer3b.err is None, f"{pb.stderr} {peer3b.err}"
    verify_dng_pixels_py(big_dng, make_test_pixels(512, 256, 14, 1), 512, 256, 16383, 1024)
    print("[PASS] S3: SOCK_STREAM split-write 4-frame burst, hidden filename & 229KB large RAW14 frame")

    # Scenario 4: Inherited socketpair --fd probe & 10-bit s5kjn1 capture + 14-bit policy guard.
    sp_a, sp_b = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    peer4 = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET)
    t4 = threading.Thread(target=peer4.serve_conn, args=(sp_b,), daemon=True)
    t4.start()
    try:
        os.set_inheritable(sp_a.fileno(), True)
        p = run_ctl([
            "capture", "--fd", str(sp_a.fileno()), "--cam-id", "1",
            "--width", "32", "--height", "16", "--bits", "10",
            "--out-dng", str(wd / "uw10.dng"), "--json",
        ], pass_fds=(sp_a.fileno(),))
    finally:
        sp_a.close()
        t4.join(timeout=5.0)
    assert p.returncode == 0 and peer4.err is None, f"{p.stderr} {peer4.err}"
    verify_dng_pixels_py(wd / "uw10.dng", make_test_pixels(32, 16, 10, 1), 32, 16, 1023, 64)
    # 14-bit on cam_id=1 (s5kjn1, 10-bit only) must be rejected without --allow-non-raw14.
    p_rej = run_ctl([
        "capture", "--unix", str(wd / "unused.sock"), "--cam-id", "1",
        "--width", "32", "--height", "16", "--bits", "14",
    ])
    assert p_rej.returncode == 1
    print("[PASS] S4: inherited socketpair --fd RAW10 + 14-bit policy guard")

    # Scenario 5: Fault injection & rollback verification.
    for fault in ("bad_magic", "bad_crc", "wrong_msgid", "wrong_opcode", "truncated_isp", "hang"):
        pf = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET if fault != "bad_magic" else socket.SOCK_STREAM, fault=fault)
        sp = wd / f"fault_{fault}.sock"
        pr = run_with_unix_peer(sp, pf, [
            ctl, "probe", "--unix", str(sp), "--timeout-ms", "150",
        ], extra_env)
        assert pr.returncode == 1, f"fault {fault} unexpectedly succeeded"

    pf_cp = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, fault="fail_create_pipe")
    sp_cp = wd / "fault_cp.sock"
    pr = run_with_unix_peer(sp_cp, pf_cp, [
        ctl, "capture", "--unix", str(sp_cp), "--width", "16", "--height", "8", "--bits", "14",
    ], extra_env)
    assert pr.returncode == 1 and pf_cp.seen_ops == [OP_PROBE, OP_OPEN, OP_INIT, OP_CREATE_PIPE, OP_CLOSE]

    pf_so = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, fault="fail_stream_on")
    sp_so = wd / "fault_so.sock"
    pr = run_with_unix_peer(sp_so, pf_so, [
        ctl, "capture", "--unix", str(sp_so), "--width", "16", "--height", "8", "--bits", "14",
    ], extra_env)
    assert pr.returncode == 1 and pf_so.seen_ops == [
        OP_PROBE, OP_OPEN, OP_INIT, OP_CREATE_PIPE, OP_STREAM_ON, OP_DESTROY_PIPE, OP_CLOSE
    ]

    pf_bd = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, fault="fail_buff_done_trailing")
    sp_bd = wd / "fault_bd.sock"
    pr = run_with_unix_peer(sp_bd, pf_bd, [
        ctl, "capture", "--unix", str(sp_bd), "--width", "16", "--height", "8", "--bits", "14",
    ], extra_env)
    assert pr.returncode == 1 and pf_bd.err is None and pf_bd.seen_ops == [
        OP_PROBE, OP_OPEN, OP_INIT, OP_CREATE_PIPE, OP_STREAM_ON, OP_REQUEST,
        OP_STREAM_OFF, OP_DESTROY_PIPE, OP_CLOSE,
    ], f"unexpected rollback ops {pf_bd.seen_ops} err={pf_bd.err}"

    pf_dr = VirtualIspPeer(sock_type=socket.SOCK_STREAM, fault="drop_on_request")
    sp_dr = wd / "fault_drop.sock"
    pr = run_with_unix_peer(sp_dr, pf_dr, [
        ctl, "capture", "--unix", str(sp_dr), "--width", "16", "--height", "8", "--bits", "14",
        "--timeout-ms", "200",
    ], extra_env)
    assert pr.returncode == 1
    print("[PASS] S5: bad-frame rejection, timeout bound, hangup & rollback sequences")

    # Scenario 6: Offline unpack-raw, build-bypass, inspect-sensormodule, symlink refusal, bad CLI rc=2.
    raw_in = wd / "off.raw14"
    pix6 = make_test_pixels(16, 8, 14, 7)
    raw_in.write_bytes(pack_mipi_raw14(pix6, 16, 8))
    p = run_ctl([
        "unpack-raw", "--in", str(raw_in), "--width", "16", "--height", "8",
        "--bits", "14", "--bayer", "bggr", "--out-dng", str(wd / "off.dng"),
    ])
    assert p.returncode == 0
    verify_dng_pixels_py(wd / "off.dng", pix6, 16, 8, 16383, 1024)

    sym_out = wd / "sym_out.dng"
    if sym_out.exists() or sym_out.is_symlink():
        sym_out.unlink()
    sym_out.symlink_to(wd / "off.dng")
    p_sym = run_ctl([
        "unpack-raw", "--in", str(raw_in), "--width", "16", "--height", "8",
        "--bits", "14", "--out-dng", str(sym_out),
    ])
    assert p_sym.returncode == 1
    sym_out.unlink()

    corrupt_dng = wd / "corrupt.dng"
    cb = bytearray((wd / "off.dng").read_bytes())
    cb[2] = 99
    corrupt_dng.write_bytes(bytes(cb))
    assert run_ctl(["validate-dng", "--in", str(corrupt_dng)]).returncode == 1

    slab_out = wd / "bypass.slab"
    p = run_ctl([
        "build-bypass", "--base-iova", "0x41008000", "--cam-id", "0",
        "--width", "4096", "--height", "3072", "--bits", "14", "--out", str(slab_out),
    ])
    assert p.returncode == 0
    verify_bypass_slab(0x41008000, slab_out.read_bytes())

    # build-bypass --cam-id 1 without explicit --bits auto-selects native 10-bit capability.
    slab_uw = wd / "bypass_uw.slab"
    puw = run_ctl(["build-bypass", "--base-iova", "0x41009000", "--cam-id", "1", "--out", str(slab_uw)])
    assert puw.returncode == 0 and verify_bypass_slab(0x41009000, slab_uw.read_bytes())["raw_bits"] == 10

    # Parent symlink directory output AND input (incl. sym//file, sym/./file) must be rejected.
    real_out_d = wd / "real_out_dir"
    real_out_d.mkdir(exist_ok=True)
    shutil.copy2(wd / "off.dng", real_out_d / "in.dng")
    sym_out_d = wd / "sym_out_dir"
    if sym_out_d.is_symlink():
        sym_out_d.unlink()
    sym_out_d.symlink_to(real_out_d.resolve())
    psymd = run_ctl(["build-bypass", "--base-iova", "0x41008000", "--out", str(sym_out_d / "esc.slab")])
    assert psymd.returncode == 1 and not (real_out_d / "esc.slab").exists()
    for bad_in in (f"{sym_out_d}/in.dng", f"{sym_out_d}//in.dng", f"{sym_out_d}/./in.dng", f"{real_out_d}/in.dng/"):
        pr_sym = run_ctl(["validate-dng", "--in", bad_in])
        assert pr_sym.returncode == 1, f"expected rejection for {bad_in}"
    # Execute-only (0111) ancestor directory MUST succeed for both read and atomic write via O_PATH.
    x_anc = wd / "xonly_anc"
    x_sub = x_anc / "sub"
    x_sub.mkdir(parents=True, exist_ok=True)
    shutil.copy2(wd / "off.dng", x_sub / "ok.dng")
    os.chmod(x_anc, 0o111)
    try:
        assert run_ctl(["validate-dng", "--in", str(x_sub / "ok.dng")]).returncode == 0
        assert run_ctl(["build-bypass", "--base-iova", "0x41008000", "--out", str(x_sub / "ok.slab")]).returncode == 0
    finally:
        os.chmod(x_anc, 0o755)
    shutil.rmtree(x_anc)
    (real_out_d / "in.dng").unlink()
    sym_out_d.unlink()
    real_out_d.rmdir()

    # FIFO input must fail immediately (O_NONBLOCK) without hanging.
    fifo_in = wd / "nonreg.fifo"
    if fifo_in.exists():
        fifo_in.unlink()
    os.mkfifo(fifo_in)
    try:
        pfifo = subprocess.run([ctl, "validate-dng", "--in", str(fifo_in)],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               text=True, timeout=2.0,
                               env={**os.environ, **(extra_env or {})})
        assert pfifo.returncode == 1
    finally:
        fifo_in.unlink()

    # --v4l2 with --out-dng fails closed immediately before opening/powering device.
    pv4 = run_ctl(["capture", "--v4l2", str(wd / "no_such_video"), "--width", "16", "--height", "8",
                   "--out-dng", str(wd / "never.dng")])
    assert pv4.returncode == 1 and "DMA-BUF" in pv4.stderr

    # Synthetic sensormodule header matching OS4 ovx9100 layout (zero tuning payload).
    sm = bytearray(512)
    sm[:26] = b"Xring Sensor Module Header"
    struct.pack_into("<4I", sm, 0x20, 1, 0, 0, 5)
    struct.pack_into("<8I", sm, 0x30, 0x80, 0xA0, 0xC0, 0xE0, 0x100, 0x120, 0, 0x140)
    sm_path = wd / "synth_sm.hdr"
    sm_path.write_bytes(bytes(sm))
    psm = run_ctl(["inspect-sensormodule", "--in", str(sm_path), "--json"])
    assert psm.returncode == 0 and json.loads(psm.stdout)["present_mask"] == 0xBF
    sm[0] = ord("Z")
    sm_path.write_bytes(bytes(sm))
    assert run_ctl(["inspect-sensormodule", "--in", str(sm_path)]).returncode == 1

    # Zero-byte inputs, symlink input, and oversized AF_UNIX sun_path (>= 108 bytes) rejected cleanly.
    empty_f = wd / "empty.bin"
    empty_f.write_bytes(b"")
    assert run_ctl(["unpack-raw", "--in", str(empty_f), "--width", "16", "--height", "8",
                    "--out-raw16", str(wd / "never.raw16")]).returncode == 1
    assert run_ctl(["inspect-sensormodule", "--in", str(empty_f)]).returncode == 1
    assert run_ctl(["validate-dng", "--in", str(empty_f)]).returncode == 1
    sym_in = wd / "sym_in.raw14"
    sym_in.symlink_to(raw_in)
    assert run_ctl(["unpack-raw", "--in", str(sym_in), "--width", "16", "--height", "8",
                    "--out-raw16", str(wd / "never.raw16")]).returncode == 1
    sym_in.unlink()
    assert run_ctl(["probe", "--unix", "x" * 120]).returncode == 1

    bad_cli_cases = [
        [],
        ["unknown-cmd"],
        ["probe"],
        ["probe", "--unix", "a", "--fd", "3"],
        ["probe", "--unix", "a", "--cam-id", "-1"],
        ["probe", "--unix", "a", "--cam-id", "6"],
        ["probe", "--unix", "a", "--cam-id", "0x1"],
        ["probe", "--unix", "a", "--timeout-ms", "10abc"],
        ["probe", "--unix", "a", "--timeout-ms", "0"],
        ["capture", "--unix", "a", "--width", "10", "--height", "8"],
        ["capture", "--unix", "a", "--width", "16", "--height", "7"],
        ["capture", "--unix", "a", "--width", "16", "--height", "8", "--bits", "12"],
        ["capture", "--unix", "a", "--width", "16", "--height", "8", "--iso", "10"],
        ["capture", "--unix", "a", "--width", "16", "--height", "8", "--bypass-mask", "0x10"],
        ["capture", "--unix", "a", "--width", "16", "--height", "8", "--meta-iova", "0x41000004"],
        ["capture", "--unix", "a", "--width", "16", "--height", "8", "--frames", "999999999999"],
        ["capture", "--unix", "a", "--width", "16", "--height", "8", "--bayer", "cmyk"],
        ["probe", "--unix", ""],
        ["probe", "--unix", "a", "--unix", "b"],
        ["capture", "--unix", "a", "--unix", "b", "--width", "16", "--height", "8"],
        ["capture", "--unix", "a", "--width", "16", "--height", "8", "--out-dng", ""],
        ["unpack-raw", "--in", str(raw_in), "--width", "16", "--height", "8", "--stride", "10", "--out-dng", "x.dng"],
        ["build-bypass", "--base-iova", "0x41000000", "--bits", "10", "--black-level", "2000", "--out", "x.slab"],
        ["build-bypass", "--base-iova", "0x41000000", "--iso", "1", "--out", "x.slab"],
        ["validate-dng", "--in", ""],
    ]
    for bc in bad_cli_cases:
        rb = run_ctl(bc)
        assert rb.returncode == 2, f"expected rc=2 for {bc}, got {rb.returncode}"
        assert rb.stderr.strip() != "", f"expected diagnostic stderr for {bc}"
    print(f"[PASS] S6: offline tools, FIFO/symlink refusal & {len(bad_cli_cases)}/{len(bad_cli_cases)} strict CLI rc=2 checks")

    # Scenario 7 (optional host tools): cross-validate exported DNG with libtiff & LibRaw.
    ext_checked = []
    if shutil.which("tiffinfo"):
        rt = subprocess.run(["tiffinfo", str(wd / "cap_r1.dng")],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=5.0)
        assert rt.returncode == 0 and "DNGVersion: 1,4,0,0" in rt.stdout, rt.stdout
        ext_checked.append("tiffinfo")
    if shutil.which("raw-identify"):
        ri = subprocess.run(["raw-identify", "-v", str(wd / "cap_r1.dng")],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=5.0)
        assert ri.returncode == 0 and "DNG Version: 1.4.0.0" in ri.stdout and "GRBG" in ri.stdout, ri.stdout
        ext_checked.append("raw-identify")
    if shutil.which("unprocessed_raw"):
        dng_copy = wd / "libraw_chk.dng"
        shutil.copy2(wd / "cap_r1.dng", dng_copy)
        ru = subprocess.run(["unprocessed_raw", "-T", str(dng_copy)],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=5.0)
        assert ru.returncode == 0, ru.stdout
        out_tif = Path(str(dng_copy) + ".tiff")
        assert out_tif.is_file()
        # Parse uncompressed 16-bit LE single-strip TIFF output without external Python deps.
        tb = out_tif.read_bytes()
        assert tb[:2] == b"II"
        tif_ifd = struct.unpack_from("<I", tb, 4)[0]
        tif_cnt = struct.unpack_from("<H", tb, tif_ifd)[0]
        tmap = {struct.unpack_from("<H", tb, tif_ifd + 2 + i * 12)[0]:
                struct.unpack_from("<I", tb, tif_ifd + 10 + i * 12)[0] for i in range(tif_cnt)}
        lr_pix = list(struct.unpack_from(f"<{w * h}H", tb, tmap[273]))
        assert lr_pix == exp_pix, "LibRaw decoded DNG pixels mismatch expected RAW14"
        out_tif.unlink()
        dng_copy.unlink()
        ext_checked.append("unprocessed_raw")
    if ext_checked:
        print(f"[PASS] S7: external DNG cross-validation ({', '.join(ext_checked)}, 0-pixel error)")

    # Scenario 8: OS4 Step 6->7 99B ISP_PROBE --dry-run, --mock fault matrix, EDR capture & strict CLI checks.
    dr1 = run_ctl(["probe", "--dry-run", "--cam-id", "0", "--json"])
    dr2 = run_ctl(["probe", "--dry-run", "--cam-id", "0", "--json"])
    assert dr1.returncode == 0 and dr2.returncode == 0, f"{dr1.stderr} {dr2.stderr}"
    jdr1, jdr2 = json.loads(dr1.stdout), json.loads(dr2.stdout)
    assert jdr1 == jdr2, "dry-run 99B ISP_PROBE output not deterministic"
    assert jdr1["ok"] and jdr1["wire_bytes"] == 457 and jdr1["probe_param_bytes"] == 99
    assert jdr1["uses_rpmsg"] is True and jdr1["cleanroom_sensormodule"] is True
    assert jdr1["sensor_bin_size"] == 45056 and jdr1["fuse_id"] == "OpenXRingFuseId"

    dr3 = run_ctl(["probe", "--dry-run", "--cam-id", "3", "--fuse-id", "OS4_FUSE_03", "--json"])
    assert dr3.returncode == 0, dr3.stderr
    assert json.loads(dr3.stdout)["fuse_id"] == "OS4_FUSE_03"

    # --mock happy path + independent CIS_FAIL + --require-sensor + OIS_FAIL + EDR panic/wdt/timer/timeout.
    pm_ok = run_ctl(["probe", "--mock", "--cam-id", "0", "--json"])
    assert pm_ok.returncode == 0, pm_ok.stderr
    j_ok = json.loads(pm_ok.stdout)
    assert j_ok["ok"] and j_ok["ipc_handshake_ok"] and j_ok["sensor_detected"]
    assert j_ok["probe_result"] == 0 and j_ok["used_99b_os4_payload"]

    pm_cis = run_ctl(["probe", "--mock", "--mock-fault", "cis-fail", "--json"])
    assert pm_cis.returncode == 0, pm_cis.stderr
    j_cis = json.loads(pm_cis.stdout)
    assert j_cis["ok"] and j_cis["ipc_handshake_ok"] and (j_cis["sensor_detected"] is False)
    assert j_cis["probe_result"] == 1 and j_cis["probe_result_desc"] == "CIS_FAIL"

    pm_cis_req = run_ctl(["probe", "--mock", "--mock-fault", "cis-fail", "--require-sensor", "--json"])
    assert pm_cis_req.returncode == 1
    j_creq = json.loads(pm_cis_req.stdout)
    assert (j_creq["ok"] is False) and j_creq["rsp_received"] and j_creq["probe_result"] == 1
    assert j_creq["edr_captured"] is False and j_creq["edr_type"] == 0 and j_creq["edr_type_name"] == "NONE"

    pm_ois = run_ctl(["probe", "--mock", "--mock-fault", "ois-fail", "--json"])
    assert pm_ois.returncode == 1
    j_ois = json.loads(pm_ois.stdout)
    assert j_ois["probe_result"] == 2 and j_ois["probe_result_desc"] == "OIS_FAIL"
    assert j_ois["edr_captured"] is False and j_ois["edr_type_name"] == "NONE"

    for mf, exp_modid, exp_type_name in (
        ("fw-panic", "0x81fffd01", "EDR_FW_PANIC"),
        ("wdt-hang", "0x81fffd02", "EDR_FW_WDT_HANG"),
        ("timer-hang", "0x81fffd03", "EDR_FW_TIMER_HANG"),
    ):
        pmf = run_ctl(["probe", "--mock", "--mock-fault", mf, "--json"])
        assert pmf.returncode == 1, f"mock-fault {mf} unexpectedly passed"
        jmf = json.loads(pmf.stdout)
        assert (jmf["ok"] is False) and jmf["edr_captured"] and jmf["edr_modid"] == exp_modid
        assert jmf["edr_type_name"] == exp_type_name

    pm_to = run_ctl(["probe", "--mock", "--mock-fault", "timeout", "--timeout-ms", "50", "--json"])
    assert pm_to.returncode == 1
    j_to = json.loads(pm_to.stdout)
    assert j_to["rsp_received"] is False and j_to["edr_captured"] is False and j_to["edr_type_name"] == "NONE"

    # Mode 3 (--unix) hanging peer WITHOUT EDR event must report edr_type_name == "NONE" (not "EDR_FW_PANIC").
    pf_noedr = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, fault="hang")
    sp_noedr = wd / "fault_noedr.sock"
    pr_noedr = run_with_unix_peer(sp_noedr, pf_noedr, [
        ctl, "probe", "--unix", str(sp_noedr), "--timeout-ms", "80", "--diag", "--json",
    ], extra_env)
    assert pr_noedr.returncode == 1
    jnoedr = json.loads(pr_noedr.stdout)
    assert (jnoedr["ok"] is False) and (jnoedr["edr_captured"] is False)
    assert jnoedr["edr_type"] == 0 and jnoedr["edr_type_name"] == "NONE"

    # Mode 3 (--unix) hanging peer WITH captured type=0 (XRISP_EDR_FW_PANIC) must still report "EDR_FW_PANIC".
    edr_panic_file = wd / "edr_fw_panic.bin"
    edr_panic_raw = struct.pack("<HHIQB7xQ24s", 0, 0, 0x55, 4200, 1, 0, b"fw_panic_e2e\x00".ljust(24, b"\x00"))
    assert len(edr_panic_raw) == 56
    edr_panic_file.write_bytes(edr_panic_raw)
    pf_panic = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, fault="hang")
    sp_panic = wd / "fault_panic.sock"
    pr_panic = run_with_unix_peer(sp_panic, pf_panic, [
        ctl, "probe", "--unix", str(sp_panic), "--edr-dev", str(edr_panic_file),
        "--timeout-ms", "120", "--diag", "--json",
    ], extra_env)
    assert pr_panic.returncode == 1
    jpanic = json.loads(pr_panic.stdout)
    assert jpanic["edr_captured"] is True and jpanic["edr_type"] == 0
    assert jpanic["edr_type_name"] == "EDR_FW_PANIC" and jpanic["edr_modid"] == "0x81fffd01"
    edr_panic_file.unlink()

    # Hanging unix peer + synthetic 56B (OS2) & 72B (OS4/#213) EDR event files.
    edr_file = wd / "edr_timer_hang.bin"
    edr_raw = struct.pack("<HHIQB7xQ24s", 2, 0, 0x77, 8400, 1, 0, b"timer_hang_e2e\x00".ljust(24, b"\x00"))
    assert len(edr_raw) == 56
    edr_file.write_bytes(edr_raw)
    pf_edr = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, fault="hang")
    sp_edr = wd / "fault_edr.sock"
    pr_edr = run_with_unix_peer(sp_edr, pf_edr, [
        ctl, "probe", "--unix", str(sp_edr), "--edr-dev", str(edr_file),
        "--timeout-ms", "120", "--diag", "--json",
    ], extra_env)
    assert pr_edr.returncode == 1
    jedr = json.loads(pr_edr.stdout)
    assert jedr["edr_captured"] is True and jedr["edr_modid"] == "0x81fffd03"
    assert jedr["edr_type"] == 2 and jedr["edr_type_name"] == "EDR_FW_TIMER_HANG"
    assert jedr["edr_logpath"] == "timer_hang_e2e"
    assert "MODID_ISP_FW_TIMER_HANG" in pr_edr.stderr and "diag:" in pr_edr.stderr
    edr_file.unlink()

    # 72B OS4/#213 EDR event with raw kernel xrisp_wdt.c type 0xf1 + control char sanitization.
    edr72_file = wd / "edr_wdt_72b.bin"
    edr72_raw = struct.pack(
        "<HHIQB7xQ24sQQ", 0xF1, 0, 0x88, 2200000, 1, 0,
        b"wdt\x1b[31m_hang\x00".ljust(24, b"\x00"), 0xdeadbeef, 0xcafebabe
    )
    assert len(edr72_raw) == 72
    edr72_file.write_bytes(edr72_raw)
    pf_edr72 = VirtualIspPeer(sock_type=socket.SOCK_SEQPACKET, fault="hang")
    sp_edr72 = wd / "fault_edr72.sock"
    pr_edr72 = run_with_unix_peer(sp_edr72, pf_edr72, [
        ctl, "probe", "--unix", str(sp_edr72), "--edr-dev", str(edr72_file),
        "--timeout-ms", "120", "--diag", "--json",
    ], extra_env)
    assert pr_edr72.returncode == 1
    jedr72 = json.loads(pr_edr72.stdout)
    assert jedr72["edr_captured"] is True and jedr72["edr_modid"] == "0x81fffd02"
    assert jedr72["edr_type"] == 0xF1 and jedr72["edr_type_name"] == "EDR_FW_WDT_HANG"
    assert "\x1b" not in pr_edr72.stderr and "logpath=wdt?[31m_hang" in pr_edr72.stderr
    edr72_file.unlink()

    # Strict CLI rc=2 checks for new Step 6->7 probe options & FW CAMERA_NUM=4 guard.
    bad_probe_cli = [
        ["probe", "--dry-run", "--cam-id", "4"],
        ["probe", "--dry-run", "--cam-id", "5"],
        ["probe", "--dry-run", "--mock"],
        ["probe", "--dry-run", "--mock-fault", "none"],
        ["probe", "--mock", "--mock-fault", "bogus"],
        ["probe", "--dry-run", "--fuse-id", ""],
        ["probe", "--dry-run", "--fuse-id", "\x01bad"],
        ["probe", "--dry-run", "--sensormodule", ""],
        ["probe", "--dry-run", "--edr-dev", ""],
    ]
    for bc in bad_probe_cli:
        rb = run_ctl(bc)
        assert rb.returncode == 2, f"expected rc=2 for {bc}, got {rb.returncode}"
        assert rb.stderr.strip() != ""
    print(f"[PASS] S8: OS4 99B ISP_PROBE --dry-run/--mock/EDR-56B+72B & {len(bad_probe_cli)}/{len(bad_probe_cli)} probe CLI rc=2 checks")

    # Scenario 9: OS4 Step 8 sensor power parser, --cis-only RAM gate, sem1217s OIS FW gate & strict CLI checks.
    def make_synth_sm(
        cam_id: int, addr8: int, chip_reg: int, chip_id: int,
        ee_raw: int, has_ois: bool, ois_mode: int, ois_fw_flag: int,
        pu_entries: list[tuple[int, int, int]], pd_entries: list[tuple[int, int, int]],
    ) -> bytes:
        buf = bytearray(0x10000)
        magic = b"Xring Sensor Module Header"
        buf[0:len(magic)] = magic
        struct.pack_into("<I", buf, 0x20, 1)
        struct.pack_into("<I", buf, 0x2c, 5)
        struct.pack_into("<I", buf, 0x34, 0x0100)
        struct.pack_into("<I", buf, 0x0100 + 0x58, 3)
        struct.pack_into("<I", buf, 0x0100 + 0x5c, 1 if cam_id in (0, 3) else 0)
        struct.pack_into("<I", buf, 0x0100 + 0x60, cam_id)
        struct.pack_into("<I", buf, 0x0100 + 0x1d4, 1)
        if cam_id == 2:
            struct.pack_into("<I", buf, 0x0100 + 0x1dc, 0xc000)
        struct.pack_into("<I", buf, 0x0100 + 0x1e0, ee_raw)
        if cam_id == 3:
            struct.pack_into("<I", buf, 0x0100 + 0x64, 2)
            struct.pack_into("<3I", buf, 0x0100 + 0x68, 5, 1, 5)
            struct.pack_into("<3I", buf, 0x0100 + 0x74, 6, 1, 5)
            struct.pack_into("<I", buf, 0x0100 + 0x11c, 2)
            struct.pack_into("<3I", buf, 0x0100 + 0x120, 6, 0, 1)
            struct.pack_into("<3I", buf, 0x0100 + 0x12c, 5, 0, 1)
        if has_ois:
            struct.pack_into("<I", buf, 0x3c, 0x0500)
            struct.pack_into("<I", buf, 0x0500 + 80, ois_mode)
            struct.pack_into("<I", buf, 0x0500 + 572, ois_fw_flag)
        struct.pack_into("<I", buf, 0x44, 0x0900)
        struct.pack_into("<I", buf, 0x0900 + 0x0c, cam_id)
        s7 = 0x1000
        struct.pack_into("<I", buf, 0x4c, s7)
        struct.pack_into("<I", buf, s7 + 0x5c, addr8)
        struct.pack_into("<I", buf, s7 + 0x68, chip_reg)
        struct.pack_into("<I", buf, s7 + 0x6c, chip_id)
        struct.pack_into("<I", buf, s7 + 0x8c, 3)
        struct.pack_into("<I", buf, s7 + 0x90, 1 if cam_id in (0, 3) else 0)
        struct.pack_into("<I", buf, s7 + 0x94, cam_id)
        struct.pack_into("<I", buf, s7 + 0x640, len(pu_entries))
        for idx, (st, sv, dm) in enumerate(pu_entries):
            struct.pack_into("<3I", buf, s7 + 0x644 + idx * 12, st, sv, dm)
        struct.pack_into("<I", buf, s7 + 0x6f8, len(pd_entries))
        for idx, (st, sv, dm) in enumerate(pd_entries):
            struct.pack_into("<3I", buf, s7 + 0x6fc + idx * 12, st, sv, dm)
        struct.pack_into("<I", buf, s7 + 0x7dcc, 0x8000)
        struct.pack_into("<I", buf, s7 + 0x82dc, 0x8400)
        struct.pack_into("<I", buf, s7 + 0x8400, 0x8500)
        struct.pack_into("<I", buf, s7 + 0x8508, 0x8600)
        struct.pack_into("<I", buf, s7 + 0x99a4, 0x9b00)
        return bytes(buf)

    synth_specs = [
        (0, 0x20, "0x10", 0x300a, 0x5650, "0x5650", 16372, True, 1, 0,
         [(5, 1, 0), (1, 1, 1), (0, 1, 1), (4, 1, 0), (3, 1, 0), (9, 19200000, 1), (8, 1, 5)],
         [(9, 0, 0), (8, 0, 1), (3, 0, 0), (4, 0, 0), (0, 0, 0), (1, 0, 0), (5, 0, 0)], 128, 8, 1),
        (1, 0x7a, "0x3d", 0x0000, 0x38e1, "0x38e1", 16372, False, 0, 0,
         [(6, 1, 6), (5, 1, 2), (0, 1, 2), (1, 1, 2), (3, 1, 2), (8, 1, 9), (9, 19200000, 6)],
         [(9, 0, 0), (8, 0, 1), (3, 0, 0), (1, 0, 1), (0, 0, 1), (5, 0, 0), (6, 0, 0)], 128, 29, 3),
        (3, 0x20, "0x10", 0x300b, 0x3242, "0x3242", 8108, False, 0, 0,
         [(5, 1, 2), (1, 1, 2), (0, 1, 2), (2, 1, 6), (9, 19200000, 6), (8, 1, 9)],
         [(8, 0, 1), (9, 0, 0), (2, 0, 0), (0, 0, 0), (1, 0, 0), (5, 0, 1)], 112, 27, 2),
    ]
    for cid, a8, a7_s, creg, chid, ch_s, ee, ho, om, ofw, pu, pd, ioc_b, pu_ms, pd_ms in synth_specs:
        sm_p = wd / f"synth_cam{cid}.bin"
        sm_p.write_bytes(make_synth_sm(cid, a8, creg, chid, ee, ho, om, ofw, pu, pd))
        r = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", str(cid),
                     "--sensormodule", str(sm_p), "--json"])
        assert r.returncode == 0, f"cam{cid}: {r.stdout} {r.stderr}"
        js = json.loads(r.stdout)
        assert js["ok"] is True and js["sensor_powered"] is False
        assert js["power_up_steps"] == len(pu) and js["power_down_steps"] == len(pd)
        assert js["power_up_ioctl_bytes"] == ioc_b and js["power_down_ioctl_bytes"] == ioc_b
        assert js["power_up_total_delay_ms"] == pu_ms and js["power_down_total_delay_ms"] == pd_ms
        exp_rd_wire = 8128 if cid == 3 else 16384
        exp_rd_alloc = 8192 if cid == 3 else 16384
        assert js["eeprom_raw_bytes"] == ee
        assert js["eeprom_read_wire_bytes"] == exp_rd_wire
        assert js["eeprom_read_alloc_bytes"] == exp_rd_alloc
        assert js["eeprom_write_wire_bytes"] == 115776
        assert js["eeprom_write_bytes"] == 131072 and js["eeprom_write_alloc_bytes"] == 131072
        assert js["eeprom_bus_type"] == ("i3c" if cid in (0, 3) else "i2c")
        assert js["cam3_bob2_applied"] is False
        assert js["expected_chip_id"] == ch_s and js["i2c_addr_7bit"] == a7_s
        assert js["ois_fw_required"] is False and js["cis_only"] is False
        if cid == 3:
            rbob = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam3-bob2-mldo6",
                            "--cam-id", "3", "--sensormodule", str(sm_p), "--json"])
            assert rbob.returncode == 0, rbob.stderr
            jbob = json.loads(rbob.stdout)
            assert jbob["ok"] is True and jbob["cam3_bob2_applied"] is True
            assert jbob["power_up_steps"] == 7 and jbob["power_down_steps"] == 7
            assert jbob["power_up_ioctl_bytes"] == 128 and jbob["power_down_ioctl_bytes"] == 128
            assert jbob["power_up_total_delay_ms"] == 32 and jbob["power_down_total_delay_ms"] == 3
        else:
            assert run_ctl(["probe", "--dry-run", "--power-sensor", "--cam3-bob2-mldo6",
                            "--cam-id", str(cid), "--sensormodule", str(sm_p)]).returncode == 2
        # Mismatched --cam-id must fail closed with JSON error.
        wrong_cid = (cid + 1) % 4
        rm = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", str(wrong_cid),
                      "--sensormodule", str(sm_p), "--json"])
        assert rm.returncode == 1
        jm = json.loads(rm.stdout)
        assert jm["ok"] is False and jm["error"] == "cam_id_mismatch" and jm["module_cam_id"] == cid
        sm_p.unlink()

    # cam 2 sem1217s: Fail-Closed without --ois-fw, allowed with --cis-only (zero disk mutation) or --ois-fw.
    pu2 = [(5, 1, 2), (1, 1, 2), (0, 1, 2), (3, 1, 2), (4, 1, 6), (8, 1, 9), (9, 19200000, 6)]
    pd2 = [(9, 0, 0), (8, 0, 1), (4, 0, 1), (3, 0, 0), (0, 0, 1), (1, 0, 0), (5, 0, 0)]
    sm2_bytes = make_synth_sm(2, 0x66, 0x0016, 0x0858, 16372, True, 0, 1, pu2, pd2)
    sm2_p = wd / "synth_cam2_sem1217s.bin"
    sm2_p.write_bytes(sm2_bytes)
    sm2_sha_before = hashlib.sha256(sm2_bytes).hexdigest()

    r2_fc = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                     "--sensormodule", str(sm2_p), "--json"])
    assert r2_fc.returncode == 1
    j2_fc = json.loads(r2_fc.stdout)
    assert j2_fc["ok"] is False and j2_fc["error"] == "ois_fw_required"
    assert j2_fc["ois_fw_required"] is True and j2_fc["power_up_ioctl_bytes"] == 128
    assert j2_fc["expected_chip_id"] == "0x0858" and j2_fc["i2c_addr_7bit"] == "0x33"

    r2_cis = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                      "--sensormodule", str(sm2_p), "--cis-only", "--json"])
    assert r2_cis.returncode == 0, r2_cis.stderr
    j2_cis = json.loads(r2_cis.stdout)
    assert j2_cis["ok"] is True and j2_cis["cis_only"] is True
    assert j2_cis["ram_slot1_eeprom_off"] == 0 and j2_cis["ram_slot3_ois_off"] == 0
    assert j2_cis["ois_fw_required"] is False and j2_cis["raw_ois_fw_required"] is True
    assert j2_cis["eeprom_write_bytes"] == 131072 and j2_cis["eeprom_write_alloc_bytes"] == 0
    assert hashlib.sha256(sm2_p.read_bytes()).hexdigest() == sm2_sha_before, "--cis-only mutated disk file!"

    fw_ok = wd / "dummy_ois.fw"
    fw_ok.write_bytes(b"\xaa" * 256)
    r2_fw = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                     "--sensormodule", str(sm2_p), "--ois-fw", str(fw_ok), "--json"])
    assert r2_fw.returncode == 0, r2_fw.stderr
    j2_fw = json.loads(r2_fw.stdout)
    assert j2_fw["ok"] is True and j2_fw["ois_fw_required"] is True and j2_fw["ois_fw_loaded"] is True
    assert j2_fw["eeprom_read_wire_bytes"] == 16384 and j2_fw["eeprom_read_alloc_bytes"] == 16384
    assert j2_fw["eeprom_write_wire_bytes"] == 115776 and j2_fw["eeprom_write_alloc_bytes"] == 131072
    assert j2_fw["eeprom_start_addr"] == "0xc000"

    # Named cam 2 sem1217s enforces exact 49,152 B headerless .prog + O_NOFOLLOW symlink rejection.
    sm2_named_b = bytearray(sm2_bytes)
    sem_name = b"dijun_semco_imx858_sem1217s_tele_ois\x00"
    sm2_named_b[0x0500 + 0x0c:0x0500 + 0x0c + len(sem_name)] = sem_name
    sm2_named_p = wd / "synth_cam2_sem1217s_named.bin"
    sm2_named_p.write_bytes(bytes(sm2_named_b))
    fw_49152 = wd / "sem1217s_49152.prog"
    fw_49152.write_bytes(b"\x5a" * 49152)
    r2_exact = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                        "--sensormodule", str(sm2_named_p), "--ois-fw", str(fw_49152), "--json"])
    assert r2_exact.returncode == 0, r2_exact.stderr
    j2_exact = json.loads(r2_exact.stdout)
    assert j2_exact["ois_fw_wire_bytes"] == 49152 and j2_exact["ois_fw_alloc_bytes"] == 49152
    for bad_sz in (256, 49151, 49153, 65536):
        fwb = wd / f"sem_bad_{bad_sz}.prog"
        fwb.write_bytes(b"\x5a" * bad_sz)
        rb_sz = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                         "--sensormodule", str(sm2_named_p), "--ois-fw", str(fwb), "--json"])
        assert rb_sz.returncode == 1 and json.loads(rb_sz.stdout)["error"] == "ois_fw_size_mismatch", bad_sz
        fwb.unlink()
    fw_sym = wd / "sem_symlink.prog"
    fw_sym.symlink_to(fw_49152)
    assert run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                    "--sensormodule", str(sm2_named_p), "--ois-fw", str(fw_sym), "--json"]).returncode == 1
    fw_sym.unlink()
    assert run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                    "--sensormodule", str(sm2_named_p), "--ois-fw", str(wd), "--json"]).returncode == 1
    fw_49152.unlink()
    sm2_named_p.unlink()

    # DW I3C uint16_t overflow (0x10000) and cam 2 0xc000+0x4040 wrap rejected with eeprom_size_overflow.
    sm_i3c_ov = wd / "synth_cam3_i3c_ov.bin"
    sm_i3c_ov.write_bytes(make_synth_sm(3, 0x20, 0x300b, 0x3242, 65536, False, 0, 0,
                                        [(5, 1, 2)], [(5, 0, 1)]))
    ri_ov = run_ctl(["probe", "--dry-run", "--cam-id", "3", "--sensormodule", str(sm_i3c_ov), "--json"])
    assert ri_ov.returncode == 1 and json.loads(ri_ov.stdout)["error"] == "eeprom_size_overflow"
    sm_i3c_ov.unlink()
    sm_c2_wrap = wd / "synth_cam2_wrap.bin"
    sm_c2_wrap.write_bytes(make_synth_sm(2, 0x66, 0x0016, 0x0858, 16385, False, 0, 0, pu2, pd2))
    rc2_w = run_ctl(["probe", "--dry-run", "--cam-id", "2", "--sensormodule", str(sm_c2_wrap), "--json"])
    assert rc2_w.returncode == 1 and json.loads(rc2_w.stdout)["error"] == "eeprom_size_overflow"
    sm_c2_wrap.unlink()
    # --ois-fw on sensor without R82-managed OIS or with fw_flag==0 (ofilm bu24619) rejected.
    sm_c1_noois = wd / "synth_cam1_noois.bin"
    sm_c1_noois.write_bytes(make_synth_sm(1, 0x7a, 0x0000, 0x38e1, 16372, False, 0, 0, pu2, pd2))
    r_na = run_ctl(["probe", "--dry-run", "--cam-id", "1", "--sensormodule", str(sm_c1_noois),
                    "--ois-fw", str(fw_ok), "--json"])
    assert r_na.returncode == 1 and json.loads(r_na.stdout)["error"] == "ois_fw_not_applicable"
    sm_c1_noois.unlink()
    sm_c2_ff0 = wd / "synth_cam2_bu24619_ff0.bin"
    sm_c2_ff0.write_bytes(make_synth_sm(2, 0x66, 0x0016, 0x0858, 16372, True, 0, 0, pu2, pd2))
    r_ff0 = run_ctl(["probe", "--dry-run", "--cam-id", "2", "--sensormodule", str(sm_c2_ff0),
                     "--ois-fw", str(fw_ok), "--json"])
    assert r_ff0.returncode == 1 and json.loads(r_ff0.stdout)["error"] == "ois_fw_not_applicable"
    sm_c2_ff0.unlink()
    # --cis-only preserves raw_ois_fw_required=True even with overflowing slot[1] and reports bus "none".
    sm_c2_badee = bytearray(sm2_bytes)
    struct.pack_into("<I", sm_c2_badee, 0x0100 + 0x1e0, 65536)
    sm_c2_badee_p = wd / "synth_cam2_badee.bin"
    sm_c2_badee_p.write_bytes(bytes(sm_c2_badee))
    r_cis_ov = run_ctl(["probe", "--dry-run", "--cis-only", "--cam-id", "2",
                        "--sensormodule", str(sm_c2_badee_p), "--json"])
    assert r_cis_ov.returncode == 0, r_cis_ov.stderr
    j_cis_ov = json.loads(r_cis_ov.stdout)
    assert j_cis_ov["raw_ois_fw_required"] is True and j_cis_ov["eeprom_bus_type"] == "none"
    sm_c2_badee_p.unlink()

    fw_empty = wd / "empty_ois.fw"
    fw_empty.write_bytes(b"")
    assert run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                    "--sensormodule", str(sm2_p), "--ois-fw", str(fw_empty), "--json"]).returncode == 1
    fw_big = wd / "big_ois.fw"
    fw_big.write_bytes(b"\x00" * (1024 * 1024 + 1))
    assert run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                    "--sensormodule", str(sm2_p), "--ois-fw", str(fw_big), "--json"]).returncode == 1

    # Invalid power sequences rejected with JSON power_seq_invalid.
    bad_seqs = [
        ("cnt0", [], pd2),
        ("type15", [(15, 1, 1)], pd2),
        ("delay501", [(0, 1, 501)], pd2),
        ("total2001", [(0, 1, 500), (1, 1, 500), (2, 1, 500), (3, 1, 500), (4, 1, 1)], pd2),
        ("mclk12m", [(9, 12000000, 1)], pd2),
    ]
    for tag, bpu, bpd in bad_seqs:
        bp = wd / f"bad_seq_{tag}.bin"
        bp.write_bytes(make_synth_sm(1, 0x7a, 0, 0x38e1, 16372, False, 0, 0, bpu, bpd))
        rb = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "1",
                      "--sensormodule", str(bp), "--json"])
        assert rb.returncode == 1 and json.loads(rb.stdout)["error"] == "power_seq_invalid", tag
        bp.unlink()

    # count == 16 raw patch
    b16 = bytearray(make_synth_sm(1, 0x7a, 0, 0x38e1, 16372, False, 0, 0, [(0, 1, 1)], pd2))
    struct.pack_into("<I", b16, 0x1000 + 0x640, 16)
    bp16 = wd / "bad_seq_cnt16.bin"
    bp16.write_bytes(bytes(b16))
    rb16 = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "1",
                    "--sensormodule", str(bp16), "--json"])
    assert rb16.returncode == 1 and json.loads(rb16.stdout)["error"] == "power_seq_invalid"
    bp16.unlink()

    bad_step8_cli = [
        ["probe", "--dry-run", "--power-sensor"],
        ["probe", "--dry-run", "--power-sensor", "--sensormodule", str(sm2_p), "--timeout-ms", "5001"],
        ["probe", "--mock", "--power-sensor", "--sensormodule", str(sm2_p), "--cam-id", "2"],
        ["probe", "--unix", str(wd / "x.sock"), "--power-sensor", "--sensormodule", str(sm2_p)],
        ["probe", "--dry-run", "--cis-only"],
        ["probe", "--dry-run", "--ois-fw", str(fw_ok)],
        ["probe", "--dry-run", "--sensormodule", str(sm2_p), "--ois-fw", ""],
        ["probe", "--dry-run", "--sensormodule", str(sm2_p), "--cis-only", "--ois-fw", str(fw_ok)],
        ["probe", "--dry-run", "--cam-id", "3", "--cam3-bob2-mldo6", "--sensormodule", str(sm2_p)],
        ["probe", "--dry-run", "--power-sensor", "--cam-id", "2", "--cam3-bob2-mldo6", "--sensormodule", str(sm2_p)],
    ]
    for bc in bad_step8_cli:
        rc_b = run_ctl(bc)
        assert rc_b.returncode == 2, f"expected rc=2 for {bc}, got {rc_b.returncode}"
        assert rc_b.stderr.strip() != ""

    # Preflight failure must report zero allocated bytes and ois_fw_loaded=false.
    r2_mm = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "1",
                     "--sensormodule", str(sm2_p), "--ois-fw", str(fw_ok), "--json"])
    assert r2_mm.returncode == 1
    j2_mm = json.loads(r2_mm.stdout)
    assert j2_mm["ok"] is False and j2_mm["error"] == "cam_id_mismatch"
    assert j2_mm["ois_fw_loaded"] is False
    assert j2_mm["eeprom_read_alloc_bytes"] == 0 and j2_mm["eeprom_write_alloc_bytes"] == 0

    # Combined sm(45MiB) + eeprom_rd(16KiB) + eeprom_wr(128KiB) + ois_fw(1MiB) > 46MiB MPU region rejected in dry-run.
    sm_huge = bytearray(45 * 1024 * 1024)
    sm_huge[:len(sm2_bytes)] = sm2_bytes
    sm_huge_p = wd / "synth_huge_45m.bin"
    sm_huge_p.write_bytes(bytes(sm_huge))
    fw_1m = wd / "ois_1m.fw"
    fw_1m.write_bytes(b"\x33" * (1024 * 1024))
    r_ov = run_ctl(["probe", "--dry-run", "--power-sensor", "--cam-id", "2",
                    "--sensormodule", str(sm_huge_p), "--ois-fw", str(fw_1m), "--json"])
    assert r_ov.returncode == 1
    j_ov = json.loads(r_ov.stdout)
    assert j_ov["ok"] is False and j_ov["error"] == "probe_region_overflow"
    assert j_ov["eeprom_read_alloc_bytes"] == 0 and j_ov["eeprom_write_alloc_bytes"] == 0
    assert j_ov["ois_fw_loaded"] is False
    sm_huge_p.unlink()
    fw_1m.unlink()

    # Transport-open failure with --json emits valid structured JSON.
    r_open_fail = run_ctl(["probe", "--v4l2", str(wd / "missing_v4l2_node"), "--cam-id", "2",
                           "--sensormodule", str(sm2_p), "--cis-only", "--power-sensor", "--json"])
    assert r_open_fail.returncode == 1
    j_of = json.loads(r_open_fail.stdout)
    assert j_of["ok"] is False and j_of["stage"] == "OPEN_TRANSPORT"
    assert j_of["error"] == "open_transport_failed" and j_of["sensor_powered"] is False
    assert j_of["eeprom_write_alloc_bytes"] == 0 and j_of["ois_fw_loaded"] is False

    fw_ok.unlink()
    fw_empty.unlink()
    fw_big.unlink()
    sm2_p.unlink()
    print(f"[PASS] S9: OS4 Step 8 power-seq/128KiB-EEPROM/--cis-only/sem1217s-FW & {len(bad_step8_cli)}/{len(bad_step8_cli)} CLI rc=2 checks")

    # Scenario 10: OS4 Step 9 CSI-2 RAW10 capture-raw10 (--dry-run, anti-swap, --with-ae-link, --mock export & CLI rc=2).
    def make_synth_default_tuning(cnt: int = 3) -> bytes:
        table_end = 4 + cnt * 72
        payload_chunks = []
        hdr = bytearray(table_end)
        struct.pack_into("<I", hdr, 0, cnt)
        off = table_end
        for idx in range(cnt):
            name = f"mod_default_{idx}".encode("ascii").ljust(64, b"\x00")
            chunk = bytes([(idx + 0x11) & 0xFF]) * 32
            struct.pack_into("<I64sI", hdr, 4 + idx * 72, off, name, len(chunk))
            payload_chunks.append(chunk)
            off += len(chunk)
        return bytes(hdr) + b"".join(payload_chunks)

    def make_synth_sensor_tuning(cnt: int = 2, maps_per_entry: int = 2) -> bytes:
        map_off = 4 + cnt * 72
        map_cnt = cnt * maps_per_entry
        map_end = map_off + map_cnt * 16
        hdr = bytearray(map_end)
        struct.pack_into("<I", hdr, 0, cnt)
        m_idx = 0
        doff = map_end
        payload_chunks = []
        for idx in range(cnt):
            name = f"mod_sensor_{idx}".encode("ascii").ljust(64, b"\x00")
            start_i = m_idx
            end_i = m_idx + maps_per_entry - 1
            struct.pack_into("<64sII", hdr, 4 + idx * 72, name, start_i, end_i)
            for k in range(maps_per_entry):
                chunk = bytes([((idx * 17) + k + 0x21) & 0xFF]) * 24
                key = bytes([0, idx & 0xFF, k & 0xFF, 0, 0, 0, 0])
                struct.pack_into("<I7sBI", hdr, map_off + m_idx * 16, doff, key, 0, len(chunk))
                payload_chunks.append(chunk)
                doff += len(chunk)
                m_idx += 1
        return bytes(hdr) + b"".join(payload_chunks)

    pu1 = [(6, 1, 6), (5, 1, 2), (0, 1, 2), (1, 1, 2), (3, 1, 2), (8, 1, 9), (9, 19200000, 6)]
    pd1 = [(9, 0, 0), (8, 0, 1), (3, 0, 0), (1, 0, 1), (0, 0, 1), (5, 0, 0), (6, 0, 0)]
    sm1_b = bytearray(make_synth_sm(1, 0x7a, 0x0000, 0x38e1, 16372, False, 0, 0, pu1, pd1))
    # Populate non-zero slot[0] Actuator / slot[2] Flash / slot[6] Aperture so RAM isolation is exercised.
    struct.pack_into("<I", sm1_b, 0x30, 0x0080)
    struct.pack_into("<I", sm1_b, 0x38, 0x0300)
    struct.pack_into("<I", sm1_b, 0x48, 0x0700)
    sm1_p = wd / "synth_s5kjn1_step9.bin"
    sm1_bytes = bytes(sm1_b)
    sm1_p.write_bytes(sm1_bytes)
    sm1_sha_before = hashlib.sha256(sm1_bytes).hexdigest()

    def_tun_p = wd / "synth_default_tun.bin"
    sns_tun_p = wd / "synth_sensor_tun.bin"
    def_tun_p.write_bytes(make_synth_default_tuning(4))
    sns_tun_p.write_bytes(make_synth_sensor_tuning(3, 2))

    # 10a: deterministic default 2560x1920 dry-run (cam 1 mode[7], packed RAW10 fmt=2, default AE link ON).
    s9_dr1 = run_ctl(["capture-raw10", "--dry-run", "--power-sensor",
                      "--sensormodule", str(sm1_p),
                      "--default-tuning-bin", str(def_tun_p),
                      "--sensor-tuning-bin", str(sns_tun_p), "--json"])
    s9_dr2 = run_ctl(["capture-raw10", "--dry-run", "--power-sensor",
                      "--sensormodule", str(sm1_p),
                      "--default-tuning-bin", str(def_tun_p),
                      "--sensor-tuning-bin", str(sns_tun_p), "--json"])
    assert s9_dr1.returncode == 0 and s9_dr2.returncode == 0, f"{s9_dr1.stdout} {s9_dr1.stderr}"
    j9_1, j9_2 = json.loads(s9_dr1.stdout), json.loads(s9_dr2.stdout)
    assert j9_1 == j9_2, "capture-raw10 --dry-run JSON not deterministic"
    assert j9_1["ok"] is True and j9_1["cam_id"] == 1 and j9_1["sensor_mode"] == 7
    assert j9_1["width"] == 2560 and j9_1["height"] == 1920
    assert j9_1["pixel_stride"] == 2560 and j9_1["stride"] == 3200 and j9_1["frame_bytes"] == 6144000
    assert j9_1["bayer"] == "grbg" and j9_1["hal_fmt"] == 2
    assert j9_1["mss_buf_size"] == 8192 and j9_1["mss_cbp_count"] == 4
    assert j9_1["hal_node_id"] == 1 and j9_1["hal_port_id"] == 50
    assert j9_1["with_ae_link"] is True and j9_1["link_count"] == 2
    assert j9_1["link_hex"] == "01320080e80301410010f401"
    assert j9_1["pipe_name"] == "xrisp_raw10_cam_1"
    assert j9_1["pipe_setting_sensor_mode"] == 7
    assert j9_1["port_b_cnt"] == 32 and j9_1["port_b_iova"] != "0x0"
    assert j9_1["cmd_dma_cnt"] == 64 and j9_1["cmd_dma_iova"] != "0x0"
    assert j9_1["fw_meta_section_index"] == [0, 0, 0, 0, 0, 0, 0, 0]
    assert j9_1["create_pipe_wire_offsets"]["pipe_name"] == "0x0d"
    assert j9_1["create_pipe_wire_offsets"]["port_b_iova"] == "0x57"
    assert j9_1["create_pipe_wire_offsets"]["cmd_dma_cnt"] == "0x68"
    assert j9_1["create_pipe_wire_offsets"]["pipe_setting_sensor_mode"] == "0x0c"
    cp_hex = j9_1["create_pipe_payload_hex"]
    assert len(cp_hex) == 254, f"expected 127B hex (254 chars), got {len(cp_hex)}"
    cp_bytes = bytes.fromhex(cp_hex)
    assert cp_bytes[0] == 1
    assert cp_bytes[1:19] == b"xrisp_raw10_cam_1\x00"
    assert cp_bytes[65] == 2 and struct.unpack_from("<Q", cp_bytes, 66)[0] == int(j9_1["link_iova"], 16)
    assert cp_bytes[74] == 32 and struct.unpack_from("<Q", cp_bytes, 75)[0] == int(j9_1["port_b_iova"], 16)
    assert cp_bytes[83] == 1 and struct.unpack_from("<Q", cp_bytes, 84)[0] == int(j9_1["ext_port_iova"], 16)
    assert struct.unpack_from("<I", cp_bytes, 92)[0] == 64
    assert struct.unpack_from("<Q", cp_bytes, 96)[0] == int(j9_1["cmd_dma_iova"], 16)
    assert struct.unpack_from("<Q", cp_bytes, 104)[0] == int(j9_1["pipe_setting_iova"], 16)
    assert list(cp_bytes[112:119]) == [0, 0, 0, 0, 0, 0, 0]
    assert list(cp_bytes[119:127]) == [0, 0, 0, 0, 0, 0, 0, 0]
    assert j9_1["default_tuning_entries"] == 4 and j9_1["has_sensor_tuning"] is True
    assert j9_1["sensor_tuning_entries"] == 3 and j9_1["tuning_swapped"] is False
    assert j9_1["power_up_steps"] == 7 and j9_1["power_down_steps"] == 7
    assert j9_1["edr_captured"] is False and j9_1["edr_type"] == "NONE"
    assert hashlib.sha256(sm1_p.read_bytes()).hexdigest() == sm1_sha_before, "sensormodule mutated on disk!"

    # Also verify non-JSON --dry-run summary prints repaired fields (fmt=2, px_stride, mss=4x8192B, ae_link=1).
    s9_txt = run_ctl(["capture-raw10", "--dry-run",
                      "--sensormodule", str(sm1_p),
                      "--default-tuning-bin", str(def_tun_p)])
    assert s9_txt.returncode == 0, s9_txt.stderr
    for tok in ("ps_mode=7", "fmt=2", "px_stride=2560", "ae_link=1", "mss=4x8192B",
                "pipe=xrisp_raw10_cam_1", "port_b=32@0x", "cmd_dma=64@0x",
                "fw_meta_sect=0,0,0,0,0,0,0,0", "def_reloc=0/0"):
        assert tok in s9_txt.stdout, f"missing {tok} in {s9_txt.stdout}"

    # 10b: --no-ae-link disables AE link; --format unpacked selects Plain16 (hal_fmt=3, stride=5120, 9830400B).
    s9_ae = run_ctl(["capture-raw10", "--dry-run", "--no-ae-link",
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(def_tun_p), "--json"])
    assert s9_ae.returncode == 0, s9_ae.stderr
    j9_ae = json.loads(s9_ae.stdout)
    assert j9_ae["ok"] is True and j9_ae["with_ae_link"] is False and j9_ae["link_count"] == 1
    assert j9_ae["link_hex"] == "01320080e803"
    assert j9_ae["has_sensor_tuning"] is False and j9_ae["sensor_tuning_iova"] == "0x0"

    s9_unp = run_ctl(["capture-raw10", "--dry-run", "--format", "unpacked",
                      "--sensormodule", str(sm1_p),
                      "--default-tuning-bin", str(def_tun_p), "--json"])
    assert s9_unp.returncode == 0, s9_unp.stderr
    j9_unp = json.loads(s9_unp.stdout)
    assert j9_unp["ok"] is True and j9_unp["hal_fmt"] == 3
    assert j9_unp["pixel_stride"] == 2560 and j9_unp["stride"] == 5120 and j9_unp["frame_bytes"] == 9830400

    # 10c: swapped tuning bins rejected in BOTH directions with tuning_bin_swapped.
    s9_sw1 = run_ctl(["capture-raw10", "--dry-run",
                      "--sensormodule", str(sm1_p),
                      "--default-tuning-bin", str(sns_tun_p),
                      "--sensor-tuning-bin", str(def_tun_p), "--json"])
    assert s9_sw1.returncode == 1
    j9_sw1 = json.loads(s9_sw1.stdout)
    assert j9_sw1["ok"] is False and j9_sw1["tuning_swapped"] is True and j9_sw1["error"] == "tuning_bin_swapped"

    s9_sw2 = run_ctl(["capture-raw10", "--dry-run",
                      "--sensormodule", str(sm1_p),
                      "--default-tuning-bin", str(def_tun_p),
                      "--sensor-tuning-bin", str(def_tun_p), "--json"])
    assert s9_sw2.returncode == 1
    j9_sw2 = json.loads(s9_sw2.stdout)
    assert j9_sw2["ok"] is False and j9_sw2["tuning_swapped"] is True and j9_sw2["error"] == "tuning_bin_swapped"

    # 10d: forbidden s5kjn1 mode[6] and forbidden ports (59, 11, 12).
    s9_m6 = run_ctl(["capture-raw10", "--dry-run", "--sensor-mode", "6",
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(def_tun_p), "--json"])
    assert s9_m6.returncode == 1 and json.loads(s9_m6.stdout)["error"] == "forbidden_sensor_mode6"
    for bad_port in ("59", "11", "12"):
        s9_bp = run_ctl(["capture-raw10", "--dry-run", "--port-id", bad_port,
                         "--sensormodule", str(sm1_p),
                         "--default-tuning-bin", str(def_tun_p), "--json"])
        assert s9_bp.returncode == 1 and json.loads(s9_bp.stdout)["error"] == "forbidden_raw10_port", bad_port

    # 10e: --mock end-to-end capture exporting RAW10, RAW16, PGM16, DNG (validated), preview PGM/PPM.
    out_raw10 = wd / "s9_mock.raw10"
    out_raw16 = wd / "s9_mock.raw16"
    out_pgm16 = wd / "s9_mock.pgm"
    out_dng = wd / "s9_mock.dng"
    out_ppgm = wd / "s9_prev.pgm"
    out_pppm = wd / "s9_prev.ppm"
    s9_mk = run_ctl(["capture-raw10", "--mock",
                     "--width", "64", "--height", "48",
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(def_tun_p),
                     "--sensor-tuning-bin", str(sns_tun_p),
                     "--mock-partial-meta", "2", "--mock-resv-bytes", "300",
                     "--demosaic-scale", "2", "--demosaic-shift", "6",
                     "--out-raw", str(out_raw10), "--out-raw16", str(out_raw16),
                     "--out-pgm", str(out_pgm16), "--out-dng", str(out_dng),
                     "--out-preview-pgm", str(out_ppgm), "--out-preview-ppm", str(out_pppm),
                     "--json"])
    assert s9_mk.returncode == 0, f"{s9_mk.stdout} {s9_mk.stderr}"
    j9_mk = json.loads(s9_mk.stdout)
    assert j9_mk["ok"] is True and j9_mk["stage"] == "DONE"
    assert j9_mk["capture_ok"] is True and j9_mk["capture_err"] == 0
    assert j9_mk["hw_powerdown_ok"] is True and j9_mk["hw_powerdown_err"] == 0
    assert j9_mk["partial_meta_done_count"] == 2 and j9_mk["got_request_done"] is True
    assert j9_mk["request_done_status"] == 0 and j9_mk["request_done_pipe_id"] == 3
    assert j9_mk["reserved_buf_size_fw"] == 300
    assert j9_mk["reserved_buf_alloc_bytes"] == 384
    assert j9_mk["flush_sent"] is True and j9_mk["stream_off_sent"] is True
    assert j9_mk["destroy_pipe_sent"] is True and j9_mk["close_sent"] is True
    assert j9_mk["edr_captured"] is False and j9_mk["edr_type"] == "NONE"
    assert j9_mk["stats"]["pixel_count"] == 64 * 48 and j9_mk["stats"]["non_trivial"] is True
    assert j9_mk["stats"]["sample_bits"] == 10 and j9_mk["stats"]["msb_shift"] == 0
    assert len(j9_mk["stats"]["hist_16"]) == 16 and sum(j9_mk["stats"]["hist_16"]) == 64 * 48
    assert out_raw10.stat().st_size == 80 * 48
    assert out_raw16.stat().st_size == 64 * 48 * 2
    assert run_ctl(["validate-dng", "--in", str(out_dng)]).returncode == 0
    # 64x48 with superpixel scale=2 -> 16x12 preview; shift=6 => maxval = 1023 << 6 = 65472.
    assert out_ppgm.read_bytes().startswith(b"P5\n16 12\n65472\n")
    assert out_pppm.read_bytes().startswith(b"P6\n16 12\n65472\n")
    assert len(out_ppgm.read_bytes()) == len(b"P5\n16 12\n65472\n") + 16 * 12 * 2
    assert len(out_pppm.read_bytes()) == len(b"P6\n16 12\n65472\n") + 16 * 12 * 6

    # Also verify --mock --format unpacked exports Plain16 RAW/RAW16/PGM/DNG/preview cleanly.
    s9_mk_unp = run_ctl(["capture-raw10", "--mock", "--format", "unpacked",
                         "--width", "64", "--height", "48",
                         "--sensormodule", str(sm1_p),
                         "--default-tuning-bin", str(def_tun_p),
                         "--out-raw", str(out_raw10), "--out-raw16", str(out_raw16),
                         "--out-pgm", str(out_pgm16), "--out-dng", str(out_dng),
                         "--out-preview-pgm", str(out_ppgm), "--out-preview-ppm", str(out_pppm),
                         "--demosaic-scale", "2", "--demosaic-shift", "0", "--json"])
    assert s9_mk_unp.returncode == 0, f"{s9_mk_unp.stdout} {s9_mk_unp.stderr}"
    j9_mku = json.loads(s9_mk_unp.stdout)
    assert j9_mku["ok"] is True and j9_mku["hal_fmt"] == 3
    assert j9_mku["pixel_stride"] == 64 and j9_mku["stride"] == 128 and j9_mku["frame_bytes"] == 128 * 48
    assert j9_mku["request_done_status"] == 0 and j9_mku["request_done_pipe_id"] == 3
    assert j9_mku["stats"]["sample_bits"] == 10 and j9_mku["stats"]["non_trivial"] is True
    assert out_raw10.stat().st_size == 128 * 48
    assert out_raw16.stat().st_size == 64 * 48 * 2
    assert run_ctl(["validate-dng", "--in", str(out_dng)]).returncode == 0

    # R2-H1 & R2-M2: verify explicit --plain16-align raw16 (full 16-bit DNG + black-level > 1023)
    # and offline unpack-raw --format unpacked closure on the dumped Plain16 raw file.
    s9_mk_r16 = run_ctl(["capture-raw10", "--mock", "--format", "unpacked",
                         "--plain16-align", "raw16", "--black-level", "4096",
                         "--width", "64", "--height", "48",
                         "--sensormodule", str(sm1_p),
                         "--default-tuning-bin", str(def_tun_p),
                         "--out-dng", str(out_dng), "--json"])
    assert s9_mk_r16.returncode == 0, f"{s9_mk_r16.stdout} {s9_mk_r16.stderr}"
    j9_r16 = json.loads(s9_mk_r16.stdout)
    assert j9_r16["stats"]["sample_bits"] == 16 and j9_r16["stats"]["plain16_align_ambiguous"] is False
    vd16 = run_ctl(["validate-dng", "--in", str(out_dng), "--json"])
    assert vd16.returncode == 0 and json.loads(vd16.stdout)["white_level"] == 65535
    unp_p16 = run_ctl(["unpack-raw", "--in", str(out_raw10), "--format", "unpacked",
                       "--plain16-align", "lsb", "--width", "64", "--height", "48",
                       "--bayer", "grbg", "--out-dng", str(out_dng)])
    assert unp_p16.returncode == 0, unp_p16.stderr
    assert run_ctl(["validate-dng", "--in", str(out_dng)]).returncode == 0

    # Also verify unshifted preview (shift=0 => maxval=1023).
    s9_mk0 = run_ctl(["capture-raw10", "--mock",
                      "--width", "64", "--height", "48",
                      "--sensormodule", str(sm1_p),
                      "--default-tuning-bin", str(def_tun_p),
                      "--demosaic-scale", "2", "--demosaic-shift", "0",
                      "--out-preview-pgm", str(out_ppgm), "--json"])
    assert s9_mk0.returncode == 0, s9_mk0.stderr
    assert out_ppgm.read_bytes().startswith(b"P5\n16 12\n1023\n")

    # Verify _Reserved > 46 MiB (48 MiB) succeeds in HW DMA region=0 (< 0x40000000).
    s9_br = run_ctl(["capture-raw10", "--mock",
                     "--width", "64", "--height", "48",
                     "--mock-resv-bytes", str(48 * 1024 * 1024),
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(def_tun_p), "--json"])
    assert s9_br.returncode == 0, f"{s9_br.stdout} {s9_br.stderr}"
    j9_br = json.loads(s9_br.stdout)
    assert j9_br["ok"] is True and j9_br["reserved_buf_alloc_bytes"] == 48 * 1024 * 1024
    assert j9_br["mpu_total_bytes"] == j9_ae["mpu_total_bytes"]

    # Verify --mock --mock-inter-bufs 4 exercises 0x103 -> ALLOC_INTER_BUFS -> ISP_STREAM_ON +4/+5.
    s9_ib = run_ctl(["capture-raw10", "--mock",
                     "--width", "64", "--height", "48",
                     "--mock-inter-bufs", "4",
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(def_tun_p), "--json"])
    assert s9_ib.returncode == 0, f"{s9_ib.stdout} {s9_ib.stderr}"
    j9_ib = json.loads(s9_ib.stdout)
    assert j9_ib["ok"] is True and j9_ib["stage"] == "DONE"
    assert j9_ib["inter_buf_cnt"] == 4
    assert j9_ib["inter_buf_desc_iova"] == j9_ib["port_b_iova"]
    assert j9_ib["inter_buf_array_iova"] != "0x0"
    assert j9_ib["inter_buf_mpu_count"] == 4 and j9_ib["inter_buf_mpu_bytes"] == 4 * 0xd1000
    assert j9_ib["mpu_total_bytes"] == j9_ae["mpu_total_bytes"] + 4096 + 4 * 0xd1000

    # 10f: missing V4L2 node emits structured JSON with synthetic dry-run IOVAs zeroed.
    s9_of = run_ctl(["capture-raw10", "--v4l2", str(wd / "missing_v4l2_s9"),
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(def_tun_p), "--json"])
    assert s9_of.returncode == 1
    j9_of = json.loads(s9_of.stdout)
    assert j9_of["ok"] is False and j9_of["stage"] == "OPEN_TRANSPORT"
    assert j9_of["error"] == "open_transport_failed"
    assert j9_of["default_tuning_iova"] == "0x0" and j9_of["raw_buf_iova"] == "0x0"
    assert j9_of["port_b_iova"] == "0x0" and j9_of["cmd_dma_iova"] == "0x0"
    assert j9_of["port_b_cnt"] == 0 and j9_of["cmd_dma_cnt"] == 0 and j9_of["pipe_name"] == ""
    assert j9_of["fw_meta_section_index"] == [0, 0, 0, 0, 0, 0, 0, 0]
    assert j9_of["default_tuning_reloc_entries"] == 0 and j9_of["default_tuning_reloc_ptrs"] == 0
    assert j9_of["create_pipe_payload_hex"] == ""
    assert j9_of["edr_type"] == "NONE"

    # 10h: FW trigger-tree relocation preflight & fail-closed rejection (ISP_PedCorr depth 3 + ISP_BPC depth 1 + dedup + ISP_Lsc skip).
    def make_trigger_entry(hdr_sz: int, depth: int, leaf_sz: int) -> bytes:
        min_data = hdr_sz + depth * 4
        offs = []
        cnts = []
        cur = min_data
        c = 1
        for d in range(depth):
            offs.append(cur)
            cnts.append(c)
            if d + 1 == depth:
                cur += c * leaf_sz
            else:
                cur += c * 24
                c *= 2
        b = bytearray(cur)
        struct.pack_into("<i", b, 0, depth)
        struct.pack_into("<Q", b, 8, hdr_sz)
        for d in range(depth):
            struct.pack_into("<I", b, hdr_sz + d * 4, d + 1)
        struct.pack_into("<i", b, hdr_sz - 16, cnts[0])
        struct.pack_into("<Q", b, hdr_sz - 8, offs[0])
        for d in range(depth - 1):
            cstride = leaf_sz if (d + 2 == depth) else 24
            for i in range(cnts[d]):
                no = offs[d] + i * 24
                co = offs[d + 1] + (i * 2) * cstride
                struct.pack_into("<i", b, no + 8, 2)
                struct.pack_into("<Q", b, no + 16, co)
        return bytes(b)

    ped_e = make_trigger_entry(0x40, 3, 0x12d8)
    bpc_e = make_trigger_entry(0x168, 1, 0x00a0)
    lsc_e = bytes(64)
    def_trig_p = wd / "synth_def_trig.bin"
    sns_trig_p = wd / "synth_sns_trig.bin"
    bad_trig_p = wd / "synth_bad_trig.bin"
    te = 4 + 3 * 72
    dh = bytearray(te)
    struct.pack_into("<I", dh, 0, 3)
    o0 = te
    o1 = o0 + len(ped_e)
    o2 = o1 + len(bpc_e)
    struct.pack_into("<I64sI", dh, 4 + 0 * 72, o0, b"ISP_PedCorr".ljust(64, b"\x00"), len(ped_e))
    struct.pack_into("<I64sI", dh, 4 + 1 * 72, o1, b"ISP_BPC".ljust(64, b"\x00"), len(bpc_e))
    struct.pack_into("<I64sI", dh, 4 + 2 * 72, o2, b"ISP_Lsc".ljust(64, b"\x00"), len(lsc_e))
    def_trig_bytes = bytes(dh) + ped_e + bpc_e + lsc_e
    def_trig_p.write_bytes(def_trig_bytes)

    mo = 4 + 2 * 72
    me_end = mo + 3 * 16
    sh = bytearray(me_end)
    struct.pack_into("<I", sh, 0, 2)
    struct.pack_into("<64sII", sh, 4 + 0 * 72, b"ISP_PedCorr".ljust(64, b"\x00"), 0, 1)
    struct.pack_into("<64sII", sh, 4 + 1 * 72, b"ISP_Lsc".ljust(64, b"\x00"), 2, 2)
    struct.pack_into("<I8sI", sh, mo + 0 * 16, me_end, b"\x00" * 8, len(ped_e))
    struct.pack_into("<I8sI", sh, mo + 1 * 16, me_end, b"\x01" + b"\x00" * 7, len(ped_e))
    struct.pack_into("<I8sI", sh, mo + 2 * 16, me_end + len(ped_e), b"\x00" * 8, len(lsc_e))
    sns_trig_p.write_bytes(bytes(sh) + ped_e + lsc_e)

    s9_tr = run_ctl(["capture-raw10", "--mock", "--width", "64", "--height", "48",
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(def_trig_p),
                     "--sensor-tuning-bin", str(sns_trig_p), "--json"])
    assert s9_tr.returncode == 0, f"{s9_tr.stdout} {s9_tr.stderr}"
    j9_tr = json.loads(s9_tr.stdout)
    assert j9_tr["ok"] is True
    assert j9_tr["default_tuning_reloc_modules"] == 2 and j9_tr["default_tuning_reloc_entries"] == 2
    assert j9_tr["default_tuning_reloc_dedup"] == 0 and j9_tr["default_tuning_reloc_ptrs"] == 7
    assert j9_tr["sensor_tuning_reloc_modules"] == 1 and j9_tr["sensor_tuning_reloc_entries"] == 1
    assert j9_tr["sensor_tuning_reloc_dedup"] == 1 and j9_tr["sensor_tuning_reloc_ptrs"] == 5

    bad_tb = bytearray(def_trig_bytes)
    struct.pack_into("<Q", bad_tb, o0 + 0x38, 0)
    bad_trig_p.write_bytes(bytes(bad_tb))
    s9_tb = run_ctl(["capture-raw10", "--dry-run",
                     "--sensormodule", str(sm1_p),
                     "--default-tuning-bin", str(bad_trig_p), "--json"])
    assert s9_tb.returncode == 1
    assert json.loads(s9_tb.stdout)["error"] == "invalid_binary_format"
    for tp in (def_trig_p, sns_trig_p, bad_trig_p):
        tp.unlink()

    # 10g: strict CLI rc=2 checks for capture-raw10.
    bad_step9_cli = [
        ["capture-raw10"],
        ["capture-raw10", "--dry-run"],
        ["capture-raw10", "--dry-run", "--sensormodule", str(sm1_p)],
        ["capture-raw10", "--dry-run", "--mock", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--mock", "--power-sensor", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--mock-partial-meta", "2", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--mock-resv-bytes", "128", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--mock-inter-bufs", "4", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--mock", "--mock-inter-bufs", "33", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--mock", "--mock-resv-bytes", str(64 * 1024 * 1024 + 1), "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--fuse-id", "", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--width", "10", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--height", "9", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--timeout-ms", "5001", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--demosaic-shift", "7", "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--mock", "--width", "16", "--height", "12", "--demosaic-scale", "16",
         "--out-preview-ppm", str(wd / "bad.ppm"), "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--with-ae-link", "--no-ae-link",
         "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--format", "bogus",
         "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--plain16-align", "bogus",
         "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--format", "packed", "--black-level", "2000",
         "--sensormodule", str(sm1_p), "--default-tuning-bin", str(def_tun_p)],
        ["capture-raw10", "--dry-run", "--bogus-flag"],
    ]
    for bc in bad_step9_cli:
        rb = run_ctl(bc)
        assert rb.returncode == 2, f"expected rc=2 for {bc}, got {rb.returncode}"
        assert rb.stderr.strip() != ""

    for p in (sm1_p, def_tun_p, sns_tun_p, out_raw10, out_raw16, out_pgm16, out_dng, out_ppgm, out_pppm):
        p.unlink()
    print(f"[PASS] S10: OS4 Step 9 capture-raw10 --dry-run/anti-swap/--mock-export & {len(bad_step9_cli)}/{len(bad_step9_cli)} CLI rc=2 checks")

    # Scenario 11: Step 10 4-cam (--cam 0|1|2|3) RAW10/DNG, slot[7] modes, DW I3C 0x10000 guard,
    # cam 2 49,152 B OIS FW, cam 3 align64 8128 B + BOB2, and unpack-raw --cam/--white-level.
    def make_synth_s10_sm(
        cid: int, addr8: int, creg: int, chid: int, ee_bus: int, ee_start: int, ee_raw: int,
        has_ois: bool, ois_name: bytes, ois_mode: int, ois_fw_flag: int,
        modes: list[tuple[int, int, int, int, int, float]],
    ) -> bytes:
        s7 = 0x1000
        init_off = 0x8000
        init_reg_arr = 0x8300
        res_off = 0x8360
        m0_off = 0x8380
        m_stride = 0x13b0 + 36
        total = s7 + m0_off + len(modes) * m_stride + 64
        buf = bytearray(total)
        magic = b"Xring Sensor Module Header"
        buf[0:len(magic)] = magic
        struct.pack_into("<I", buf, 0x20, 1)
        struct.pack_into("<I", buf, 0x2c, 5)
        struct.pack_into("<I", buf, 0x34, 0x0100)
        struct.pack_into("<I", buf, 0x0100 + 0x50, 2)
        struct.pack_into("<I", buf, 0x0100 + 0x58, 3)
        struct.pack_into("<I", buf, 0x0100 + 0x5c, ee_bus)
        struct.pack_into("<I", buf, 0x0100 + 0x60, cid)
        struct.pack_into("<I", buf, 0x0100 + 0x1d4, 1)
        struct.pack_into("<I", buf, 0x0100 + 0x1dc, ee_start)
        struct.pack_into("<I", buf, 0x0100 + 0x1e0, ee_raw)
        if cid == 3:
            struct.pack_into("<I", buf, 0x0100 + 0x64, 2)
            struct.pack_into("<3I", buf, 0x0100 + 0x68, 5, 1, 5)
            struct.pack_into("<3I", buf, 0x0100 + 0x74, 6, 1, 5)
            struct.pack_into("<I", buf, 0x0100 + 0x11c, 2)
            struct.pack_into("<3I", buf, 0x0100 + 0x120, 6, 0, 1)
            struct.pack_into("<3I", buf, 0x0100 + 0x12c, 5, 0, 1)
        if has_ois:
            struct.pack_into("<I", buf, 0x3c, 0x0500)
            buf[0x0500 + 0x0c:0x0500 + 0x0c + len(ois_name)] = ois_name
            struct.pack_into("<I", buf, 0x0500 + 80, ois_mode)
            struct.pack_into("<I", buf, 0x0500 + 100, 3)
            struct.pack_into("<I", buf, 0x0500 + 104, 0)
            struct.pack_into("<I", buf, 0x0500 + 572, ois_fw_flag)
        struct.pack_into("<I", buf, 0x44, 0x0900)
        struct.pack_into("<I", buf, 0x0900 + 0x0c, cid)
        struct.pack_into("<I", buf, 0x4c, s7)
        sname = f"s10_cam{cid}\x00".encode("ascii")
        buf[s7:s7 + len(sname)] = sname
        struct.pack_into("<I", buf, s7 + 0x5c, addr8)
        struct.pack_into("<I", buf, s7 + 0x68, creg)
        struct.pack_into("<I", buf, s7 + 0x6c, chid)
        struct.pack_into("<I", buf, s7 + 0x8c, 3)
        struct.pack_into("<I", buf, s7 + 0x90, ee_bus)
        struct.pack_into("<I", buf, s7 + 0x94, cid)
        pu = ([(5, 1, 2), (1, 1, 2), (0, 1, 2), (2, 1, 6), (9, 19200000, 6), (8, 1, 9)]
              if cid == 3 else
              [(6, 1, 2), (5, 1, 2), (0, 1, 2), (1, 1, 2), (3, 1, 2), (8, 1, 5), (9, 19200000, 5)])
        pd = ([(8, 0, 1), (9, 0, 0), (2, 0, 0), (0, 0, 0), (1, 0, 0), (5, 0, 1)]
              if cid == 3 else
              [(9, 0, 0), (8, 0, 1), (3, 0, 0), (1, 0, 1), (0, 0, 1), (5, 0, 0), (6, 0, 0)])
        struct.pack_into("<I", buf, s7 + 0x640, len(pu))
        for idx, (st, sv, dm) in enumerate(pu):
            struct.pack_into("<3I", buf, s7 + 0x644 + idx * 12, st, sv, dm)
        struct.pack_into("<I", buf, s7 + 0x6f8, len(pd))
        for idx, (st, sv, dm) in enumerate(pd):
            struct.pack_into("<3I", buf, s7 + 0x6fc + idx * 12, st, sv, dm)
        struct.pack_into("<I", buf, s7 + 0x7dcc, init_off)
        struct.pack_into("<I", buf, s7 + init_off + 0x2d8, 2)
        struct.pack_into("<I", buf, s7 + init_off + 0x2dc, init_reg_arr)
        struct.pack_into("<I", buf, s7 + init_reg_arr + 2 * 36, res_off)
        struct.pack_into("<I", buf, s7 + res_off + 4, len(modes))
        struct.pack_into("<I", buf, s7 + res_off + 8, m0_off)
        for idx, (mw, mh, mbits, mdt, mcfa, mfps) in enumerate(modes):
            mo = s7 + m0_off + idx * m_stride
            struct.pack_into("<I", buf, mo + 0x420, 4)
            struct.pack_into("<I", buf, mo + 0x424, 2400000000)
            struct.pack_into("<d", buf, mo + 0x570, mfps)
            struct.pack_into("<I", buf, mo + 0x13a0, 1)
            struct.pack_into("<I", buf, mo + 0x444, 1)
            st0 = mo + 0x448
            struct.pack_into("<I", buf, st0 + 0x00, 1)
            struct.pack_into("<I", buf, st0 + 0x0c, mdt)
            struct.pack_into("<I", buf, st0 + 0x18, mw)
            struct.pack_into("<I", buf, st0 + 0x1c, mh)
            struct.pack_into("<I", buf, st0 + 0x20, mbits)
            struct.pack_into("<I", buf, mo + 0x440, mcfa)
        return bytes(buf)

    s10_def = wd / "s10_def.bin"
    s10_def.write_bytes(make_synth_default_tuning(4))
    s10_ois49k = wd / "s10_sem1217s.prog"
    s10_ois49k.write_bytes(b"\x5a" * 49152)
    s10_ois_bad = wd / "s10_sem1217s_bad.prog"
    s10_ois_bad.write_bytes(b"\x5a" * 49151)

    c0_modes = [(4096, 3072, 14, 0x2d, 0, 30.06) if i < 16 else (2880, 2160, 10, 0x2b, 0, 30.06)
                for i in range(20)]
    c1_modes = [(2560, 1920, 10, 0x2b, 1, 30.05) for _ in range(12)]
    c2_modes = [(1920, 1080, 10, 0x2b, 1, 240.43) if i == 12 else (4096, 2304, 10, 0x2b, 1, 60.10)
                for i in range(15)]
    c3_modes = [(3264, 2448, 10, 0x2b, 3, 30.05) for _ in range(7)]

    s10_specs = [
        (0, 0x20, 0x300a, 0x5650, 1, 0x0000, 16372, True, b"ak7323_ois\x00", 1, 0, c0_modes,
         19, 2880, 2160, "rggb", [0, 1, 1, 2], 16384, 16384),
        (1, 0x7a, 0x0000, 0x38e1, 0, 0x0000, 16372, False, b"", 0, 0, c1_modes,
         7, 2560, 1920, "grbg", [1, 0, 2, 1], 16384, 16384),
        (2, 0x66, 0x0016, 0x0858, 0, 0xc000, 16372, True, b"dijun_semco_imx858_sem1217s_tele_ois\x00", 0, 1, c2_modes,
         12, 1920, 1080, "grbg", [1, 0, 2, 1], 16384, 16384),
        (3, 0x20, 0x300b, 0x3242, 1, 0x0000, 8108, False, b"", 0, 0, c3_modes,
         1, 3264, 2448, "bggr", [2, 1, 1, 0], 8128, 8192),
    ]
    s10_tmp_files = [s10_def, s10_ois49k, s10_ois_bad]
    for (cid, a8, creg, chid, ebus, estart, eraw, hois, oname, omode, ofw, mlist,
         def_mode, def_w, def_h, exp_bayer, exp_cfa, exp_eew, exp_eea) in s10_specs:
        smp = wd / f"s10_cam{cid}.bin"
        smp.write_bytes(make_synth_s10_sm(cid, a8, creg, chid, ebus, estart, eraw,
                                          hois, oname, omode, ofw, mlist))
        s10_tmp_files.append(smp)

        # inspect-sensormodule --json exposes EEPROM/OIS/slot[7] modes.
        ri = run_ctl(["inspect-sensormodule", "--in", str(smp), "--json"])
        assert ri.returncode == 0, ri.stderr
        ji = json.loads(ri.stdout)
        assert ji["cam_id"] == cid and ji["mode_count"] == len(mlist)
        assert ji["eeprom"]["wire_read_bytes"] == exp_eew and ji["eeprom"]["alloc_read_bytes"] == exp_eea
        assert ji["modes"][def_mode]["width"] == def_w and ji["modes"][def_mode]["bayer"] == exp_bayer

        # --dry-run with --cam <cid> --with-eeprom auto-derives mode/geometry/CFA.
        dr_args = ["capture-raw10", "--dry-run", "--cam", str(cid), "--with-eeprom",
                   "--sensormodule", str(smp), "--default-tuning-bin", str(s10_def), "--json"]
        if cid == 2:
            dr_args += ["--ois-fw", str(s10_ois49k)]
        if cid == 3:
            dr_args += ["--power-sensor", "--cam3-bob2-mldo6"]
        rd = run_ctl(dr_args)
        assert rd.returncode == 0, f"cam{cid} dry-run: {rd.stdout} {rd.stderr}"
        jd = json.loads(rd.stdout)
        assert jd["ok"] is True and jd["cam_id"] == cid and jd["sensor_mode"] == def_mode
        assert jd["width"] == def_w and jd["height"] == def_h and jd["bayer"] == exp_bayer
        assert jd["eeprom_read_wire_bytes"] == exp_eew and jd["eeprom_read_alloc_bytes"] == exp_eea
        if cid == 2:
            assert jd["ois_fw_loaded"] is True and jd["ois_fw_wire_bytes"] == 49152
        if cid == 3:
            assert jd["cam3_bob2_applied"] is True and jd["power_up_steps"] == 7

        # --mock capture + DNG 1.4 export + validate-dng CFA verification.
        dng_p = wd / f"s10_cam{cid}.dng"
        raw_p = wd / f"s10_cam{cid}.raw10"
        s10_tmp_files.extend([dng_p, raw_p])
        mk_args = ["capture-raw10", "--mock", "--cam", str(cid), "--with-eeprom",
                   "--width", "64", "--height", "48", "--white-level", "960",
                   "--sensormodule", str(smp), "--default-tuning-bin", str(s10_def),
                   "--out-raw", str(raw_p), "--out-dng", str(dng_p), "--json"]
        if cid == 2:
            mk_args += ["--ois-fw", str(s10_ois49k)]
        rmk = run_ctl(mk_args)
        assert rmk.returncode == 0, f"cam{cid} mock: {rmk.stdout} {rmk.stderr}"
        jmk = json.loads(rmk.stdout)
        assert jmk["ok"] is True and jmk["bayer"] == exp_bayer
        vd = run_ctl(["validate-dng", "--in", str(dng_p), "--json"])
        assert vd.returncode == 0, vd.stderr
        jvd = json.loads(vd.stdout)
        assert jvd["cfa_pattern"] == exp_cfa and jvd["black_level"] == 64 and jvd["white_level"] == 960

        # Offline unpack-raw --cam <cid> --bits 10 --white-level 1000 roundtrip.
        dng_u = wd / f"s10_cam{cid}_unp.dng"
        s10_tmp_files.append(dng_u)
        ru = run_ctl(["unpack-raw", "--in", str(raw_p), "--cam", str(cid), "--bits", "10",
                      "--width", "64", "--height", "48", "--white-level", "1000",
                      "--out-dng", str(dng_u)])
        assert ru.returncode == 0, ru.stderr
        jvdu = json.loads(run_ctl(["validate-dng", "--in", str(dng_u), "--json"]).stdout)
        assert jvdu["cfa_pattern"] == exp_cfa and jvdu["white_level"] == 1000

    # Negative checks: cam 0 RAW14 mode[0] fail-closed, cam 2 49,151 B OIS mismatch,
    # DW I3C 0x10000 overflow in capture-raw10, and CLI rc=2 conflicts/bounds.
    r_raw14 = run_ctl(["capture-raw10", "--dry-run", "--cam", "0", "--sensor-mode", "0",
                       "--sensormodule", str(wd / "s10_cam0.bin"),
                       "--default-tuning-bin", str(s10_def), "--json"])
    assert r_raw14.returncode == 1
    j_r14 = json.loads(r_raw14.stdout)
    assert j_r14["ok"] is False and j_r14["error"] == "unsupported_config"
    assert j_r14["has_sensormod_mode_info"] is True and j_r14["sensormod_mode_bit_depth"] == 14

    r_ois_bad = run_ctl(["capture-raw10", "--dry-run", "--cam", "2", "--ois-fw", str(s10_ois_bad),
                         "--sensormodule", str(wd / "s10_cam2.bin"),
                         "--default-tuning-bin", str(s10_def), "--json"])
    assert r_ois_bad.returncode == 1 and json.loads(r_ois_bad.stdout)["error"] == "ois_fw_size_mismatch"

    sm3_ov = wd / "s10_cam3_i3c_ov.bin"
    sm3_ov.write_bytes(make_synth_s10_sm(3, 0x20, 0x300b, 0x3242, 1, 0, 65536,
                                         False, b"", 0, 0, c3_modes))
    s10_tmp_files.append(sm3_ov)
    r_c3_ov = run_ctl(["capture-raw10", "--dry-run", "--cam", "3", "--with-eeprom",
                       "--sensormodule", str(sm3_ov),
                       "--default-tuning-bin", str(s10_def), "--json"])
    assert r_c3_ov.returncode == 1
    j_c3_ov = json.loads(r_c3_ov.stdout)
    assert j_c3_ov["error"] == "eeprom_size_overflow"
    assert j_c3_ov["eeprom_raw_bytes"] == 65536 and j_c3_ov["eeprom_bus_type"] == 1
    assert j_c3_ov["expected_chip_id"] == "0x3242"

    # Pixel overflow (>32M px) with --with-eeprom MUST NOT misclassify as eeprom_size_overflow.
    r_f_ov = run_ctl(["capture-raw10", "--dry-run", "--cam", "1", "--with-eeprom",
                      "--width", "8160", "--height", "6144",
                      "--sensormodule", str(wd / "s10_cam1.bin"),
                      "--default-tuning-bin", str(s10_def), "--json"])
    assert r_f_ov.returncode == 1 and json.loads(r_f_ov.stdout)["error"] == "frame_size_overflow"

    # Missing slot[1] with --with-eeprom -> explicit eeprom_not_present.
    sm1_noee = wd / "s10_cam1_noee.bin"
    b_noee = bytearray((wd / "s10_cam1.bin").read_bytes())
    struct.pack_into("<I", b_noee, 0x34, 0)
    sm1_noee.write_bytes(b_noee)
    s10_tmp_files.append(sm1_noee)
    r_noee = run_ctl(["capture-raw10", "--dry-run", "--cam", "1", "--with-eeprom",
                      "--sensormodule", str(sm1_noee),
                      "--default-tuning-bin", str(s10_def), "--json"])
    assert r_noee.returncode == 1 and json.loads(r_noee.stdout)["error"] == "eeprom_not_present"

    # unpack-raw --cam 0 (default 14-bit) MUST stamp RAW14 (never RAW10) into DNG Model tag.
    r14_in = wd / "s10_cam0_64x48.raw14"
    r14_in.write_bytes(bytes(112 * 48))
    dng14_out = wd / "s10_cam0_14b.dng"
    s10_tmp_files.extend([r14_in, dng14_out])
    ru14 = run_ctl(["unpack-raw", "--in", str(r14_in), "--cam", "0", "--width", "64",
                    "--height", "48", "--out-dng", str(dng14_out)])
    assert ru14.returncode == 0, ru14.stderr
    dng14_bytes = dng14_out.read_bytes()
    assert b"XRING-O1 CAM0 ovx9100 RAW14" in dng14_bytes and b"RAW10" not in dng14_bytes

    p16_in = wd / "s10_cam1_64x48.p16"
    p16_in.write_bytes(bytes(64 * 2 * 48))
    s10_tmp_files.append(p16_in)

    bad_step10_cli = [
        ["probe", "--dry-run", "--cam", "0", "--cam-id", "1"],
        ["capture-raw10", "--dry-run", "--cam", "0", "--cam-id", "2",
         "--sensormodule", str(wd / "s10_cam0.bin"), "--default-tuning-bin", str(s10_def)],
        ["capture-raw10", "--dry-run", "--cam", "1", "--white-level", "1024",
         "--sensormodule", str(wd / "s10_cam1.bin"), "--default-tuning-bin", str(s10_def)],
        ["capture-raw10", "--dry-run", "--cam", "1", "--white-level", "32",
         "--sensormodule", str(wd / "s10_cam1.bin"), "--default-tuning-bin", str(s10_def)],
        ["capture-raw10", "--dry-run", "--cam", "1", "--format", "unpacked",
         "--plain16-align", "lsb", "--white-level", "32",
         "--sensormodule", str(wd / "s10_cam1.bin"), "--default-tuning-bin", str(s10_def)],
        ["capture-raw10", "--dry-run", "--cam", "1", "--format", "unpacked",
         "--plain16-align", "lsb", "--white-level", "2000",
         "--sensormodule", str(wd / "s10_cam1.bin"), "--default-tuning-bin", str(s10_def)],
        ["capture-raw10", "--dry-run", "--cam", "1", "--format", "unpacked",
         "--plain16-align", "raw16", "--white-level", "1023",
         "--sensormodule", str(wd / "s10_cam1.bin"), "--default-tuning-bin", str(s10_def)],
        ["capture-raw10", "--dry-run", "--cam", "1", "--format", "unpacked",
         "--white-level", "32",
         "--sensormodule", str(wd / "s10_cam1.bin"), "--default-tuning-bin", str(s10_def)],
        ["capture-raw10", "--dry-run", "--cam", "2", "--power-sensor", "--cam3-bob2-mldo6",
         "--sensormodule", str(wd / "s10_cam2.bin"), "--default-tuning-bin", str(s10_def)],
        ["unpack-raw", "--in", str(wd / "s10_cam1.raw10"), "--cam", "1", "--width", "64",
         "--height", "48", "--white-level", "32", "--out-dng", str(wd / "never_u.dng")],
        ["unpack-raw", "--in", str(p16_in), "--cam", "1", "--format", "unpacked",
         "--plain16-align", "lsb", "--width", "64", "--height", "48", "--white-level", "32",
         "--out-dng", str(wd / "never_p16.dng")],
        ["unpack-raw", "--in", str(wd / "s10_cam1.raw10"), "--cam", "0", "--cam-id", "1",
         "--width", "64", "--height", "48", "--out-dng", str(wd / "never_c.dng")],
    ]
    for bc in bad_step10_cli:
        rb = run_ctl(bc)
        assert rb.returncode == 2, f"expected rc=2 for {bc}, got {rb.returncode}"
        assert rb.stderr.strip() != ""

    for p in s10_tmp_files:
        if p.exists():
            p.unlink()
    print(f"[PASS] S11: Step 10 4-cam RAW10/DNG, I3C 0x10000 guard, cam2 49,152B OIS & {len(bad_step10_cli)}/{len(bad_step10_cli)} CLI rc=2 checks")

    if ext_checked:
        print("CDI_L3_E2E_ALL_PASS scenarios=11")
    else:
        print("CDI_L3_E2E_ALL_PASS scenarios=10")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
