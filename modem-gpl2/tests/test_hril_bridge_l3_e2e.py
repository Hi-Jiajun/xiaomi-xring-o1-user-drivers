#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""L3 End-to-End state-machine, reconnect, CLI, and POSIX toggle verification
for openmipc-hril-bridge <-> openmipcd <-> mock T800 modem.
"""
from __future__ import annotations

import argparse
import json
import os
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True

MIPC_MAGIC = 0x24541984
MIPC_TXID_UNSOL = 0xFFFF

SC_MAGIC = 0x444A5343  # "DJSC"
SC_VER = 1
SC_SUBSYS_RIL = 5
SC_FLAG_REQ = 1
SC_FLAG_RESP = 2
SC_FLAG_EVT = 4

# Northbound DJSC RIL opcodes
OP_HELLO = 0x0001
OP_SET_RADIO_STATE = 0x0100
OP_GET_RADIO_STATE = 0x0101
OP_GET_BASEBAND = 0x0104
OP_GET_SIM_STATUS = 0x0200
OP_GET_IMSI = 0x0201
OP_GET_ICCID = 0x0206
OP_GET_SIGNAL = 0x0300
OP_GET_CS_REG = 0x0301
OP_GET_PS_REG = 0x0302
OP_GET_OPER = 0x0303
OP_ACTIVATE_PDP = 0x0401
OP_DEACTIVATE_PDP = 0x0402
OP_GET_PDP_LIST = 0x0403
OP_IMS_DIAL = 0x050D
OP_IMS_GET_CALL_LIST = 0x050E
OP_IMS_ANSWER = 0x050F
OP_IMS_REJECT = 0x0510
OP_IMS_HANGUP = 0x0511
OP_GET_XCAP_WFC = 0x0580
OP_SEND_GSM_SMS = 0x0600
OP_SEND_SMS_ACK = 0x0601
OP_SEND_IMS_SMS = 0x0605

EVT_NET_REG = 0x8300
EVT_DATA_CALL = 0x8400
EVT_CALL_STATE = 0x8500
EVT_IMS_REG = 0x8501
EVT_IMS_CALL_STATE = 0x8502
EVT_NEW_SMS = 0x8600

# MIPC msg_id constants
MIPC_SYS_AT_REQ = 0x0003
MIPC_SYS_SET_RADIO_POWER_REQ = 0x0005
MIPC_SYS_GET_RADIO_POWER_REQ = 0x0007
MIPC_DATA_ACT_CALL_REQ = 0x0201
MIPC_DATA_DEACT_CALL_REQ = 0x0203
MIPC_DATA_GET_CALL_LIST_REQ = 0x0205
MIPC_DATA_CALL_LIST_IND = 0x4205
MIPC_SIM_GET_STATUS_REQ = 0x0301
MIPC_SIM_GET_IMSI_REQ = 0x0303
MIPC_SIM_GET_ICCID_REQ = 0x0305
MIPC_NW_GET_REGISTER_STATE_REQ = 0x0403
MIPC_NW_GET_SIGNAL_REQ = 0x0407
MIPC_NW_GET_OPERATOR_REQ = 0x0411
MIPC_NW_REG_STATE_IND = 0x4403
MIPC_SMS_SEND_REQ = 0x0605
MIPC_SMS_ACK_REQ = 0x0607
MIPC_SMS_NEW_IND = 0x4601
MIPC_CALL_DIAL_REQ = 0x0901
MIPC_CALL_ANSWER_REQ = 0x0903
MIPC_CALL_HANGUP_REQ = 0x0905
MIPC_CALL_GET_LIST_REQ = 0x0907
MIPC_CALL_STATUS_IND = 0x4901
MIPC_IMS_GET_REG_STATE_REQ = 0x0A04
MIPC_WFC_REG_STATE_IND = 0x4B00


def pad8(n: int) -> int:
    return (n + 7) & ~7


def build_mipc(sim_ps_id: int, msg_id: int, txid: int, tlvs: list[tuple[int, bytes]]) -> bytes:
    body = bytearray()
    for ttype, val in tlvs:
        raw = struct.pack("<HH", ttype, len(val)) + val
        body += raw + b"\x00" * (pad8(len(raw)) - len(raw))
    hdr = struct.pack("<IIBBHHH", MIPC_MAGIC, 0, sim_ps_id, 0, msg_id, txid, len(body))
    return hdr + bytes(body)


def parse_mipc(frame: bytes) -> tuple[int, int, int, dict[int, bytes]]:
    magic, _, sim_id, _, msg_id, txid, plen = struct.unpack_from("<IIBBHHH", frame, 0)
    assert magic == MIPC_MAGIC and len(frame) == 16 + plen
    tlvs: dict[int, bytes] = {}
    off = 16
    end = len(frame)
    while off < end:
        ttype, tlen = struct.unpack_from("<HH", frame, off)
        key = ttype & 0x7FFF
        if tlen == 0:
            tlvs[key] = frame[off + 4:off + 16]
            off += 16
        else:
            tlvs[key] = frame[off + 4:off + 4 + tlen]
            off += pad8(4 + tlen)
    return sim_id, msg_id, txid, tlvs


def u8(v: int) -> bytes:
    return struct.pack("<B", v)


def u16(v: int) -> bytes:
    return struct.pack("<H", v)


def u32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def i32(v: int) -> bytes:
    return struct.pack("<i", v)


def u64(v: int) -> bytes:
    return struct.pack("<Q", v)


def cstr(s: str) -> bytes:
    return s.encode("utf-8") + b"\x00"


class MockT800Modem:
    """Virtual T800 modem endpoint answering MIPC frames over AF_UNIX SOCK_SEQPACKET."""

    def __init__(self, sock_path: Path):
        self.sock_path = sock_path
        if sock_path.exists():
            sock_path.unlink()
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.srv.bind(str(sock_path))
        self.srv.listen(4)
        self.srv.setblocking(False)
        self.stop_ev = threading.Event()
        self.conn: socket.socket | None = None
        self.lock = threading.Lock()
        self.radio_state = 0
        self.active_pdp: dict[int, dict] = {}
        self.calls: dict[int, dict] = {}
        self.next_msg_ref = 100
        self.inject_bad_next = False
        self.drop_reply_next = False
        self.omit_sim_ids_in_status = False
        self.at_reply_override: list[tuple[int, bytes]] | None = None
        self.last_answered_idx = 0
        self.last_hangup_idx = 0
        self.thread = threading.Thread(target=self._loop, daemon=True)

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()
        self.thread.join(timeout=3.0)
        with self.lock:
            if self.conn is not None:
                self.conn.close()
                self.conn = None
        self.srv.close()
        if self.sock_path.exists():
            self.sock_path.unlink()

    def push_ind(self, frame: bytes) -> None:
        with self.lock:
            assert self.conn is not None, "mock modem has no connected openmipcd"
            self.conn.sendall(frame)

    def _reply_for(self, sim_id: int, msg_id: int, txid: int, tlvs: dict[int, bytes]) -> bytes:
        if self.inject_bad_next:
            self.inject_bad_next = False
            # Valid MIPC framing (passes openmipcd) but out-of-range signal value
            return build_mipc(sim_id, msg_id, txid, [(0x0001, u32(0)), (0x0035, i32(-5))])

        if msg_id == MIPC_SYS_SET_RADIO_POWER_REQ:
            pwr = tlvs.get(0x0010, b"\x00")[0]
            self.radio_state = 1 if pwr else 0
            return build_mipc(sim_id, msg_id, txid, [(0x0001, u32(0)), (0x0011, u8(self.radio_state))])
        if msg_id == MIPC_SYS_GET_RADIO_POWER_REQ:
            return build_mipc(sim_id, msg_id, txid, [(0x0001, u32(0)), (0x0011, u8(self.radio_state))])
        if msg_id == MIPC_SYS_AT_REQ:
            if self.at_reply_override is not None:
                ov = self.at_reply_override
                self.at_reply_override = None
                return build_mipc(sim_id, msg_id, txid, ov)
            return build_mipc(sim_id, msg_id, txid, [(0x0001, u32(0)), (0x0012, cstr("T800-OSS-2026.12"))])
        if msg_id == MIPC_SIM_GET_STATUS_REQ:
            tlist = [
                (0x0001, u32(0)),
                (0x0020, i32(1)),  # HRIL_SIM_READY
                (0x0021, u8(2)),   # USIM
            ]
            if not self.omit_sim_ids_in_status:
                tlist.append((0x0022, cstr("8986-SIM0-DEMO-01")))
                tlist.append((0x0023, cstr("4600-SUB0-DEMO-99")))
            return build_mipc(sim_id, msg_id, txid, tlist)
        if msg_id == MIPC_SIM_GET_IMSI_REQ:
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0023, cstr("4600-SUB0-DEMO-99")),
            ])
        if msg_id == MIPC_SIM_GET_ICCID_REQ:
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0022, cstr("8986-SIM0-DEMO-01")),
            ])
        if msg_id == MIPC_NW_GET_SIGNAL_REQ:
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0031, i32(31)),
                (0x0032, i32(-91)),
                (0x0033, i32(-8)),
                (0x0034, i32(180)),
                (0x0035, i32(-80)),
                (0x0036, i32(-6)),
                (0x0037, i32(26)),
            ])
        if msg_id == MIPC_NW_GET_REGISTER_STATE_REQ:
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0041, u8(1)),   # CS HOME
                (0x0042, u8(9)),   # CS LTE
                (0x0043, u8(1)),   # PS HOME
                (0x0044, u8(12)),  # PS NR 5G
                (0x0045, u32(0x2026)),
                (0x0046, u64(0x11223344)),
                (0x0047, u32(0x06)),  # NR_AVAILABLE | ENDC_AVAIL
                (0x0048, cstr("China Mobile")),
                (0x0049, cstr("CMCC")),
                (0x004A, cstr("46000")),
            ])
        if msg_id == MIPC_NW_GET_OPERATOR_REQ:
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0048, cstr("China Mobile")),
                (0x0049, cstr("CMCC")),
                (0x004A, cstr("46000")),
            ])
        if msg_id == MIPC_DATA_ACT_CALL_REQ:
            cid = struct.unpack("<I", tlvs[0x0050])[0]
            proto = tlvs[0x0052].rstrip(b"\x00").decode("utf-8")
            self.active_pdp[cid] = {"cid": cid, "proto": proto}
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0050, u32(cid)),
                (0x0053, u8(2)),  # ACTIVE_PHYSICAL_LINK_UP
                (0x0052, cstr(proto)),
                (0x0054, cstr("ccmni0")),
                (0x0055, cstr("192.0.2.17/24 2001:db8::17/64")),
                (0x0056, cstr("198.51.100.53 2001:db8::53")),
                (0x0057, cstr("198.51.100.54 2001:db8::54")),
                (0x0058, cstr("192.0.2.1 fe80::1")),
                (0x0059, u32(1500)),
                (0x005A, cstr("2001:db8::100")),
                (0x005C, u32(5)),
            ])
        if msg_id == MIPC_DATA_DEACT_CALL_REQ:
            cid = struct.unpack("<I", tlvs[0x0050])[0]
            self.active_pdp.pop(cid, None)
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0050, u32(cid)),
                (0x0053, u8(0)),
            ])
        if msg_id == MIPC_DATA_GET_CALL_LIST_REQ:
            tlist = [(0x0001, u32(0))]
            for cid, info in sorted(self.active_pdp.items()):
                tlist.extend([
                    (0x0050, u32(cid)),
                    (0x0053, u8(2)),
                    (0x0052, cstr(info.get("proto", "IPV4V6"))),
                    (0x0054, cstr(f"ccmni{cid - 1}")),
                    (0x0055, cstr(f"192.0.2.{16 + cid}/24 2001:db8::{16 + cid}/64")),
                    (0x0059, u32(1500)),
                ])
            return build_mipc(sim_id, msg_id, txid, tlist)
        if msg_id == MIPC_SMS_SEND_REQ:
            self.next_msg_ref += 1
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0063, i32(self.next_msg_ref)),
                (0x0064, i32(0)),
            ])
        if msg_id == MIPC_SMS_ACK_REQ:
            return build_mipc(sim_id, msg_id, txid, [(0x0001, u32(0))])
        if msg_id == MIPC_CALL_DIAL_REQ:
            num = tlvs[0x0078].rstrip(b"\x00").decode("utf-8")
            dom = tlvs.get(0x0075, b"\x01")[0]
            idx = 1
            self.calls[idx] = {"index": idx, "dir": 0, "state": 2, "domain": dom, "number": num}
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0070, u32(idx)),
                (0x0071, u8(0)),
                (0x0072, u8(2)),  # DIALING
                (0x0073, u8(0)),  # VOICE
                (0x0075, u8(dom)),
                (0x0077, u16(145 if num.startswith("+") else 129)),
                (0x0078, cstr(num)),
            ])
        if msg_id == MIPC_CALL_ANSWER_REQ:
            idx = struct.unpack("<I", tlvs[0x0070])[0]
            self.last_answered_idx = idx
            c = self.calls.setdefault(idx, {"index": idx, "dir": 1, "state": 0, "domain": 1, "number": "+15550188"})
            c["state"] = 0  # ACTIVE
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0070, u32(idx)),
                (0x0071, u8(c["dir"])),
                (0x0072, u8(0)),
                (0x0075, u8(c["domain"])),
                (0x0078, cstr(c["number"])),
            ])
        if msg_id == MIPC_CALL_HANGUP_REQ:
            idx = struct.unpack("<I", tlvs[0x0070])[0]
            self.last_hangup_idx = idx
            self.calls.pop(idx, None)
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0070, u32(idx)),
                (0x0072, u8(6)),  # DISCONNECTED
                (0x0075, u8(1)),
            ])
        if msg_id == MIPC_CALL_GET_LIST_REQ:
            tlist = [(0x0001, u32(0))]
            for idx, c in sorted(self.calls.items()):
                tlist.extend([
                    (0x0070, u32(c["index"])),
                    (0x0071, u8(c["dir"])),
                    (0x0072, u8(c["state"])),
                    (0x0073, u8(0)),
                    (0x0075, u8(c["domain"])),
                    (0x0078, cstr(c["number"])),
                ])
            return build_mipc(sim_id, msg_id, txid, tlist)
        if msg_id == MIPC_IMS_GET_REG_STATE_REQ:
            return build_mipc(sim_id, msg_id, txid, [
                (0x0001, u32(0)),
                (0x0080, u8(1)),
                (0x0081, u8(3)),  # NR
                (0x0082, u32(0x0F)),
            ])
        return build_mipc(sim_id, msg_id, txid, [(0x0001, u32(0))])

    def _loop(self) -> None:
        while not self.stop_ev.is_set():
            rlist = [self.srv]
            with self.lock:
                if self.conn is not None:
                    rlist.append(self.conn)
            r, _, _ = select.select(rlist, [], [], 0.05)
            for s in r:
                if s is self.srv:
                    c, _ = self.srv.accept()
                    c.setblocking(True)
                    with self.lock:
                        if self.conn is not None:
                            self.conn.close()
                        self.conn = c
                else:
                    try:
                        data = s.recv(65536)
                    except OSError:
                        data = b""
                    if not data:
                        with self.lock:
                            if self.conn is s:
                                self.conn.close()
                                self.conn = None
                        continue
                    sim_id, msg_id, txid, tlvs = parse_mipc(data)
                    if self.drop_reply_next:
                        self.drop_reply_next = False
                        continue
                    rsp = self._reply_for(sim_id, msg_id, txid, tlvs)
                    s.sendall(rsp)


def wait_sock(path: Path, timeout: float = 4.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        time.sleep(0.01)
    raise TimeoutError(f"socket did not appear: {path}")


def sc_call(sock: socket.socket, opcode: int, seq: int, payload: bytes) -> tuple[int, int, bytes]:
    hdr = struct.pack("<IHBBHHIiI", SC_MAGIC, SC_VER, SC_SUBSYS_RIL, 0,
                      opcode, SC_FLAG_REQ, seq, 0, len(payload))
    sock.sendall(hdr + payload)
    while True:
        raw = sock.recv(65560)
        magic, ver, sub, fdc, rop, rfl, rseq, st, rlen = struct.unpack_from("<IHBBHHIiI", raw, 0)
        assert magic == SC_MAGIC and ver == SC_VER and sub == SC_SUBSYS_RIL and fdc == 0
        body = raw[24:]
        assert len(body) == rlen
        if rfl & SC_FLAG_EVT:
            continue
        assert rop == opcode and rseq == seq and (rfl & SC_FLAG_RESP)
        return st, rfl, body


def sc_recv_evt(sock: socket.socket, timeout: float = 3.0) -> tuple[int, bytes]:
    old = sock.gettimeout()
    sock.settimeout(timeout)
    try:
        raw = sock.recv(65560)
        magic, ver, sub, fdc, rop, rfl, _, _, rlen = struct.unpack_from("<IHBBHHIiI", raw, 0)
        assert magic == SC_MAGIC and ver == SC_VER and sub == SC_SUBSYS_RIL and fdc == 0
        assert (rfl & SC_FLAG_EVT) != 0 and len(raw) == 24 + rlen
        return rop, raw[24:]
    finally:
        sock.settimeout(old)


def read_kv(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def sample_wakeups(proc: subprocess.Popen, stats_path: Path) -> int:
    prev_val = int(read_kv(stats_path).get("poll_wakeups", "-1")) if stats_path.exists() else -1
    proc.send_signal(signal.SIGUSR1)
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline:
        if stats_path.exists():
            cur = int(read_kv(stats_path).get("poll_wakeups", "-1"))
            if cur > prev_val:
                return cur
        time.sleep(0.01)
    raise TimeoutError(f"stats not refreshed: {stats_path}")


def stop_proc(proc: subprocess.Popen, name: str) -> None:
    if proc.poll() is None:
        proc.send_signal(signal.SIGTERM)
    out, err = proc.communicate(timeout=4.0)
    if proc.returncode != 0:
        raise AssertionError(f"{name} exited rc={proc.returncode}\nstdout={out}\nstderr={err}")


def test_cli_binaries(bins: dict[str, Path], wd: Path) -> None:
    for label, bpath in bins.items():
        p_ver = subprocess.run([str(bpath), "--version"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p_ver.returncode == 0 and "openmipc-hril-bridge" in p_ver.stdout, label
        p_hlp = subprocess.run([str(bpath), "--help"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p_hlp.returncode == 0, label
        p_st = subprocess.run([str(bpath), "selftest", "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p_st.returncode == 0, f"{label} selftest failed: {p_st.stdout} {p_st.stderr}"
        doc = json.loads(p_st.stdout)
        assert doc["ok"] is True and doc["passed"] is True and doc["checks"] == 10, doc
        p_bad = subprocess.run([str(bpath), "unknown-subcmd"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p_bad.returncode == 2, label
        # Fail-closed with missing flag file
        p_fc = subprocess.run(
            [str(bpath), "sim-status", "--enable-flag", str(wd / "absent_flag"), "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        assert p_fc.returncode == 1 and '"ok":false' in p_fc.stdout, p_fc.stdout
        # Invalid --wfc-state must exit 2
        p_ws = subprocess.run(
            [str(bpath), "xcap-status", "--wfc-state", "bogus", "--force-enable", "--json"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        assert p_ws.returncode == 2, f"{label} bogus --wfc-state rc={p_ws.returncode}"
        # serve --xcap-xml pointing to missing file must fail closed immediately
        p_xm = subprocess.run(
            [str(bpath), "serve", "--mipc-sock", "absent_m.sock", "--hril-sock", "absent_h.sock",
             "--xcap-xml", str(wd / "missing_xcap.xml")],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3,
        )
        assert p_xm.returncode == 1, f"{label} missing --xcap-xml rc={p_xm.returncode}"


def test_full_state_machine_e2e(openmipcd: Path, bridge_bin: Path, wd: Path, label: str) -> dict:
    td = (wd / f"e2e_{label}").resolve()
    td.mkdir(parents=True, exist_ok=True)
    orig_cwd = os.getcwd()
    os.chdir(td)
    try:
        return _run_e2e_inner(openmipcd.resolve(), bridge_bin.resolve(), td)
    finally:
        os.chdir(orig_cwd)


def _run_e2e_inner(openmipcd: Path, bridge_bin: Path, td: Path) -> dict:
    modem_sock = Path("md.sock")
    mipc_sock = Path("mipc.sock")
    hril_sock = Path("hril.sock")
    flag_file = Path("enable.flag")
    for p_old in (modem_sock, mipc_sock, hril_sock, flag_file):
        if p_old.exists():
            p_old.unlink()
    xcap_xml = Path("simservs.xml")
    xcap_xml.write_text(
        '<simservs xmlns="http://uri.etsi.org/ngn/params/xml/simservs/xcap">'
        '<communication-diversion active="true"><ruleset>'
        '<rule id="cfu"><actions><forward-to><target>tel:+15550101</target></forward-to></actions></rule>'
        '</ruleset></communication-diversion>'
        '<communication-waiting active="true"/>'
        '</simservs>',
        encoding="utf-8",
    )

    modem = MockT800Modem(modem_sock)
    modem.start()
    p_mipc = subprocess.Popen(
        [str(openmipcd), "--dev", f"unix:{modem_sock}", "--ipc-sock", str(mipc_sock),
         "--stats-file", "mipc.stats", "--reconnect-ms", "50", "--tx-timeout-ms", "250"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    wait_sock(mipc_sock)

    p_br = subprocess.Popen(
        [str(bridge_bin), "serve", "--mipc-sock", str(mipc_sock), "--hril-sock", str(hril_sock),
         "--enable-flag", str(flag_file), "--xcap-xml", str(xcap_xml),
         "--stats-file", "bridge.stats", "--reconnect-ms", "50", "--tx-timeout-ms", "600"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    wait_sock(hril_sock)

    cli = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    cli.settimeout(3.0)
    cli.connect(str(hril_sock))
    seq = 1
    try:
        # 1. Runtime isolation gate OFF -> Fail-Closed
        st, _, body = sc_call(cli, OP_HELLO, seq, b"")
        seq += 1
        assert st == 0
        _, _, _, _, en_v, conn_v = struct.unpack_from("<iiiiii", body, 0)
        assert en_v == 0 and conn_v == 0

        req_base = struct.pack("<iiii", 0, 10, 1, 0)
        st, _, body = sc_call(cli, OP_GET_SIM_STATUS, seq, req_base)
        seq += 1
        assert st < 0
        _, _, _, hril_err = struct.unpack_from("<iiii", body, 0)
        assert hril_err == 10  # HRIL_ERR_RADIO_NOT_AVAILABLE

        # Enable runtime isolation flag
        flag_file.write_text("1\n", encoding="utf-8")

        # 2. Radio Power ON + Baseband + SIM Ready (redacted)
        st, _, body = sc_call(cli, OP_SET_RADIO_STATE, seq, struct.pack("<iiiiii", 0, 11, 2, 0, 1, 0))
        seq += 1
        assert st == 0
        _, _, _, herr, rval, _ = struct.unpack_from("<iiiiii", body, 0)
        assert herr == 0 and rval == 1

        st, _, body = sc_call(cli, OP_GET_BASEBAND, seq, req_base)
        seq += 1
        assert st == 0 and b"T800-OSS-2026.12" in body

        # B6 (P1-30): Missing result TLV or false-positive AT strings MUST fail closed end-to-end with empty baseband
        for b6_tlvs in (
            [(0x0012, cstr("T800-LEAK"))],
            [(0x0001, cstr("NOT OK")), (0x0012, cstr("T800-LEAK"))],
            [(0x0001, cstr("BROKEN_OK")), (0x0012, cstr("T800-LEAK"))],
            [(0x0001, cstr("ERROR: OK")), (0x0012, cstr("T800-LEAK"))],
        ):
            modem.at_reply_override = b6_tlvs
            st, _, body = sc_call(cli, OP_GET_BASEBAND, seq, req_base)
            seq += 1
            assert st < 0 and body[16:144].split(b"\x00", 1)[0] == b""
            assert b"T800-LEAK" not in body

        st, _, body = sc_call(cli, OP_GET_SIM_STATUS, seq, req_base)
        seq += 1
        assert st == 0
        _, _, _, herr, sidx, stype, sstate, _ = struct.unpack_from("<iiiiiiii", body, 0)
        iccid_txt = body[32:64].split(b"\x00", 1)[0].decode("utf-8")
        assert herr == 0 and sidx == 0 and stype == 2 and sstate == 1
        assert iccid_txt == "8986****01" and "DEMO" not in iccid_txt

        # Verify OP_GET_IMSI & OP_GET_ICCID fallback when SIM status omits IMSI/ICCID
        modem.omit_sim_ids_in_status = True
        st, _, body = sc_call(cli, OP_GET_IMSI, seq, struct.pack("<iiii", 0, 12, 1, 0))
        seq += 1
        assert st == 0 and body[16:144].split(b"\x00", 1)[0] == b"4600-SUB0-DEMO-99"
        st, _, body = sc_call(cli, OP_GET_ICCID, seq, struct.pack("<iiii", 0, 13, 1, 0))
        seq += 1
        assert st == 0 and body[16:144].split(b"\x00", 1)[0] == b"8986-SIM0-DEMO-01"
        modem.omit_sim_ids_in_status = False

        # 3. RegState (CsRadioTech=9 LTE, PsRadioTech=12 NR) + Operator + Signal Strength
        st, _, body = sc_call(cli, OP_GET_CS_REG, seq, req_base)
        seq += 1
        assert st == 0
        _, _, _, herr, _, cs_st, _, cs_rat = struct.unpack_from("<iiiiiiii", body, 0)
        assert herr == 0 and cs_st == 1 and cs_rat == 9

        st, _, body = sc_call(cli, OP_GET_PS_REG, seq, req_base)
        seq += 1
        assert st == 0
        _, _, _, herr, _, ps_st, lac, ps_rat, cid64, dcnr, endc, nrav, _ = struct.unpack_from(
            "<iiiiiiiiqiiii", body, 0
        )
        assert herr == 0 and ps_st == 1 and ps_rat == 12 and lac == 0x2026
        assert cid64 == 0x11223344 and dcnr == 0 and endc == 1 and nrav == 1

        st, _, body = sc_call(cli, OP_GET_OPER, seq, req_base)
        seq += 1
        assert st == 0 and b"46000" in body and b"CMCC" in body

        st, _, body = sc_call(cli, OP_GET_SIGNAL, seq, req_base)
        seq += 1
        assert st == 0
        vals = struct.unpack_from("<20i", body, 0)
        assert vals[3] == 0 and vals[13] == -91 and vals[14] == -8 and vals[17] == -80 and vals[19] == 26

        # 4. DataCall PDP Setup (IPV4V6) -> List -> Deactivate -> List==0
        pdp_req = struct.pack(
            "<iiiiiiii64s16s64s64s",
            0, 20, 4, 0, 1, 12, 0, 1,
            b"cmnet", b"IPV4V6", b"", b"",
        )
        st, _, body = sc_call(cli, OP_ACTIVATE_PDP, seq, pdp_req)
        seq += 1
        assert st == 0
        _, _, _, herr, cnt, _ = struct.unpack_from("<iiiiII", body, 0)
        assert herr == 0 and cnt == 1
        _, _, cid, active, mtu, psid = struct.unpack_from("<iiiiii", body, 24)
        assert cid == 1 and active == 2 and mtu == 1500 and psid == 5
        assert b"ccmni0" in body and b"2001:db8::17/64" in body and b"198.51.100.53" in body

        st, _, body = sc_call(cli, OP_GET_PDP_LIST, seq, req_base)
        seq += 1
        assert st == 0 and struct.unpack_from("<I", body, 16)[0] == 1

        # Dual-PDP activation + full 2168B EVT_DATA_CALL check
        pdp_req2 = struct.pack(
            "<iiiiiiii64s16s64s64s",
            0, 20, 4, 0, 2, 12, 0, 1,
            b"ims", b"IPV4V6", b"", b"",
        )
        st, _, body = sc_call(cli, OP_ACTIVATE_PDP, seq, pdp_req2)
        seq += 1
        assert st == 0
        st, _, body = sc_call(cli, OP_GET_PDP_LIST, seq, req_base)
        seq += 1
        assert st == 0 and struct.unpack_from("<I", body, 16)[0] == 2
        modem.push_ind(build_mipc(0, MIPC_DATA_CALL_LIST_IND, MIPC_TXID_UNSOL, [
            (0x0050, u32(1)), (0x0053, u8(2)), (0x0052, cstr("IPV4V6")),
            (0x0054, cstr("ccmni0")), (0x0055, cstr("192.0.2.17/24 2001:db8::17/64")),
            (0x0050, u32(2)), (0x0053, u8(2)), (0x0052, cstr("IPV4V6")),
            (0x0054, cstr("ccmni1")), (0x0055, cstr("2001:db8::18/64")),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_DATA_CALL and len(ebody) == 2168 and struct.unpack_from("<I", ebody, 16)[0] == 2

        st, _, body = sc_call(cli, OP_DEACTIVATE_PDP, seq, struct.pack("<iiii", 0, 21, 5, 2))
        seq += 1
        assert st == 0
        st, _, body = sc_call(cli, OP_DEACTIVATE_PDP, seq, struct.pack("<iiii", 0, 21, 5, 1))
        seq += 1
        assert st == 0
        st, _, body = sc_call(cli, OP_GET_PDP_LIST, seq, req_base)
        seq += 1
        assert st == 0 and struct.unpack_from("<I", body, 16)[0] == 0

        # 5. SMS Send (GSM + IMS) + Incoming NEW_SMS IND + ACK
        sms_req = struct.pack(
            "<iiii64s560siiii",
            0, 30, 6, 0, b"", b"00110004910123000004C8329BFD06", 0, 0, 0, 0,
        )
        st, _, body = sc_call(cli, OP_SEND_GSM_SMS, seq, sms_req)
        seq += 1
        assert st == 0
        _, _, _, herr, mref, ecode = struct.unpack_from("<iiiiii", body, 0)
        assert herr == 0 and mref == 101 and ecode == 0

        st, _, body = sc_call(cli, OP_SEND_IMS_SMS, seq, sms_req)
        seq += 1
        assert st == 0 and struct.unpack_from("<i", body, 16)[0] == 102

        modem.push_ind(build_mipc(0, MIPC_SMS_NEW_IND, MIPC_TXID_UNSOL, [
            (0x0060, cstr("079101230405F604049101230000")),
            (0x0062, u8(0)),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_NEW_SMS and b"079101230405F604049101230000" in ebody

        st, _, _ = sc_call(cli, OP_SEND_SMS_ACK, seq, struct.pack("<iiiiiiii", 0, 31, 7, 0, 1, 0, 0, 0))
        seq += 1
        assert st == 0

        # 6. VoLTE/IMS Call lifecycle (MO Dial -> ALERTING/ACTIVE IND -> List -> Hangup -> MT Answer -> Hangup)
        ims_dial = struct.pack("<iiiiiiii64s", 0, 40, 8, 0, 0, 0, 0, 0, b"+15550199")
        st, _, body = sc_call(cli, OP_IMS_DIAL, seq, ims_dial)
        seq += 1
        assert st == 0
        _, _, _, herr, cidx, cst = struct.unpack_from("<iiiiii", body, 0)
        assert herr == 0 and cidx == 1 and cst == 2  # DIALING

        modem.calls[1]["state"] = 0  # ACTIVE
        modem.push_ind(build_mipc(0, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL, [
            (0x0070, u32(1)), (0x0071, u8(0)), (0x0072, u8(0)),
            (0x0073, u8(0)), (0x0075, u8(1)), (0x0077, u16(145)),
            (0x0078, cstr("+15550199")),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_IMS_CALL_STATE and len(ebody) == 1304
        assert struct.unpack_from("<I", ebody, 16)[0] == 1

        st, _, body = sc_call(cli, OP_IMS_GET_CALL_LIST, seq, req_base)
        seq += 1
        assert st == 0
        cnt = struct.unpack_from("<I", body, 16)[0]
        assert cnt == 1
        ci = struct.unpack_from("<iiiiiiii64s64s", body, 24)
        assert ci[0] == 1 and ci[2] == 0 and ci[5] == 1 and ci[7] == 145
        assert ci[8].split(b"\x00", 1)[0] == b"+15550199"

        st, _, _ = sc_call(cli, OP_IMS_HANGUP, seq, struct.pack("<iiii", 0, 41, 9, 1))
        seq += 1
        assert st == 0

        # MT incoming call #2 -> OP_IMS_ANSWER(arg0=0 VOICE callType) resolves call #2 -> hangup
        modem.calls[2] = {"index": 2, "dir": 1, "state": 4, "domain": 1, "number": "+15550188"}
        modem.push_ind(build_mipc(0, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL, [
            (0x0070, u32(2)), (0x0071, u8(1)), (0x0072, u8(4)),
            (0x0073, u8(0)), (0x0075, u8(1)), (0x0078, cstr("+15550188")),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_IMS_CALL_STATE and len(ebody) == 1304
        st, _, _ = sc_call(cli, OP_IMS_ANSWER, seq, struct.pack("<iiii", 0, 42, 10, 0))
        seq += 1
        assert st == 0 and modem.last_answered_idx == 2
        st, _, _ = sc_call(cli, OP_IMS_HANGUP, seq, struct.pack("<iiii", 0, 43, 11, 2))
        seq += 1
        assert st == 0

        # MT incoming call #3 -> OP_IMS_REJECT(call_index=0) resolves call #3
        modem.calls[3] = {"index": 3, "dir": 1, "state": 4, "domain": 1, "number": "+15550177"}
        modem.push_ind(build_mipc(0, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL, [
            (0x0070, u32(3)), (0x0071, u8(1)), (0x0072, u8(4)),
            (0x0073, u8(0)), (0x0075, u8(1)), (0x0078, cstr("+15550177")),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_IMS_CALL_STATE and len(ebody) == 1304
        st, _, _ = sc_call(cli, OP_IMS_REJECT, seq, struct.pack("<iiiiii", 0, 44, 11, 0, 0, 0))
        seq += 1
        assert st == 0 and modem.last_hangup_idx == 3

        # CS call EVT_CALL_STATE carries (in_call, domain=0) -> disconnect sends (0, 0)
        modem.push_ind(build_mipc(0, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL, [
            (0x0070, u32(1)), (0x0072, u8(0)), (0x0075, u8(0)),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_CALL_STATE and struct.unpack_from("<ii", ebody, 16) == (1, 0)
        modem.push_ind(build_mipc(0, MIPC_CALL_STATUS_IND, MIPC_TXID_UNSOL, [
            (0x0070, u32(1)), (0x0072, u8(6)), (0x0075, u8(0)),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_CALL_STATE and struct.unpack_from("<ii", ebody, 16) == (0, 0)

        # CS-only EVT_NET_REG tags ril_request=1
        modem.push_ind(build_mipc(0, MIPC_NW_REG_STATE_IND, MIPC_TXID_UNSOL, [
            (0x0041, u8(1)), (0x0042, u8(9)),
        ]))
        eop, ebody = sc_recv_evt(cli)
        assert eop == EVT_NET_REG and len(ebody) == 56
        assert struct.unpack_from("<i", ebody, 8)[0] == 1  # ril_request==1 (CS)

        # 7. XCAP + VoWiFi REGISTERED routing -> IWLAN, then IDLE restores cellular NR
        modem.push_ind(build_mipc(0, MIPC_WFC_REG_STATE_IND, MIPC_TXID_UNSOL, [
            (0x0001, u8(5)),  # WFC_STATE_REGISTERED
            (0x0002, u8(1)),  # registered=1
            (0x0003, u8(3)),  # WFC_RAT_IWLAN
            (0x0004, u8(1)),  # natt=1
            (0x0005, u64(0x1122334455667788)),
            (0x0006, u64(0x8877665544332211)),
            (0x0007, cstr("epdg.epc.mnc000.mcc460.pub.3gppnetwork.org")),
        ]))
        eop, _ = sc_recv_evt(cli)
        assert eop == EVT_IMS_REG

        st, _, body = sc_call(cli, OP_GET_XCAP_WFC, seq, struct.pack("<iiii", 0, 50, 12, 1))
        seq += 1
        assert st == 0
        _, _, _, herr, ims_reg, ims_tech, _, wfc_st, _, wfc_natt, x_ld, x_fl, x_cr, _ = (
            struct.unpack_from("<iiiiiiiiiiiIII", body, 0)
        )
        assert herr == 0 and ims_reg == 1 and ims_tech == 2 and wfc_st == 5 and wfc_natt == 1
        assert x_ld == 1 and (x_fl & 0x03) == 0x03 and x_cr == 1

        # WFC deregistration -> clears IWLAN and restores cellular NR (12)
        modem.push_ind(build_mipc(0, MIPC_WFC_REG_STATE_IND, MIPC_TXID_UNSOL, [
            (0x0001, u8(0)),  # WFC_STATE_IDLE
            (0x0002, u8(0)),  # registered=0
            (0x0003, u8(2)),  # WFC_RAT_NR
            (0x0004, u8(0)),
            (0x0005, u64(0)),
            (0x0006, u64(0)),
        ]))
        eop, _ = sc_recv_evt(cli)
        assert eop == EVT_IMS_REG
        st, _, body = sc_call(cli, OP_GET_XCAP_WFC, seq, struct.pack("<iiii", 0, 51, 12, 0))
        seq += 1
        assert st == 0
        _, _, _, herr, ims_reg2, ims_tech2, _, wfc_st2 = struct.unpack_from("<iiiiiiii", body, 0)
        assert herr == 0 and ims_reg2 == 0 and ims_tech2 == 0 and wfc_st2 == 0

        # 7b. Hot-disable isolation gate -> immediate disconnect & zero event leak -> re-enable
        flag_file.write_text("0\n", encoding="utf-8")
        st, _, body = sc_call(cli, OP_HELLO, seq, b"")
        seq += 1
        assert st == 0 and struct.unpack_from("<ii", body, 16) == (0, 0)
        modem.push_ind(build_mipc(0, MIPC_SMS_NEW_IND, MIPC_TXID_UNSOL, [
            (0x0060, cstr("079101230405F604049101230000")), (0x0062, u8(0)),
        ]))
        leaked = False
        try:
            sc_recv_evt(cli, timeout=0.25)
            leaked = True
        except socket.timeout:
            leaked = False
        assert not leaked, "unsolicited event leaked while hot-disabled"
        flag_file.write_text("1\n", encoding="utf-8")
        deadline_re = time.monotonic() + 2.0
        while time.monotonic() < deadline_re:
            st, _, _ = sc_call(cli, OP_GET_SIGNAL, seq, req_base)
            seq += 1
            if st == 0:
                break
            time.sleep(0.03)
        assert st == 0, "bridge failed to reconnect after hot re-enable"

        # 7c. Multi-client burst connect (15 extra clients -> total 16) & clean teardown
        burst = []
        try:
            for _ in range(15):
                cs = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                cs.settimeout(2.0)
                cs.connect(str(hril_sock))
                burst.append(cs)
            st_b, _, body_b = sc_call(burst[-1], OP_HELLO, 9001, b"")
            assert st_b == 0 and struct.unpack_from("<ii", body_b, 16) == (1, 1)
        finally:
            for cs in burst:
                cs.close()
        # Allow bridge poll loop to observe EOF and close burst sockets cleanly
        st, _, _ = sc_call(cli, OP_HELLO, seq, b"")
        seq += 1
        assert st == 0
        time.sleep(0.05)

        # 8. Malformed response Fail-Closed + Timeout Fail-Closed + bad northbound frame
        modem.inject_bad_next = True
        st, _, body = sc_call(cli, OP_GET_SIGNAL, seq, req_base)
        seq += 1
        assert st < 0 and struct.unpack_from("<i", body, 12)[0] == 6  # INVALID_RESPONSE

        modem.drop_reply_next = True
        st, _, body = sc_call(cli, OP_GET_SIGNAL, seq, req_base)
        seq += 1
        assert st < 0 and struct.unpack_from("<i", body, 12)[0] == 4  # CMD_SEND_FAILURE (-ETIMEDOUT)

        # Verify next normal RPC recovers cleanly after timeout
        st, _, body = sc_call(cli, OP_GET_SIGNAL, seq, req_base)
        seq += 1
        assert st == 0 and struct.unpack_from("<i", body, 12)[0] == 0

        cli.sendall(b"\xDE\xAD\xBE\xEF" * 6)
        raw_bad = cli.recv(256)
        _, _, _, _, _, _, _, bad_st, _ = struct.unpack_from("<IHBBHHIiI", raw_bad, 0)
        assert bad_st < 0

        # 9. Steady-state poll(-1) zero busy-wait check & fd leak check
        fds_before = len(os.listdir(f"/proc/{p_br.pid}/fd"))
        w1 = sample_wakeups(p_br, Path("bridge.stats"))
        time.sleep(0.5)
        w2 = sample_wakeups(p_br, Path("bridge.stats"))
        assert w2 - w1 == 1, f"busy-wait detected: w1={w1}, w2={w2}"

        # 10. openmipcd drop -> Fail-Closed -> restart -> clean reconnect & re-subscribe
        stop_proc(p_mipc, "openmipcd_before_drop")
        deadline = time.monotonic() + 2.0
        dropped = False
        while time.monotonic() < deadline:
            st, _, _ = sc_call(cli, OP_GET_SIGNAL, seq, req_base)
            seq += 1
            if st < 0:
                dropped = True
                break
            time.sleep(0.02)
        assert dropped, "bridge did not fail-closed on openmipcd drop"

        p_mipc = subprocess.Popen(
            [str(openmipcd), "--dev", f"unix:{modem_sock}", "--ipc-sock", str(mipc_sock),
             "--stats-file", "mipc.stats", "--reconnect-ms", "50"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        wait_sock(mipc_sock)
        recovered = False
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            st, _, _ = sc_call(cli, OP_GET_SIGNAL, seq, req_base)
            seq += 1
            if st == 0:
                recovered = True
                break
            time.sleep(0.05)
        assert recovered, "bridge failed to reconnect after openmipcd restart"

        sample_wakeups(p_br, Path("bridge.stats"))
        kv = read_kv(Path("bridge.stats"))
        assert int(kv["link_drops"]) >= 1 and int(kv["reconnects"]) >= 1, kv
        fds_after = len(os.listdir(f"/proc/{p_br.pid}/fd"))
        assert fds_after == fds_before, f"bridge fd leak: {fds_before} -> {fds_after}"

        # 11. One-shot CLI RPC verification against live openmipcd
        for subcmd in [
            ["status", "--mipc-sock", str(mipc_sock), "--enable-flag", str(flag_file), "--json"],
            ["sim-status", "--mipc-sock", str(mipc_sock), "--enable-flag", str(flag_file), "--json"],
            ["signal", "--mipc-sock", str(mipc_sock), "--enable-flag", str(flag_file), "--json"],
            ["reg-state", "--mipc-sock", str(mipc_sock), "--enable-flag", str(flag_file), "--json"],
            ["xcap-status", "--mipc-sock", str(mipc_sock), "--enable-flag", str(flag_file),
             "--xml-file", str(xcap_xml), "--wfc-state", "registered", "--json"],
        ]:
            cp = subprocess.run([str(bridge_bin), *subcmd],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            assert cp.returncode == 0, f"CLI {subcmd} failed: {cp.stdout} {cp.stderr}"
            j = json.loads(cp.stdout)
            assert j["ok"] is True, j

        return {
            "wakeups_delta_idle": w2 - w1,
            "fd_before": fds_before,
            "fd_after": fds_after,
            "link_drops": int(kv["link_drops"]),
            "reconnects": int(kv["reconnects"]),
            "evts_broadcast": int(kv["evts_broadcast"]),
        }
    finally:
        cli.close()
        stop_proc(p_br, "openmipc-hril-bridge")
        stop_proc(p_mipc, "openmipcd")
        modem.stop()


def test_gray_toggle_posix(toggle_script: Path, bin_dir: dict[str, Path], wd: Path) -> dict:
    td = (wd / "toggle_test").resolve()
    td.mkdir(parents=True, exist_ok=True)

    # 1. sh -n syntax check
    syn = subprocess.run(["sh", "-n", str(toggle_script)],
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert syn.returncode == 0, f"sh -n failed: {syn.stderr}"

    # 2. Poisoned PATH check (dirname, basename, awk, sed, tr, readlink, realpath, usleep)
    poison = td / "poison_bin"
    poison.mkdir(parents=True, exist_ok=True)
    for bad_tool in ("dirname", "basename", "awk", "sed", "tr", "readlink", "realpath", "usleep"):
        tp = poison / bad_tool
        tp.write_text(f"#!/bin/sh\necho POISON_TOOL_HIT:{bad_tool} >&2\nexit 99\n", encoding="utf-8")
        tp.chmod(0o755)

    env_poison = dict(os.environ)
    env_poison["PATH"] = f"{poison}:/usr/bin:/bin"
    env_poison["FORCE_DRY_RUN"] = "1"

    sysroot = td / "sysroot"
    (sysroot / "proc").mkdir(parents=True, exist_ok=True)
    (sysroot / "dev").mkdir(parents=True, exist_ok=True)

    for argv in [
        ["sh", str(toggle_script), "status", "--sysroot", str(sysroot)],
        ["sh", str(toggle_script), "enable", "--mode", "selftest", "--sysroot", str(sysroot)],
        ["sh", str(toggle_script), "enable", "--mode", "live", "--enable-hril-bridge",
         "--sysroot", str(sysroot)],
        ["sh", str(toggle_script), "rollback", "--sysroot", str(sysroot)],
    ]:
        p = subprocess.run(argv, env=env_poison, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        assert p.returncode == 0, f"poisoned {argv} rc={p.returncode}\nout={p.stdout}\nerr={p.stderr}"
        assert "POISON_TOOL_HIT" not in p.stderr and "POISON_TOOL_HIT" not in p.stdout, p.stderr
        assert "GRAY_RESULT=OK" in p.stdout, p.stdout

    # 3. Full isolated --sysroot selftest + live --dev-none --enable-hril-bridge + rollback (still poisoned PATH!)
    env_live = dict(os.environ)
    env_live["PATH"] = f"{poison}:/usr/bin:/bin"
    env_live.pop("FORCE_DRY_RUN", None)

    common = [
        "--sysroot", str(sysroot),
        "--sock-dir", "s",
        "--mipc-bin", str(bin_dir["openmipcd"].resolve()),
        "--thinmd-bin", str(bin_dir["openthinmdd"].resolve()),
        "--speech-bin", str(bin_dir["openspeechcccid"].resolve()),
        "--ctl-bin", str(bin_dir["ctl"].resolve()),
        "--bridge-bin", str(bin_dir["bridge"].resolve()),
    ]
    p_st = subprocess.run(["sh", str(toggle_script.resolve()), "enable", "--mode", "selftest", *common],
                          cwd=str(td), env=env_live, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p_st.returncode == 0 and "ctl_selftest=pass" in p_st.stdout and "bridge_selftest=pass" in p_st.stdout, (
        p_st.stdout + p_st.stderr
    )
    assert "POISON_TOOL_HIT" not in p_st.stderr

    p_rb1 = subprocess.run(["sh", str(toggle_script.resolve()), "rollback", *common],
                           cwd=str(td), env=env_live, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p_rb1.returncode == 0 and "GRAY_RESULT=OK" in p_rb1.stdout

    p_lv = subprocess.run(
        ["sh", str(toggle_script.resolve()), "enable", "--mode", "live", "--dev-none",
         "--enable-hril-bridge", "--wait-start-ms", "200", *common],
        cwd=str(td), env=env_live, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert p_lv.returncode == 0 and "GRAY_RESULT=OK action=enable mode=live state=active" in p_lv.stdout, (
        p_lv.stdout + p_lv.stderr
    )
    p_qs = subprocess.run(["sh", str(toggle_script.resolve()), "status", *common],
                          cwd=str(td), env=env_live, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p_qs.returncode == 0 and "daemons_alive=3" in p_qs.stdout and "bridge_alive=1" in p_qs.stdout, p_qs.stdout

    p_rb2 = subprocess.run(["sh", str(toggle_script.resolve()), "rollback", *common],
                           cwd=str(td), env=env_live, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p_rb2.returncode == 0 and "GRAY_RESULT=OK action=rollback state=restored" in p_rb2.stdout
    assert "POISON_TOOL_HIT" not in p_rb2.stderr

    # 4. Custom --hril-sock in new parent dir + multi-trailing-slash paths under poisoned PATH
    common_custom = [
        "--sysroot", str(sysroot) + "///",
        "--sock-dir", "s///",
        "--hril-sock", "custom_hril_dir/h.sock",
        "--mipc-bin", str(bin_dir["openmipcd"].resolve()),
        "--thinmd-bin", str(bin_dir["openthinmdd"].resolve()),
        "--speech-bin", str(bin_dir["openspeechcccid"].resolve()),
        "--ctl-bin", str(bin_dir["ctl"].resolve()),
        "--bridge-bin", str(bin_dir["bridge"].resolve()),
    ]
    p_lv2 = subprocess.run(
        ["sh", str(toggle_script.resolve()), "enable", "--mode", "live", "--dev-none",
         "--enable-hril-bridge", "--wait-start-ms", "200", *common_custom],
        cwd=str(td), env=env_live, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert p_lv2.returncode == 0 and "GRAY_RESULT=OK action=enable mode=live state=active" in p_lv2.stdout, (
        p_lv2.stdout + p_lv2.stderr
    )
    assert (td / "custom_hril_dir/h.sock").exists(), "custom --hril-sock parent dir/socket missing"
    p_rb3 = subprocess.run(["sh", str(toggle_script.resolve()), "rollback", *common_custom],
                           cwd=str(td), env=env_live, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    assert p_rb3.returncode == 0 and "GRAY_RESULT=OK action=rollback state=restored" in p_rb3.stdout
    assert "POISON_TOOL_HIT" not in p_lv2.stderr and "POISON_TOOL_HIT" not in p_rb3.stderr

    return {"sh_n": True, "poisoned_path_hits": 0, "selftest_dual_pass": True,
            "live_4daemon_pass": True, "custom_hril_sock_dir_pass": True}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bridge-clang", required=True)
    ap.add_argument("--bridge-gcc", required=True)
    ap.add_argument("--bridge-asan", required=True)
    ap.add_argument("--openmipcd", required=True)
    ap.add_argument("--openmipcd-asan", required=True)
    ap.add_argument("--openthinmdd", required=True)
    ap.add_argument("--openspeechcccid", required=True)
    ap.add_argument("--ctl", required=True)
    ap.add_argument("--toggle-script", required=True)
    ap.add_argument("--work-dir", required=True)
    args = ap.parse_args()

    wd = Path(args.work_dir).resolve()
    wd.mkdir(parents=True, exist_ok=True)

    test_cli_binaries(
        {
            "clang": Path(args.bridge_clang),
            "gcc": Path(args.bridge_gcc),
            "asan": Path(args.bridge_asan),
        },
        wd,
    )
    res_prod = test_full_state_machine_e2e(
        Path(args.openmipcd), Path(args.bridge_clang), wd, "prod"
    )
    res_asan = test_full_state_machine_e2e(
        Path(args.openmipcd_asan), Path(args.bridge_asan), wd, "asan"
    )
    res_toggle = test_gray_toggle_posix(
        Path(args.toggle_script),
        {
            "openmipcd": Path(args.openmipcd),
            "openthinmdd": Path(args.openthinmdd),
            "openspeechcccid": Path(args.openspeechcccid),
            "ctl": Path(args.ctl),
            "bridge": Path(args.bridge_clang),
        },
        wd,
    )

    summary = {
        "prod_e2e": res_prod,
        "asan_e2e": res_asan,
        "gray_toggle_posix": res_toggle,
    }
    print(json.dumps(summary, indent=2))
    print("HRIL_BRIDGE_L3_E2E_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
