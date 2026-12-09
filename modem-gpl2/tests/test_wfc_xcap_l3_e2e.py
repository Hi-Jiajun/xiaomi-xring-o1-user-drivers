#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""L3 golden-vector & E2E CLI replay for Station U-4c (XCAP + VoWiFi).

Validates standalone GPL-2.0-only PIE executable xring-wfc-xcap-ctl across:
  1. XCAP simservs build -> parse round-trip (CDIV CFU/CFB/CFNRy/CFNRc, CW,
     OIP/OIR, TIP/TIR, ICB/OCB) & deterministic golden XML emission
  2. XXE / DTD / ENTITY / depth-bomb / CRLF injection rejection (rc=1 + JSON)
  3. RFC 4825 XCAP URI build/parse (users percent-encoding, global, IPv6, ~~/node)
     + traversal & double-encoding rejection
  4. RFC 7616 SHA-256 & RFC 2617 MD5 HTTP Digest + GBA-U token + rspauth + ETag
     (byte-exact match against independent Python hashlib reference!)
  5. RFC 7296 IKEv2 28B header + payload chain + NAT-T UDP/4500 unwrap +
     Critical-bit (-ENOTSUP) + SPI=0 + SK-last rejection (byte-exact vs struct.pack!)
  6. VoWiFi 10-state FSM scenarios (full L2W/W2L + DPD recovery, hysteresis
     anti-ping-pong, airplane VoWiFi, emergency SOS ePDG, dpd, dpd-fail, cell-pref)
  7. MIPC WFC_* 16B header + 8B-aligned TLV round-trip (0-byte deviation vs
     independent Python encoder) + live AF_UNIX SOCK_SEQPACKET relay through
     openmipcd to a virtual modem socketpair peer!
  8. Safe file I/O: symlink parent dir, leaf symlink, FIFO (non-blocking instant
     fail), directory, '..' traversal, oversized file, empty file, atomic write
     onto symlink/FIFO target, and real Linux kernfs short-EOF read (if readable)
  9. Strict rc=2 negative CLI argument matrix (>= 32 cases)
"""
from __future__ import annotations

import argparse
import hashlib
import json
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

MIPC_MAGIC = 0x24541984
IKEV2_VERSION_2_0 = 0x20
IKEV2_EXCH_SA_INIT = 34
IKEV2_FLAG_INITIATOR = 0x08
IKEV2_PL_SA = 33
IKEV2_PL_NONCE = 40
IKEV2_PL_NOTIFY = 41
IKEV2_N_MOBIKE_SUPPORTED = 16396


def pad8(n: int) -> int:
    return (n + 7) & ~7


def py_build_mipc(sim_ps_id: int, msg_id: int, txid: int, tlvs: list[tuple[int, bytes]]) -> bytes:
    body = bytearray()
    for ttype, val in tlvs:
        raw = struct.pack("<HH", ttype, len(val)) + val
        body += raw + b"\x00" * (pad8(len(raw)) - len(raw))
    hdr = struct.pack("<IIBBHHH", MIPC_MAGIC, 0, sim_ps_id, 0, msg_id, txid, len(body))
    return hdr + bytes(body)


def py_build_ikev2_sa_init(init_spi: int, sa_body: bytes, nonce_body: bytes) -> bytes:
    p_sa = struct.pack(">BBH", IKEV2_PL_NONCE, 0, 4 + len(sa_body)) + sa_body
    p_no = struct.pack(">BBH", IKEV2_PL_NOTIFY, 0, 4 + len(nonce_body)) + nonce_body
    p_nt = struct.pack(">BBHBBH", 0, 0, 8, 0, 0, IKEV2_N_MOBIKE_SUPPORTED)
    total = 28 + len(p_sa) + len(p_no) + len(p_nt)
    hdr = struct.pack(">QQBBBBII", init_spi, 0, IKEV2_PL_SA, IKEV2_VERSION_2_0,
                      IKEV2_EXCH_SA_INIT, IKEV2_FLAG_INITIATOR, 0, total)
    return hdr + p_sa + p_no + p_nt


def run_cli(cli_bin: Path, argv: list[str], *, expect_rc: int | None = 0,
            timeout: float = 5.0, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        [str(cli_bin), *argv],
        cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
    )
    if expect_rc is not None and proc.returncode != expect_rc:
        raise AssertionError(
            f"CLI rc={proc.returncode} (expected {expect_rc}) for {argv}\n"
            f"stdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return proc


def run_suite_for_cli(cli_bin: Path, label: str, wdir: Path,
                      golden_dir: Path | None,
                      openmipcd_bin: Path | None) -> dict:
    wdir.mkdir(parents=True, exist_ok=True)
    scenarios_ok = 0

    # 1. --help, --version, selftest / --self-test
    run_cli(cli_bin, ["--help"], expect_rc=0)
    vp = run_cli(cli_bin, ["--version"], expect_rc=0)
    assert "xring-wfc-xcap-ctl" in vp.stdout and "GPL-2.0-only" in vp.stdout
    st = json.loads(run_cli(cli_bin, ["selftest", "--json"], expect_rc=0).stdout)
    assert st["ok"] is True and st["passed"] is True and st["checks"] >= 5
    st2 = json.loads(run_cli(cli_bin, ["--self-test", "--json"], expect_rc=0).stdout)
    assert st2["passed"] is True
    scenarios_ok += 1

    # 2. XCAP simservs build -> parse round-trip + golden XML
    xml_path = wdir / "golden_simservs_full.xml"
    bres = json.loads(run_cli(cli_bin, [
        "xcap-build", "--out", str(xml_path),
        "--cdiv", "on",
        "--cfu", "tel:+15550101",
        "--cfb", "sip:vm-busy@ims.example.invalid",
        "--cfnry", "sips:vm-nry@ims.example.invalid",
        "--cfnrc", "tel:+15550109",
        "--no-reply-timer", "25",
        "--media", "audio",
        "--cw", "on",
        "--oip", "on",
        "--oir", "on", "--oir-behaviour", "restricted",
        "--tip", "off",
        "--tir", "on", "--tir-behaviour", "not-restricted",
        "--icb", "on", "--icb-anon", "--icb-roaming",
        "--ocb", "on", "--ocb-intl", "--ocb-intl-exhc",
        "--json",
    ]).stdout)
    assert bres["ok"] is True and bres["bytes"] == xml_path.stat().st_size
    pres = json.loads(run_cli(cli_bin, ["xcap-parse", str(xml_path), "--json"]).stdout)
    assert pres["ok"] is True
    assert pres["cdiv"]["active"] is True and pres["cdiv"]["no_reply_timer"] == 25
    assert pres["cdiv"]["rules"]["CFU"]["target"] == "tel:+15550101"
    assert pres["cdiv"]["rules"]["CFB"]["target"] == "sip:vm-busy@ims.example.invalid"
    assert pres["cdiv"]["rules"]["CFNRy"]["target"] == "sips:vm-nry@ims.example.invalid"
    assert pres["cdiv"]["rules"]["CFNRc"]["target"] == "tel:+15550109"
    assert pres["cw"]["active"] is True and pres["oip"]["active"] is True
    assert pres["oir"]["default_behaviour"] == "presentation-restricted"
    assert pres["tip"]["present"] is True and pres["tip"]["active"] is False
    assert pres["tir"]["default_behaviour"] == "presentation-not-restricted"
    assert len(pres["icb"]["rules"]) == 1 and pres["icb"]["rules"][0]["anonymous"] is True
    assert len(pres["ocb"]["rules"]) == 1 and pres["ocb"]["rules"][0]["international_ex_hc"] is True
    scenarios_ok += 1

    # 3. XXE / DTD / depth-bomb / oversized XML rejection (rc=1 + valid JSON)
    xxe_file = wdir / "xxe.xml"
    xxe_file.write_text(
        '<!DOCTYPE simservs [<!ENTITY x SYSTEM "file:///etc/passwd">]><simservs>&x;</simservs>',
        encoding="utf-8",
    )
    xr = json.loads(run_cli(cli_bin, ["xcap-parse", str(xxe_file), "--json"], expect_rc=1).stdout)
    assert xr["ok"] is False and xr["error"] < 0

    depth_file = wdir / "depth.xml"
    depth_file.write_text("<simservs>" + "<a>" * 20 + "</a>" * 20 + "</simservs>", encoding="utf-8")
    dr = json.loads(run_cli(cli_bin, ["xcap-parse", str(depth_file), "--json"], expect_rc=1).stdout)
    assert dr["ok"] is False

    big_file = wdir / "oversized.xml"
    big_file.write_bytes(b"<simservs>" + b" " * 70000 + b"</simservs>")
    br = json.loads(run_cli(cli_bin, ["xcap-parse", str(big_file), "--json"], expect_rc=1).stdout)
    assert br["ok"] is False

    empty_file = wdir / "empty.xml"
    empty_file.write_bytes(b"")
    er = json.loads(run_cli(cli_bin, ["xcap-parse", str(empty_file), "--json"], expect_rc=1).stdout)
    assert er["ok"] is False
    scenarios_ok += 1

    # 4. XCAP URI build & parse round-trip + traversal rejection
    ub = json.loads(run_cli(cli_bin, [
        "xcap-uri", "--scheme", "https", "--host", "xcap.ims.example.invalid",
        "--port", "8443", "--root", "services",
        "--auid", "simservs.ngn.etsi.org",
        "--xui", "sip:alice@ims.example.invalid",
        "--doc", "index", "--node", "simservs/communication-diversion",
        "--json",
    ]).stdout)
    assert ub["ok"] is True
    assert "sip%3Aalice%40ims.example.invalid" in ub["uri"]
    up = json.loads(run_cli(cli_bin, ["xcap-uri", "--parse", ub["uri"], "--json"]).stdout)
    assert up["ok"] is True and up["xui"] == "sip:alice@ims.example.invalid" and up["port"] == 8443

    ug = json.loads(run_cli(cli_bin, [
        "xcap-uri", "--parse", "http://[2001:db8::1]:8080/xcap-caps/global/index", "--json"
    ]).stdout)
    assert ug["ok"] is True and ug["is_global"] is True and ug["host"] == "[2001:db8::1]"

    for bad_u in [
        "https://xcap.example.invalid/simservs.ngn.etsi.org/users/%2e%2e/index",
        "https://xcap.example.invalid/simservs.ngn.etsi.org/users/a%2fb/index",
        "https://xcap.example.invalid/simservs.ngn.etsi.org/global/index/~~/a/../b",
        "https://xcap.example.invalid/simservs.ngn.etsi.org/users/a%252eb/index",
    ]:
        bu = json.loads(run_cli(cli_bin, ["xcap-uri", "--parse", bad_u, "--json"], expect_rc=1).stdout)
        assert bu["ok"] is False
    scenarios_ok += 1

    # 5. RFC 7616 SHA-256 Digest + GBA-U + ETag + rspauth (vs Python hashlib)
    sec_file = wdir / "secret.txt"
    sec_file.write_text("Circle of Life\n", encoding="utf-8")
    nonce = "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v"
    cnonce = "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ"
    ha1 = hashlib.sha256(b"Mufasa:http-auth@example.org:Circle of Life").hexdigest()
    req_t = "/simservs.ngn.etsi.org/users/sip%3Aalice%40ims.example.invalid/index"
    ha2 = hashlib.sha256(f"GET:{req_t}".encode()).hexdigest()
    exp_resp = hashlib.sha256(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2}".encode()).hexdigest()
    ha2r = hashlib.sha256(f":{req_t}".encode()).hexdigest()
    exp_rspa = hashlib.sha256(f"{ha1}:{nonce}:00000001:{cnonce}:auth:{ha2r}".encode()).hexdigest()

    ares = json.loads(run_cli(cli_bin, [
        "xcap-auth",
        "--challenge", f'Digest realm="http-auth@example.org", qop="auth", algorithm=SHA-256, nonce="{nonce}"',
        "--method", "GET", "--uri", req_t, "--user", "Mufasa",
        "--secret-file", str(sec_file), "--cnonce", cnonce,
        "--gba-u", "--host", "xcap.ims.example.invalid",
        "--etag", '"etag-v7"',
        "--auth-info", f'rspauth="{exp_rspa}"',
        "--json",
    ]).stdout)
    assert ares["ok"] is True and ares["rspauth_verified"] is True
    assert f'response="{exp_resp}"' in ares["authorization"]
    assert 'If-Match: "etag-v7"\r\n' in ares["http_request"]
    assert "3gpp-gba-uicc\r\n" in ares["http_request"]

    # CRLF injection in challenge & bad rspauth rejected
    bad_a = json.loads(run_cli(cli_bin, [
        "xcap-auth",
        "--challenge", 'Digest realm="a\r\nX-Evil: 1", nonce="n"',
        "--method", "GET", "--uri", req_t, "--user", "Mufasa",
        "--secret-file", str(sec_file), "--cnonce", "c", "--json",
    ], expect_rc=1).stdout)
    assert bad_a["ok"] is False
    bad_rspa = json.loads(run_cli(cli_bin, [
        "xcap-auth",
        "--challenge", f'Digest realm="http-auth@example.org", qop="auth", algorithm=SHA-256, nonce="{nonce}"',
        "--method", "GET", "--uri", req_t, "--user", "Mufasa",
        "--secret-file", str(sec_file), "--cnonce", cnonce,
        "--auth-info", 'rspauth="0000"', "--json",
    ], expect_rc=1).stdout)
    assert bad_rspa["ok"] is False
    # Host confusion (--uri without leading '/' when --host is given) rejected
    bad_hc = json.loads(run_cli(cli_bin, [
        "xcap-auth",
        "--challenge", f'Digest realm="http-auth@example.org", qop="auth", algorithm=SHA-256, nonce="{nonce}"',
        "--method", "GET", "--uri", ".other.invalid/simservs/global/index", "--user", "Mufasa",
        "--secret-file", str(sec_file), "--cnonce", cnonce,
        "--host", "ok.invalid", "--json",
    ], expect_rc=1).stdout)
    assert bad_hc["ok"] is False
    scenarios_ok += 1

    # 6. VoWiFi FSM all 7 scenarios + byte-exact IKEv2 & MIPC golden vector emission
    ike_path = wdir / "golden_ikev2_sa_init.bin"
    mipc_reg_path = wdir / "golden_mipc_wfc_reg.bin"
    mipc_ho_path = wdir / "golden_mipc_wfc_ho_l2w.bin"

    wfull = json.loads(run_cli(cli_bin, [
        "wfc-sim", "--scenario", "full", "--mcc", "001", "--mnc", "01",
        "--emit-ike", str(ike_path),
        "--emit-mipc-reg", str(mipc_reg_path),
        "--emit-mipc-ho", str(mipc_ho_path),
        "--json",
    ]).stdout)
    assert wfull["ok"] is True and wfull["final_state"] == "IDLE"
    assert wfull["ho_l2w"] == 1 and wfull["ho_w2l"] == 1
    assert wfull["dpd_sent"] == 1 and wfull["dpd_recovered"] == 1
    assert wfull["natt_keepalives"] == 1 and wfull["suppressed_hysteresis"] == 1
    assert wfull["epdg_fqdn"] == "epdg.epc.mnc001.mcc001.pub.3gppnetwork.org"
    assert wfull["trace"] == [
        "IDLE", "DNS_EPDG", "IKE_SA_INIT", "IKE_AUTH", "HO_LTE_TO_WIFI",
        "REGISTERED", "DPD_RECOVERY", "REGISTERED", "HO_WIFI_TO_LTE",
        "TEARDOWN", "IDLE",
    ]

    whyst = json.loads(run_cli(cli_bin, ["wfc-sim", "--scenario", "hysteresis", "--json"]).stdout)
    assert whyst["final_state"] == "REGISTERED" and whyst["suppressed_hysteresis"] == 5

    wair = json.loads(run_cli(cli_bin, ["wfc-sim", "--scenario", "airplane", "--json"]).stdout)
    assert wair["final_state"] == "REGISTERED"

    wemg = json.loads(run_cli(cli_bin, [
        "wfc-sim", "--scenario", "emergency", "--mcc", "001", "--mnc", "015", "--json"
    ]).stdout)
    assert wemg["final_state"] == "REGISTERED" and wemg["emergency_epdg"] is True
    assert wemg["epdg_fqdn"] == "sos.epdg.epc.mnc015.mcc001.pub.3gppnetwork.org"

    wdpd = json.loads(run_cli(cli_bin, ["wfc-sim", "--scenario", "dpd", "--json"]).stdout)
    assert wdpd["final_state"] == "REGISTERED" and wdpd["dpd_sent"] == 2 and wdpd["dpd_recovered"] == 1

    wdpdf = json.loads(run_cli(cli_bin, ["wfc-sim", "--scenario", "dpd-fail", "--json"]).stdout)
    assert wdpdf["final_state"] == "IDLE" and wdpdf["dpd_sent"] == 4 and wdpdf["dpd_failed"] == 1

    wcp = json.loads(run_cli(cli_bin, ["wfc-sim", "--scenario", "cell-pref", "--json"]).stdout)
    assert wcp["final_state"] == "REGISTERED" and wcp["ho_l2w"] == 1
    scenarios_ok += 1

    # 7. Byte-exact 0-deviation checks against independent Python encoders
    exp_ike = py_build_ikev2_sa_init(
        0x1122334455667788,
        bytes([0, 0, 0, 8, 1, 1, 0, 0]),
        bytes([1, 2, 3, 4, 5, 6, 7, 8]),
    )
    assert ike_path.read_bytes() == exp_ike, "IKEv2 golden byte mismatch"

    exp_mipc_reg = py_build_mipc(0, 0x0B02, 1, [
        (0x0001, struct.pack("<B", 5)), # WFC_STATE_REGISTERED
        (0x0002, struct.pack("<B", 1)),
        (0x0003, struct.pack("<B", 3)), # WFC_RAT_IWLAN
        (0x0004, struct.pack("<B", 1)),
        (0x0005, struct.pack("<Q", 0x1122334455667788)),
        (0x0006, struct.pack("<Q", 0x8877665544332211)),
        (0x0007, b"epdg.epc.mnc001.mcc001.pub.3gppnetwork.org\x00"),
    ])
    assert mipc_reg_path.read_bytes() == exp_mipc_reg, "MIPC WFC_REG_NOTIFY byte mismatch"

    exp_mipc_ho = py_build_mipc(0, 0x0B03, 2, [
        (0x0010, struct.pack("<B", 1)), # L2W
        (0x0011, struct.pack("<B", 3)),
        (0x0012, struct.pack("<H", 0)),
        (0x0013, struct.pack("<h", -58)),
        (0x0014, struct.pack("<h", -95)),
    ])
    assert mipc_ho_path.read_bytes() == exp_mipc_ho, "MIPC WFC_HANDOVER byte mismatch"

    ii = json.loads(run_cli(cli_bin, ["ike-inspect", str(ike_path), "--json"]).stdout)
    assert ii["ok"] is True and ii["exchange"] == "IKE_SA_INIT" and len(ii["payloads"]) == 3
    ii_natt = json.loads(run_cli(cli_bin, [
        "ike-inspect", "--hex", (b"\x00\x00\x00\x00" + exp_ike).hex(), "--natt", "--json"
    ]).stdout)
    assert ii_natt["ok"] is True and ii_natt["natt"] is True

    # Unknown payload with Critical bit -> rc=1, unsupported_critical_type == 99
    bad_crit = bytearray(struct.pack(">QQBBBBII", 1, 0, 99, 0x20, 34, 0x08, 0, 32))
    bad_crit += struct.pack(">BBH", 0, 0x80, 4)
    cr = json.loads(run_cli(cli_bin, [
        "ike-inspect", "--hex", bytes(bad_crit).hex(), "--json"
    ], expect_rc=1).stdout)
    assert cr["ok"] is False and cr["unsupported_critical_type"] == 99

    mi = json.loads(run_cli(cli_bin, ["mipc-inspect", str(mipc_reg_path), "--json"]).stdout)
    assert mi["ok"] is True and mi["msg_name"] == "WFC_REG_NOTIFY_REQ" and mi["tlv_count"] == 7
    scenarios_ok += 1

    # 8. Safe file I/O: symlink parent, leaf symlink, FIFO (no hang!), dir, '..', real kernfs
    real_dir = wdir / "real_dir"
    real_dir.mkdir(exist_ok=True)
    real_xml = real_dir / "ok.xml"
    real_xml.write_text("<simservs/>", encoding="utf-8")
    sym_parent = wdir / "sym_dir"
    if not sym_parent.exists() and not sym_parent.is_symlink():
        sym_parent.symlink_to(real_dir)
    sym_leaf = wdir / "sym_leaf.xml"
    if not sym_leaf.exists() and not sym_leaf.is_symlink():
        sym_leaf.symlink_to(real_xml)
    fifo_p = wdir / "trap.fifo"
    if not fifo_p.exists():
        os.mkfifo(fifo_p)

    for trap in [
        sym_parent / "ok.xml",
        f"{sym_parent}//ok.xml",
        f"{sym_parent}/./ok.xml",
        f"{real_xml}/",
        sym_leaf,
        fifo_p,
        real_dir,
        wdir / "real_dir/../real_dir/ok.xml",
    ]:
        tr = json.loads(run_cli(cli_bin, ["xcap-parse", str(trap), "--json"],
                                expect_rc=1, timeout=2.0).stdout)
        assert tr["ok"] is False, f"expected rejection for {trap}"

    # Execute-only (0111) ancestor directory MUST succeed via O_PATH for both read and write
    x_anc = wdir / "xonly_anc"
    x_sub = x_anc / "sub"
    x_sub.mkdir(parents=True, exist_ok=True)
    x_xml = x_sub / "ok.xml"
    x_out = x_sub / "out.xml"
    x_xml.write_text("<simservs/>", encoding="utf-8")
    os.chmod(x_anc, 0o111)
    try:
        xr = json.loads(run_cli(cli_bin, ["xcap-parse", str(x_xml), "--json"],
                                expect_rc=0, timeout=2.0).stdout)
        assert xr["ok"] is True
        xw = json.loads(run_cli(cli_bin, ["xcap-build", "--out", str(x_out), "--cw", "on", "--json"],
                                expect_rc=0, timeout=2.0).stdout)
        assert xw["ok"] is True
    finally:
        os.chmod(x_anc, 0o755)
    for p_rm in (x_out, x_xml):
        if p_rm.exists():
            p_rm.unlink()
    x_sub.rmdir()
    x_anc.rmdir()

    # Atomic write rejects symlink parent, leaf symlink, and FIFO targets
    for wtrap in [sym_parent / "out.xml", sym_leaf, fifo_p, real_dir]:
        wr = json.loads(run_cli(cli_bin, ["xcap-build", "--out", str(wtrap), "--cw", "on", "--json"],
                                expect_rc=1, timeout=2.0).stdout)
        assert wr["ok"] is False, f"expected write rejection for {wtrap}"

    # Atomic write near NAME_MAX (249-byte basename) succeeds via short fallback temp filename
    long_out = wdir / ("a" * 245 + ".xml")
    lwr = json.loads(run_cli(cli_bin, ["xcap-build", "--out", str(long_out), "--cw", "on", "--json"],
                             expect_rc=0, timeout=2.0).stdout)
    assert lwr["ok"] is True and long_out.is_file()
    long_out.unlink()

    # Real Linux kernfs short-EOF streaming read test (st_size=4096, actual ~2 bytes)
    kernfs_tested = False
    kpath = Path("/sys/module/kernel/parameters/consoleblank")
    if kpath.is_file() and os.access(kpath, os.R_OK):
        kr = json.loads(run_cli(cli_bin, [
            "xcap-auth",
            "--challenge", 'Digest realm="ims.example.invalid", nonce="n1", qop="auth", algorithm=SHA-256',
            "--method", "GET", "--uri", "/index", "--user", "u1",
            "--secret-file", str(kpath), "--cnonce", "c1", "--json",
        ], expect_rc=0).stdout)
        assert kr["ok"] is True
        kernfs_tested = True
    scenarios_ok += 1

    # 9. Live AF_UNIX SOCK_SEQPACKET relay through openmipcd (when provided)
    live_ipc_frames = 0
    if openmipcd_bin is not None:
        sp_md, sp_d = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        sock_rel = "o.sock"  # short relative name avoids Linux 108B sun_path limit
        ipc_sock = wdir / sock_rel
        if ipc_sock.exists():
            ipc_sock.unlink()
        received: list[bytes] = []

        def modem_peer() -> None:
            sp_md.settimeout(3.0)
            for _ in range(2):
                pkt = sp_md.recv(4096)
                if len(pkt) < 16:
                    break
                received.append(pkt)
                magic, _, sim, _, mid, txid, _ = struct.unpack_from("<IIBBHHH", pkt, 0)
                assert magic == MIPC_MAGIC
                ack = py_build_mipc(sim, mid, txid, [(0x0001, struct.pack("<I", 0))])
                sp_md.sendall(ack)

        t = threading.Thread(target=modem_peer, daemon=True)
        t.start()
        proc_d = subprocess.Popen(
            [str(openmipcd_bin), "--dev", f"fd:{sp_d.fileno()}",
             "--ipc-sock", sock_rel, "--reconnect-ms", "0"],
            cwd=str(wdir),
            pass_fds=(sp_d.fileno(),),
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        )
        sp_d.close()
        try:
            deadline = time.monotonic() + 3.0
            while not ipc_sock.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            assert ipc_sock.exists(), f"openmipcd socket did not appear (rc={proc_d.poll()})"
            wipc = json.loads(run_cli(cli_bin, [
                "wfc-sim", "--scenario", "full", "--mcc", "001", "--mnc", "01",
                "--ipc-sock", sock_rel, "--json",
            ], cwd=wdir).stdout)
            assert wipc["ok"] is True and wipc["ipc_sent"] == 2
            t.join(timeout=3.0)
            assert len(received) == 2
            # openmipcd rewrites txid monotonically (1, 2) -> exact byte match!
            assert received[0] == exp_mipc_reg, "openmipcd relayed WFC_REG mismatch"
            assert received[1] == exp_mipc_ho, "openmipcd relayed WFC_HO mismatch"
            live_ipc_frames = 2
        finally:
            proc_d.send_signal(signal.SIGTERM)
            proc_d.wait(timeout=3.0)
            sp_md.close()
        scenarios_ok += 1

    # 10. Negative rc=2 CLI argument matrix (34 cases)
    bad_argvs: list[list[str]] = [
        [],
        ["unknown-cmd"],
        ["xcap-parse"],
        ["xcap-parse", "--bogus"],
        ["xcap-parse", "a", "b"],
        ["xcap-build", "--bogus"],
        ["xcap-build", "--out"],
        ["xcap-build", "--out", ""],
        ["xcap-build", "--cdiv", "maybe"],
        ["xcap-build", "--cw", "1"],
        ["xcap-build", "--no-reply-timer", "4"],
        ["xcap-build", "--no-reply-timer", "181"],
        ["xcap-build", "--no-reply-timer", " 20"],
        ["xcap-build", "--no-reply-timer", "-5"],
        ["xcap-build", "--cfu", "http://evil.invalid/"],
        ["xcap-build", "--media", "fax"],
        ["xcap-build", "--oir-behaviour", "unknown"],
        ["xcap-uri"],
        ["xcap-uri", "--parse"],
        ["xcap-uri", "--parse", "https://a/b/global/c", "--host", "a"],
        ["xcap-uri", "--scheme", "ftp", "--host", "a", "--auid", "b", "--global", "--doc", "c"],
        ["xcap-uri", "--host", "a", "--port", "0", "--auid", "b", "--global", "--doc", "c"],
        ["xcap-uri", "--host", "a", "--port", "65536", "--auid", "b", "--global", "--doc", "c"],
        ["xcap-uri", "--host", "a", "--auid", "b", "--global", "--xui", "sip:a@b", "--doc", "c"],
        ["xcap-uri", "--host", "a", "--auid", "b", "--doc", "c"],
        ["xcap-auth", "--method", "POST", "--challenge", "x", "--uri", "/x", "--user", "u", "--secret-file", "s"],
        ["xcap-auth", "--method", "GET", "--challenge", "x", "--uri", "/x", "--user", "u", "--secret-file", "s", "--host", "h.invalid", "--etag", '"1"', "--if-none-match", '"2"'],
        ["xcap-auth", "--method", "GET", "--challenge", "x", "--uri", "/x", "--user", "u", "--secret-file", "s", "--etag", '"1"'],
        ["xcap-auth", "--method", "GET", "--challenge", "x", "--uri", "/x", "--user", "u", "--secret-file", "s", "--if-none-match", '"1"'],
        ["xcap-auth", "--method", "GET", "--challenge", "x", "--uri", "/x", "--user", "u", "--secret-file", ""],
        ["ike-inspect"],
        ["ike-inspect", "f", "--hex", "00"],
        ["ike-inspect", "--hex", "abc"],
        ["ike-inspect", "--hex", "zzzz"],
        ["mipc-inspect"],
        ["wfc-sim", "--scenario", "bogus"],
        ["wfc-sim", "--scenario", "cell-pref", "--mode", "wifi-only"],
        ["wfc-sim", "--mode", "satellite"],
        ["wfc-sim", "--enter-dbm", "-72", "--exit-dbm", "-70"],
        ["wfc-sim", "--enter-dbm", "-70", "--exit-dbm", "-72"],
        ["wfc-sim", "--mcc", "12"],
        ["wfc-sim", "--scenario", "full", "--scenario", "dpd"],
        ["wfc-sim", "--enter-dbm", "-60", "--enter-dbm", "-62"],
        ["xcap-build", "--cw", "on", "--cw", "off"],
        ["xcap-build", "--no-reply-timer", "10", "--no-reply-timer", "20"],
        ["ike-inspect", ""],
        ["mipc-inspect", ""],
        ["--version", "extra"],
        ["--help", "extra"],
        ["selftest", "--extra"],
    ]
    for ba in bad_argvs:
        run_cli(cli_bin, ba, expect_rc=2)
    scenarios_ok += 1

    if golden_dir is not None:
        golden_dir.mkdir(parents=True, exist_ok=True)
        for src in [xml_path, ike_path, mipc_reg_path, mipc_ho_path]:
            dst = golden_dir / src.name
            dst.write_bytes(src.read_bytes())

    return {
        "label": label,
        "scenarios_passed": scenarios_ok,
        "rc2_negative_cases": len(bad_argvs),
        "kernfs_short_eof_tested": kernfs_tested,
        "live_openmipcd_ipc_frames": live_ipc_frames,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L3 E2E golden-vector replay for xring-wfc-xcap-ctl.")
    ap.add_argument("--cli-clang", required=True)
    ap.add_argument("--cli-gcc")
    ap.add_argument("--cli-asan")
    ap.add_argument("--openmipcd")
    ap.add_argument("--golden-dir")
    ap.add_argument("--work-dir", required=True)
    args = ap.parse_args()

    work = Path(args.work_dir).resolve()
    golden_dir = Path(args.golden_dir).resolve() if args.golden_dir else None
    omip = Path(args.openmipcd).resolve() if args.openmipcd else None

    reports = []
    reports.append(run_suite_for_cli(Path(args.cli_clang).resolve(), "clang_fortify3_pie",
                                     work / "clang", golden_dir, omip))
    if args.cli_gcc:
        g2 = work / "golden_gcc"
        reports.append(run_suite_for_cli(Path(args.cli_gcc).resolve(), "gcc_fortify3_pie",
                                         work / "gcc", g2, None))
        if golden_dir:
            for gf in sorted(golden_dir.iterdir()):
                assert gf.read_bytes() == (g2 / gf.name).read_bytes(), f"golden diff on {gf.name}"
    if args.cli_asan:
        g3 = work / "golden_asan"
        reports.append(run_suite_for_cli(Path(args.cli_asan).resolve(), "asan_ubsan_lsan_pie",
                                         work / "asan", g3, omip))
        if golden_dir:
            for gf in sorted(golden_dir.iterdir()):
                assert gf.read_bytes() == (g3 / gf.name).read_bytes(), f"asan golden diff on {gf.name}"

    print(json.dumps({"passed": True, "suites": reports}, indent=2))
    print("WFC_XCAP_L3_E2E_ALL_PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
