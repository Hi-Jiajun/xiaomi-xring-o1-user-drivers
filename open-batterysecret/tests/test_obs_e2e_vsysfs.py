#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""L3 golden-vector & independent virtual sysfs E2E replay suite for open-batterysecret.

Replays all 6 real-world XRING O1 charging scenarios against the compiled daemon
binary using an independent virtual sysfs tree, an AF_UNIX uevent injector,
and a mock kernel responder that validates RFC 2104 HMAC-SHA256 using Python's
standard hmac/hashlib library and checks exact write-order invariants.
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import hmac
import os
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True

SYSFS_DEFAULTS = {
    "/sys/class/xm_power/fuelgauge/strategy_fg/authentic": "0\n",
    "/sys/class/xm_power/fuelgauge/strategy_fg/verify_digest": "00" * 32 + "\n",
    "/sys/class/xm_power/fuelgauge/strategy_fg/verify_slave_flag": "0\n",
    "/sys/class/subpmic-battery/real_type": "Unknown\n",
    "/sys/class/subpmic-battery/adapter_online": "0\n",
    "/sys/class/power_supply/usb/online": "0\n",
    "/sys/class/power_supply/wireless/online": "0\n",
    "/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid": "0000\n",
    "/sys/class/xm_power/typec/strategy_pd_auth/adapter_id": "00000000\n",
    "/sys/class/xm_power/typec/strategy_pd_auth/current_state": "UNKNOWN\n",
    "/sys/class/xm_power/typec/strategy_pd_auth/is_pd_adapter": "true\n",
    "/sys/class/xm_power/typec/strategy_pd_auth/verify_process": "0\n",
    "/sys/class/xm_power/typec/strategy_pd_auth/verified": "0\n",
    "/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd": "0,Null\n",
    "/sys/class/typec/port0/data_role": "host [device]\n",
    "/sys/class/tcpc/type_c_port0/caps_info": (
        "local_src_cap(type, vmin, vmax, ioper):\n"
        "0 5000 5000 1500\n"
        "remote_src_cap(type, vmin, vmax, ioper):\n"
        "0 5000 5000 3000\n"
    ),
    "/sys/class/xm_power/charger/charger_thermal/wired_chg_curr": "0\n",
}


class VirtualSysfs:
    def __init__(self, root: Path) -> None:
        self.root = root
        for rel, val in SYSFS_DEFAULTS.items():
            self.write(rel, val)

    def path(self, rel: str) -> Path:
        return self.root / rel.lstrip("/")

    def write(self, rel: str, val: str) -> None:
        p = self.path(rel)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_name(p.name + ".vfstmp")
        tmp.write_text(val, encoding="utf-8")
        os.replace(tmp, p)

    def read(self, rel: str) -> str:
        return self.path(rel).read_text(encoding="utf-8").strip()


class InotifyWriteTracker:
    """Kernel-serialized IN_CLOSE_WRITE event recorder for exact sysfs write-order proof."""

    IN_CLOSE_WRITE = 0x00000008
    IN_NONBLOCK = 0x00000800
    IN_CLOEXEC = 0x00080000

    def __init__(self, watch_dirs: list[Path]) -> None:
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._fd = self._libc.inotify_init1(self.IN_NONBLOCK | self.IN_CLOEXEC)
        if self._fd < 0:
            raise OSError(ctypes.get_errno(), "inotify_init1 failed")
        self._wd_map: dict[int, Path] = {}
        for d in watch_dirs:
            wd = self._libc.inotify_add_watch(self._fd, os.fsencode(d), self.IN_CLOSE_WRITE)
            if wd < 0:
                os.close(self._fd)
                raise OSError(ctypes.get_errno(), f"inotify_add_watch failed for {d}")
            self._wd_map[wd] = d
        self.writes: list[tuple[str, str]] = []

    def drain(self) -> list[tuple[str, str]]:
        while True:
            r, _, _ = select.select([self._fd], [], [], 0.0)
            if not r:
                break
            try:
                data = os.read(self._fd, 65536)
            except BlockingIOError:
                break
            if not data:
                break
            off = 0
            while off + 16 <= len(data):
                wd, _mask, _cookie, name_len = struct.unpack_from("iIII", data, off)
                off += 16
                raw_name = data[off:off + name_len].split(b"\x00", 1)[0]
                off += name_len
                if not raw_name:
                    continue
                name = raw_name.decode("utf-8", errors="replace")
                if name.endswith(".vfstmp"):
                    continue
                parent = self._wd_map.get(wd)
                if parent is None:
                    continue
                val = ""
                try:
                    val = (parent / name).read_text(encoding="utf-8").strip()
                except OSError:
                    pass
                self.writes.append((name, val))
        return self.writes

    def close(self) -> None:
        if self._fd >= 0:
            os.close(self._fd)
            self._fd = -1


class MockKernelResponder:
    """Watches virtual sysfs nodes to simulate bq27z561 + mca_pd_auth."""

    def __init__(
        self,
        vfs: VirtualSysfs,
        *,
        fg_key: bytes,
        pd_key: bytes,
        adapter_id: int,
        expected_seed: bytes | None = None,
        nak_cmd4: bool = False,
        corrupt_fg: bool = False,
        delay_snk_ready_s: float = 0.0,
        reject_cmd8: bool = False,
    ) -> None:
        self.vfs = vfs
        self.fg_key = fg_key
        self.pd_key = pd_key
        self.adapter_id = adapter_id
        self.expected_seed = expected_seed
        self.nak_cmd4 = nak_cmd4
        self.corrupt_fg = corrupt_fg
        self.delay_snk_ready_s = delay_snk_ready_s
        self.reject_cmd8 = reject_cmd8
        self._snk_ready_deadline = 0.0
        self._snk_ready_flipped = False

        self.stop_ev = threading.Event()
        self.thread = threading.Thread(target=self._run, daemon=True)

        self.vdm_commands: list[str] = []
        self.saw_device_role = False
        self.saw_host_role = False
        self.saw_cmd8 = False
        self.saw_cmd7 = False
        self.saw_cmd6 = False
        self.cmd4_seed_hex = ""
        self.cmd5_challenge_hex = ""
        self._last_fg = self.vfs.read("/sys/class/xm_power/fuelgauge/strategy_fg/verify_digest")
        self._last_vdm = self.vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd")

    def start(self) -> None:
        self.thread.start()

    def stop(self) -> None:
        self.stop_ev.set()
        self.thread.join(timeout=2.0)

    def _run(self) -> None:
        while not self.stop_ev.is_set():
            try:
                self._tick()
            except OSError:
                pass
            time.sleep(0.001)

    def _tick(self) -> None:
        if self.delay_snk_ready_s > 0.0 and not self._snk_ready_flipped:
            cur_st = self.vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/current_state")
            if cur_st == "SNK_TRANSITION_SINK":
                if self._snk_ready_deadline == 0.0:
                    self._snk_ready_deadline = time.monotonic() + self.delay_snk_ready_s
                elif time.monotonic() >= self._snk_ready_deadline:
                    self._snk_ready_flipped = True
                    self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/current_state", "SNK_Ready\n")

        # Track Type-C data_role: ensure "device" is NEVER written
        role = self.vfs.read("/sys/class/typec/port0/data_role")
        if role == "device":
            self.saw_device_role = True
        elif role == "host":
            self.saw_host_role = True
            self.vfs.write("/sys/class/typec/port0/data_role", "[host] device\n")

        # Fuelgauge 32-byte RFC 2104 HMAC-SHA256 challenge-response
        fg = self.vfs.read("/sys/class/xm_power/fuelgauge/strategy_fg/verify_digest")
        if len(fg) == 64 and fg != self._last_fg:
            try:
                chal = bytes.fromhex(fg)
            except ValueError:
                chal = b""
            if len(chal) == 32:
                mac = bytearray(hmac.new(self.fg_key, chal, hashlib.sha256).digest())
                if self.corrupt_fg:
                    mac[0] ^= 0xFF
                resp_hex = mac.hex()
                self._last_fg = resp_hex
                self.vfs.write("/sys/class/xm_power/fuelgauge/strategy_fg/verify_digest", resp_hex + "\n")

        # Xiaomi 0x2717 UVDM responder
        vdm = self.vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd")
        if vdm and vdm != self._last_vdm:
            if vdm == "1,null":
                self.vdm_commands.append(vdm)
                self._last_vdm = "1,00000105"
                self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "1,00000105\n")
            elif vdm == "2,null":
                self.vdm_commands.append(vdm)
                self._last_vdm = "2,280"
                self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "2,280\n")
            elif vdm == "3,null":
                self.vdm_commands.append(vdm)
                self._last_vdm = "3,20000"
                self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "3,20000\n")
            elif vdm.startswith("4,") and vdm != "4,Null":
                self.vdm_commands.append(vdm)
                self.cmd4_seed_hex = vdm[2:]
                if self.nak_cmd4:
                    self._last_vdm = "104,Null"
                    self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "104,Null\n")
                else:
                    self._last_vdm = "4,Null"
                    self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "4,Null\n")
            elif vdm.startswith("5,") and len(vdm) == 34:
                self.vdm_commands.append(vdm)
                self.cmd5_challenge_hex = vdm[2:]
                chal = bytes.fromhex(self.cmd5_challenge_hex)
                # Verified OS4 batterysecret 20-byte HMAC input: challenge_wire[16] || adapter_id_be[4]
                msg = chal + self.adapter_id.to_bytes(4, "big")
                mac16 = hmac.new(self.pd_key, msg, hashlib.sha256).digest()[:16].hex()
                self._last_vdm = f"5,{mac16}"
                self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", f"5,{mac16}\n")
            elif vdm.startswith("8,"):
                self.vdm_commands.append(vdm)
                self.saw_cmd8 = True
                reply = "8,0" if self.reject_cmd8 else "8,1"
                self._last_vdm = reply
                self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", reply + "\n")
            elif vdm == "7,01000000":
                self.vdm_commands.append(vdm)
                self.saw_cmd7 = True
                self._last_vdm = "7,Null"
                self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "7,Null\n")
            elif vdm == "6,01000000":
                self.vdm_commands.append(vdm)
                self.saw_cmd6 = True
                self._last_vdm = "6,Null"
                self.vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "6,Null\n")


def parse_stats(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in path.read_text(encoding="utf-8").splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def wait_for_stats(path: Path, predicate, timeout: float = 3.0) -> dict[str, str]:
    deadline = time.monotonic() + timeout
    last: dict[str, str] = {}
    while time.monotonic() < deadline:
        if path.is_file():
            try:
                st = parse_stats(path)
                last = st
                if predicate(st):
                    return st
            except OSError:
                pass
        time.sleep(0.01)
    raise AssertionError(f"Timed out waiting for stats condition; last={last}")


def send_uevent(sock_path: Path, kv_pairs: list[str]) -> None:
    payload = ("\x00".join(kv_pairs) + "\x00").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
        s.sendto(payload, os.fspath(sock_path))


def start_daemon(bin_path: Path, sysroot: Path, sock_path: Path, stats_path: Path,
                 extra_args: list[str] | None = None) -> subprocess.Popen[str]:
    sock_path.parent.mkdir(parents=True, exist_ok=True)
    cmd = [
        str(bin_path),
        "--sysroot", str(sysroot.resolve()),
        "--uevent-sock", os.fspath(sock_path),
        "--stats-file", str(stats_path.resolve()),
        "--debounce-ms", "20",
        "--fg-wait-ms", "20",
        "--vdm-poll-ms", "5",
        "--dr-swap-poll-ms", "5",
    ]
    if extra_args:
        cmd.extend(extra_args)
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    # Wait for socket and initial startup snapshot
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline:
        if sock_path.exists() and stats_path.is_file():
            return proc
        if proc.poll() is not None:
            out, err = proc.communicate()
            raise RuntimeError(f"Daemon exited prematurely rc={proc.returncode}\n{out}\n{err}")
        time.sleep(0.01)
    proc.terminate()
    raise RuntimeError("Daemon did not create uevent socket / stats file in time")


def stop_daemon(proc: subprocess.Popen[str]) -> None:
    proc.send_signal(signal.SIGTERM)
    out, err = proc.communicate(timeout=3.0)
    if proc.returncode != 0:
        raise AssertionError(f"Daemon exited with rc={proc.returncode}\nstdout={out}\nstderr={err}")


def verify_golden_rfc2104_vectors() -> None:
    """Cross-verify standard RFC 4231 HMAC-SHA256 golden vectors and 32B/20B formats."""
    k1 = bytes([0x0B] * 20)
    assert hmac.new(k1, b"Hi There", hashlib.sha256).hexdigest() == (
        "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    )
    assert hmac.new(b"Jefe", b"what do ya want for nothing?", hashlib.sha256).hexdigest() == (
        "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    )


def scenario_1_fg_and_wireless(bin_path: Path, base: Path) -> str:
    # 1a: Auto soft mode authentic=1 + 50W wireless pad online
    d1 = base / "s1_soft"
    vfs = VirtualSysfs(d1 / "sysroot")
    vfs.write("/sys/class/power_supply/wireless/online", "1\n")
    sock = d1 / "uev.sock"
    stats = d1 / "stats.txt"
    proc = start_daemon(bin_path, vfs.root, sock, stats)
    try:
        st = wait_for_stats(stats, lambda s: s.get("fg_auth_done") == "1")
        assert vfs.read("/sys/class/xm_power/fuelgauge/strategy_fg/authentic") == "1"
        assert st["fg_auth_soft"] == "1"
        assert st["last_action"] == "FG_AUTH_ONLY"
        # Verify umask(0022) produced native 0644 without chmod/fchmod
        mode = stat.S_IMODE(stats.stat().st_mode)
        assert mode == 0o644, f"Expected stats file mode 0644, got {oct(mode)}"
    finally:
        stop_daemon(proc)
    assert not sock.exists(), "AF_UNIX uevent socket was not cleaned up on SIGTERM"

    # 1b: Strict external HMAC-SHA256 32B key verification
    d2 = base / "s1_hmac"
    vfs2 = VirtualSysfs(d2 / "sysroot")
    fg_key = bytes(range(0x10, 0x30))
    kf = d2 / "synthetic_fg.conf"
    kf.write_text(f"# Synthetic test key only\nfg_key.0 = {fg_key.hex()}\n", encoding="utf-8")
    mk = MockKernelResponder(vfs2, fg_key=fg_key, pd_key=b"\x00" * 32, adapter_id=0)
    mk.start()
    sock2 = d2 / "uev.sock"
    stats2 = d2 / "stats.txt"
    proc2 = start_daemon(
        bin_path, vfs2.root, sock2, stats2,
        extra_args=["--fg-mode", "strict", "--key-file", str(kf)],
    )
    try:
        st2 = wait_for_stats(stats2, lambda s: s.get("fg_auth_hmac") == "1")
        assert vfs2.read("/sys/class/xm_power/fuelgauge/strategy_fg/authentic") == "1"
        assert st2["fg_auth_done"] == "1"
    finally:
        stop_daemon(proc2)
        mk.stop()

    return "PASS (soft authentic=1 + 50W wireless + 0644 umask + 32B RFC2104 HMAC-SHA256)"


def scenario_2_mi_90w_vdm(bin_path: Path, base: Path) -> str:
    # 2a: Keyed 0x2717 handshake with external synthetic keyfile
    d1 = base / "s2_keyed"
    vfs = VirtualSysfs(d1 / "sysroot")
    fg_key = bytes((0xA0 + i) & 0xFF for i in range(32))
    pd_seed = bytes((0x30 + i) & 0xFF for i in range(16))
    pd_key = bytes((0x60 + i) & 0xFF for i in range(32))
    adapter_id = 0x27170090

    kf = d1 / "synthetic_mi.conf"
    kf.write_text(
        f"fg_key.0 = {fg_key.hex()}\n"
        f"pd_slot.3.seed = {pd_seed.hex()}\n"
        f"pd_slot.3.key = {pd_key.hex()}\n",
        encoding="utf-8",
    )
    mk = MockKernelResponder(vfs, fg_key=fg_key, pd_key=pd_key, adapter_id=adapter_id, expected_seed=pd_seed)
    mk.start()
    tracker = InotifyWriteTracker([
        vfs.path("/sys/class/xm_power/typec/strategy_pd_auth"),
        vfs.path("/sys/class/typec/port0"),
    ])
    sock = d1 / "uev.sock"
    stats = d1 / "stats.txt"
    proc = start_daemon(
        bin_path, vfs.root, sock, stats,
        extra_args=["--fg-mode", "strict", "--key-file", str(kf), "--pd-slot", "3"],
    )
    try:
        wait_for_stats(stats, lambda s: s.get("fg_auth_hmac") == "1")
        tracker.drain()
        tracker.writes.clear()
        # Plug in Xiaomi 90W adapter (svid=0x2717), starting in transient SNK_TRANSITION_SINK
        mk.delay_snk_ready_s = 0.03
        vfs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "2717\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_id", f"{adapter_id:08x}\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/current_state", "SNK_TRANSITION_SINK\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "9,Null\n")
        send_uevent(sock, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])

        st = wait_for_stats(stats, lambda s: s.get("last_action") == "MI_VDM_KEYED_OK", timeout=4.0)
        writes = tracker.drain()
        vp0_idx = [i for i, (n, v) in enumerate(writes) if n == "verify_process" and v == "0"]
        ver1_idx = [i for i, (n, v) in enumerate(writes) if n == "verified" and v == "1"]
        assert vp0_idx and ver1_idx and vp0_idx[-1] < ver1_idx[0], f"Bad commit order: {writes}"
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        assert st["mi_vdm_keyed_ok"] == "1"
        assert st["mi_cmd8_skipped"] == "1"
        assert mk.cmd4_seed_hex == pd_seed.hex()
        assert mk.saw_cmd7 and mk.saw_cmd6 and not mk.saw_cmd8
        assert mk.saw_host_role and not mk.saw_device_role
        assert mk.vdm_commands[:3] == ["1,null", "2,null", "3,null"]
        assert mk.vdm_commands[-2:] == ["7,01000000", "6,01000000"]
    finally:
        stop_daemon(proc)
        mk.stop()
        tracker.close()

    # 2a-restart: Restart daemon while 90W session already verified -> MI_ALREADY_VERIFIED, 0 VDM writes
    sock_r = d1 / "uev_restart.sock"
    stats_r = d1 / "stats_restart.txt"
    proc_r = start_daemon(bin_path, vfs.root, sock_r, stats_r, extra_args=["--probe-zero-key"])
    try:
        st_r = wait_for_stats(stats_r, lambda s: s.get("last_action") == "MI_ALREADY_VERIFIED")
        assert st_r["sysfs_writes"] == "0", f"Restart must not disturb active 90W session: {st_r}"
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
    finally:
        stop_daemon(proc_r)

    # 2b: Zero-key one-way probe ACK + cmd=4 NAK
    d2 = base / "s2_probe_ok"
    vfs2 = VirtualSysfs(d2 / "sysroot")
    mk2 = MockKernelResponder(vfs2, fg_key=b"\x00" * 32, pd_key=b"\x55" * 32, adapter_id=0x27170091)
    mk2.start()
    tracker2 = InotifyWriteTracker([vfs2.path("/sys/class/xm_power/typec/strategy_pd_auth")])
    sock2 = d2 / "uev.sock"
    stats2 = d2 / "stats.txt"
    proc2 = start_daemon(bin_path, vfs2.root, sock2, stats2, extra_args=["--probe-zero-key"])
    try:
        tracker2.drain()
        tracker2.writes.clear()
        vfs2.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs2.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs2.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "2717\n")
        vfs2.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_id", "27170091\n")
        vfs2.write("/sys/class/xm_power/typec/strategy_pd_auth/current_state", "SNK_Ready\n")
        vfs2.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "9,Null\n")
        send_uevent(sock2, ["ACTION=change", "SUBSYSTEM=typec", "DATA_ROLE=ufp"])
        st2 = wait_for_stats(stats2, lambda s: s.get("last_action") == "MI_VDM_PROBE_OK", timeout=4.0)
        writes2 = tracker2.drain()
        vp0_2 = [i for i, (n, v) in enumerate(writes2) if n == "verify_process" and v == "0"]
        ver1_2 = [i for i, (n, v) in enumerate(writes2) if n == "verified" and v == "1"]
        assert vp0_2 and ver1_2 and vp0_2[-1] < ver1_2[0], f"Bad probe commit order: {writes2}"
        assert st2["mi_vdm_probe_ok"] == "1"
        assert vfs2.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        assert not mk2.saw_cmd8 and not mk2.saw_device_role
    finally:
        stop_daemon(proc2)
        mk2.stop()
        tracker2.close()

    d3 = base / "s2_probe_nak"
    vfs3 = VirtualSysfs(d3 / "sysroot")
    mk3 = MockKernelResponder(vfs3, fg_key=b"\x00" * 32, pd_key=b"\x55" * 32, adapter_id=0x27170092, nak_cmd4=True)
    mk3.start()
    sock3 = d3 / "uev.sock"
    stats3 = d3 / "stats.txt"
    proc3 = start_daemon(bin_path, vfs3.root, sock3, stats3, extra_args=["--probe-zero-key"])
    try:
        vfs3.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs3.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs3.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "2717\n")
        vfs3.write("/sys/class/xm_power/typec/strategy_pd_auth/current_state", "SNK_Ready\n")
        vfs3.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "9,Null\n")
        send_uevent(sock3, ["ACTION=change", "SUBSYSTEM=xm_power"])
        st3 = wait_for_stats(stats3, lambda s: s.get("last_action") == "MI_VDM_CMD4_NAK", timeout=4.0)
        assert st3["mi_cmd4_nak"] == "1"
        assert vfs3.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert vfs3.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"
    finally:
        stop_daemon(proc3)
        mk3.stop()

    # 2d: --reverse-auth E2E: keyed order (cmd=6 -> cmd=8 -> cmd=7), "8,0" reject, and zero-key fail-closed
    d4 = base / "s2_rev_auth"
    vfs4 = VirtualSysfs(d4 / "sysroot")
    mk4 = MockKernelResponder(vfs4, fg_key=fg_key, pd_key=pd_key, adapter_id=adapter_id, expected_seed=pd_seed)
    mk4.start()
    sock4 = d4 / "uev.sock"
    stats4 = d4 / "stats.txt"
    proc4 = start_daemon(
        bin_path, vfs4.root, sock4, stats4,
        extra_args=["--key-file", str(kf), "--pd-slot", "3", "--reverse-auth"],
    )
    try:
        vfs4.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs4.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs4.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "2717\n")
        vfs4.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_id", f"{adapter_id:08x}\n")
        vfs4.write("/sys/class/xm_power/typec/strategy_pd_auth/current_state", "SNK_Ready\n")
        vfs4.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "9,Null\n")
        send_uevent(sock4, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        wait_for_stats(stats4, lambda s: s.get("last_action") == "MI_VDM_KEYED_OK", timeout=4.0)
        tail_cmds = [c.split(",", 1)[0] for c in mk4.vdm_commands[-3:]]
        assert tail_cmds == ["6", "8", "7"], f"Wrong --reverse-auth wire order: {mk4.vdm_commands}"
        assert vfs4.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
    finally:
        stop_daemon(proc4)
        mk4.stop()

    # Zero-key --reverse-auth MUST fail closed in --once mode and propagate non-zero rc (P1-03)
    d5 = base / "s2_rev_nokey"
    vfs5 = VirtualSysfs(d5 / "sysroot")
    vfs5.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs5.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs5.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "2717\n")
    vfs5.write("/sys/class/xm_power/typec/strategy_pd_auth/current_state", "SNK_Ready\n")
    vfs5.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "9,Null\n")
    stats5 = d5 / "stats.txt"
    r5 = subprocess.run(
        [
            str(bin_path), "--sysroot", str(vfs5.root.resolve()),
            "--stats-file", str(stats5.resolve()),
            "--probe-zero-key", "--reverse-auth", "--once",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert r5.returncode == 1, f"Expected --once fail-closed rc=1, got {r5.returncode}"
    st5 = parse_stats(stats5)
    assert st5["last_action"] == "MI_VDM_FAILED", st5
    assert int(st5["event_errors"]) >= 1 and int(st5["last_error"]) < 0, st5
    assert vfs5.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"

    return "PASS (keyed 20B HMAC + transient SNK_Ready + restart MI_ALREADY_VERIFIED + --reverse-auth 6->8->7/fail-closed + zero-key ACK/NAK)"


def scenario_3_generic_100w_div4(bin_path: Path, base: Path) -> str:
    d = base / "s3_100w"
    vfs = VirtualSysfs(d / "sysroot")
    sock = d / "uev.sock"
    stats = d / "stats.txt"
    proc = start_daemon(bin_path, vfs.root, sock, stats)
    try:
        vfs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "0000\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
        vfs.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper):\n"
            "0 5000 5000 3000\n"
            "0 20000 20000 5000\n"
            "3 3300 21000 5000\n",
        )
        send_uevent(sock, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st = wait_for_stats(stats, lambda s: s.get("last_action") == "PPS_DIV4_FULL")
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"
        assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "0"
        assert st["pps_div4_full"] == "1"
    finally:
        stop_daemon(proc)
    return "PASS (100W/140W 5A generic PPS -> uncapped DIV_4 verified=1, thermal_cap=0)"


def scenario_4_generic_65w_ocp_guard(bin_path: Path, base: Path) -> str:
    d = base / "s4_65w_ocp"
    vfs = VirtualSysfs(d / "sysroot")
    tracker = InotifyWriteTracker([
        vfs.path("/sys/class/xm_power/charger/charger_thermal"),
        vfs.path("/sys/class/xm_power/typec/strategy_pd_auth"),
    ])
    sock = d / "uev.sock"
    stats = d / "stats.txt"
    proc = start_daemon(bin_path, vfs.root, sock, stats)
    try:
        tracker.drain()
        tracker.writes.clear()
        # 65W 21V/3.25A (3250mA -> 3250*4 - 800 = 12200mA = 12200000uA)
        vfs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "291a\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
        vfs.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper):\n"
            "0 5000 5000 3000\n"
            "3 3300 21000 3250\n",
        )
        send_uevent(sock, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st = wait_for_stats(stats, lambda s: s.get("last_action") == "PPS_DIV4_OCP_GUARD")
        writes = tracker.drain()
        th_idx = [i for i, (n, v) in enumerate(writes) if n == "wired_chg_curr" and v == "12200000"]
        ver_idx = [i for i, (n, v) in enumerate(writes) if n == "verified" and v == "1"]
        assert th_idx and ver_idx and th_idx[0] < ver_idx[0], (
            f"Thermal cap must strictly precede verified=1: {writes}"
        )
        assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000"
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        assert st["ocp_guard_active"] == "1"
        assert st["ocp_guard_applied_ua"] == "12200000"

        # Unplug restores wired_chg_curr to 0
        vfs.write("/sys/class/subpmic-battery/adapter_online", "0\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
        send_uevent(sock, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st2 = wait_for_stats(stats, lambda s: s.get("last_action") == "DISCONNECTED")
        assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "0"
        assert st2["ocp_guard_active"] == "0"

        # 80W 20V/4.0A (4000mA -> 15200000uA), but existing stricter 8000000uA thermal cap kept
        vfs.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "8000000\n")
        vfs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper)\n3 11000 20000 4000\n",
        )
        send_uevent(sock, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st3 = wait_for_stats(stats, lambda s: s.get("ocp_stricter_kept") == "1")
        assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "8000000"
        assert st3["last_action"] == "PPS_DIV4_OCP_GUARD"

        # Simulate kernel sic_init_fcc raising wired_chg_curr to 15600000uA on PD_VERIFY -> re-enforced to 15200000uA
        vfs.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "15600000\n")
        send_uevent(sock, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        wait_for_stats(stats, lambda s: s.get("ocp_guard_applied_ua") == "15200000")
        assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "15200000"
    finally:
        stop_daemon(proc)
        tracker.close()
    return "PASS (65W 3250mA -> 12200000uA before verified=1 via inotify, unplug restore=0, 11-20V APDO + stricter 8000000uA + sic_init_fcc survival)"


def scenario_5_generic_11v_div2(bin_path: Path, base: Path) -> str:
    d = base / "s5_11v_div2"
    vfs = VirtualSysfs(d / "sysroot")
    sock = d / "uev.sock"
    stats = d / "stats.txt"
    proc = start_daemon(bin_path, vfs.root, sock, stats)
    try:
        # Write sentinel spacing so we can verify verify_process was actively rewritten with "0\n"
        vp_path = vfs.path("/sys/class/xm_power/typec/strategy_pd_auth/verify_process")
        vp_path.write_text("000\n", encoding="utf-8")
        vfs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "0000\n")
        vfs.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper):\n"
            "0 5000 5000 3000\n"
            "3 3300 11000 5000\n",
        )
        send_uevent(sock, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st = wait_for_stats(stats, lambda s: s.get("last_action") == "PPS_DIV2_UNBLOCK")
        assert vp_path.read_text(encoding="utf-8") == "0\n", "verify_process was not actively written to 0!"
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert st["pps_div2_unblocked"] == "1"
    finally:
        stop_daemon(proc)
    return "PASS (11V/5A DIV_2 actively writes verify_process=0, keeps verified=0, prevents 18W Buck deadlock)"


def scenario_6_idle_zero_wakeup_zero_io(bin_path: Path, base: Path) -> str:
    d = base / "s6_idle_poll"
    vfs = VirtualSysfs(d / "sysroot")
    sock = d / "uev.sock"
    stats = d / "stats.txt"
    lock_file = d / "obs.lock"

    # CLI boundary check: --vdm-poll-ms 0 and sub-800mA / >15600mA --ocp-deduct-ma must be rejected with rc=2
    for bad_args in (
        ["--vdm-poll-ms", "0", "--once"],
        ["--ocp-deduct-ma", "0", "--once"],
        ["--ocp-deduct-ma", "799", "--once"],
        ["--ocp-deduct-ma", "15601", "--once"],
    ):
        bad_cli = subprocess.run(
            [str(bin_path), "--sysroot", str(vfs.root.resolve()), *bad_args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        assert bad_cli.returncode == 2, f"Expected rc=2 for {bad_args}, got {bad_cli.returncode}"
        assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"

    proc = start_daemon(bin_path, vfs.root, sock, stats, extra_args=["--lock-file", str(lock_file.resolve())])
    try:
        st0 = wait_for_stats(stats, lambda s: s.get("fg_auth_done") == "1")
        assert lock_file.read_text(encoding="utf-8").strip() == str(proc.pid), "lockfile missing daemon PID"
        # Singleton lock check: second instance with same lockfile exits cleanly with 0
        dup = subprocess.run(
            [str(bin_path), "--sysroot", str(vfs.root.resolve()), "--lock-file", str(lock_file.resolve()), "--once"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        assert dup.returncode == 0, f"Singleton lock check failed rc={dup.returncode}"

        r0 = int(st0["sysfs_reads"])
        w0 = int(st0["sysfs_writes"])
        p0 = int(st0["poll_wakeups"])
        u0 = int(st0["uevent_rx_total"])
        f0 = int(st0["debounce_flushes"])

        # Remain completely idle for 1.2s (longer than legacy 1000ms timer!)
        time.sleep(1.2)

        # Trigger SIGUSR1 snapshot (which only writes stats_file, zero sysfs I/O)
        proc.send_signal(signal.SIGUSR1)
        st1 = wait_for_stats(stats, lambda s: int(s.get("poll_wakeups", "0")) >= p0 + 1)
        assert int(st1["sysfs_reads"]) == r0, f"Unexpected idle sysfs reads: {st1['sysfs_reads']} != {r0}"
        assert int(st1["sysfs_writes"]) == w0, f"Unexpected idle sysfs writes: {st1['sysfs_writes']} != {w0}"
        assert int(st1["uevent_rx_total"]) == u0
        assert int(st1["debounce_flushes"]) == f0
        assert int(st1["poll_wakeups"]) == p0 + 1, f"Spurious poll wakeups during 1.2s idle: {st1['poll_wakeups']} vs {p0 + 1}"

        # Inject real XRING O1 mca_business_battery change ticks + unrelated input uevents -> 0 sysfs I/O
        for _ in range(5):
            send_uevent(
                sock,
                [
                    "ACTION=change",
                    "DEVPATH=/devices/platform/mca_business_battery/power_supply/battery",
                    "SUBSYSTEM=power_supply",
                    "POWER_SUPPLY_NAME=battery",
                ],
            )
            send_uevent(sock, ["ACTION=change", "SUBSYSTEM=input", "DEVPATH=/devices/input0"])
        time.sleep(0.25)
        proc.send_signal(signal.SIGUSR1)
        st2 = wait_for_stats(stats, lambda s: int(s.get("uevent_rx_total", "0")) >= u0 + 10)
        assert int(st2["uevent_rx_relevant"]) == 0, f"Noise/mca_business_battery uevents matched relevant filter: {st2}"
        assert int(st2["debounce_flushes"]) == f0
        assert int(st2["sysfs_reads"]) == r0, f"Noise uevents triggered sysfs reads: {st2['sysfs_reads']} != {r0}"
        assert int(st2["sysfs_writes"]) == w0, f"Noise uevents triggered sysfs writes: {st2['sysfs_writes']} != {w0}"

        # Burst flood (300 noise uevents) followed immediately by SIGTERM -> prompt clean shutdown
        for _ in range(300):
            try:
                send_uevent(sock, ["ACTION=change", "SUBSYSTEM=input", "DEVPATH=/devices/input0"])
            except BlockingIOError:
                break
        t_stop = time.monotonic()
        stop_daemon(proc)
        assert (time.monotonic() - t_stop) < 1.0, "Daemon stalled on SIGTERM during uevent burst"
        proc = None
    finally:
        if proc is not None:
            stop_daemon(proc)
    return "PASS (1.2s steady idle: 0 spurious wakeups, 0 sysfs I/O; mca_business_battery filtered; 300-burst SIGTERM; lockfile PID)"


def scenario_7_usb_type_fallback_and_soc_guard(bin_path: Path, base: Path) -> str:
    """Verify XRING O1 6.18.32 usb/real_type ENOENT -> usb/type fallback, negative guards & --max-soc 70."""
    d = base / "s7_usb_type_fb"
    d.mkdir(exist_ok=True)
    vfs = VirtualSysfs(d / "sysroot")
    # Remove subpmic-battery/real_type to mirror XRING O1 6.18.32 where only usb/type is exported
    vfs.path("/sys/class/subpmic-battery/real_type").unlink()
    vfs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs.write("/sys/class/power_supply/usb/online", "1\n")
    vfs.write("/sys/class/tcpc/type_c_port0/caps_info",
              "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 20000 3250\n")

    # 7a: usb/type=USB_PD_PPS + --max-soc 70 with capacity=75 -> Fail-Closed SOC_GUARD_BLOCK
    vfs.write("/sys/class/power_supply/usb/type", "USB_PD_PPS\n")
    vfs.write("/sys/class/power_supply/battery/capacity", "75\n")
    st_blk = d / "stats_soc_blk.txt"
    p_blk = subprocess.run(
        [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()),
         "--max-soc", "70", "--stats-file", str(st_blk.resolve())],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
    )
    assert p_blk.returncode == 0, p_blk.stderr
    s_blk = parse_stats(st_blk)
    assert s_blk["last_action"] == "SOC_GUARD_BLOCK", s_blk
    assert s_blk["usb_type"] == "USB_PD_PPS", s_blk
    assert int(s_blk["soc_guard_blocked"]) == 1, s_blk
    assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
    assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "0"

    # 7b: capacity=65 + usb/type=USB_PD_PPS -> unlocks with 65W -800mA OCP guardrail (12200000 uA)
    vfs.write("/sys/class/power_supply/battery/capacity", "65\n")
    st_ok = d / "stats_soc_ok.txt"
    p_ok = subprocess.run(
        [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()),
         "--max-soc", "70", "--stats-file", str(st_ok.resolve())],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
    )
    assert p_ok.returncode == 0, p_ok.stderr
    s_ok = parse_stats(st_ok)
    assert s_ok["last_action"] == "PPS_DIV4_OCP_GUARD", s_ok
    assert s_ok["usb_type"] == "USB_PD_PPS", s_ok
    assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000"
    assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"

    # 7b-2 (PoC-B2 E2E): restart resilience at SOC=71 with verified=1, wired_chg_curr=0 -> MUST re-apply 12200000 uA
    vfs.write("/sys/class/power_supply/battery/capacity", "71\n")
    vfs.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    st_res = d / "stats_soc71_restart.txt"
    p_res = subprocess.run(
        [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()),
         "--max-soc", "70", "--stats-file", str(st_res.resolve())],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
    )
    assert p_res.returncode == 0, p_res.stderr
    s_res = parse_stats(st_res)
    assert s_res["last_action"] == "PPS_DIV4_OCP_GUARD", s_res
    assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000"

    # 7b-3 (PoC-B1 & B3 E2E): live daemon retains 12200000 uA OCP across SOC 65 -> 71 -> 69 even when kernel raises cap
    d_live = d / "live_soc_ocp"
    d_live.mkdir(exist_ok=True)
    vfs_l = VirtualSysfs(d_live / "sysroot")
    vfs_l.path("/sys/class/subpmic-battery/real_type").unlink()
    vfs_l.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_l.write("/sys/class/power_supply/usb/online", "1\n")
    vfs_l.write("/sys/class/power_supply/usb/type", "USB_PD\n")
    vfs_l.write("/sys/class/power_supply/battery/capacity", "65\n")
    vfs_l.write("/sys/class/tcpc/type_c_port0/caps_info",
                "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n")
    sock_l = d_live / "uev.sock"
    stats_l = d_live / "stats.txt"
    proc_l = start_daemon(bin_path, vfs_l.root, sock_l, stats_l, extra_args=["--max-soc", "70"])
    try:
        wait_for_stats(stats_l, lambda s: s.get("last_action") == "FIXED_PD_UNBLOCK")
        # Transient SOC=71 + late PPS -> blocked, preserves FIXED_PD_UNBLOCK (no wedge)
        vfs_l.write("/sys/class/power_supply/battery/capacity", "71\n")
        vfs_l.write("/sys/class/power_supply/usb/type", "USB_PD_PPS\n")
        vfs_l.write("/sys/class/tcpc/type_c_port0/caps_info",
                    "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 20000 3250\n")
        send_uevent(sock_l, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st_b3 = wait_for_stats(stats_l, lambda s: int(s.get("soc_guard_blocked", "0")) >= 1)
        assert st_b3["last_action"] == "FIXED_PD_UNBLOCK", st_b3
        assert vfs_l.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"

        # SOC drops to 65 -> upgrades to 65W DIV_4 OCP guard (12200000 uA)
        vfs_l.write("/sys/class/power_supply/battery/capacity", "65\n")
        send_uevent(sock_l, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        wait_for_stats(stats_l, lambda s: s.get("last_action") == "PPS_DIV4_OCP_GUARD")
        assert vfs_l.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000"

        # SOC rises to 71 + kernel spikes wired_chg_curr -> daemon MUST keep & re-enforce 12200000 uA
        vfs_l.write("/sys/class/power_supply/battery/capacity", "71\n")
        vfs_l.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "15600000\n")
        send_uevent(sock_l, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if vfs_l.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000":
                break
            time.sleep(0.01)
        assert vfs_l.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000"
    finally:
        stop_daemon(proc_l)

    # 7c: Malicious oversize usb/type -> Fail-Closed Unknown (no unlock) AND --once exits non-zero (B3)
    vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs.write("/sys/class/power_supply/usb/type", "USB_PD" + ("X" * 120) + "\n")
    st_big = d / "stats_oversize.txt"
    p_big = subprocess.run(
        [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()),
         "--max-soc", "70", "--stats-file", str(st_big.resolve())],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
    )
    assert p_big.returncode == 1, f"Expected rc=1 on oversize usb/type, got {p_big.returncode}: {p_big.stderr}"
    s_big = parse_stats(st_big)
    assert s_big["usb_type"] == "Unknown", s_big
    assert int(s_big["last_error"]) < 0, s_big
    assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"

    # 7d: Permission denied on usb/real_type must NOT fall back to usb/type AND --once exits non-zero (B3)
    if os.geteuid() != 0:
        print(f"[L3_PERM] 01 usb_real_type_0000_no_fallback EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
        vfs.write("/sys/class/power_supply/usb/type", "USB_PD_PPS\n")
        vfs.write("/sys/class/power_supply/usb/real_type", "USB_PD_PPS\n")
        rt_p = vfs.path("/sys/class/power_supply/usb/real_type")
        os.chmod(rt_p, 0o000)
        try:
            st_perm = d / "stats_perm.txt"
            p_perm = subprocess.run(
                [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()),
                 "--max-soc", "70", "--stats-file", str(st_perm.resolve())],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
            )
            assert p_perm.returncode == 1, f"Expected rc=1 on EACCES usb/real_type, got {p_perm.returncode}: {p_perm.stderr}"
            s_perm = parse_stats(st_perm)
            assert s_perm["usb_type"] == "Unknown", s_perm
            assert int(s_perm["last_error"]) < 0, s_perm
            assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        finally:
            os.chmod(rt_p, 0o644)
            rt_p.unlink()
    else:
        raise AssertionError("Non-root euid required for L3 chmod permission fault verification")

    # 7e (B3): Normal non-PD (USB_DCP) and normal offline MUST still exit 0 under --once
    vfs.write("/sys/class/power_supply/usb/type", "USB_DCP\n")
    p_dcp = subprocess.run(
        [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()), "--max-soc", "70"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
    )
    assert p_dcp.returncode == 0, p_dcp.stderr
    vfs.write("/sys/class/subpmic-battery/adapter_online", "0\n")
    vfs.write("/sys/class/power_supply/usb/online", "0\n")
    p_off = subprocess.run(
        [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()), "--max-soc", "70"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
    )
    assert p_off.returncode == 0, p_off.stderr

    return "PASS (usb/real_type ENOENT -> usb/type USB_PD_PPS+OCP, oversize/EACCES Fail-Closed, --max-soc 70 block/allow)"


def scenario_8_codex_wave1b1_closure_regressions(bin_path: Path, base: Path) -> str:
    """Verify baseline.1 Codex closure E2E cases against compiled daemon binary."""
    if os.geteuid() == 0:
        raise AssertionError("Non-root euid required for Scenario 8 chmod permission fault tests")

    # 8a: Header-only and truncated caps_info on verified=1 restart MUST keep conservative 11200000uA
    #     with session_handled=0 and retry_needed=1, then converge once valid caps_info appears.
    for tag, bad_caps in (
        ("header_only", "remote_src_cap(type, vmin, vmax, ioper):\n"),
        ("truncated", "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000\n"),
    ):
        d_c = base / f"s8_caps_{tag}"
        vfs = VirtualSysfs(d_c / "sysroot")
        vfs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
        vfs.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
        vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n")
        vfs.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
        vfs.write("/sys/class/tcpc/type_c_port0/caps_info", bad_caps)
        sock = d_c / "uev.sock"
        stats = d_c / "stats.txt"
        proc = start_daemon(bin_path, vfs.root, sock, stats)
        try:
            st0 = wait_for_stats(stats, lambda s: s.get("ocp_guard_active") == "1")
            assert st0["session_handled"] == "0", st0
            assert st0["retry_needed"] == "1", st0
            assert st0["last_action"] == "PPS_DIV4_OCP_GUARD", st0
            assert vfs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
            # Populate complete 65W caps_info -> daemon converges cleanly
            vfs.write(
                "/sys/class/tcpc/type_c_port0/caps_info",
                "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 3250\n",
            )
            send_uevent(sock, ["ACTION=change", "SUBSYSTEM=tcpc"])
            st1 = wait_for_stats(stats, lambda s: s.get("session_handled") == "1")
            assert st1["retry_needed"] == "0", st1
        finally:
            stop_daemon(proc)

    # 8b: Active guard 12200000 raised externally to 15600000 + unwritable 0444 thermal node on unplug
    #     MUST NOT clear guard state; plus runtime primary adapter_online disappearance -> UNKNOWN hold.
    d_r = base / "s8_raised_restore"
    vfs_r = VirtualSysfs(d_r / "sysroot")
    vfs_r.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_r.write("/sys/class/power_supply/usb/online", "0\n")
    vfs_r.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_r.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n3 3300 21000 3250\n",
    )
    sock_r = d_r / "uev.sock"
    stats_r = d_r / "stats.txt"
    proc_r = start_daemon(bin_path, vfs_r.root, sock_r, stats_r)
    therm_p = vfs_r.path("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")
    sub_on_p = vfs_r.path("/sys/class/subpmic-battery/adapter_online")
    try:
        st_init = wait_for_stats(stats_r, lambda s: s.get("ocp_guard_applied_ua") == "12200000")
        assert st_init["ocp_guard_active"] == "1", st_init

        # Runtime disappearance of previously present adapter_online while usb/online == 0 -> hold guard
        sub_on_p.unlink()
        send_uevent(sock_r, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st_vanish = wait_for_stats(stats_r, lambda s: int(s.get("ocp_guard_held_on_err", "0")) >= 1)
        assert st_vanish["ocp_guard_active"] == "1", st_vanish
        assert st_vanish["disconnect_count"] == "0", st_vanish
        assert st_vanish["retry_needed"] == "1", st_vanish
        assert vfs_r.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000"

        # Restore adapter_online=0 (physical unplug) while external raised wired_chg_curr=15600000 + 0444
        print(f"[L3_PERM] 02 s8_raised_15600000_unplug_0444_hold_guard EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
        vfs_r.write("/sys/class/subpmic-battery/adapter_online", "0\n")
        vfs_r.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
        vfs_r.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "15600000\n")
        os.chmod(therm_p, 0o444)
        try:
            send_uevent(sock_r, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
            st_fail = wait_for_stats(stats_r, lambda s: int(s.get("ocp_release_fail", "0")) >= 1)
            assert st_fail["ocp_guard_active"] == "1", st_fail
            assert st_fail["disconnect_count"] == "0", st_fail
            assert st_fail["retry_needed"] == "1", st_fail
            assert vfs_r.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "15600000"
        finally:
            os.chmod(therm_p, 0o644)

        # Once writable again, unplug cleanly writes 0 + readback confirms 0 -> clears guard
        send_uevent(sock_r, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
        st_done = wait_for_stats(stats_r, lambda s: s.get("disconnect_count") == "1")
        assert st_done["ocp_guard_active"] == "0", st_done
        assert st_done["retry_needed"] == "0", st_done
        assert vfs_r.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "0"
    finally:
        if therm_p.exists():
            os.chmod(therm_p, 0o644)
        stop_daemon(proc_r)

    # 8c (baseline.2 B1-i): Fresh plug-in verified=0 + PD_PPS + header-only caps_info MUST NOT
    #     write verified=1 / verify_process=1 or finish session; applies conservative 11200000uA
    #     guard with session_handled=0 and retry_needed=1 until valid caps_info is written.
    d_v0 = base / "s8_v0_empty_caps"
    vfs_v0 = VirtualSysfs(d_v0 / "sysroot")
    vfs_v0.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_v0.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_v0.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs_v0.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_v0.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs_v0.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n",
    )
    tracker_v0 = InotifyWriteTracker([
        vfs_v0.path("/sys/class/xm_power/typec/strategy_pd_auth"),
    ])
    sock_v0 = d_v0 / "uev.sock"
    stats_v0 = d_v0 / "stats.txt"
    proc_v0 = start_daemon(bin_path, vfs_v0.root, sock_v0, stats_v0)
    try:
        st0 = wait_for_stats(stats_v0, lambda s: s.get("ocp_guard_active") == "1")
        assert st0["session_handled"] == "0", st0
        assert st0["retry_needed"] == "1", st0
        assert st0["last_action"] == "PPS_DIV4_OCP_GUARD", st0
        assert vfs_v0.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        assert vfs_v0.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert vfs_v0.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"

        # Two explicit uevent retries while caps_info remains header-only MUST stay pending
        for _ in range(2):
            cur_flushes = int(parse_stats(stats_v0).get("debounce_flushes", "0"))
            send_uevent(sock_v0, ["ACTION=change", "SUBSYSTEM=tcpc"])
            st_r = wait_for_stats(stats_v0, lambda s, f=cur_flushes: int(s.get("debounce_flushes", "0")) > f)
            assert st_r["session_handled"] == "0", st_r
            assert st_r["retry_needed"] == "1", st_r
            assert st_r["ocp_guard_active"] == "1", st_r
            assert vfs_v0.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
            assert vfs_v0.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"

        early_writes = tracker_v0.drain()
        assert ("verified", "1") not in early_writes, f"Unexpected early verified=1 write: {early_writes}"
        assert ("verify_process", "1") not in early_writes, f"Unexpected verify_process=1 write: {early_writes}"

        # Populate valid 65W caps_info -> daemon completes auth cleanly
        vfs_v0.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 3250\n",
        )
        send_uevent(sock_v0, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_ok = wait_for_stats(stats_v0, lambda s: s.get("session_handled") == "1")
        assert st_ok["retry_needed"] == "0", st_ok
        assert st_ok["last_action"] == "PPS_DIV4_OCP_GUARD", st_ok
        assert vfs_v0.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        assert vfs_v0.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
    finally:
        stop_daemon(proc_v0)
        tracker_v0.close()

    # 8d (baseline.2 B1-ii): verified=1 + header-only caps_info + 0444 thermal demotes to verified=0;
    #     consecutive retries while caps_info stays header-only MUST remain pending (session_handled=0,
    #     retry_needed=1) both before and after thermal node becomes writable, converging only on valid caps.
    d_dm = base / "s8_demoted_v0_empty_caps"
    vfs_dm = VirtualSysfs(d_dm / "sysroot")
    vfs_dm.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_dm.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_dm.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "1\n")
    vfs_dm.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_dm.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs_dm.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n",
    )
    dm_therm_p = vfs_dm.path("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")
    print(f"[L3_PERM] 03 s8_demoted_v0_empty_caps_0444_retry EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
    os.chmod(dm_therm_p, 0o444)
    sock_dm = d_dm / "uev.sock"
    stats_dm = d_dm / "stats.txt"
    proc_dm = start_daemon(bin_path, vfs_dm.root, sock_dm, stats_dm)
    try:
        st_d0 = wait_for_stats(stats_dm, lambda s: s.get("last_action") == "PPS_DIV2_UNBLOCK" and s.get("retry_needed") == "1")
        assert st_d0["session_handled"] == "0", st_d0
        assert vfs_dm.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert vfs_dm.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"

        # Consecutive retries at verified=0 with thermal still 0444 and header-only caps_info
        for _ in range(2):
            cur_flushes = int(parse_stats(stats_dm).get("debounce_flushes", "0"))
            send_uevent(sock_dm, ["ACTION=change", "SUBSYSTEM=tcpc"])
            st_dr = wait_for_stats(stats_dm, lambda s, f=cur_flushes: int(s.get("debounce_flushes", "0")) > f)
            assert st_dr["session_handled"] == "0", st_dr
            assert st_dr["retry_needed"] == "1", st_dr
            assert vfs_dm.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
            assert vfs_dm.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"

        # Thermal node restored to 0644 while caps_info still header-only -> applies 11200000uA, stays pending
        os.chmod(dm_therm_p, 0o644)
        send_uevent(sock_dm, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_dg = wait_for_stats(stats_dm, lambda s: s.get("ocp_guard_active") == "1")
        assert st_dg["session_handled"] == "0", st_dg
        assert st_dg["retry_needed"] == "1", st_dg
        assert vfs_dm.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        assert vfs_dm.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"

        # Valid 65W caps_info arrives -> converges cleanly
        vfs_dm.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 3250\n",
        )
        send_uevent(sock_dm, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_dok = wait_for_stats(stats_dm, lambda s: s.get("session_handled") == "1")
        assert st_dok["retry_needed"] == "0", st_dok
        assert vfs_dm.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        assert vfs_dm.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
    finally:
        if dm_therm_p.exists():
            os.chmod(dm_therm_p, 0o644)
        stop_daemon(proc_dm)

    # 8e (baseline.3 B1-R1): High SOC (--max-soc 70, SOC=71) + verified=0 + PD_PPS + header-only
    #     caps_info MUST NOT early-return 0; applies 11200000uA conservative guard, keeps
    #     session_handled=0 and retry_needed=1 with zero verified=1/verify_process=1 writes;
    #     when valid caps_info arrives while SOC stays 71, retains guard on 0444 release failure
    #     and cleanly releases to 0 with SOC_GUARD_BLOCK once writable.
    d_hs = base / "s8_b1r1_high_soc_empty_caps"
    vfs_hs = VirtualSysfs(d_hs / "sysroot")
    vfs_hs.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_hs.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_hs.write("/sys/class/power_supply/battery/capacity", "71\n")
    vfs_hs.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs_hs.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_hs.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs_hs.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n",
    )
    hs_therm_p = vfs_hs.path("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")
    tracker_hs = InotifyWriteTracker([
        vfs_hs.path("/sys/class/xm_power/typec/strategy_pd_auth"),
    ])
    sock_hs = d_hs / "uev.sock"
    stats_hs = d_hs / "stats.txt"
    proc_hs = start_daemon(
        bin_path, vfs_hs.root, sock_hs, stats_hs, extra_args=["--max-soc", "70"]
    )
    try:
        st_h0 = wait_for_stats(stats_hs, lambda s: s.get("ocp_guard_active") == "1")
        assert st_h0["session_handled"] == "0", st_h0
        assert st_h0["retry_needed"] == "1", st_h0
        assert st_h0["last_action"] == "PPS_DIV4_OCP_GUARD", st_h0
        assert vfs_hs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        assert vfs_hs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert vfs_hs.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"

        for _ in range(2):
            cur_flushes = int(parse_stats(stats_hs).get("debounce_flushes", "0"))
            send_uevent(sock_hs, ["ACTION=change", "SUBSYSTEM=tcpc"])
            st_hr = wait_for_stats(
                stats_hs, lambda s, f=cur_flushes: int(s.get("debounce_flushes", "0")) > f
            )
            assert st_hr["session_handled"] == "0", st_hr
            assert st_hr["retry_needed"] == "1", st_hr
            assert st_hr["ocp_guard_active"] == "1", st_hr

        hs_writes_early = tracker_hs.drain()
        assert ("verified", "1") not in hs_writes_early, f"Unexpected verified=1: {hs_writes_early}"
        assert ("verify_process", "1") not in hs_writes_early, f"Unexpected verify_process=1: {hs_writes_early}"

        # Make thermal 0444 BEFORE injecting valid 65W caps while SOC remains 71 -> release fails & retries
        print(f"[L3_PERM] 04 s8_b1r1_high_soc_release_0444_retry EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
        os.chmod(hs_therm_p, 0o444)
        try:
            vfs_hs.write(
                "/sys/class/tcpc/type_c_port0/caps_info",
                "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 3250\n",
            )
            send_uevent(sock_hs, ["ACTION=change", "SUBSYSTEM=tcpc"])
            st_hf = wait_for_stats(stats_hs, lambda s: int(s.get("ocp_release_fail", "0")) >= 1)
            assert st_hf["ocp_guard_active"] == "1", st_hf
            assert st_hf["retry_needed"] == "1", st_hf
            assert st_hf["session_handled"] == "0", st_hf
            assert vfs_hs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"

            # Also verify 0000 (unreadable thermal) keeps guard & retry_needed=1 without clearing
            prev_rel_fails = int(st_hf["ocp_release_fail"])
            os.chmod(hs_therm_p, 0o000)
            send_uevent(sock_hs, ["ACTION=change", "SUBSYSTEM=tcpc"])
            st_hf2 = wait_for_stats(
                stats_hs, lambda s, pf=prev_rel_fails: int(s.get("ocp_release_fail", "0")) > pf
            )
            assert st_hf2["ocp_guard_active"] == "1", st_hf2
            assert st_hf2["retry_needed"] == "1", st_hf2
            assert st_hf2["session_handled"] == "0", st_hf2
        finally:
            os.chmod(hs_therm_p, 0o644)

        # Thermal writable -> releases temporary 11200000 -> 0, clears retry_needed, stays SOC_GUARD_BLOCK
        send_uevent(sock_hs, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_hd = wait_for_stats(
            stats_hs,
            lambda s: s.get("last_action") == "SOC_GUARD_BLOCK" and s.get("ocp_guard_active") == "0",
        )
        assert st_hd["session_handled"] == "0", st_hd
        assert st_hd["retry_needed"] == "0", st_hd
        assert vfs_hs.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "0"
        assert vfs_hs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert vfs_hs.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"
        hs_writes_all = tracker_hs.drain()
        assert ("verified", "1") not in hs_writes_all, f"Unexpected verified=1: {hs_writes_all}"
        assert ("verify_process", "1") not in hs_writes_all, f"Unexpected verify_process=1: {hs_writes_all}"
    finally:
        if hs_therm_p.exists():
            os.chmod(hs_therm_p, 0o644)
        stop_daemon(proc_hs)
        tracker_hs.close()

    # 8f (baseline.3 B1-R2-i): Completed 65W DIV_4 session -> 15600000+0444 re-enforce failure ->
    #     caps_info degrades to header-only + thermal recovers 0644 -> MUST withdraw session_handled=0,
    #     keep retry_needed=1, clamp to 11200000uA, and converge only after valid 65W caps return.
    d_d4 = base / "s8_b1r2_div4_65w_degrade"
    vfs_d4 = VirtualSysfs(d_d4 / "sysroot")
    vfs_d4.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_d4.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_d4.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs_d4.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_d4.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs_d4.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 3250\n",
    )
    d4_therm_p = vfs_d4.path("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")
    sock_d4 = d_d4 / "uev.sock"
    stats_d4 = d_d4 / "stats.txt"
    proc_d4 = start_daemon(bin_path, vfs_d4.root, sock_d4, stats_d4)
    try:
        st_40 = wait_for_stats(
            stats_d4,
            lambda s: s.get("session_handled") == "1" and s.get("ocp_guard_applied_ua") == "12200000",
        )
        assert st_40["retry_needed"] == "0", st_40
        assert vfs_d4.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"

        # Step 1: Spike thermal to 15600000 + 0444 -> re-enforce fails, retry_needed=1
        print(f"[L3_PERM] 05 s8_b1r2_div4_65w_degrade_0444_retry EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
        vfs_d4.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "15600000\n")
        os.chmod(d4_therm_p, 0o444)
        try:
            send_uevent(sock_d4, ["ACTION=change", "SUBSYSTEM=power_supply", "POWER_SUPPLY_NAME=usb"])
            st_4e = wait_for_stats(stats_d4, lambda s: s.get("retry_needed") == "1")
            assert st_4e["session_handled"] == "1", st_4e
            # Step 2: Degrade caps_info to header-only BEFORE restoring thermal to 0644
            vfs_d4.write(
                "/sys/class/tcpc/type_c_port0/caps_info",
                "remote_src_cap(type, vmin, vmax, ioper):\n",
            )
        finally:
            os.chmod(d4_therm_p, 0o644)

        send_uevent(sock_d4, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_4d = wait_for_stats(
            stats_d4,
            lambda s: s.get("session_handled") == "0" and s.get("ocp_guard_applied_ua") == "11200000",
        )
        assert st_4d["retry_needed"] == "1", st_4d
        assert st_4d["ocp_guard_active"] == "1", st_4d
        assert vfs_d4.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"

        # Extra uevent while caps still header-only MUST keep session_handled=0 and retry_needed=1
        cur_flushes = int(parse_stats(stats_d4).get("debounce_flushes", "0"))
        send_uevent(sock_d4, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_4r = wait_for_stats(
            stats_d4, lambda s, f=cur_flushes: int(s.get("debounce_flushes", "0")) > f
        )
        assert st_4r["session_handled"] == "0", st_4r
        assert st_4r["retry_needed"] == "1", st_4r
        assert vfs_d4.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"

        # Step 3: Restore valid 65W caps_info -> converges cleanly
        vfs_d4.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 3250\n",
        )
        send_uevent(sock_d4, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_4ok = wait_for_stats(stats_d4, lambda s: s.get("session_handled") == "1")
        assert st_4ok["retry_needed"] == "0", st_4ok
        assert vfs_d4.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        assert vfs_d4.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
    finally:
        if d4_therm_p.exists():
            os.chmod(d4_therm_p, 0o644)
        stop_daemon(proc_d4)

    # 8g (baseline.3 B1-R2-ii): Completed 11V/5A DIV_2 PPS session -> caps_info degrades to header-only
    #     with thermal 0444 then 0644 -> MUST withdraw session_handled=0, keep retry_needed=1, apply
    #     conservative 11200000uA once writable, zero verified=1/verify_process=1 writes, and release
    #     cleanly back to 0 + PPS_DIV2_UNBLOCK once valid DIV_2 caps return.
    d_d2 = base / "s8_b1r2_div2_degrade"
    vfs_d2 = VirtualSysfs(d_d2 / "sysroot")
    vfs_d2.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_d2.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_d2.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs_d2.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_d2.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs_d2.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 11000 5000\n",
    )
    d2_therm_p = vfs_d2.path("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr")
    tracker_d2 = InotifyWriteTracker([
        vfs_d2.path("/sys/class/xm_power/typec/strategy_pd_auth"),
    ])
    sock_d2 = d_d2 / "uev.sock"
    stats_d2 = d_d2 / "stats.txt"
    proc_d2 = start_daemon(bin_path, vfs_d2.root, sock_d2, stats_d2)
    try:
        st_20 = wait_for_stats(
            stats_d2,
            lambda s: s.get("session_handled") == "1" and s.get("last_action") == "PPS_DIV2_UNBLOCK",
        )
        assert st_20["retry_needed"] == "0", st_20
        assert vfs_d2.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert vfs_d2.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "0"
        tracker_d2.drain()
        tracker_d2.writes.clear()

        # Make thermal 0444 BEFORE degrading caps_info to header-only
        print(f"[L3_PERM] 06 s8_b1r2_div2_degrade_0444_retry EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
        os.chmod(d2_therm_p, 0o444)
        try:
            vfs_d2.write(
                "/sys/class/tcpc/type_c_port0/caps_info",
                "remote_src_cap(type, vmin, vmax, ioper):\n",
            )
            send_uevent(sock_d2, ["ACTION=change", "SUBSYSTEM=tcpc"])
            st_2e = wait_for_stats(
                stats_d2,
                lambda s: s.get("session_handled") == "0" and s.get("retry_needed") == "1",
            )
            assert vfs_d2.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
            assert vfs_d2.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"
            assert st_2e["ocp_guard_active"] == "0", st_2e
        finally:
            os.chmod(d2_therm_p, 0o644)

        # Thermal recovers 0644 while caps still header-only -> applies 11200000uA, stays pending
        send_uevent(sock_d2, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_2g = wait_for_stats(stats_d2, lambda s: s.get("ocp_guard_active") == "1")
        assert st_2g["session_handled"] == "0", st_2g
        assert st_2g["retry_needed"] == "1", st_2g
        assert vfs_d2.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        assert vfs_d2.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        d2_writes = tracker_d2.drain()
        assert ("verified", "1") not in d2_writes, f"Unexpected verified=1: {d2_writes}"
        assert ("verify_process", "1") not in d2_writes, f"Unexpected verify_process=1: {d2_writes}"

        # Restore valid 11V/5A DIV_2 caps -> releases temporary 11200000uA -> 0 and converges
        vfs_d2.write(
            "/sys/class/tcpc/type_c_port0/caps_info",
            "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 11000 5000\n",
        )
        send_uevent(sock_d2, ["ACTION=change", "SUBSYSTEM=tcpc"])
        st_2ok = wait_for_stats(stats_d2, lambda s: s.get("session_handled") == "1")
        assert st_2ok["retry_needed"] == "0", st_2ok
        assert st_2ok["ocp_guard_active"] == "0", st_2ok
        assert st_2ok["last_action"] == "PPS_DIV2_UNBLOCK", st_2ok
        assert vfs_d2.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "0"
        assert vfs_d2.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        assert vfs_d2.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"
    finally:
        if d2_therm_p.exists():
            os.chmod(d2_therm_p, 0o644)
        stop_daemon(proc_d2)
        tracker_d2.close()

    return "PASS (header-only/truncated caps_info v1+v0+demoted+high-soc+handled-div4/div2 guard + runtime adapter_online vanish + raised 15600000 0444 restore hold)"


def scenario_9_wave3b_p1_safety_lifecycle(bin_path: Path, base: Path) -> str:
    """Verify baseline P1-01..05 E2E contracts: --once rc, daemon retry, shutdown handoff, upper bounds & SIGTERM interrupt."""
    if os.geteuid() == 0:
        raise AssertionError("Non-root euid required for Scenario 9 permission fault tests")

    # 9a (P1-05): CLI rejects out-of-bounds wait/poll parameters with exit code 2
    d_cli = base / "s9_cli_bounds"
    vfs_cli = VirtualSysfs(d_cli / "sysroot")
    for bad_args in (
        ["--debounce-ms", "5001", "--once"],
        ["--fg-wait-ms", "5001", "--once"],
        ["--vdm-poll-ms", "1001", "--once"],
        ["--dr-swap-poll-ms", "1001", "--once"],
    ):
        r_bad = subprocess.run(
            [str(bin_path), "--sysroot", str(vfs_cli.root.resolve()), *bad_args],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3.0,
        )
        assert r_bad.returncode == 2, f"Expected rc=2 for {bad_args}, got {r_bad.returncode}"

    # 9b (P1-03): Daemon records startup/event failure reason & auto-recovers via bounded retry without extra uevent
    d_ret = base / "s9_retry"
    vfs_ret = VirtualSysfs(d_ret / "sysroot")
    vfs_ret.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_ret.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_ret.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs_ret.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_ret.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 5000\n",
    )
    vp_ret_p = vfs_ret.path("/sys/class/xm_power/typec/strategy_pd_auth/verify_process")
    print(f"[L3_PERM] 08 s9_p1_03_vp_0444_once_and_daemon_retry EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
    os.chmod(vp_ret_p, 0o444)
    try:
        # --once MUST exit 1 when verify_process=0 write fails
        st_once = d_ret / "stats_once.txt"
        p_o = subprocess.run(
            [str(bin_path), "--once", "--sysroot", str(vfs_ret.root.resolve()),
             "--stats-file", str(st_once.resolve())],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3.0,
        )
        assert p_o.returncode == 1, f"Expected rc=1 on verify_process 0444, got {p_o.returncode}"
        so = parse_stats(st_once)
        assert int(so["event_errors"]) >= 1 and int(so["last_error"]) < 0, so
        assert vfs_ret.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"

        # Daemon mode records failure and recovers automatically on bounded retry once 0644 restored
        sock_ret = d_ret / "uev.sock"
        stats_ret = d_ret / "stats_daemon.txt"
        proc_ret = start_daemon(bin_path, vfs_ret.root, sock_ret, stats_ret)
        try:
            st_e = wait_for_stats(stats_ret, lambda s: int(s.get("event_errors", "0")) >= 1)
            assert int(st_e["last_error"]) < 0 and st_e["retry_needed"] == "1", st_e
            os.chmod(vp_ret_p, 0o644)
            # NO uevent injected: bounded retry timer MUST recover automatically!
            st_ok = wait_for_stats(
                stats_ret,
                lambda s: s.get("session_handled") == "1" and int(s.get("retry_runs", "0")) >= 1,
                timeout=3.0,
            )
            assert st_ok["last_error"] == "0", st_ok
            assert vfs_ret.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "1"
        finally:
            stop_daemon(proc_ret)
    finally:
        if vp_ret_p.exists():
            os.chmod(vp_ret_p, 0o644)

    # 9c (P1-04): Shutdown handoff under load re-clamps spiked thermal cap BEFORE releasing lock (never clears to 0)
    d_ho = base / "s9_handoff"
    vfs_ho = VirtualSysfs(d_ho / "sysroot")
    vfs_ho.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_ho.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_ho.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n0 5000 5000 3000\n3 3300 21000 3250\n",
    )
    sock_ho = d_ho / "uev.sock"
    stats_ho = d_ho / "stats.txt"
    lock_ho = d_ho / "obs.lock"
    proc_ho = start_daemon(
        bin_path, vfs_ho.root, sock_ho, stats_ho,
        extra_args=["--lock-file", str(lock_ho.resolve())],
    )
    try:
        wait_for_stats(stats_ho, lambda s: s.get("ocp_guard_applied_ua") == "12200000")
        # Simulate external spike to 15600000 right before SIGTERM (without sending uevent)
        vfs_ho.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "15600000\n")
    finally:
        stop_daemon(proc_ho)
    assert vfs_ho.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "12200000"
    st_ho = parse_stats(stats_ho)
    assert int(st_ho["shutdown_handoff"]) >= 1 and int(st_ho["shutdown_guard_retained"]) >= 1, st_ho
    assert st_ho["ocp_guard_active"] == "1", st_ho

    # 9d (P1-05): SIGTERM during active 1500ms VDM wait interrupts immediately (< 0.6s)
    d_int = base / "s9_sigterm_wait"
    vfs_int = VirtualSysfs(d_int / "sysroot")
    vfs_int.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_int.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_int.write("/sys/class/xm_power/typec/strategy_pd_auth/adapter_svid", "2717\n")
    vfs_int.write("/sys/class/xm_power/typec/strategy_pd_auth/current_state", "SNK_Ready\n")
    vfs_int.write("/sys/class/xm_power/typec/strategy_pd_auth/request_vdm_cmd", "9,Null\n")
    sock_int = d_int / "uev.sock"
    stats_int = d_int / "stats.txt"
    proc_int = subprocess.Popen(
        [
            str(bin_path),
            "--sysroot", str(vfs_int.root.resolve()),
            "--uevent-sock", os.fspath(sock_int),
            "--stats-file", str(stats_int.resolve()),
            "--vdm-poll-ms", "50",
            "--dr-swap-poll-ms", "50",
            "--no-dr-swap",
        ],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    try:
        # Wait briefly until daemon enters VDM handshake (verify_process=1)
        dl = time.monotonic() + 2.0
        while time.monotonic() < dl:
            if vfs_int.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "1":
                break
            time.sleep(0.01)
        t_sig = time.monotonic()
        proc_int.send_signal(signal.SIGTERM)
        out_i, err_i = proc_int.communicate(timeout=2.0)
        elapsed_i = time.monotonic() - t_sig
        assert proc_int.returncode == 0, f"Unexpected rc={proc_int.returncode}\n{out_i}\n{err_i}"
        assert elapsed_i < 0.6, f"SIGTERM stalled during VDM wait: {elapsed_i:.3f}s"
        assert vfs_int.read("/sys/class/xm_power/typec/strategy_pd_auth/verify_process") == "0"
    finally:
        if proc_int.poll() is None:
            proc_int.kill()
            proc_int.wait()

    # 9e (B1): Online PD_PPS + SOC=71 + verified=0 + initial thermal=0 + header-only caps_info
    #          -> applies conservative 11200000uA -> immediate --once exit AND daemon SIGTERM MUST
    #          retain 11200000uA with ZERO wired_chg_curr=0 writes!
    d_b1 = base / "s9_b1_missing_caps_exit"
    vfs_b1 = VirtualSysfs(d_b1 / "sysroot")
    vfs_b1.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_b1.write("/sys/class/power_supply/usb/online", "0\n")
    vfs_b1.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_b1.write("/sys/class/power_supply/battery/capacity", "71\n")
    vfs_b1.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs_b1.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_b1.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs_b1.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n",
    )
    tr_b1_once = InotifyWriteTracker([
        vfs_b1.path("/sys/class/xm_power/charger/charger_thermal"),
    ])
    try:
        st_b1_once = d_b1 / "stats_once.txt"
        p_b1_once = subprocess.run(
            [str(bin_path), "--once", "--sysroot", str(vfs_b1.root.resolve()),
             "--max-soc", "70", "--stats-file", str(st_b1_once.resolve())],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
        )
        assert p_b1_once.returncode == 1, f"Expected rc=1 on missing caps --once, got {p_b1_once.returncode}"
        writes_once = tr_b1_once.drain()
        zero_writes_once = [w for w in writes_once if w == ("wired_chg_curr", "0")]
        assert len(zero_writes_once) == 0, f"Unexpected thermal=0 write on --once exit: {writes_once}"
        assert vfs_b1.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        s_b1_o = parse_stats(st_b1_once)
        assert s_b1_o["ocp_guard_active"] == "1", s_b1_o
        assert s_b1_o["shutdown_reason"] == "retained_missing_caps", s_b1_o
        assert s_b1_o["shutdown_demote_confirmed"] == "0", s_b1_o
    finally:
        tr_b1_once.close()

    vfs_b1.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    tr_b1_sig = InotifyWriteTracker([
        vfs_b1.path("/sys/class/xm_power/charger/charger_thermal"),
    ])
    sock_b1 = d_b1 / "uev.sock"
    stats_b1 = d_b1 / "stats_daemon.txt"
    proc_b1 = start_daemon(bin_path, vfs_b1.root, sock_b1, stats_b1, extra_args=["--max-soc", "70"])
    try:
        wait_for_stats(stats_b1, lambda s: s.get("ocp_guard_active") == "1")
        assert vfs_b1.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        tr_b1_sig.drain()
        tr_b1_sig.writes.clear()
        stop_daemon(proc_b1)
        writes_sig = tr_b1_sig.drain()
        zero_writes_sig = [w for w in writes_sig if w == ("wired_chg_curr", "0")]
        assert len(zero_writes_sig) == 0, f"Unexpected thermal=0 write on SIGTERM exit: {writes_sig}"
        assert vfs_b1.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        s_b1_d = parse_stats(stats_b1)
        assert s_b1_d["ocp_guard_active"] == "1", s_b1_d
        assert s_b1_d["shutdown_reason"] == "retained_missing_caps", s_b1_d
        assert s_b1_d["shutdown_demote_confirmed"] == "0", s_b1_d
    finally:
        if proc_b1.poll() is None:
            stop_daemon(proc_b1)
        tr_b1_sig.close()

    # 9f (B1): Unknown online state (adapter_online=0000, usb/online=0) + verified=0 + SIGTERM exit
    #          MUST retain conservative 11200000uA with ZERO wired_chg_curr=0 writes!
    d_unk = base / "s9_b1_unknown_online_exit"
    vfs_unk = VirtualSysfs(d_unk / "sysroot")
    vfs_unk.write("/sys/class/subpmic-battery/adapter_online", "1\n")
    vfs_unk.write("/sys/class/power_supply/usb/online", "0\n")
    vfs_unk.write("/sys/class/subpmic-battery/real_type", "PD_PPS\n")
    vfs_unk.write("/sys/class/power_supply/battery/capacity", "71\n")
    vfs_unk.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs_unk.write("/sys/class/xm_power/typec/strategy_pd_auth/verify_process", "0\n")
    vfs_unk.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs_unk.write(
        "/sys/class/tcpc/type_c_port0/caps_info",
        "remote_src_cap(type, vmin, vmax, ioper):\n",
    )
    sub_unk_p = vfs_unk.path("/sys/class/subpmic-battery/adapter_online")
    tr_unk = InotifyWriteTracker([
        vfs_unk.path("/sys/class/xm_power/charger/charger_thermal"),
    ])
    sock_unk = d_unk / "uev.sock"
    stats_unk = d_unk / "stats_daemon.txt"
    proc_unk = start_daemon(bin_path, vfs_unk.root, sock_unk, stats_unk, extra_args=["--max-soc", "70"])
    try:
        wait_for_stats(stats_unk, lambda s: s.get("ocp_guard_active") == "1")
        assert vfs_unk.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        print(f"[L3_PERM] 09 s9_b1_unknown_online_shutdown_retain EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
        os.chmod(sub_unk_p, 0o000)
        tr_unk.drain()
        tr_unk.writes.clear()
        stop_daemon(proc_unk)
        writes_unk = tr_unk.drain()
        zero_writes_unk = [w for w in writes_unk if w == ("wired_chg_curr", "0")]
        assert len(zero_writes_unk) == 0, f"Unexpected thermal=0 write on unknown-online exit: {writes_unk}"
        assert vfs_unk.read("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr") == "11200000"
        s_unk = parse_stats(stats_unk)
        assert s_unk["ocp_guard_active"] == "1", s_unk
        assert s_unk["shutdown_reason"] == "retained_online_unknown", s_unk
        assert s_unk["shutdown_demote_confirmed"] == "0", s_unk
    finally:
        if sub_unk_p.exists():
            os.chmod(sub_unk_p, 0o644)
        if proc_unk.poll() is None:
            stop_daemon(proc_unk)
        tr_unk.close()

    # 9g (B3): --once with unreadable adapter_online (0000) and no active guard MUST exit non-zero
    d_b3 = base / "s9_b3_online_0000_once"
    vfs_b3 = VirtualSysfs(d_b3 / "sysroot")
    vfs_b3.write("/sys/class/subpmic-battery/adapter_online", "0\n")
    vfs_b3.write("/sys/class/power_supply/usb/online", "0\n")
    sub_b3_p = vfs_b3.path("/sys/class/subpmic-battery/adapter_online")
    print(f"[L3_PERM] 10 s9_b3_once_online_0000_nonzero EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
    os.chmod(sub_b3_p, 0o000)
    try:
        st_b3 = d_b3 / "stats_once.txt"
        p_b3 = subprocess.run(
            [str(bin_path), "--once", "--sysroot", str(vfs_b3.root.resolve()),
             "--stats-file", str(st_b3.resolve())],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
        )
        assert p_b3.returncode == 1, f"Expected rc=1 on online 0000 --once, got {p_b3.returncode}"
        s_b3 = parse_stats(st_b3)
        assert int(s_b3["last_error"]) < 0, s_b3
    finally:
        os.chmod(sub_b3_p, 0o644)

    return "PASS (CLI bounds rc=2, --once rc=1 + daemon auto-retry, under-load/missing-caps/unknown-online handoff retain, SIGTERM <0.6s VDM interrupt)"


def main() -> int:
    ap = argparse.ArgumentParser(description="L3 virtual sysfs E2E replay for open-batterysecret.")
    ap.add_argument("--bin", required=True, help="Path to compiled Linux open-batterysecret binary.")
    ap.add_argument("--work-dir", help="Scratch directory for virtual sysfs trees.")
    args = ap.parse_args()

    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        raise FileNotFoundError(f"Binary not found: {bin_path}")

    print(f"[ENV] uid={os.getuid()} euid={os.geteuid()} non_root={1 if os.geteuid() != 0 else 0}")
    if os.geteuid() == 0 and os.environ.get("OBS_ALLOW_ROOT_SKIP") is None:
        raise AssertionError("Non-root euid required so L3 chmod permission fault tests are never skipped")

    verify_golden_rfc2104_vectors()

    if args.work_dir:
        base_parent = Path(args.work_dir).resolve()
        base_parent.mkdir(parents=True, exist_ok=True)
        td_ctx = tempfile.TemporaryDirectory(prefix="obs_l3_", dir=str(base_parent))
    else:
        td_ctx = tempfile.TemporaryDirectory(prefix="obs_l3_")

    with td_ctx as td:
        base = Path(td).resolve()
        orig_cwd = Path.cwd()
        os.chdir(base)
        try:
            rel_base = Path(".")
            scenarios = [
                ("Scenario 1 (FG authentic=1 + 50W wireless)", scenario_1_fg_and_wireless),
                ("Scenario 2 (Xiaomi 90W 0x2717 one-way VDM + external key + probe)", scenario_2_mi_90w_vdm),
                ("Scenario 3 (100W/140W 5A generic PPS uncapped DIV_4)", scenario_3_generic_100w_div4),
                ("Scenario 4 (45W-80W 3.0A-4.0A generic PPS -800mA OCP guardrail)", scenario_4_generic_65w_ocp_guard),
                ("Scenario 5 (11V/5A DIV_2 verify_process=0 anti-deadlock)", scenario_5_generic_11v_div2),
                ("Scenario 6 (Steady-state idle poll(-1) 0 wakeup / 0 sysfs I/O)", scenario_6_idle_zero_wakeup_zero_io),
                ("Scenario 7 (usb/real_type ENOENT -> usb/type fallback, negative guards & --max-soc 70)", scenario_7_usb_type_fallback_and_soc_guard),
                ("Scenario 8 (baseline.1 Codex closure: header-only/truncated caps, vanish online, raised 15600000 restore)", scenario_8_codex_wave1b1_closure_regressions),
                ("Scenario 9 (baseline P1-01..05: bounds, --once rc, daemon retry, under-load handoff, SIGTERM interrupt)", scenario_9_wave3b_p1_safety_lifecycle),
            ]
            for label, fn in scenarios:
                res = fn(bin_path, rel_base)
                print(f"[L3] {label}: {res}")
            # Additive CLI/IO hardening regressions (blind unlink, FIFO hang, +num, 0111 O_PATH)
            hd = rel_base / "s_harden"
            hd.mkdir(exist_ok=True)
            hvfs = VirtualSysfs(hd / "sysroot")
            victim = hd / "keep_me.txt"
            victim.write_text("KEEP", encoding="utf-8")
            p_once = subprocess.run(
                [str(bin_path), "--once", "--sysroot", str(hvfs.root.resolve()),
                 "--uevent-sock", os.fspath(victim)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3.0,
            )
            assert p_once.returncode == 0 and victim.read_text(encoding="utf-8") == "KEEP"
            p_bind = subprocess.run(
                [str(bin_path), "--sysroot", str(hvfs.root.resolve()),
                 "--uevent-sock", os.fspath(victim)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3.0,
            )
            assert p_bind.returncode == 1 and victim.read_text(encoding="utf-8") == "KEEP"
            kfifo = hd / "k.fifo"
            os.mkfifo(kfifo, 0o600)
            p_fifo = subprocess.run(
                [str(bin_path), "--once", "--sysroot", str(hvfs.root.resolve()),
                 "--key-file", str(kfifo.resolve())],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=2.0,
            )
            assert p_fifo.returncode == 1
            for bad_num in ("+50", " 50", "\n50"):
                p_bn = subprocess.run(
                    [str(bin_path), "--once", "--sysroot", str(hvfs.root.resolve()),
                     "--debounce-ms", bad_num],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=2.0,
                )
                assert p_bn.returncode == 2, f"expected rc=2 for {bad_num!r}, got {p_bn.returncode}"
            print(f"[L3_PERM] 07 s_harden_0111_ancestor_opath EXECUTED (uid={os.getuid()} euid={os.geteuid()})")
            xanc = (hd / "xanc").resolve()
            xsub = xanc / "sub"
            xsub.mkdir(parents=True, exist_ok=True)
            xkf = xsub / "k.conf"
            xkf.write_text(f"fg_key.0 = {'11' * 32}\n", encoding="utf-8")
            os.chmod(xanc, 0o111)
            try:
                hvfs.write("/sys/class/xm_power/fuelgauge/strategy_fg/authentic", "1\n")
                p_xp = subprocess.run(
                    [str(bin_path), "--once", "--sysroot", str(hvfs.root.resolve()),
                     "--key-file", str(xkf),
                     "--stats-file", str(xsub / "stats.txt"),
                     "--lock-file", str(xsub / "d.lock")],
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=3.0,
                )
                assert p_xp.returncode == 0 and (xsub / "stats.txt").is_file()
            finally:
                os.chmod(xanc, 0o755)
            print("[L3] Hardening regressions: PASS (no blind unlink, FIFO non-block, strict u32, 0111 O_PATH)")
        finally:
            os.chdir(orig_cwd)

    print(f"OBS_L3_E2E_ALL_PASS scenarios=9 uid={os.getuid()} euid={os.geteuid()} perm_executed=10 perm_skipped=0")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
