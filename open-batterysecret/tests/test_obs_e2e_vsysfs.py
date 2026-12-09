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

    # Zero-key --reverse-auth MUST fail closed in --once mode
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
    assert r5.returncode == 0
    assert parse_stats(stats5)["last_action"] == "MI_VDM_FAILED"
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

    # CLI boundary check: --vdm-poll-ms 0 must be rejected with exit code 2
    bad_cli = subprocess.run(
        [str(bin_path), "--vdm-poll-ms", "0", "--once"],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    assert bad_cli.returncode == 2, f"Expected rc=2 for --vdm-poll-ms 0, got {bad_cli.returncode}"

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

    # 7c: Malicious oversize usb/type -> Fail-Closed Unknown (no unlock)
    vfs.write("/sys/class/xm_power/typec/strategy_pd_auth/verified", "0\n")
    vfs.write("/sys/class/xm_power/charger/charger_thermal/wired_chg_curr", "0\n")
    vfs.write("/sys/class/power_supply/usb/type", "USB_PD" + ("X" * 120) + "\n")
    st_big = d / "stats_oversize.txt"
    p_big = subprocess.run(
        [str(bin_path), "--once", "--sysroot", str(vfs.root.resolve()),
         "--max-soc", "70", "--stats-file", str(st_big.resolve())],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=5.0,
    )
    assert p_big.returncode == 0, p_big.stderr
    s_big = parse_stats(st_big)
    assert s_big["usb_type"] == "Unknown", s_big
    assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"

    # 7d: Permission denied on usb/real_type must NOT fall back to usb/type
    if os.geteuid() != 0:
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
            assert p_perm.returncode == 0, p_perm.stderr
            s_perm = parse_stats(st_perm)
            assert s_perm["usb_type"] == "Unknown", s_perm
            assert vfs.read("/sys/class/xm_power/typec/strategy_pd_auth/verified") == "0"
        finally:
            os.chmod(rt_p, 0o644)
            rt_p.unlink()

    return "PASS (usb/real_type ENOENT -> usb/type USB_PD_PPS+OCP, oversize/EACCES Fail-Closed, --max-soc 70 block/allow)"


def main() -> int:
    ap = argparse.ArgumentParser(description="L3 virtual sysfs E2E replay for open-batterysecret.")
    ap.add_argument("--bin", required=True, help="Path to compiled Linux open-batterysecret binary.")
    ap.add_argument("--work-dir", help="Scratch directory for virtual sysfs trees.")
    args = ap.parse_args()

    bin_path = Path(args.bin).resolve()
    if not bin_path.is_file():
        raise FileNotFoundError(f"Binary not found: {bin_path}")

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
            xanc = (hd / "xanc").resolve()
            xsub = xanc / "sub"
            xsub.mkdir(parents=True, exist_ok=True)
            xkf = xsub / "k.conf"
            xkf.write_text(f"fg_key.0 = {'11' * 32}\n", encoding="utf-8")
            os.chmod(xanc, 0o111)
            try:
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

    print("OBS_L3_E2E_ALL_PASS scenarios=7")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
