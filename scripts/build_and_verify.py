#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Full L1 + L2 + L3 verification pipeline for open-batterysecret."""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

FORBIDDEN_OBJ_UNDEF_SYMS = {
    "fchmod", "fchmodat", "chmod",
    "abort", "__assert_fail", "__assert_rtn",
}
FORBIDDEN_LINUX_ELF_UNDEF_SYMS = {
    "fchmod", "fchmodat", "chmod",
    "__assert_fail", "__assert_rtn",
}
FORBIDDEN_OHOS_ELF_UNDEF_SYMS = FORBIDDEN_OBJ_UNDEF_SYMS | {"__emutls_get_address"}

HOST_HOME_BYTES = (b"/" + b"home/", b"/" + b"Users/")
BIND_NOW_LINE_RE = re.compile(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\)")
BIND_NOW_WORD_RE = re.compile(r"\b(?:BIND_NOW|NOW)\b")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def det_env(tmp_dir: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    tmp_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["TZ"] = "UTC"
    env["TMPDIR"] = str(tmp_dir)
    env["ZERO_AR_DATE"] = "1"
    env["SOURCE_DATE_EPOCH"] = "1764806400"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if extra:
        env.update(extra)
    return env


def run_cmd(cmd: list[str | Path], *, env: dict[str, str] | None = None,
            cwd: Path | None = None, allow_rc: tuple[int, ...] = (0,)) -> str:
    argv = [str(c) for c in cmd]
    proc = subprocess.run(
        argv, env=env, cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
    )
    if proc.returncode not in allow_rc:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(argv)}\n{proc.stdout}")
    return proc.stdout


def compiler_supports_flag(compiler: str, flag: str, work_dir: Path) -> bool:
    src = work_dir / "flag_probe.c"
    obj = work_dir / "flag_probe.o"
    src.write_text("int probe(int x) { int v = x; return v; }\n", encoding="utf-8")
    proc = subprocess.run(
        [compiler, "-std=c11", flag, "-Werror", "-c", str(src), "-o", str(obj)],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    )
    return proc.returncode == 0


def extract_defined_dynsyms(elf_path: Path, readelf: Path) -> set[str]:
    out = run_cmd([readelf, "--dyn-syms", elf_path], allow_rc=(0, 1))
    syms: set[str] = set()
    for ln in out.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] != "UND" and parts[4] in {"GLOBAL", "WEAK"}:
            syms.add(parts[7].split("@")[0])
    return syms


def resolve_device_libc(explicit_path: str | None, require: bool) -> Path | None:
    if explicit_path:
        p = Path(explicit_path).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"Explicit --device-libc not found: {p}")
        return p
    home = Path.home()
    candidates = [
        home / ".cache/paeonia-tmp/cmm115_ioctl_audit/sys_lib/ld-musl-aarch64.so.1",
        home / ".cache/paeonia-tmp/silicon-5point-raw-20261207/libs/ld-musl-aarch64.so.1",
    ]
    for cand in candidates:
        if cand.is_file():
            return cand
    if require:
        raise FileNotFoundError("Real device ld-musl-aarch64.so.1 not found; pass --device-libc")
    return None


def resolve_ohos_toolchain(args: argparse.Namespace) -> tuple[Path, list[str], Path, Path]:
    home = Path.home()
    llvm_root = Path(args.llvm_root) if args.llvm_root else (
        home / "paeonia-toolchains/llvm"
    )
    sysroot = Path(args.ohos_sysroot) if args.ohos_sysroot else (
        home / ".cache/paeonia-tmp/r206-sdk/command-line-tools/sdk/default/openharmony/native/sysroot"
    )
    inc_flags: list[str] = []
    if (sysroot / "usr/include/aarch64-linux-ohos").is_dir():
        inc_flags.append(f"-isystem{sysroot / 'usr/include/aarch64-linux-ohos'}")
    if (sysroot / "usr/include").is_dir():
        inc_flags.append(f"-isystem{sysroot / 'usr/include'}")
    libc_so = Path(args.ohos_libc) if args.ohos_libc else (
        sysroot / "usr/lib/aarch64-linux-ohos/libc.so"
    )
    if not libc_so.is_file():
        raise FileNotFoundError(f"OHOS libc.so not found at {libc_so}")
    builtins = llvm_root / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"
    if not builtins.is_file():
        builtins = llvm_root / "lib/clang/18/lib/linux/libclang_rt.builtins-aarch64.a"
    if not builtins.is_file():
        raise FileNotFoundError(f"LLVM builtins archive not found under {llvm_root}")
    return llvm_root, inc_flags, libc_so, builtins


def run_l1_host_suite(repo_root: Path, work_dir: Path, tsan_runs: int = 5, jobs: int = 4) -> tuple[dict, str, dict]:
    obs_dir = repo_root / "open-batterysecret"
    inc = obs_dir / "include"
    srcs = [
        obs_dir / "src/obs_crypto.c",
        obs_dir / "src/obs_sysfs.c",
        obs_dir / "src/obs_engine.c",
        obs_dir / "tests/test_obs_unit.c",
    ]
    probe_dir = work_dir / "flag_probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    gcc_has_pat = compiler_supports_flag("/usr/bin/gcc", "-ftrivial-auto-var-init=pattern", probe_dir)
    gcc_pat = ["-ftrivial-auto-var-init=pattern"] if gcc_has_pat else []

    modes = [
        (
            "normal",
            "/usr/bin/clang",
            ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread"],
            {},
        ),
        (
            "asan_ubsan_lsan",
            "/usr/bin/clang",
            ["-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
             "-ftrivial-auto-var-init=pattern",
             "-fsanitize=address,undefined", "-Wall", "-Wextra", "-Werror", "-pthread"],
            {
                "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
                "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
            },
        ),
        (
            "tsan",
            "/usr/bin/clang",
            ["-std=c11", "-O1", "-g", "-fno-omit-frame-pointer",
             "-ftrivial-auto-var-init=pattern",
             "-fsanitize=thread", "-Wall", "-Wextra", "-Werror", "-pthread"],
            {"TSAN_OPTIONS": "halt_on_error=1"},
        ),
        (
            "fortify3_clang",
            "/usr/bin/clang",
            ["-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
             "-ftrivial-auto-var-init=pattern",
             "-Wall", "-Wextra", "-Werror", "-pthread"],
            {},
        ),
        (
            "fortify3_gcc",
            "/usr/bin/gcc",
            ["-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
             *gcc_pat,
             "-Wall", "-Wextra", "-Werror", "-pthread"],
            {},
        ),
    ]

    def run_one(item: tuple[str, str, list[str], dict[str, str]]) -> tuple[str, str]:
        mname, compiler, flags, extra_env = item
        mdir = work_dir / f"l1_{mname}"
        mdir.mkdir(parents=True, exist_ok=True)
        out_bin = mdir / f"test_obs_unit_{mname}"
        env = det_env(mdir / "tmp", extra_env)
        run_cmd([compiler, *flags, f"-I{inc}", *srcs, "-o", out_bin], env=env)
        out = run_cmd([out_bin, str(mdir / "ut_fs")], env=env).strip()
        if "OBS_UNIT_SUITE_PASS" not in out:
            raise RuntimeError(f"L1 mode {mname} did not emit OBS_UNIT_SUITE_PASS:\n{out}")
        lines = [out]
        if mname == "tsan" and tsan_runs > 0:
            for r in range(1, tsan_runs + 1):
                ro = run_cmd([out_bin, str(mdir / f"ut_tsan_{r}")], env=env).strip()
                if "OBS_UNIT_SUITE_PASS" not in ro:
                    raise RuntimeError(f"L1 TSan stress run {r}/{tsan_runs} failed:\n{ro}")
                lines.append(f"tsan_stress_{r}/{tsan_runs}: {ro}")
        # Also compile full daemon (including obs_main.c) under GCC FORTIFY=3 & ASan/UBSan
        if mname in {"fortify3_gcc", "asan_ubsan_lsan"}:
            daemon_srcs = [
                obs_dir / "src/obs_crypto.c",
                obs_dir / "src/obs_sysfs.c",
                obs_dir / "src/obs_engine.c",
                obs_dir / "src/obs_main.c",
            ]
            daemon_bin = mdir / f"open-batterysecret_{mname}"
            run_cmd([compiler, *flags, f"-I{inc}", *daemon_srcs, "-o", daemon_bin], env=env)
        return mname, "\n".join(lines)

    results: dict[str, str] = {}
    logs: list[str] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(jobs, len(modes)))) as ex:
        futs = [ex.submit(run_one, m) for m in modes]
        for fut in futs:
            mname, out = fut.result()
            results[mname] = out

    # 6th mode: standalone Makefile host build & test
    mk_dir = work_dir / "l1_makefile_build"
    mk_out = run_cmd(
        ["make", "--no-print-directory", f"-j{max(1, jobs)}", "-C", obs_dir, f"BUILD_DIR={mk_dir}", "all", "test"],
        env=det_env(work_dir / "l1_mk_tmp"),
    ).strip()
    pass_lines = [ln for ln in mk_out.splitlines() if "OBS_UNIT_SUITE_PASS" in ln]
    if not pass_lines:
        raise RuntimeError(f"Standalone Makefile test failed:\n{mk_out}")
    results["makefile_host"] = pass_lines[-1]

    for mname in [m[0] for m in modes] + ["makefile_host"]:
        logs.append(f"=== L1 MODE: {mname} ===\n{results[mname]}\n")
    meta = {
        "pattern_init_clang": True,
        "pattern_init_gcc": gcc_has_pat,
        "tsan_stress_runs": tsan_runs,
        "jobs": max(1, jobs),
    }
    return results, "\n".join(logs), meta


def audit_elf(
    name: str,
    elf_path: Path,
    expected_arch: str,
    is_ohos: bool,
    unstripped_objs: list[Path],
    llvm_bin: Path,
    sdk_libc_syms: set[str] | None = None,
    device_libc_syms: set[str] | None = None,
) -> dict:
    readelf = llvm_bin / "llvm-readelf"
    objdump = llvm_bin / "llvm-objdump"
    nm = llvm_bin / "llvm-nm"

    hdr = run_cmd([readelf, "-h", elf_path])
    phdr = run_cmd([readelf, "-Wl", elf_path])
    dyn = run_cmd([readelf, "-Wd", elf_path], allow_rc=(0, 1))
    notes = run_cmd([readelf, "-n", elf_path], allow_rc=(0, 1))
    syms = run_cmd([readelf, "--dyn-syms", elf_path], allow_rc=(0, 1))
    raw = elf_path.read_bytes()

    if expected_arch not in hdr:
        raise AssertionError(f"{name}: expected arch '{expected_arch}' not found in ELF header")
    if "TEXTREL" in dyn:
        raise AssertionError(f"{name}: forbidden TEXTREL found")
    if [ln for ln in phdr.splitlines() if re.search(r"\bR?WE\b", ln)]:
        raise AssertionError(f"{name}: forbidden W+X (RWE/WE) segment found")
    if "GNU_RELRO" not in phdr:
        raise AssertionError(f"{name}: missing GNU_RELRO")
    has_bind_now = any(
        BIND_NOW_LINE_RE.search(ln) and BIND_NOW_WORD_RE.search(ln)
        for ln in dyn.splitlines()
    )
    if not has_bind_now:
        raise AssertionError(f"{name}: missing whole-word BIND_NOW / FLAGS_1 NOW")
    if "NT_GNU_BUILD_ID" in notes:
        raise AssertionError(f"{name}: unexpected GNU build-id note (--build-id=none required)")
    home_bytes = os.fsencode(Path.home())
    for pat in HOST_HOME_BYTES:
        if pat in raw:
            raise AssertionError(f"{name}: leaked host home path pattern in ELF binary ({pat!r})")
    if len(home_bytes) > 1 and home_bytes in raw:
        raise AssertionError(f"{name}: leaked current user home path in ELF binary")

    elf_forbidden = FORBIDDEN_OHOS_ELF_UNDEF_SYMS if is_ohos else FORBIDDEN_LINUX_ELF_UNDEF_SYMS
    obj_forbidden = FORBIDDEN_OHOS_ELF_UNDEF_SYMS if is_ohos else FORBIDDEN_OBJ_UNDEF_SYMS

    undef_syms: list[str] = []
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] == "UND":
            base = parts[7].split("@")[0]
            undef_syms.append(base)
            if base in elf_forbidden:
                raise AssertionError(f"{name}: forbidden undefined symbol '{base}'")

    for obj_p in unstripped_objs:
        u_nm = run_cmd([nm, "-a", obj_p], allow_rc=(0, 1))
        for ln in u_nm.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == "U":
                base = parts[1].split("@")[0]
                if base in obj_forbidden:
                    raise AssertionError(f"{name}: forbidden object ref '{base}' in {obj_p.name}")
            if is_ohos and "__emutls" in ln and " U " not in ln:
                raise AssertionError(f"{name}: forbidden emutls symbol in {obj_p.name}")

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    interp_m = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", phdr)
    interp = interp_m.group(1).strip() if interp_m else "none"

    bti_insns = 0
    pac_insns = 0
    bti_note = False
    pac_note = False
    if is_ohos:
        dis = run_cmd([objdump, "-d", elf_path])
        bti_insns = len(re.findall(r"\bbti\b", dis))
        pac_insns = len(re.findall(r"\b(paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz)\b", dis))
        bti_note = bool(re.search(r"\bBTI\b", notes))
        pac_note = bool(re.search(r"\bPAC\b", notes))
        if not (bti_note and pac_note and bti_insns > 0 and pac_insns > 0):
            raise AssertionError(
                f"{name}: BTI/PAC dual note+insn check failed "
                f"(bti_note={bti_note}, pac_note={pac_note}, bti={bti_insns}, pac={pac_insns})"
            )
        if "AARCH64_PAC_PLT" in dyn:
            raise AssertionError(f"{name}: forbidden AARCH64_PAC_PLT")
        if re.search(r"\bautia1716\b", dis):
            raise AssertionError(f"{name}: forbidden autia1716 instruction")
        if needed != ["libc.so"]:
            raise AssertionError(f"{name}: expected DT_NEEDED == ['libc.so'], got {needed}")
        if interp != "/lib/ld-musl-aarch64.so.1":
            raise AssertionError(f"{name}: unexpected OHOS interpreter '{interp}'")
        if sdk_libc_syms is not None:
            miss_sdk = sorted(set(undef_syms) - sdk_libc_syms)
            if miss_sdk:
                raise AssertionError(f"{name}: undefined symbols missing from OHOS SDK libc.so: {miss_sdk}")
        if device_libc_syms is not None:
            miss_dev = sorted(set(undef_syms) - device_libc_syms)
            if miss_dev:
                raise AssertionError(f"{name}: undefined symbols missing from device ld-musl-aarch64.so.1: {miss_dev}")
    else:
        if needed != ["libc.so.6"]:
            raise AssertionError(f"{name}: expected minimal DT_NEEDED == ['libc.so.6'], got {needed}")

    return {
        "name": name,
        "arch": expected_arch,
        "bytes": len(raw),
        "sha256": sha256_file(elf_path),
        "interp": interp,
        "dt_needed": needed,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "bti_insns": bti_insns,
        "pac_insns": pac_insns,
        "undef_sym_count": len(set(undef_syms)),
        "sdk_libc_missing_syms": 0 if (is_ohos and sdk_libc_syms is not None) else None,
        "device_libc_checked": bool(is_ohos and device_libc_syms is not None),
        "device_libc_export_count": len(device_libc_syms) if (is_ohos and device_libc_syms is not None) else None,
        "device_libc_missing_syms": 0 if (is_ohos and device_libc_syms is not None) else None,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        "fchmod": 0,
        "chmod": 0,
        "home_path_leak": 0,
    }


def build_targets_round(repo_root: Path, rd: Path, llvm_root: Path,
                        musl_inc_flags: list[str], libc_so: Path,
                        builtins: Path) -> dict[str, tuple[Path, list[Path]]]:
    obs_dir = repo_root / "open-batterysecret"
    inc = obs_dir / "include"
    core_srcs = [
        obs_dir / "src/obs_crypto.c",
        obs_dir / "src/obs_sysfs.c",
        obs_dir / "src/obs_engine.c",
        obs_dir / "src/obs_main.c",
    ]
    ohos_srcs = [obs_dir / "src/ohos_crt_start.c", *core_srcs]

    llvm_bin = llvm_root / "bin"
    clang_ohos = llvm_bin / "clang"
    strip = llvm_bin / "llvm-strip"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))

    obj_d = rd / "obj"
    bin_d = rd / "bin"
    obj_d.mkdir(parents=True, exist_ok=True)
    bin_d.mkdir(parents=True, exist_ok=True)
    env = det_env(rd / "tmp")

    pmaps = [
        f"-ffile-prefix-map={rd}=/obs_bld",
        f"-ffile-prefix-map={repo_root}=/obs_src",
        f"-ffile-prefix-map={Path.home()}=/obs_ext",
        "-fno-ident", "-g0",
    ]

    out: dict[str, tuple[Path, list[Path]]] = {}

    # 1. HarmonyOS aarch64-linux-ohos musl PIE
    ohos_objs: list[Path] = []
    ohos_cf = [
        clang_ohos, "--target=aarch64-linux-ohos",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-nostdinc", f"-isystem{clang_inc}", *musl_inc_flags,
        f"-I{inc}", *pmaps, "-fPIE",
    ]
    for sf in ohos_srcs:
        op = obj_d / f"ohos_{sf.stem}.o"
        run_cmd([*ohos_cf, "-c", sf, "-o", op], env=env)
        ohos_objs.append(op)
    ohos_bin = bin_d / "open-batterysecret-ohos-aarch64"
    run_cmd([
        clang_ohos, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
        "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *ohos_objs, libc_so, builtins, "-o", ohos_bin,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", ohos_bin], env=env)
    ohos_bin.chmod(0o755)
    out["open-batterysecret-ohos-aarch64"] = (ohos_bin, ohos_objs)

    # 2. Generic Linux aarch64 PIE (Ubuntu 24.04 FORTIFY=3 aligned)
    la64_objs: list[Path] = []
    la64_cf = [
        "/usr/bin/aarch64-linux-gnu-gcc",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-ffunction-sections", "-fdata-sections", "-fPIE",
        f"-I{inc}", *pmaps,
    ]
    for sf in core_srcs:
        op = obj_d / f"linux_a64_{sf.stem}.o"
        run_cmd([*la64_cf, "-c", sf, "-o", op], env=env)
        la64_objs.append(op)
    la64_bin = bin_d / "open-batterysecret-linux-aarch64"
    run_cmd([
        "/usr/bin/aarch64-linux-gnu-gcc", "-pie",
        "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--build-id=none",
        *la64_objs, "-o", la64_bin,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", la64_bin], env=env)
    la64_bin.chmod(0o755)
    out["open-batterysecret-linux-aarch64"] = (la64_bin, la64_objs)

    # 3. Generic Linux x86_64 PIE (Ubuntu 24.04 FORTIFY=3 aligned, also used for L3 E2E replay)
    lx64_objs: list[Path] = []
    lx64_cf = [
        "/usr/bin/clang",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-ffunction-sections", "-fdata-sections", "-fPIE",
        f"-I{inc}", *pmaps,
    ]
    for sf in core_srcs:
        op = obj_d / f"linux_x64_{sf.stem}.o"
        run_cmd([*lx64_cf, "-c", sf, "-o", op], env=env)
        lx64_objs.append(op)
    lx64_bin = bin_d / "open-batterysecret-linux-x86_64"
    run_cmd([
        "/usr/bin/clang", "-pie",
        "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--build-id=none",
        *lx64_objs, "-o", lx64_bin,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", lx64_bin], env=env)
    lx64_bin.chmod(0o755)
    out["open-batterysecret-linux-x86_64"] = (lx64_bin, lx64_objs)

    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L1+L2+L3 verification pipeline for open-batterysecret.")
    ap.add_argument("--out-dir", required=True, help="Output directory for binaries, logs, SHA256SUMS, JSON.")
    ap.add_argument("--work-dir", help="NVMe scratch directory (default: <repo>/.build_tmp/u1_verify).")
    ap.add_argument("--llvm-root", help="Path to Clang/LLVM 18+ toolchain root.")
    ap.add_argument("--ohos-sysroot", help="Path to OpenHarmony native sysroot.")
    ap.add_argument("--ohos-libc", help="Optional explicit libc.so path.")
    ap.add_argument("--device-libc", help="Optional real device ld-musl-aarch64.so.1 for symbol closure audit.")
    ap.add_argument("--require-device-libc", action="store_true", help="Fail closed if device ld-musl-aarch64.so.1 cannot be resolved.")
    ap.add_argument("--tsan-runs", type=int, default=5, help="Extra TSan stress runs (default: 5).")
    ap.add_argument("--jobs", type=int, default=4, help="Max parallel L1 build workers (default: 4).")
    ap.add_argument("--strict-dco-since", help="Require @users.noreply.github.com strictly after this commit.")
    ap.add_argument("--no-legacy-dco-allowlist", action="store_true", help="Reject all non-noreply historical commits.")
    args = ap.parse_args()

    repo_root = Path(__file__).resolve().parent.parent
    out_dir = Path(args.out_dir).resolve()
    work_base = Path(args.work_dir).resolve() if args.work_dir else (repo_root / ".build_tmp/u1_verify")
    for p in (out_dir, work_base):
        ps = str(p)
        if ps == "/tmp" or ps.startswith("/tmp/") or ps == "/dev/shm" or ps.startswith("/dev/shm/"):
            raise SystemExit("Refusing RAM-backed /tmp or /dev/shm; use NVMe scratch.")
    out_dir.mkdir(parents=True, exist_ok=True)
    work_base.mkdir(parents=True, exist_ok=True)

    llvm_root, musl_inc_flags, libc_so, builtins = resolve_ohos_toolchain(args)
    llvm_bin = llvm_root / "bin"
    readelf = llvm_bin / "llvm-readelf"
    sdk_libc_syms = extract_defined_dynsyms(libc_so, readelf)
    device_libc_path = resolve_device_libc(args.device_libc, args.require_device_libc)
    device_libc_syms = extract_defined_dynsyms(device_libc_path, readelf) if device_libc_path else None

    td = Path(tempfile.mkdtemp(prefix="obs_gate_", dir=str(work_base)))
    try:
        # L2a: Repo hygiene + full-history DCO/noreply gate + negative mutation self-test
        hyg_cmd: list[str | Path] = [
            sys.executable, "-B", repo_root / "scripts/check_repo_hygiene.py",
            "--root", repo_root, "--check-dco", "--self-test", "--work-dir", td / "hyg_tmp",
        ]
        if args.strict_dco_since:
            hyg_cmd.extend(["--strict-dco-since", args.strict_dco_since])
        if args.no_legacy_dco_allowlist:
            hyg_cmd.append("--no-legacy-dco-allowlist")
        hygiene_out = run_cmd(hyg_cmd, env=det_env(td / "env_hyg"))
        hygiene_report = json.loads(hygiene_out)
        if not hygiene_report.get("passed") or not hygiene_report.get("dco", {}).get("passed"):
            raise RuntimeError(f"Repository hygiene/DCO gate failed:\n{hygiene_out}")
        hygiene_report["root"] = "<repo_root>"
        dco_report = hygiene_report["dco"]

        # L1: Host 6-mode + pattern-init + 5x TSan stress + standalone Makefile check
        l1_results, l1_log, l1_meta = run_l1_host_suite(repo_root, td, max(0, args.tsan_runs), max(1, args.jobs))
        (out_dir / "L1-host-6mode-pattern-init.log").write_text(l1_log, encoding="utf-8")

        # L2b: Deterministic dual-pass R1 == R2 build across all 3 targets (parallel rounds)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(build_targets_round, repo_root, td / "r1", llvm_root, musl_inc_flags, libc_so, builtins)
            f2 = ex.submit(build_targets_round, repo_root, td / "r2", llvm_root, musl_inc_flags, libc_so, builtins)
            r1 = f1.result()
            r2 = f2.result()

        target_meta = [
            ("open-batterysecret-ohos-aarch64", "AArch64", True),
            ("open-batterysecret-linux-aarch64", "AArch64", False),
            ("open-batterysecret-linux-x86_64", "X86-64", False),
        ]
        elf_reports: dict[str, dict] = {}
        sha_lines: list[str] = []
        l2_lines = [
            "=== L2 REPO HYGIENE ===",
            json.dumps(hygiene_report, indent=2),
            "",
            "=== L2 DUAL-PASS ELF GATES ===",
        ]

        for name, arch, is_ohos in target_meta:
            p1, objs1 = r1[name]
            p2, _ = r2[name]
            h1, h2 = sha256_file(p1), sha256_file(p2)
            if h1 != h2:
                raise AssertionError(f"Clean R1 != R2 for {name}: {h1} vs {h2}")
            dst = out_dir / name
            shutil.copy2(p2, dst)
            dst.chmod(0o755)
            audit = audit_elf(
                name, dst, arch, is_ohos, objs1, llvm_bin,
                sdk_libc_syms=sdk_libc_syms, device_libc_syms=device_libc_syms,
            )
            audit["r1_eq_r2"] = True
            elf_reports[name] = audit
            sha_lines.append(f"{audit['sha256']}  {name}")
            l2_lines.append(json.dumps(audit, indent=2))

        (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        run_cmd(["sha256sum", "-c", "--quiet", "SHA256SUMS"], env=det_env(td / "env_sha"), cwd=out_dir)
        l2_lines.append(f"\nsha256sum -c --quiet SHA256SUMS: PASS ({len(sha_lines)}/{len(sha_lines)})")
        (out_dir / "L2-build-elf-hygiene.log").write_text("\n".join(l2_lines) + "\n", encoding="utf-8")

        # L3: Independent virtual sysfs E2E replay against both production FORTIFY=3 and ASan+UBSan+LSan daemons
        l3_prod_out = run_cmd([
            sys.executable,
            repo_root / "open-batterysecret/tests/test_obs_e2e_vsysfs.py",
            "--bin", out_dir / "open-batterysecret-linux-x86_64",
            "--work-dir", td / "l3_vsysfs_prod",
        ], env=det_env(td / "env_l3_prod"))
        if "OBS_L3_E2E_ALL_PASS" not in l3_prod_out:
            raise RuntimeError(f"L3 E2E replay (production) failed:\n{l3_prod_out}")

        asan_daemon = td / "l1_asan_ubsan_lsan/open-batterysecret_asan_ubsan_lsan"
        l3_asan_out = run_cmd([
            sys.executable,
            repo_root / "open-batterysecret/tests/test_obs_e2e_vsysfs.py",
            "--bin", asan_daemon,
            "--work-dir", td / "l3_vsysfs_asan",
        ], env=det_env(td / "env_l3_asan", {
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
        }))
        if "OBS_L3_E2E_ALL_PASS" not in l3_asan_out:
            raise RuntimeError(f"L3 E2E replay (ASan+UBSan+LSan) failed:\n{l3_asan_out}")

        l3_log = (
            "=== L3 E2E (production -O2 -D_FORTIFY_SOURCE=3) ===\n"
            + l3_prod_out.strip()
            + "\n\n=== L3 E2E (ASan+UBSan+LSan daemon) ===\n"
            + l3_asan_out.strip()
            + "\n"
        )
        (out_dir / "L3-e2e-vsysfs-replay.log").write_text(l3_log, encoding="utf-8")

        summary = {
            "passed": True,
            "l1_meta": l1_meta,
            "l1_host_modes": list(l1_results.keys()),
            "l2_hygiene": hygiene_report,
            "l2_dco": dco_report,
            "l2_device_libc_checked": device_libc_syms is not None,
            "l2_device_libc_exports": len(device_libc_syms) if device_libc_syms is not None else 0,
            "l2_binaries": elf_reports,
            "l3_e2e_passed": True,
            "l3_asan_e2e_passed": True,
        }
        (out_dir / "build-gate-report.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
