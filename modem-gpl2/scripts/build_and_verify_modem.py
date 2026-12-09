#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Full offline L1 + L2 + L3 verification pipeline for modem-gpl2 (U-4a + U-4c).

Builds all 4 standalone GPL-2.0-only PIE executables (openmipcd, openthinmdd,
openspeechcccid, xring-wfc-xcap-ctl) across 4 targets (ohos-aarch64 musl PIE,
android-aarch64 API 35 PIE, linux-aarch64 PIE, linux-x86_64 PIE), enforcing:
  - L1: 6 modes (normal, asan_ubsan_lsan, tsan x5, fortify3_clang,
        fortify3_gcc, makefile_host) with -ftrivial-auto-var-init=pattern,
        preserving all 765 U-4a unit checks + U-4c unit/concurrency + 20,000-round fuzz
  - L2: Dual-pass deterministic R1 == R2 across 16/16 PIE binaries + ELF gates
        (FULL RELRO, whole-word BIND_NOW, TEXTREL=0, R?WE=0, fchmod=0, chmod=0,
        emutls=0, obj_abort=0, __*ti*=0, DT_SONAME=none, home_path_leak=0,
        OHOS/Android BTI+PAC note+insn) + repository hygiene + 12 negative GPL
        isolation mutations + git DCO check
  - L3: U-4a dual (prod + ASan) virtual device E2E + U-4c 3-CLI (Clang prod,
        GCC prod, ASan+UBSan+LSan) golden-vector replay + live openmipcd
        AF_UNIX SOCK_SEQPACKET WFC_* MIPC relay + deterministic golden vectors
"""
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
    "__emutls_get_address",
}
FORBIDDEN_LINUX_ELF_UNDEF_SYMS = {
    "fchmod", "fchmodat", "chmod",
    "__assert_fail", "__assert_rtn",
    "__emutls_get_address",
}
FORBIDDEN_OHOS_AND_ELF_UNDEF_SYMS = FORBIDDEN_OBJ_UNDEF_SYMS
HOST_HOME_BYTES = (b"/" + b"home/", b"/" + b"Users/")
BIND_NOW_LINE_RE = re.compile(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\)")
BIND_NOW_WORD_RE = re.compile(r"\b(?:BIND_NOW|NOW)\b")
TI_HELPER_RE = re.compile(r"^__[a-z0-9_]*ti[0-9]$")

DAEMON_SPECS: list[tuple[str, list[str]]] = [
    ("openmipcd", ["src/modem_common.c", "src/mipc_codec.c", "src/openmipcd_main.c"]),
    ("openthinmdd", ["src/modem_common.c", "src/thinmd_rfs_core.c", "src/openthinmdd_main.c"]),
    ("openspeechcccid", ["src/modem_common.c", "src/mipc_codec.c", "src/speech_ccci_core.c", "src/openspeechcccid_main.c"]),
    ("xring-wfc-xcap-ctl", ["src/modem_common.c", "src/mipc_codec.c", "src/xcap_core.c", "src/vowifi_core.c", "src/xring_wfc_xcap_ctl_main.c"]),
    ("openmipc-hril-bridge", ["src/modem_common.c", "src/mipc_codec.c", "src/xcap_core.c", "src/vowifi_core.c", "src/openmipc_hril_adapter.c", "src/openmipc_hril_bridge_main.c"]),
]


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
    probe_c = work_dir / "flag_probe.c"
    probe_o = work_dir / "flag_probe.o"
    probe_c.write_text("int modem_probe(void){return 0;}\n", encoding="utf-8")
    proc = subprocess.run(
        [compiler, flag, "-c", str(probe_c), "-o", str(probe_o)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return proc.returncode == 0


def resolve_ohos_toolchain(args: argparse.Namespace) -> tuple[Path, list[str], Path, Path]:
    home = Path.home()
    llvm_root = Path(args.llvm_root) if args.llvm_root else (
        home / "uniohos-toolchains/llvm"
    )
    sysroot = Path(args.ohos_sysroot) if args.ohos_sysroot else (
        home / ".cache/uniohos-tmp/r206-sdk/command-line-tools/sdk/default/openharmony/native/sysroot"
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
    for cand in (
        home / ".cache/uniohos-tmp/cmm115_ioctl_audit/sys_lib/ld-musl-aarch64.so.1",
        home / ".cache/uniohos-tmp/silicon-5point-raw-20261207/libs/ld-musl-aarch64.so.1",
    ):
        if cand.is_file():
            return cand
    if require:
        raise FileNotFoundError("Real device ld-musl-aarch64.so.1 not found; pass --device-libc")
    return None


def resolve_android_ndk(args: argparse.Namespace) -> Path:
    ndk = Path(args.android_ndk) if args.android_ndk else (
        Path.home() / ".local/share/androidsdk/android-ndk"
    )
    cc = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"
    if not cc.is_file():
        raise FileNotFoundError(f"Android NDK aarch64-linux-android35-clang not found at {cc}")
    return ndk


def check_git_dco(
    repo_root: Path,
    strict_dco_since: str | None = None,
    no_legacy_dco_allowlist: bool = False,
) -> dict:
    """Delegate full-history DCO + noreply verification to check_repo_hygiene.py (no -n truncation)."""
    cmd: list[str | Path] = [
        sys.executable, "-B", repo_root / "scripts/check_repo_hygiene.py",
        "--root", repo_root, "--check-dco",
    ]
    if strict_dco_since:
        cmd.extend(["--strict-dco-since", strict_dco_since])
    if no_legacy_dco_allowlist:
        cmd.append("--no-legacy-dco-allowlist")
    out = run_cmd(cmd)
    rep = json.loads(out)
    dco = rep.get("dco", {})
    if not rep.get("passed") or not dco.get("passed"):
        raise RuntimeError(f"Git DCO/noreply check failed:\n{json.dumps(dco, indent=2)}")
    return dco


def run_gpl_isolation_mutations(repo_root: Path, work_dir: Path) -> dict:
    hygiene_script = repo_root / "scripts/check_repo_hygiene.py"
    base_copy = work_dir / "mut_base"
    shutil.copytree(
        repo_root,
        base_copy,
        ignore=shutil.ignore_patterns(".git", ".build_tmp", "build", "__pycache__"),
    )
    mid_dot = "\u00b7"
    tok_home = "/" + "home/alice/leak"
    tok_imei = "IM" + "EI=123456789012345"

    mutations: list[tuple[str, object]] = [
        (
            "apache_includes_xcap_proto",
            lambda r: (r / "open-batterysecret/src/bad_xcap.c").write_text(
                '/* SPDX-License-Identifier: Apache-2.0 */\n#include "xcap_proto.h"\n',
                encoding="utf-8",
            ),
        ),
        (
            "npu_includes_vowifi_proto",
            lambda r: (r / "npu-nnrt/src/bad_wfc.c").write_text(
                '/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n#include "vowifi_proto.h"\n',
                encoding="utf-8",
            ),
        ),
        (
            "vpu_links_xring_modem_xcap",
            lambda r: (r / "vpu-stateless/Makefile").write_text(
                (r / "vpu-stateless/Makefile").read_text(encoding="utf-8") + "\nX += -lxring_modem_xcap\n",
                encoding="utf-8",
            ),
        ),
        (
            "camera_refs_modem_gpl2",
            lambda r: (r / "camera-cdi/src/bad_ref.c").write_text(
                '/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n// modem-gpl2\n',
                encoding="utf-8",
            ),
        ),
        (
            "modem_makefile_shared_lib",
            lambda r: (r / "modem-gpl2/Makefile").write_text(
                (r / "modem-gpl2/Makefile").read_text(encoding="utf-8")
                + "\nlib: ; $(CC) -shared -o libxring_modem_xcap.so src/xcap_core.c\n",
                encoding="utf-8",
            ),
        ),
        (
            "modem_makefile_static_archive",
            lambda r: (r / "modem-gpl2/Makefile").write_text(
                (r / "modem-gpl2/Makefile").read_text(encoding="utf-8")
                + "\nar_tgt: ; ar rcs libxring_modem_xcap.a xcap_core.o\n",
                encoding="utf-8",
            ),
        ),
        (
            "modem_wrong_spdx_apache",
            lambda r: (r / "modem-gpl2/src/bad_spdx.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 */\nint x(void){return 0;}\n",
                encoding="utf-8",
            ),
        ),
        (
            "modem_fchmod_call",
            lambda r: (r / "modem-gpl2/src/bad_chmod.c").write_text(
                "/* SPDX-License-Identifier: GPL-2.0-only */\nint f(int d){return fchmod(d,0600);}\n",
                encoding="utf-8",
            ),
        ),
        (
            "modem_hardcoded_16b_key",
            lambda r: (r / "modem-gpl2/src/bad_key.c").write_text(
                "/* SPDX-License-Identifier: GPL-2.0-only */\n"
                "static const uint8_t k[16] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,"
                "0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10};\n",
                encoding="utf-8",
            ),
        ),
        (
            "modem_middle_dot",
            lambda r: (r / "modem-gpl2/docs/bad_dot.md").write_text(f"a{mid_dot}b\n", encoding="utf-8"),
        ),
        (
            "modem_imei_pii",
            lambda r: (r / "modem-gpl2/docs/bad_pii.md").write_text(f"{tok_imei}\n", encoding="utf-8"),
        ),
        (
            "modem_home_path_leak",
            lambda r: (r / "modem-gpl2/docs/bad_home.md").write_text(f"{tok_home}\n", encoding="utf-8"),
        ),
    ]

    caught: dict[str, int] = {}
    for mname, fn in mutations:
        mdir = work_dir / f"mut_{mname}"
        shutil.copytree(base_copy, mdir)
        fn(mdir)
        proc = subprocess.run(
            [sys.executable, "-B", str(hygiene_script), "--root", str(mdir)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
            env=det_env(work_dir / f"env_{mname}"),
        )
        if proc.returncode == 0:
            raise AssertionError(f"Negative mutation '{mname}' unexpectedly PASSED hygiene gate!")
        rep = json.loads(proc.stdout)
        if rep.get("passed") or rep.get("error_count", 0) < 1:
            raise AssertionError(f"Negative mutation '{mname}' produced invalid JSON: {proc.stdout}")
        caught[mname] = int(rep["error_count"])
    return {"mutations_total": len(mutations), "mutations_caught": len(caught), "details": caught}


def run_l1_host_suite(modem_dir: Path, work_dir: Path, tsan_runs: int, jobs: int = 4) -> tuple[dict, str, dict]:
    inc = modem_dir / "include"
    u4a_unit_srcs = [
        modem_dir / "src/modem_common.c",
        modem_dir / "src/mipc_codec.c",
        modem_dir / "src/thinmd_rfs_core.c",
        modem_dir / "src/speech_ccci_core.c",
        modem_dir / "tests/test_modem_unit.c",
    ]
    u4c_unit_srcs = [
        modem_dir / "src/modem_common.c",
        modem_dir / "src/mipc_codec.c",
        modem_dir / "src/xcap_core.c",
        modem_dir / "src/vowifi_core.c",
        modem_dir / "tests/test_wfc_xcap_unit.c",
    ]
    hril_unit_srcs = [
        modem_dir / "src/modem_common.c",
        modem_dir / "src/mipc_codec.c",
        modem_dir / "src/xcap_core.c",
        modem_dir / "src/vowifi_core.c",
        modem_dir / "src/openmipc_hril_adapter.c",
        modem_dir / "tests/test_hril_adapter_unit.c",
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
        out_u4a = mdir / f"test_modem_unit_{mname}"
        out_u4c = mdir / f"test_wfc_xcap_unit_{mname}"
        out_hril = mdir / f"test_hril_adapter_unit_{mname}"
        env = det_env(mdir / "tmp", extra_env)

        run_cmd([compiler, *flags, f"-I{inc}", *u4a_unit_srcs, "-o", out_u4a], env=env)
        run_cmd([compiler, *flags, f"-I{inc}", *u4c_unit_srcs, "-o", out_u4c], env=env)
        run_cmd([compiler, *flags, f"-I{inc}", *hril_unit_srcs, "-o", out_hril], env=env)

        o_a = run_cmd([out_u4a, str(mdir / "ut_rfs")], env=env).strip()
        if "MODEM_UNIT_SUITE_PASS" not in o_a:
            raise RuntimeError(f"L1 U-4a mode {mname} failed:\n{o_a}")
        o_c = run_cmd([out_u4c], env=env).strip()
        if "WFC_XCAP_UNIT_SUITE_PASS" not in o_c:
            raise RuntimeError(f"L1 U-4c mode {mname} failed:\n{o_c}")
        o_h = run_cmd([out_hril, str(mdir / "ut_hril")], env=env).strip()
        if "HRIL_ADAPTER_UNIT_SUITE_PASS" not in o_h:
            raise RuntimeError(f"L1 HRil adapter mode {mname} failed:\n{o_h}")

        lines = [o_a, o_c, o_h]
        if mname == "tsan" and tsan_runs > 1:
            for r in range(1, tsan_runs + 1):
                ra = run_cmd([out_u4a, str(mdir / f"ut_rfs_tsan_{r}")], env=env).strip()
                rc_o = run_cmd([out_u4c], env=env).strip()
                rh = run_cmd([out_hril, str(mdir / f"ut_hril_tsan_{r}")], env=env).strip()
                if ("MODEM_UNIT_SUITE_PASS" not in ra or
                    "WFC_XCAP_UNIT_SUITE_PASS" not in rc_o or
                    "HRIL_ADAPTER_UNIT_SUITE_PASS" not in rh):
                    raise RuntimeError(f"TSan stress run {r} failed:\n{ra}\n{rc_o}\n{rh}")
                lines.append(f"tsan_stress_{r}/{tsan_runs}: {ra} | {rc_o} | {rh}")

        # Compile all standalone PIE executables under fortify3_gcc & asan_ubsan_lsan
        if mname in {"fortify3_gcc", "asan_ubsan_lsan"}:
            for dname, rel_srcs in DAEMON_SPECS:
                dsrcs = [modem_dir / rs for rs in rel_srcs]
                dbin = mdir / f"{dname}_{mname}"
                run_cmd([compiler, *flags, "-fPIE", "-pie", f"-I{inc}", *dsrcs, "-o", dbin], env=env)
            lines.append(f"all_{len(DAEMON_SPECS)}_daemons_{mname}: OK")
        return mname, "\n".join(lines)

    results: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, min(jobs, len(modes)))) as ex:
        for mname, out in [f.result() for f in [ex.submit(run_one, m) for m in modes]]:
            results[mname] = out

    # 6th mode: standalone Makefile host build & test
    mk_dir = work_dir / "l1_makefile_build"
    mk_out = run_cmd(
        ["make", "--no-print-directory", f"-j{max(1, jobs)}", "-C", modem_dir, f"BUILD_DIR={mk_dir}", "all", "test"],
        env=det_env(work_dir / "l1_mk_tmp"),
    ).strip()
    if ("MODEM_UNIT_SUITE_PASS" not in mk_out or
        "WFC_XCAP_UNIT_SUITE_PASS" not in mk_out or
        "HRIL_ADAPTER_UNIT_SUITE_PASS" not in mk_out):
        raise RuntimeError(f"Standalone Makefile test failed:\n{mk_out}")
    pass_lines = [ln for ln in mk_out.splitlines() if "UNIT_SUITE_PASS" in ln]
    results["makefile_host"] = "\n".join(pass_lines)

    logs = [f"=== L1 MODE: {k} ===\n{results[k]}\n" for k in [m[0] for m in modes] + ["makefile_host"]]
    meta = {
        "mode_count": len(results),
        "pattern_init_clang": True,
        "pattern_init_gcc": gcc_has_pat,
        "tsan_stress_runs": tsan_runs,
    }
    return results, "\n".join(logs), meta


def audit_elf(
    name: str,
    elf_path: Path,
    expected_arch: str,
    abi_kind: str,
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
        raise AssertionError(f"{name}: expected arch '{expected_arch}' not found")
    if "DYN" not in hdr:
        raise AssertionError(f"{name}: expected PIE executable (ET_DYN)")
    if "SONAME" in dyn:
        raise AssertionError(f"{name}: mere-aggregation violation (DT_SONAME on executable)")
    if "TEXTREL" in dyn:
        raise AssertionError(f"{name}: forbidden TEXTREL found")
    if [ln for ln in phdr.splitlines() if re.search(r"\bR?WE\b", ln)]:
        raise AssertionError(f"{name}: forbidden R?WE/RWX segment found")
    if "GNU_RELRO" not in phdr:
        raise AssertionError(f"{name}: missing GNU_RELRO")
    has_bind_now = any(
        BIND_NOW_LINE_RE.search(ln) and BIND_NOW_WORD_RE.search(ln)
        for ln in dyn.splitlines()
    )
    if not has_bind_now:
        raise AssertionError(f"{name}: missing whole-word BIND_NOW / FLAGS_1 NOW")
    home_bytes = os.fsencode(Path.home())
    for pat in HOST_HOME_BYTES:
        if pat in raw:
            raise AssertionError(f"{name}: host home path pattern leaked into ELF ({pat!r})")
    if len(home_bytes) > 1 and home_bytes in raw:
        raise AssertionError(f"{name}: current user home path leaked into ELF")

    elf_forbidden = FORBIDDEN_OHOS_AND_ELF_UNDEF_SYMS if abi_kind in {"ohos", "android"} else FORBIDDEN_LINUX_ELF_UNDEF_SYMS

    elf_abort_cnt = 0
    undef_syms: list[str] = []
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] == "UND":
            base = parts[7].split("@")[0]
            undef_syms.append(base)
            if base == "abort":
                elf_abort_cnt += 1
            if base in elf_forbidden:
                raise AssertionError(f"{name}: forbidden undefined symbol '{base}'")
            if TI_HELPER_RE.match(base):
                raise AssertionError(f"{name}: forbidden 128-bit libcall '{base}'")
    if expected_arch == "X86-64" and elf_abort_cnt > 0:
        raise AssertionError(f"{name}: unexpected dynamic abort reference on x86_64")

    for obj_p in unstripped_objs:
        u_nm = run_cmd([nm, "-a", obj_p], allow_rc=(0, 1))
        for ln in u_nm.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == "U":
                base = parts[1].split("@")[0]
                if base in FORBIDDEN_OBJ_UNDEF_SYMS:
                    raise AssertionError(f"{name}: forbidden object ref '{base}' in {obj_p.name}")
                if TI_HELPER_RE.match(base):
                    raise AssertionError(f"{name}: forbidden 128-bit helper '{base}' in {obj_p.name}")
            if "__emutls" in ln and " U " not in ln:
                raise AssertionError(f"{name}: forbidden emutls symbol in {obj_p.name}")

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    interp_m = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", phdr)
    interp = interp_m.group(1).strip() if interp_m else "none"

    bti_insns = 0
    pac_insns = 0
    bti_note = False
    pac_note = False
    if abi_kind in {"ohos", "android"}:
        dis = run_cmd([objdump, "-d", elf_path])
        bti_insns = len(re.findall(r"\bbti\b", dis))
        pac_insns = len(re.findall(r"\b(paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz)\b", dis))
        bti_note = bool(re.search(r"\bBTI\b", notes))
        pac_note = bool(re.search(r"\bPAC\b", notes))
        if not (bti_note and pac_note and bti_insns > 0 and pac_insns > 0):
            raise AssertionError(
                f"{name}: missing BTI/PAC property note or instructions "
                f"(bti_note={bti_note}, pac_note={pac_note}, bti={bti_insns}, pac={pac_insns})"
            )
        if "AARCH64_PAC_PLT" in dyn:
            raise AssertionError(f"{name}: forbidden AARCH64_PAC_PLT")
        if re.search(r"\bautia1716\b", dis):
            raise AssertionError(f"{name}: forbidden autia1716 instruction")
        if needed != ["libc.so"]:
            raise AssertionError(f"{name}: expected DT_NEEDED == ['libc.so'], got {needed}")
        expected_interp = "/lib/ld-musl-aarch64.so.1" if abi_kind == "ohos" else "/system/bin/linker64"
        if interp != expected_interp:
            raise AssertionError(f"{name}: unexpected {abi_kind} interpreter '{interp}'")
        if abi_kind == "ohos":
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
            raise AssertionError(f"{name}: expected DT_NEEDED == ['libc.so.6'], got {needed}")

    return {
        "name": name,
        "arch": expected_arch,
        "abi": abi_kind,
        "bytes": len(raw),
        "sha256": sha256_file(elf_path),
        "soname": "none",
        "interp": interp,
        "dt_needed": needed,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "bti_insns": bti_insns,
        "pac_insns": pac_insns,
        "undef_sym_count": len(set(undef_syms)),
        "sdk_libc_missing_syms": 0 if (abi_kind == "ohos" and sdk_libc_syms is not None) else None,
        "device_libc_checked": bool(abi_kind == "ohos" and device_libc_syms is not None),
        "device_libc_export_count": len(device_libc_syms) if (abi_kind == "ohos" and device_libc_syms is not None) else None,
        "device_libc_missing_syms": 0 if (abi_kind == "ohos" and device_libc_syms is not None) else None,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        "fchmod": 0,
        "chmod": 0,
        "emutls": 0,
        "obj_abort": 0,
        "elf_abort": elf_abort_cnt,
        "ti_libcalls": 0,
        "home_path_leak": 0,
    }


def build_targets_round(repo_root: Path, modem_dir: Path, rd: Path, llvm_root: Path,
                        musl_inc_flags: list[str], libc_so: Path,
                        builtins: Path, android_ndk: Path) -> dict[str, tuple[Path, list[Path]]]:
    inc = modem_dir / "include"
    llvm_bin = llvm_root / "bin"
    clang_ohos = llvm_bin / "clang"
    strip = llvm_bin / "llvm-strip"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))

    ndk_bin = android_ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    clang_and = ndk_bin / "aarch64-linux-android35-clang"
    ndk_strip = ndk_bin / "llvm-strip"

    obj_d = rd / "obj"
    bin_d = rd / "bin"
    obj_d.mkdir(parents=True, exist_ok=True)
    bin_d.mkdir(parents=True, exist_ok=True)
    env = det_env(rd / "tmp")

    pmaps = [
        f"-ffile-prefix-map={rd}=/mgpl_bld",
        f"-ffile-prefix-map={repo_root}=/mgpl_src",
        f"-ffile-prefix-map={Path.home()}=/mgpl_ext",
        "-fno-ident", "-g0",
    ]

    unique_srcs = sorted({rs for _, srcs in DAEMON_SPECS for rs in srcs})
    ohos_srcs = ["src/ohos_crt_start.c", *unique_srcs]

    ohos_cf = [
        clang_ohos, "--target=aarch64-linux-ohos",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-nostdinc", f"-isystem{clang_inc}", *musl_inc_flags,
        f"-I{inc}", *pmaps, "-fPIE",
    ]
    and_cf = [
        clang_and,
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
        "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D_GNU_SOURCE", "-DNDEBUG",
        f"-I{inc}", *pmaps, "-fPIE",
    ]
    la64_cf = [
        "/usr/bin/aarch64-linux-gnu-gcc",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-ffunction-sections", "-fdata-sections", "-fPIE",
        f"-I{inc}", *pmaps,
    ]
    lx64_cf = [
        "/usr/bin/clang",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-ffunction-sections", "-fdata-sections", "-fPIE",
        f"-I{inc}", *pmaps,
    ]

    compile_jobs: list[tuple[str, list[str | Path], Path]] = []
    obj_map: dict[tuple[str, str], Path] = {}
    for rs in ohos_srcs:
        op = obj_d / f"ohos_{Path(rs).stem}.o"
        obj_map[("ohos", rs)] = op
        compile_jobs.append((f"ohos:{rs}", [*ohos_cf, "-c", modem_dir / rs, "-o", op], op))
    for rs in unique_srcs:
        op_n = obj_d / f"and_{Path(rs).stem}.o"
        op_a = obj_d / f"la64_{Path(rs).stem}.o"
        op_x = obj_d / f"lx64_{Path(rs).stem}.o"
        obj_map[("and", rs)] = op_n
        obj_map[("la64", rs)] = op_a
        obj_map[("lx64", rs)] = op_x
        compile_jobs.append((f"and:{rs}", [*and_cf, "-c", modem_dir / rs, "-o", op_n], op_n))
        compile_jobs.append((f"la64:{rs}", [*la64_cf, "-c", modem_dir / rs, "-o", op_a], op_a))
        compile_jobs.append((f"lx64:{rs}", [*lx64_cf, "-c", modem_dir / rs, "-o", op_x], op_x))

    workers = min(len(compile_jobs), max(4, (os.cpu_count() or 8) // 2))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as ex:
        futs = [ex.submit(run_cmd, cmd, env=env) for _, cmd, _ in compile_jobs]
        for fut in futs:
            fut.result()

    out: dict[str, tuple[Path, list[Path]]] = {}
    for dname, rel_srcs in DAEMON_SPECS:
        # 1. ohos-aarch64
        o_objs = [obj_map[("ohos", "src/ohos_crt_start.c")], *[obj_map[("ohos", r)] for r in rel_srcs]]
        o_bin = bin_d / f"{dname}-ohos-aarch64"
        run_cmd([
            clang_ohos, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
            "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
            "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
            "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
            "-Wl,--build-id=none",
            *o_objs, libc_so, builtins, "-o", o_bin,
        ], env=env)
        run_cmd([strip, "--strip-unneeded", o_bin], env=env)
        o_bin.chmod(0o755)
        out[o_bin.name] = (o_bin, o_objs)

        # 2. android-aarch64 (API 35 Bionic + BTI/PAC)
        n_objs = [obj_map[("and", r)] for r in rel_srcs]
        n_bin = bin_d / f"{dname}-android-aarch64"
        run_cmd([
            clang_and, "-fuse-ld=lld", "-pie",
            "-Wl,--gc-sections", "-Wl,--as-needed",
            "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
            "-Wl,--build-id=none",
            *n_objs, "-o", n_bin,
        ], env=env)
        run_cmd([ndk_strip, "--strip-unneeded", n_bin], env=env)
        n_bin.chmod(0o755)
        out[n_bin.name] = (n_bin, n_objs)

        # 3. linux-aarch64
        a_objs = [obj_map[("la64", r)] for r in rel_srcs]
        a_bin = bin_d / f"{dname}-linux-aarch64"
        run_cmd([
            "/usr/bin/aarch64-linux-gnu-gcc", "-pie",
            "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--as-needed", "-Wl,--build-id=none",
            *a_objs, "-o", a_bin,
        ], env=env)
        run_cmd([strip, "--strip-unneeded", a_bin], env=env)
        a_bin.chmod(0o755)
        out[a_bin.name] = (a_bin, a_objs)

        # 4. linux-x86_64
        x_objs = [obj_map[("lx64", r)] for r in rel_srcs]
        x_bin = bin_d / f"{dname}-linux-x86_64"
        run_cmd([
            "/usr/bin/clang", "-pie",
            "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
            "-Wl,--as-needed", "-Wl,--build-id=none",
            *x_objs, "-o", x_bin,
        ], env=env)
        run_cmd([strip, "--strip-unneeded", x_bin], env=env)
        x_bin.chmod(0o755)
        out[x_bin.name] = (x_bin, x_objs)

    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L1+L2+L3 verification pipeline for modem-gpl2.")
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--work-dir")
    ap.add_argument("--llvm-root")
    ap.add_argument("--ohos-sysroot")
    ap.add_argument("--ohos-libc")
    ap.add_argument("--device-libc", help="Optional real device ld-musl-aarch64.so.1 for symbol closure audit.")
    ap.add_argument("--require-device-libc", action="store_true", help="Fail closed if device ld-musl-aarch64.so.1 cannot be resolved.")
    ap.add_argument("--android-ndk")
    ap.add_argument("--tsan-runs", type=int, default=5)
    ap.add_argument("--jobs", type=int, default=4, help="Max parallel L1 build workers (default: 4).")
    ap.add_argument("--strict-dco-since", help="Require @users.noreply.github.com strictly after this commit.")
    ap.add_argument("--no-legacy-dco-allowlist", action="store_true", help="Reject all non-noreply historical commits.")
    args = ap.parse_args()

    modem_dir = Path(__file__).resolve().parent.parent
    repo_root = modem_dir.parent
    out_dir = Path(args.out_dir).resolve()
    work_base = Path(args.work_dir).resolve() if args.work_dir else (repo_root / ".build_tmp/u4c_modem_verify")
    out_dir.mkdir(parents=True, exist_ok=True)
    work_base.mkdir(parents=True, exist_ok=True)

    llvm_root, musl_inc_flags, libc_so, builtins = resolve_ohos_toolchain(args)
    android_ndk = resolve_android_ndk(args)
    llvm_bin = llvm_root / "bin"
    readelf = llvm_bin / "llvm-readelf"
    sdk_libc_syms = extract_defined_dynsyms(libc_so, readelf)
    device_libc_path = resolve_device_libc(args.device_libc, args.require_device_libc)
    device_libc_syms = extract_defined_dynsyms(device_libc_path, readelf) if device_libc_path else None

    td = Path(tempfile.mkdtemp(prefix="modem_gate_", dir=str(work_base)))
    try:
        # L2a: Repo hygiene gate + 12 negative GPL-2.0 isolation mutations + git DCO
        hygiene_out = run_cmd([
            sys.executable, "-B", repo_root / "scripts/check_repo_hygiene.py", "--root", repo_root,
        ], env=det_env(td / "env_hyg"))
        hygiene_report = json.loads(hygiene_out)
        if not hygiene_report.get("passed"):
            raise RuntimeError(f"Repository hygiene gate failed:\n{hygiene_out}")
        hygiene_report["root"] = "<repo_root>"
        mut_report = run_gpl_isolation_mutations(repo_root, td / "mutations")
        dco_report = check_git_dco(
            repo_root,
            strict_dco_since=args.strict_dco_since,
            no_legacy_dco_allowlist=args.no_legacy_dco_allowlist,
        )

        # L1: Host 6-mode + pattern-init + 5x TSan + 20,000-round fuzz
        l1_results, l1_log, l1_meta = run_l1_host_suite(modem_dir, td, max(1, args.tsan_runs), max(1, args.jobs))
        (out_dir / "L1-host-6mode-pattern-init.log").write_text(l1_log, encoding="utf-8")

        # L2b: Dual-pass deterministic R1 == R2 build across 5 binaries x 4 targets (20 binaries)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(build_targets_round, repo_root, modem_dir, td / "r1",
                           llvm_root, musl_inc_flags, libc_so, builtins, android_ndk)
            f2 = ex.submit(build_targets_round, repo_root, modem_dir, td / "r2",
                           llvm_root, musl_inc_flags, libc_so, builtins, android_ndk)
            r1 = f1.result()
            r2 = f2.result()

        elf_reports: dict[str, dict] = {}
        sha_lines: list[str] = []
        l2_lines = [
            "=== L2 REPO HYGIENE ===", json.dumps(hygiene_report, indent=2), "",
            "=== L2 GPL ISOLATION NEGATIVE MUTATIONS ===", json.dumps(mut_report, indent=2), "",
            "=== L2 GIT DCO CHECK ===", json.dumps(dco_report, indent=2), "",
            "=== L2 DUAL-PASS 4-TARGET ELF GATES (20/20) ===",
        ]

        for dname, _ in DAEMON_SPECS:
            for suffix, arch, abi_kind in [
                ("ohos-aarch64", "AArch64", "ohos"),
                ("android-aarch64", "AArch64", "android"),
                ("linux-aarch64", "AArch64", "linux"),
                ("linux-x86_64", "X86-64", "linux"),
            ]:
                bname = f"{dname}-{suffix}"
                p1, objs1 = r1[bname]
                p2, _ = r2[bname]
                h1, h2 = sha256_file(p1), sha256_file(p2)
                if h1 != h2:
                    raise AssertionError(f"Clean R1 != R2 for {bname}: {h1} vs {h2}")
                dst = out_dir / bname
                shutil.copy2(p2, dst)
                dst.chmod(0o755)
                audit = audit_elf(
                    bname, dst, arch, abi_kind, objs1, llvm_bin,
                    sdk_libc_syms=sdk_libc_syms, device_libc_syms=device_libc_syms,
                )
                audit["r1_eq_r2"] = True
                elf_reports[bname] = audit
                sha_lines.append(f"{audit['sha256']}  {bname}")
                l2_lines.append(json.dumps(audit, indent=2))

        # L3a: Existing U-4a daemons E2E (production & ASan+UBSan+LSan)
        l3_prod = run_cmd([
            sys.executable, "-B", modem_dir / "tests/test_modem_l3_e2e.py",
            "--openmipcd", out_dir / "openmipcd-linux-x86_64",
            "--openthinmdd", out_dir / "openthinmdd-linux-x86_64",
            "--openspeechcccid", out_dir / "openspeechcccid-linux-x86_64",
            "--work-dir", td / "l3_prod",
        ], env=det_env(td / "env_l3_prod"))
        if "MODEM_L3_E2E_ALL_PASS" not in l3_prod:
            raise RuntimeError(f"L3 U-4a production E2E failed:\n{l3_prod}")

        ad = td / "l1_asan_ubsan_lsan"
        gd = td / "l1_fortify3_gcc"
        l3_asan = run_cmd([
            sys.executable, "-B", modem_dir / "tests/test_modem_l3_e2e.py",
            "--openmipcd", ad / "openmipcd_asan_ubsan_lsan",
            "--openthinmdd", ad / "openthinmdd_asan_ubsan_lsan",
            "--openspeechcccid", ad / "openspeechcccid_asan_ubsan_lsan",
            "--work-dir", td / "l3_asan",
        ], env=det_env(td / "env_l3_asan", {
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
        }))
        if "MODEM_L3_E2E_ALL_PASS" not in l3_asan:
            raise RuntimeError(f"L3 U-4a ASan E2E failed:\n{l3_asan}")

        # L3b: New U-4c XCAP + VoWiFi 3-CLI golden replay + live openmipcd IPC
        golden_dir = out_dir / "golden"
        if golden_dir.exists():
            shutil.rmtree(golden_dir)
        l3_u4c = run_cmd([
            sys.executable, "-B", modem_dir / "tests/test_wfc_xcap_l3_e2e.py",
            "--cli-clang", out_dir / "xring-wfc-xcap-ctl-linux-x86_64",
            "--cli-gcc", gd / "xring-wfc-xcap-ctl_fortify3_gcc",
            "--cli-asan", ad / "xring-wfc-xcap-ctl_asan_ubsan_lsan",
            "--openmipcd", out_dir / "openmipcd-linux-x86_64",
            "--golden-dir", golden_dir,
            "--work-dir", td / "l3_u4c",
        ], env=det_env(td / "env_l3_u4c", {
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
        }))
        if "WFC_XCAP_L3_E2E_ALL_PASS" not in l3_u4c:
            raise RuntimeError(f"L3 U-4c E2E failed:\n{l3_u4c}")

        # L3c: HRil <-> openmipcd full state machine, reconnect, CLI, & POSIX toggle E2E
        l3_hril = run_cmd([
            sys.executable, "-B", modem_dir / "tests/test_hril_bridge_l3_e2e.py",
            "--bridge-clang", out_dir / "openmipc-hril-bridge-linux-x86_64",
            "--bridge-gcc", gd / "openmipc-hril-bridge_fortify3_gcc",
            "--bridge-asan", ad / "openmipc-hril-bridge_asan_ubsan_lsan",
            "--openmipcd", out_dir / "openmipcd-linux-x86_64",
            "--openmipcd-asan", ad / "openmipcd_asan_ubsan_lsan",
            "--openthinmdd", out_dir / "openthinmdd-linux-x86_64",
            "--openspeechcccid", out_dir / "openspeechcccid-linux-x86_64",
            "--ctl", out_dir / "xring-wfc-xcap-ctl-linux-x86_64",
            "--toggle-script", modem_dir / "scripts/gray_toggle_modem_gpl2.sh",
            "--work-dir", td / "l3_hril",
        ], env=det_env(td / "env_l3_hril", {
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
        }))
        if "HRIL_BRIDGE_L3_E2E_ALL_PASS" not in l3_hril:
            raise RuntimeError(f"L3 HRil bridge E2E failed:\n{l3_hril}")

        golden_hashes: dict[str, dict] = {}
        for gf in sorted(golden_dir.iterdir()):
            gh = sha256_file(gf)
            rel_g = f"golden/{gf.name}"
            sha_lines.append(f"{gh}  {rel_g}")
            golden_hashes[rel_g] = {"bytes": gf.stat().st_size, "sha256": gh}

        sha_path = out_dir / "SHA256SUMS"
        sha_path.write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        run_cmd(["sha256sum", "-c", "--quiet", sha_path.name], cwd=out_dir, env=det_env(td / "env_sha"))
        (out_dir / "L2-build-elf-hygiene.log").write_text("\n".join(l2_lines) + "\n", encoding="utf-8")

        l3_log = (
            "=== L3a U-4a E2E (production -O2 -D_FORTIFY_SOURCE=3) ===\n"
            + l3_prod.strip()
            + "\n\n=== L3a U-4a E2E (ASan+UBSan+LSan daemons) ===\n"
            + l3_asan.strip()
            + "\n\n=== L3b U-4c XCAP/VoWiFi 3-CLI + live openmipcd IPC ===\n"
            + l3_u4c.strip()
            + "\n\n=== L3c U-4a HRil <-> openmipcd Bridge + POSIX Toggle E2E ===\n"
            + l3_hril.strip()
            + "\n"
        )
        (out_dir / "L3-e2e-golden-replay.log").write_text(l3_log, encoding="utf-8")

        summary = {
            "passed": True,
            "station": "U-4a + U-4c",
            "license": "GPL-2.0-only (mere aggregation standalone IPC executables; zero .so/.a)",
            "l1_meta": l1_meta,
            "l1_host_modes": list(l1_results.keys()),
            "l1_results": l1_results,
            "l2_hygiene": hygiene_report,
            "l2_gpl_isolation_mutations": mut_report,
            "l2_dco": dco_report,
            "l2_device_libc_checked": device_libc_syms is not None,
            "l2_device_libc_exports": len(device_libc_syms) if device_libc_syms is not None else 0,
            "l2_binaries": elf_reports,
            "golden_vectors": golden_hashes,
            "sha256sums_entries": len(sha_lines),
            "sha256sums_verified": True,
            "l3_u4a_e2e_passed": True,
            "l3_u4a_asan_e2e_passed": True,
            "l3_u4c_e2e_passed": True,
            "l3_hril_bridge_e2e_passed": True,
        }
        (out_dir / "build-gate-report.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
