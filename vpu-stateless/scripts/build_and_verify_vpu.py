#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Full L1 + L2 + L3 verification pipeline for vpu-stateless (U-3a)."""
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
FORBIDDEN_OHOS_ELF_UNDEF_SYMS = FORBIDDEN_OBJ_UNDEF_SYMS
ALLOWED_LINKER_GLOBAL_SYMS = {"_init", "_fini", "__bss_start", "_edata", "_end"}

HOST_HOME_BYTES = (b"/" + b"home/", b"/" + b"Users/")
MIDDLE_DOT = "\u00b7"

HEX_INT_ARRAY_RE = re.compile(
    r"\b(?:uint(?:8|16|32|64)_t|unsigned\s+(?:char|short|int|long))\b[^;=]{0,80}\[[^\]]*\]\s*=\s*\{([^}]{40,})\}",
    re.DOTALL,
)
HEX_TOKEN_RE = re.compile(r"\b0[xX][0-9a-fA-F]{2,16}[uUlL]*\b")
HEX_STR_LITERAL_RE = re.compile(r'"[0-9a-fA-F]{32,}"')
CHMOD_CALL_RE = re.compile(r"\b(?:fchmod|fchmodat|chmod)\s*\(")
CROSS_GPL_RE = re.compile(
    r"\b(?:modem|vpu-enc)-" + r"gpl2\b|\b(?:" + r"mipc|" + r"thinmd_rfs|" + r"speech_ccci)_proto\.h\b"
)
PROP_VPU_RE = re.compile(
    r"imx-vpu-" + r"hantro-vc|khadas/" + r"libencoder|omx_" + r"il_g"
    r"|\b(?:" + r"dwl_defs|" + r"decapicommon|" + r"hantrodec_regs)\.h\b"
    r"|-Wl,-Bstatic[^\n]*-lav(?:codec|format|util)\b|\blib" + r"av(?:codec|format|util)\.a\b",
    re.IGNORECASE,
)
BIND_NOW_LINE_RE = re.compile(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\)")
BIND_NOW_WORD_RE = re.compile(r"\b(?:BIND_NOW|NOW)\b")

LIB_SRC_NAMES = [
    "xring_vpu_vcmd.c",
    "xring_vpu_pp0.c",
    "xring_vpu_codecs.c",
    "xring_vpu_rc.c",
    "xring_vpu_device.c",
    "xring_vpu_h264_decode.c",
    "xring_vpu_hevc_decode.c",
    "xring_vpu_vp9_decode.c",
    "xring_vpu_av1_decode.c",
    "xring_vpu_h264_encode.c",
    "xring_vpu_hevc_encode.c",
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


def resolve_android_ndk(args: argparse.Namespace) -> Path:
    if args.android_ndk:
        ndk = Path(args.android_ndk)
    else:
        ndk = Path.home() / ".local/share/androidsdk/android-ndk"
    cc = ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"
    if not cc.is_file():
        raise FileNotFoundError(f"Android NDK aarch64-linux-android35-clang not found at {cc}")
    return ndk


def audit_vpu_prod_sources(vpu_dir: Path) -> dict:
    errors: list[str] = []
    checked = 0
    for sub in ("include", "src"):
        for fp in sorted((vpu_dir / sub).glob("*")):
            if fp.suffix not in {".c", ".h"}:
                continue
            checked += 1
            text = fp.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:5])
            if "SPDX-License-Identifier: Apache-2.0" not in head:
                errors.append(f"Missing permissive Apache-2.0 SPDX in {fp.name}")
            if MIDDLE_DOT in text:
                errors.append(f"Forbidden U+00B7 character in {fp.name}")
            if CROSS_GPL_RE.search(text):
                errors.append(f"Forbidden cross-license reference in {fp.name}")
            if PROP_VPU_RE.search(text):
                errors.append(f"Forbidden proprietary VPU/static-LGPL ref in {fp.name}")
            for m in HEX_INT_ARRAY_RE.finditer(text):
                cnt = len(HEX_TOKEN_RE.findall(m.group(1)))
                if cnt >= 16:
                    errors.append(f"Suspicious >={cnt}-entry hardcoded hex array in {fp.name}")
            if HEX_STR_LITERAL_RE.search(text):
                errors.append(f"Suspicious >=32-hex literal in {fp.name}")
            if CHMOD_CALL_RE.search(text):
                errors.append(f"Forbidden chmod/fchmod call in {fp.name}")
    if errors:
        raise RuntimeError("vpu-stateless source audit failed:\n" + "\n".join(errors))
    return {"checked_c_files": checked, "error_count": 0}


def run_hygiene_negative_mutations(repo_root: Path, work_dir: Path) -> dict:
    """Mutate an isolated scratch copy of repo to prove hygiene/license gates reject violations."""
    hygiene_script = repo_root / "scripts/check_repo_hygiene.py"
    base_copy = work_dir / "mut_base"
    shutil.copytree(
        repo_root,
        base_copy,
        ignore=shutil.ignore_patterns(".git", ".build_tmp", "build", "__pycache__"),
    )

    # Construct forbidden test tokens dynamically so this script triggers zero self-exemptions
    tok_gpl_spdx = "SPDX-License-Identifier: " + "GPL-2.0-only"
    tok_modem_dir = "modem-" + "gpl2"
    tok_mipc_hdr = "mipc_" + "proto.h"
    tok_prop_hdr = "dwl_" + "defs.h"
    tok_static_lgpl = "lib" + "avcodec.a"
    tok_venc_gpl = "vpu-enc-" + "gpl2"

    mutations: list[tuple[str, callable]] = [
        (
            "gpl_spdx_leak_in_vpu",
            lambda r: (r / "vpu-stateless/src/bad_gpl.c").write_text(
                f"/* {tok_gpl_spdx} */\nint x(void){{return 0;}}\n",
                encoding="utf-8",
            ),
        ),
        (
            "cross_ref_modem_gpl2",
            lambda r: (r / "vpu-stateless/src/bad_ref.c").write_text(
                f"/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n#include \"{tok_mipc_hdr}\"\n",
                encoding="utf-8",
            ),
        ),
        (
            "gpl_dir_shared_lib_rule",
            lambda r: (r / tok_modem_dir / "Makefile").write_text(
                (r / tok_modem_dir / "Makefile").read_text(encoding="utf-8")
                + "\nfoo: ; $(CC) -shared -o libfoo.so foo.o\n",
                encoding="utf-8",
            ),
        ),
        (
            "proprietary_vpu_header_ref",
            lambda r: (r / "vpu-stateless/include/bad_prop.h").write_text(
                f"/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n#include \"{tok_prop_hdr}\"\n",
                encoding="utf-8",
            ),
        ),
        (
            "static_lgpl_link_flag",
            lambda r: (r / "vpu-stateless/Makefile").write_text(
                (r / "vpu-stateless/Makefile").read_text(encoding="utf-8")
                + f"\nBAD_LD := {tok_static_lgpl}\n",
                encoding="utf-8",
            ),
        ),
        (
            "fchmod_in_vpu_src",
            lambda r: (r / "vpu-stateless/src/bad_chmod.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\nint f(int d){return fchmod(d,0644);}\n",
                encoding="utf-8",
            ),
        ),
        (
            "hardcoded_16b_hex_array",
            lambda r: (r / "vpu-stateless/src/bad_key.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n"
                "static const uint8_t k[16] = {0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,"
                "0x09,0x0a,0x0b,0x0c,0x0d,0x0e,0x0f,0x10};\n",
                encoding="utf-8",
            ),
        ),
        (
            "vpu_enc_gpl2_isolation_missing_lic_and_crossref",
            lambda r: (
                (r / tok_venc_gpl / "src").mkdir(parents=True, exist_ok=True),
                (r / tok_venc_gpl / "src/enc.c").write_text(
                    f"/* {tok_gpl_spdx} */\nint e(void){{return 0;}}\n",
                    encoding="utf-8",
                ),
                (r / "vpu-stateless/src/bad_enc_ref.c").write_text(
                    f"/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n/* uses {tok_venc_gpl} */\n",
                    encoding="utf-8",
                ),
            ),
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
            raise AssertionError(f"Negative mutation '{mname}' produced invalid failure JSON: {proc.stdout}")
        caught[mname] = int(rep["error_count"])
    return {"mutations_total": len(mutations), "mutations_caught": len(caught), "details": caught}


def run_l1_host_suite(repo_root: Path, work_dir: Path, tsan_runs: int) -> tuple[dict, str]:
    vpu_dir = repo_root / "vpu-stateless"
    inc = vpu_dir / "include"
    lib_srcs = [vpu_dir / "src" / n for n in LIB_SRC_NAMES]
    unit_srcs = [*lib_srcs, vpu_dir / "tests/test_vpu_unit.c"]
    cli_srcs = [*lib_srcs, vpu_dir / "src/xring_vpu_vcmd_ctl_main.c"]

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
             "-fsanitize=thread", "-Wall", "-Wextra", "-Werror", "-pthread"],
            {"TSAN_OPTIONS": "halt_on_error=1"},
        ),
        (
            "fortify3_clang",
            "/usr/bin/clang",
            ["-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
             "-Wall", "-Wextra", "-Werror", "-pthread"],
            {},
        ),
        (
            "fortify3_gcc",
            "/usr/bin/gcc",
            ["-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
             "-Wall", "-Wextra", "-Werror", "-pthread"],
            {},
        ),
    ]

    def run_one(item: tuple[str, str, list[str], dict[str, str]]) -> tuple[str, str]:
        mname, compiler, flags, extra_env = item
        mdir = work_dir / f"l1_{mname}"
        mdir.mkdir(parents=True, exist_ok=True)
        out_bin = mdir / f"test_vpu_unit_{mname}"
        env = det_env(mdir / "tmp", extra_env)
        run_cmd([compiler, *flags, f"-I{inc}", *unit_srcs, "-o", out_bin], env=env)
        out = run_cmd([out_bin, str(mdir / "ut_tmp")], env=env).strip()
        if "VPU_UNIT_SUITE_PASS" not in out:
            raise RuntimeError(f"L1 mode {mname} failed:\n{out}")

        lines = [out]
        if mname == "tsan" and tsan_runs > 1:
            for r in range(1, tsan_runs + 1):
                ro = run_cmd([out_bin, str(mdir / f"ut_tsan_{r}")], env=env).strip()
                if "VPU_UNIT_SUITE_PASS" not in ro:
                    raise RuntimeError(f"TSan stress run {r} failed:\n{ro}")
                lines.append(f"tsan_stress_{r}/{tsan_runs}: {ro}")

        if mname in {"fortify3_gcc", "asan_ubsan_lsan"}:
            cli_bin = mdir / f"xring-vpu-vcmd-ctl_{mname}"
            run_cmd([compiler, *flags, f"-I{inc}", *cli_srcs, "-o", cli_bin], env=env)
            lines.append(f"cli_build_{mname}: OK")
        return mname, "\n".join(lines)

    results: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(modes)) as ex:
        for mname, out in (f.result() for f in [ex.submit(run_one, m) for m in modes]):
            results[mname] = out

    mk_dir = work_dir / "l1_makefile_build"
    mk_out = run_cmd(
        ["make", "--no-print-directory", "-C", vpu_dir, f"BUILD_DIR={mk_dir}", "all", "test"],
        env=det_env(work_dir / "l1_mk_tmp"),
    ).strip()
    pass_lines = [ln for ln in mk_out.splitlines() if "VPU_UNIT_SUITE_PASS" in ln]
    if not pass_lines:
        raise RuntimeError(f"Standalone Makefile test failed:\n{mk_out}")
    results["makefile_host"] = pass_lines[-1]

    logs = []
    for k in [m[0] for m in modes] + ["makefile_host"]:
        logs.append(f"=== L1 MODE: {k} ===\n{results[k]}\n")
    return results, "\n".join(logs)


def check_home_leak(raw: bytes, name: str) -> None:
    for pat in HOST_HOME_BYTES:
        if pat in raw:
            raise AssertionError(f"{name}: leaked host home path string ({pat!r})")


def audit_objects(name: str, objs: list[Path], nm: Path) -> int:
    obj_abort = 0
    for op in objs:
        u_nm = run_cmd([nm, "-a", op], allow_rc=(0, 1))
        for ln in u_nm.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == "U":
                base = parts[1].split("@")[0]
                if base == "abort":
                    obj_abort += 1
                if base in FORBIDDEN_OBJ_UNDEF_SYMS:
                    raise AssertionError(f"{name}: forbidden object undef '{base}' in {op.name}")
            if "__emutls" in ln and " U " not in ln:
                raise AssertionError(f"{name}: forbidden defined emutls symbol in {op.name}")
    return obj_abort


def audit_archive(name: str, ar_path: Path, objs: list[Path], llvm_bin: Path) -> dict:
    raw = ar_path.read_bytes()
    check_home_leak(raw, name)
    nm = llvm_bin / "llvm-nm"
    ar_tool = llvm_bin / "llvm-ar"
    obj_abort = audit_objects(name, objs, nm)
    ar_nm = run_cmd([nm, "-A", ar_path], allow_rc=(0, 1))
    for ln in ar_nm.splitlines():
        if "__emutls" in ln:
            raise AssertionError(f"{name}: forbidden emutls reference in archive: {ln}")
        m = re.search(r"\s+U\s+([^\s@]+)", ln)
        if m and m.group(1) in FORBIDDEN_OBJ_UNDEF_SYMS:
            raise AssertionError(f"{name}: forbidden undef '{m.group(1)}' in archive")
    ar_tv = run_cmd([ar_tool, "tv", ar_path])
    for ln in ar_tv.splitlines():
        if ln.strip() and " 0/0 " not in ln:
            raise AssertionError(f"{name}: non-deterministic archive uid/gid header: {ln}")
    return {
        "name": name,
        "kind": "static_archive",
        "bytes": len(raw),
        "sha256": sha256_file(ar_path),
        "obj_abort": obj_abort,
        "emutls": 0,
        "fchmod": 0,
        "chmod": 0,
        "home_path_leak": 0,
    }


def audit_elf(name: str, elf_path: Path, expected_arch: str, abi_kind: str,
              is_shared: bool, unstripped_objs: list[Path], llvm_bin: Path) -> dict:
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
    if "TEXTREL" in dyn:
        raise AssertionError(f"{name}: forbidden TEXTREL found")
    if [ln for ln in phdr.splitlines() if re.search(r"\bRWE\b", ln)]:
        raise AssertionError(f"{name}: forbidden RWX segment found")
    if "GNU_RELRO" not in phdr:
        raise AssertionError(f"{name}: missing GNU_RELRO")
    has_bind_now = any(
        BIND_NOW_LINE_RE.search(ln) and BIND_NOW_WORD_RE.search(ln)
        for ln in dyn.splitlines()
    )
    if not has_bind_now:
        raise AssertionError(f"{name}: missing whole-word BIND_NOW / FLAGS_1 NOW")
    check_home_leak(raw, name)

    obj_abort = audit_objects(name, unstripped_objs, nm)
    elf_forbidden = FORBIDDEN_OHOS_ELF_UNDEF_SYMS if abi_kind in {"ohos", "android"} else FORBIDDEN_LINUX_ELF_UNDEF_SYMS
    elf_abort = 0
    exported_vpu = 0
    unexpected_exports: list[str] = []
    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8:
            sym_name = parts[7].split("@")[0]
            if parts[6] == "UND":
                if sym_name == "abort":
                    elf_abort += 1
                if sym_name in elf_forbidden:
                    raise AssertionError(f"{name}: forbidden undefined ELF symbol '{sym_name}'")
            elif is_shared and parts[4] == "GLOBAL":
                if "__emutls" in sym_name:
                    raise AssertionError(f"{name}: forbidden exported emutls symbol '{sym_name}'")
                if sym_name.startswith("xring_vpu_"):
                    exported_vpu += 1
                elif sym_name not in ALLOWED_LINKER_GLOBAL_SYMS:
                    unexpected_exports.append(sym_name)

    if is_shared and unexpected_exports:
        raise AssertionError(f"{name}: unexpected non-xring_vpu_* exports: {unexpected_exports}")
    if is_shared and exported_vpu < 30:
        raise AssertionError(f"{name}: unexpectedly few exported xring_vpu_* symbols ({exported_vpu})")

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    soname_m = re.search(r"Library soname:\s*\[([^\]]+)\]", dyn)
    soname = soname_m.group(1) if soname_m else "none"
    interp_m = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", phdr)
    interp = interp_m.group(1).strip() if interp_m else "none"

    if is_shared and soname != "libxring_vpu_vcmd.so.1":
        raise AssertionError(f"{name}: unexpected DT_SONAME '{soname}'")
    if not is_shared and soname != "none":
        raise AssertionError(f"{name}: unexpected DT_SONAME '{soname}' on PIE executable")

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
                f"{name}: BTI/PAC dual note+insn check failed "
                f"(bti_note={bti_note}, pac_note={pac_note}, bti={bti_insns}, pac={pac_insns})"
            )
        if "AARCH64_PAC_PLT" in dyn:
            raise AssertionError(f"{name}: forbidden AARCH64_PAC_PLT")
        if re.search(r"\bautia1716\b", dis):
            raise AssertionError(f"{name}: forbidden autia1716 instruction")
        if needed != ["libc.so"]:
            raise AssertionError(f"{name}: expected DT_NEEDED == ['libc.so'], got {needed}")
        expected_interp = "/lib/ld-musl-aarch64.so.1" if abi_kind == "ohos" else "/system/bin/linker64"
        if not is_shared and interp != expected_interp:
            raise AssertionError(f"{name}: unexpected {abi_kind} interpreter '{interp}' (want '{expected_interp}')")
    else:
        if needed != ["libc.so.6"]:
            raise AssertionError(f"{name}: expected DT_NEEDED == ['libc.so.6'], got {needed}")

    return {
        "name": name,
        "kind": "shared_lib" if is_shared else "pie_exec",
        "arch": expected_arch,
        "bytes": len(raw),
        "sha256": sha256_file(elf_path),
        "soname": soname,
        "interp": interp,
        "dt_needed": needed,
        "exported_xring_vpu_syms": exported_vpu if is_shared else 0,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "bti_insns": bti_insns,
        "pac_insns": pac_insns,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        "fchmod": 0,
        "chmod": 0,
        "emutls": 0,
        "obj_abort": obj_abort,
        "elf_abort": elf_abort,
        "home_path_leak": 0,
    }


def build_targets_round(repo_root: Path, rd: Path, llvm_root: Path,
                        musl_inc_flags: list[str], libc_so: Path,
                        builtins: Path, android_ndk: Path) -> dict[str, tuple[Path, list[Path]]]:
    vpu_dir = repo_root / "vpu-stateless"
    inc = vpu_dir / "include"
    lib_srcs = [vpu_dir / "src" / n for n in LIB_SRC_NAMES]
    cli_src = vpu_dir / "src/xring_vpu_vcmd_ctl_main.c"
    crt_src = vpu_dir / "src/ohos_crt_start.c"

    llvm_bin = llvm_root / "bin"
    clang_ohos = llvm_bin / "clang"
    llvm_ar = llvm_bin / "llvm-ar"
    strip = llvm_bin / "llvm-strip"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))
    ndk_bin = android_ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    clang_and = ndk_bin / "aarch64-linux-android35-clang"
    ndk_ar = ndk_bin / "llvm-ar"
    ndk_strip = ndk_bin / "llvm-strip"

    obj_d = rd / "obj"
    bin_d = rd / "bin"
    obj_d.mkdir(parents=True, exist_ok=True)
    bin_d.mkdir(parents=True, exist_ok=True)
    env = det_env(rd / "tmp")

    pmaps = [
        f"-ffile-prefix-map={rd}=/vpu_bld",
        f"-ffile-prefix-map={repo_root}=/vpu_src",
        f"-ffile-prefix-map={Path.home()}=/vpu_ext",
        "-fno-ident", "-g0",
    ]
    out: dict[str, tuple[Path, list[Path]]] = {}

    # 1. HarmonyOS aarch64-linux-ohos musl (.a, .so, PIE CLI)
    ohos_cf = [
        clang_ohos, "--target=aarch64-linux-ohos",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-nostdinc", f"-isystem{clang_inc}", *musl_inc_flags,
        f"-I{inc}", *pmaps, "-fPIC",
    ]
    ohos_lib_objs: list[Path] = []
    for sf in lib_srcs:
        op = obj_d / f"ohos_{sf.stem}.o"
        run_cmd([*ohos_cf, "-c", sf, "-o", op], env=env)
        ohos_lib_objs.append(op)
    ohos_cli_obj = obj_d / "ohos_xring_vpu_vcmd_ctl_main.o"
    run_cmd([*ohos_cf, "-c", cli_src, "-o", ohos_cli_obj], env=env)
    ohos_crt_obj = obj_d / "ohos_crt_start.o"
    run_cmd([*ohos_cf, "-c", crt_src, "-o", ohos_crt_obj], env=env)

    ohos_a = bin_d / "libxring_vpu_vcmd-ohos-aarch64.a"
    run_cmd([llvm_ar, "rcsD", ohos_a, *ohos_lib_objs], env=env)
    out[ohos_a.name] = (ohos_a, ohos_lib_objs)

    ohos_so = bin_d / "libxring_vpu_vcmd-ohos-aarch64.so"
    run_cmd([
        clang_ohos, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
        "-Wl,-soname,libxring_vpu_vcmd.so.1",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *ohos_lib_objs, libc_so, builtins, "-o", ohos_so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", ohos_so], env=env)
    out[ohos_so.name] = (ohos_so, ohos_lib_objs)

    ohos_cli = bin_d / "xring-vpu-vcmd-ctl-ohos-aarch64"
    run_cmd([
        clang_ohos, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
        "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        ohos_crt_obj, ohos_cli_obj, ohos_a, libc_so, builtins, "-o", ohos_cli,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", ohos_cli], env=env)
    out[ohos_cli.name] = (ohos_cli, [ohos_crt_obj, ohos_cli_obj, *ohos_lib_objs])

    # 2. Android API 35 aarch64 Bionic (NDK r30, BTI+PAC, .a, .so, PIE CLI)
    and_cf = [
        clang_and,
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D_GNU_SOURCE", "-DNDEBUG",
        f"-I{inc}", *pmaps, "-fPIC",
    ]
    and_lib_objs: list[Path] = []
    for sf in lib_srcs:
        op = obj_d / f"and_{sf.stem}.o"
        run_cmd([*and_cf, "-c", sf, "-o", op], env=env)
        and_lib_objs.append(op)
    and_cli_obj = obj_d / "and_xring_vpu_vcmd_ctl_main.o"
    run_cmd([*and_cf, "-c", cli_src, "-o", and_cli_obj], env=env)

    and_a = bin_d / "libxring_vpu_vcmd-android-aarch64.a"
    run_cmd([ndk_ar, "rcsD", and_a, *and_lib_objs], env=env)
    out[and_a.name] = (and_a, and_lib_objs)

    and_so = bin_d / "libxring_vpu_vcmd-android-aarch64.so"
    run_cmd([
        clang_and, "-fuse-ld=lld", "-shared",
        "-Wl,-soname,libxring_vpu_vcmd.so.1",
        "-Wl,--gc-sections", "-Wl,--as-needed",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *and_lib_objs, "-o", and_so,
    ], env=env)
    run_cmd([ndk_strip, "--strip-unneeded", and_so], env=env)
    out[and_so.name] = (and_so, and_lib_objs)

    and_cli = bin_d / "xring-vpu-vcmd-ctl-android-aarch64"
    run_cmd([
        clang_and, "-fuse-ld=lld", "-pie",
        "-Wl,--gc-sections", "-Wl,--as-needed",
        "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        and_cli_obj, and_a, "-o", and_cli,
    ], env=env)
    run_cmd([ndk_strip, "--strip-unneeded", and_cli], env=env)
    out[and_cli.name] = (and_cli, [and_cli_obj, *and_lib_objs])

    # 3. Generic Linux aarch64 glibc FORTIFY=3 (.a, .so, PIE CLI)
    la64_cf = [
        "/usr/bin/aarch64-linux-gnu-gcc",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections", "-fPIC",
        "-pthread", f"-I{inc}", *pmaps,
    ]
    la64_lib_objs: list[Path] = []
    for sf in lib_srcs:
        op = obj_d / f"la64_{sf.stem}.o"
        run_cmd([*la64_cf, "-c", sf, "-o", op], env=env)
        la64_lib_objs.append(op)
    la64_cli_obj = obj_d / "la64_xring_vpu_vcmd_ctl_main.o"
    run_cmd([*la64_cf, "-c", cli_src, "-o", la64_cli_obj], env=env)

    la64_a = bin_d / "libxring_vpu_vcmd-linux-aarch64.a"
    run_cmd([llvm_ar, "rcsD", la64_a, *la64_lib_objs], env=env)
    out[la64_a.name] = (la64_a, la64_lib_objs)

    la64_so = bin_d / "libxring_vpu_vcmd-linux-aarch64.so"
    run_cmd([
        "/usr/bin/aarch64-linux-gnu-gcc", "-shared", "-Wl,-soname,libxring_vpu_vcmd.so.1",
        "-Wl,--gc-sections", "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        *la64_lib_objs, "-o", la64_so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", la64_so], env=env)
    out[la64_so.name] = (la64_so, la64_lib_objs)

    la64_cli = bin_d / "xring-vpu-vcmd-ctl-linux-aarch64"
    run_cmd([
        "/usr/bin/aarch64-linux-gnu-gcc", "-pie",
        "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        la64_cli_obj, la64_a, "-o", la64_cli,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", la64_cli], env=env)
    out[la64_cli.name] = (la64_cli, [la64_cli_obj, *la64_lib_objs])

    # 3. Host Linux x86_64 glibc FORTIFY=3 (.a, .so, PIE CLI)
    lx64_cf = [
        "/usr/bin/clang",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections", "-fPIC",
        "-pthread", f"-I{inc}", *pmaps,
    ]
    lx64_lib_objs: list[Path] = []
    for sf in lib_srcs:
        op = obj_d / f"lx64_{sf.stem}.o"
        run_cmd([*lx64_cf, "-c", sf, "-o", op], env=env)
        lx64_lib_objs.append(op)
    lx64_cli_obj = obj_d / "lx64_xring_vpu_vcmd_ctl_main.o"
    run_cmd([*lx64_cf, "-c", cli_src, "-o", lx64_cli_obj], env=env)

    lx64_a = bin_d / "libxring_vpu_vcmd-linux-x86_64.a"
    run_cmd([llvm_ar, "rcsD", lx64_a, *lx64_lib_objs], env=env)
    out[lx64_a.name] = (lx64_a, lx64_lib_objs)

    lx64_so = bin_d / "libxring_vpu_vcmd-linux-x86_64.so"
    run_cmd([
        "/usr/bin/clang", "-shared", "-Wl,-soname,libxring_vpu_vcmd.so.1",
        "-Wl,--gc-sections", "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        *lx64_lib_objs, "-o", lx64_so,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", lx64_so], env=env)
    out[lx64_so.name] = (lx64_so, lx64_lib_objs)

    lx64_cli = bin_d / "xring-vpu-vcmd-ctl-linux-x86_64"
    run_cmd([
        "/usr/bin/clang", "-pie",
        "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed", "-Wl,--build-id=none", "-pthread",
        lx64_cli_obj, lx64_a, "-o", lx64_cli,
    ], env=env)
    run_cmd([strip, "--strip-unneeded", lx64_cli], env=env)
    out[lx64_cli.name] = (lx64_cli, [lx64_cli_obj, *lx64_lib_objs])

    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="Run L1+L2+L3 verification pipeline for vpu-stateless (U-3a).")
    ap.add_argument("--out-dir", required=True, help="Output directory for artifacts, logs, SHA256SUMS, JSON.")
    ap.add_argument("--work-dir", help="NVMe scratch directory (default: <workspace>/.build_tmp/u3a).")
    ap.add_argument("--tsan-runs", type=int, default=5, help="Number of extra TSan stress reruns (default: 5).")
    ap.add_argument("--llvm-root", help="Path to Clang/LLVM 18+ toolchain root.")
    ap.add_argument("--ohos-sysroot", help="Path to OpenHarmony native sysroot.")
    ap.add_argument("--ohos-libc", help="Optional explicit libc.so path.")
    ap.add_argument("--android-ndk", help="Path to Android NDK root (default: ~/.local/share/androidsdk/android-ndk).")
    args = ap.parse_args()

    vpu_dir = Path(__file__).resolve().parent.parent
    repo_root = vpu_dir.parent
    out_dir = Path(args.out_dir).resolve()
    work_base = Path(args.work_dir).resolve() if args.work_dir else (repo_root.parent.parent / ".build_tmp/u3a")
    out_dir.mkdir(parents=True, exist_ok=True)
    work_base.mkdir(parents=True, exist_ok=True)

    llvm_root, musl_inc_flags, libc_so, builtins = resolve_ohos_toolchain(args)
    android_ndk = resolve_android_ndk(args)
    llvm_bin = llvm_root / "bin"

    td = Path(tempfile.mkdtemp(prefix="vpu_gate_", dir=str(work_base)))
    try:
        # L2a: Repo-wide hygiene gate + vpu-stateless source audit + 8 negative mutations
        hygiene_out = run_cmd([
            sys.executable, "-B", repo_root / "scripts/check_repo_hygiene.py", "--root", repo_root
        ], env=det_env(td / "env_hyg"))
        hygiene_report = json.loads(hygiene_out)
        if not hygiene_report.get("passed"):
            raise RuntimeError(f"Repository hygiene gate failed:\n{hygiene_out}")
        src_audit = audit_vpu_prod_sources(vpu_dir)
        mut_audit = run_hygiene_negative_mutations(repo_root, td / "neg_mut")

        # L1: Host 5-mode unit suite + 5x TSan stress + standalone Makefile check
        l1_results, l1_log = run_l1_host_suite(repo_root, td, args.tsan_runs)
        (out_dir / "L1-host-5mode-fortify3.log").write_text(l1_log, encoding="utf-8")

        # L2b: Dual-pass deterministic R1 == R2 build across 4 targets (parallel rounds)
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
            f1 = ex.submit(build_targets_round, repo_root, td / "r1", llvm_root, musl_inc_flags, libc_so, builtins, android_ndk)
            f2 = ex.submit(build_targets_round, repo_root, td / "r2", llvm_root, musl_inc_flags, libc_so, builtins, android_ndk)
            r1 = f1.result()
            r2 = f2.result()

        specs = [
            ("libxring_vpu_vcmd-ohos-aarch64.a", "AArch64", "ohos", "archive"),
            ("libxring_vpu_vcmd-ohos-aarch64.so", "AArch64", "ohos", "shared"),
            ("xring-vpu-vcmd-ctl-ohos-aarch64", "AArch64", "ohos", "exec"),
            ("libxring_vpu_vcmd-android-aarch64.a", "AArch64", "android", "archive"),
            ("libxring_vpu_vcmd-android-aarch64.so", "AArch64", "android", "shared"),
            ("xring-vpu-vcmd-ctl-android-aarch64", "AArch64", "android", "exec"),
            ("libxring_vpu_vcmd-linux-aarch64.a", "AArch64", "linux", "archive"),
            ("libxring_vpu_vcmd-linux-aarch64.so", "AArch64", "linux", "shared"),
            ("xring-vpu-vcmd-ctl-linux-aarch64", "AArch64", "linux", "exec"),
            ("libxring_vpu_vcmd-linux-x86_64.a", "X86-64", "linux", "archive"),
            ("libxring_vpu_vcmd-linux-x86_64.so", "X86-64", "linux", "shared"),
            ("xring-vpu-vcmd-ctl-linux-x86_64", "X86-64", "linux", "exec"),
        ]
        reports: dict[str, dict] = {}
        sha_lines: list[str] = []
        l2_lines = [
            "=== L2 REPO HYGIENE ===",
            hygiene_out.strip(),
            f"vpu_stateless_source_audit: {json.dumps(src_audit)}",
            f"hygiene_negative_mutations: {json.dumps(mut_audit)}",
            "",
            "=== L2 DUAL-PASS ARTIFACT GATES ===",
        ]

        for name, arch, abi_kind, kind in specs:
            p1, objs1 = r1[name]
            p2, _ = r2[name]
            h1, h2 = sha256_file(p1), sha256_file(p2)
            if h1 != h2:
                raise AssertionError(f"Clean R1 != R2 for {name}: {h1} vs {h2}")
            dst = out_dir / name
            shutil.copy2(p2, dst)
            os.chmod(dst, 0o755 if kind in {"exec", "shared"} else 0o644)
            if kind == "archive":
                rep = audit_archive(name, dst, objs1, llvm_bin)
            else:
                rep = audit_elf(name, dst, arch, abi_kind, kind == "shared", objs1, llvm_bin)
            rep["r1_eq_r2"] = True
            reports[name] = rep
            sha_lines.append(f"{rep['sha256']}  {name}")
            l2_lines.append(json.dumps(rep, indent=2))

        # L3: Golden VCMD stream roundtrip & virtual /dev/vdec E2E (static, dynamic .so, ASan)
        golden_dir = out_dir / "golden"
        l3_prod = run_cmd([
            sys.executable, "-B", vpu_dir / "tests/test_vpu_l3_e2e.py",
            "--bin", out_dir / "xring-vpu-vcmd-ctl-linux-x86_64",
            "--shared-lib", out_dir / "libxring_vpu_vcmd-linux-x86_64.so",
            "--export-golden-dir", golden_dir,
            "--work-dir", td / "l3_prod",
        ], env=det_env(td / "env_l3_prod"))
        if "VPU_L3_E2E_ALL_PASS" not in l3_prod:
            raise RuntimeError(f"L3 prod failed:\n{l3_prod}")

        # Include deterministic golden .vcmd vectors in SHA256SUMS as well.
        for gf in sorted(golden_dir.glob("*.vcmd")):
            sha_lines.append(f"{sha256_file(gf)}  golden/{gf.name}")

        (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        run_cmd(["sha256sum", "-c", "--quiet", "SHA256SUMS"], env=det_env(td / "env_sha"), cwd=out_dir)
        l2_lines.append(f"\nsha256sum -c --quiet SHA256SUMS: PASS ({len(sha_lines)}/{len(sha_lines)})")
        (out_dir / "L2-build-elf-hygiene.log").write_text("\n".join(l2_lines) + "\n", encoding="utf-8")

        dyn_dir = td / "l3_dyn_lib"
        dyn_dir.mkdir(parents=True, exist_ok=True)
        shutil.copy2(out_dir / "libxring_vpu_vcmd-linux-x86_64.so", dyn_dir / "libxring_vpu_vcmd.so.1")
        dyn_cli = dyn_dir / "xring-vpu-vcmd-ctl-dyn"
        run_cmd([
            "/usr/bin/clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
            "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3", "-fPIE", "-pie",
            "-Wl,-z,relro,-z,now,-z,noexecstack",
            f"-I{vpu_dir / 'include'}", vpu_dir / "src/xring_vpu_vcmd_ctl_main.c",
            dyn_dir / "libxring_vpu_vcmd.so.1", "-o", dyn_cli,
        ], env=det_env(td / "env_l3_dyn_bld"))
        l3_dyn = run_cmd([
            sys.executable, "-B", vpu_dir / "tests/test_vpu_l3_e2e.py",
            "--bin", dyn_cli,
            "--ld-library-path", str(dyn_dir),
            "--work-dir", td / "l3_dyn_run",
        ], env=det_env(td / "env_l3_dyn_run"))
        if "VPU_L3_E2E_ALL_PASS" not in l3_dyn:
            raise RuntimeError(f"L3 dynamic .so failed:\n{l3_dyn}")

        asan_cli = td / "l1_asan_ubsan_lsan/xring-vpu-vcmd-ctl_asan_ubsan_lsan"
        l3_asan = run_cmd([
            sys.executable, "-B", vpu_dir / "tests/test_vpu_l3_e2e.py",
            "--bin", asan_cli,
            "--work-dir", td / "l3_asan",
        ], env=det_env(td / "env_l3_asan", {
            "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
            "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
        }))
        if "VPU_L3_E2E_ALL_PASS" not in l3_asan:
            raise RuntimeError(f"L3 ASan failed:\n{l3_asan}")

        l3_log = (
            "=== L3 E2E (production -O2 -D_FORTIFY_SOURCE=3, static .a + ctypes .so virtual /dev/vdec) ===\n"
            + l3_prod.strip()
            + "\n\n=== L3 E2E (production -O2 -D_FORTIFY_SOURCE=3, dynamic libxring_vpu_vcmd.so.1) ===\n"
            + l3_dyn.strip()
            + "\n\n=== L3 E2E (ASan+UBSan+LSan CLI) ===\n"
            + l3_asan.strip()
            + "\n"
        )
        (out_dir / "L3-e2e-golden-replay.log").write_text(l3_log, encoding="utf-8")

        summary = {
            "passed": True,
            "station": "U-3a",
            "license": "Apache-2.0 OR MIT",
            "android_aarch64_ndk_present": True,
            "targets": ["ohos-aarch64", "android-aarch64", "linux-aarch64", "linux-x86_64"],
            "l1_host_modes": list(l1_results.keys()),
            "l1_tsan_stress_runs": args.tsan_runs,
            "l2_hygiene": hygiene_report,
            "l2_vpu_source_audit": src_audit,
            "l2_negative_mutations": mut_audit,
            "l2_artifacts": reports,
            "l3_prod_static_and_ctypes_passed": True,
            "l3_prod_shared_passed": True,
            "l3_asan_passed": True,
            "sha256_entries": len(sha_lines),
        }
        (out_dir / "build-gate-report.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(summary, indent=2))
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
