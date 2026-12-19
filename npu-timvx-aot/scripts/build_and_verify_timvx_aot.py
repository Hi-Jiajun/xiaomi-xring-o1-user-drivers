#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Self-contained L1+L2+L3 verification pipeline for npu-timvx-aot (U-3b Dual-ABI AOT sandbox & OHOS NNRT adapter)."""
from __future__ import annotations

import argparse
import collections
import concurrent.futures
import hashlib
import json
import os
import pty
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

sys.dont_write_bytecode = True

FORBIDDEN_UNDEF_SYMS = {
    "fchmod", "fchmodat", "chmod",
    "abort", "__assert_fail", "__assert_rtn",
    "__emutls_get_address",
}
HOST_HOME_BYTES = (b"/" + b"home/", b"/" + b"Users/")
MIDDLE_DOT = "\u00b7"

HEX_BYTE_ARRAY_RE = re.compile(
    r"\b(?:uint8_t|unsigned\s+char)\b[^;=]{0,80}\[[^\]]*\]\s*=\s*\{([^}]{40,})\}",
    re.DOTALL,
)
HEX_TOKEN_RE = re.compile(r"\b0[xX][0-9a-fA-F]{2}\b")
HEX_STR_LITERAL_RE = re.compile(r'"[0-9a-fA-F]{32,}"')
CHMOD_CALL_RE = re.compile(r"\b(?:fchmod|fchmodat|chmod)\s*\(")
CROSS_GPL_RE = re.compile(
    r"\b(?:modem|vpu-enc)-" + r"gpl2\b|\b(?:" + r"mipc|" + r"thinmd_rfs|" + r"speech_ccci)_proto\.h\b"
)
PROP_NPU_RE = re.compile(
    r"libNNVXC" + r"Binary|gc_vip_" + r"nbg_format\.h|vip_lite_" + r"common\.h"
    r"|#\s*include\s*[<\"](?:VX/vx|ovx" + r"lib/)",
    re.IGNORECASE,
)
BIND_NOW_LINE_RE = re.compile(r"\((?:BIND_NOW|FLAGS|FLAGS_1)\)")
BIND_NOW_WORD_RE = re.compile(r"\b(?:BIND_NOW|NOW)\b")

NPU_LIB_SRCS = [
    "xring_npu_nbg.c",
    "xring_npu_vip_linker.c",
    "xring_npu_runtime.c",
    "xring_npu_nnrt.c",
    "xring_npu_sandbox.c",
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
            cwd: Path | None = None, allow_rc: tuple[int, ...] = (0,),
            timeout: int = 120) -> tuple[int, str]:
    argv = [str(c) for c in cmd]
    proc = subprocess.run(
        argv, env=env, cwd=str(cwd) if cwd else None,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout,
    )
    if proc.returncode not in allow_rc:
        raise RuntimeError(f"Command failed (rc={proc.returncode}): {' '.join(argv)}\n{proc.stdout}")
    return proc.returncode, proc.stdout


def compiler_supports_flag(compiler: str, flag: str, work_dir: Path) -> bool:
    probe_c = work_dir / "flag_probe.c"
    probe_o = work_dir / "flag_probe.o"
    probe_c.write_text("int xring_probe(void){return 0;}\n", encoding="utf-8")
    proc = subprocess.run(
        [compiler, flag, "-c", str(probe_c), "-o", str(probe_o)],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return proc.returncode == 0


def resolve_toolchains(args: argparse.Namespace) -> dict[str, Path | list[str] | None]:
    home = Path.home()
    llvm_root = Path(args.llvm_root) if args.llvm_root else (
        home / "paeonia-toolchains/llvm"
    )
    ohos_sysroot = Path(args.ohos_sysroot) if args.ohos_sysroot else (
        home / ".cache/paeonia-tmp/r206-sdk/command-line-tools/sdk/default/openharmony/native/sysroot"
    )
    ohos_libc = Path(args.ohos_libc) if args.ohos_libc else (
        ohos_sysroot / "usr/lib/aarch64-linux-ohos/libc.so"
    )
    ohos_libcxx = Path(args.ohos_libcxx) if args.ohos_libcxx else (
        home / ".cache/paeonia-tmp/emu107/all/@hw-ae-business+sdk-facade/libs/arm64-v8a/libc++_shared.so"
    )
    ohos_ld_musl = Path(args.ohos_ld_musl) if args.ohos_ld_musl else (
        home / ".cache/paeonia-tmp/cmm115_ioctl_audit/sys_lib/ld-musl-aarch64.so.1"
    )
    android_ndk = Path(args.android_ndk) if args.android_ndk else (
        home / ".local/share/androidsdk/android-ndk"
    )

    if not (llvm_root / "bin/clang").is_file():
        raise FileNotFoundError(f"LLVM clang not found under {llvm_root}")
    if not ohos_libc.is_file():
        raise FileNotFoundError(f"OHOS libc.so not found at {ohos_libc}")
    if not ohos_libcxx.is_file():
        raise FileNotFoundError(f"OHOS libc++_shared.so not found at {ohos_libcxx}")
    if not (android_ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang").is_file():
        raise FileNotFoundError(f"Android NDK aarch64-linux-android35-clang not found under {android_ndk}")

    builtins = llvm_root / "lib/clang/18/lib/aarch64-unknown-linux-musl/libclang_rt.builtins.a"
    if not builtins.is_file():
        builtins = llvm_root / "lib/clang/18/lib/linux/libclang_rt.builtins-aarch64.a"
    if not builtins.is_file():
        raise FileNotFoundError(f"LLVM builtins archive not found under {llvm_root}")

    musl_incs: list[str] = []
    if (ohos_sysroot / "usr/include/aarch64-linux-ohos").is_dir():
        musl_incs.append(f"-isystem{ohos_sysroot / 'usr/include/aarch64-linux-ohos'}")
    if (ohos_sysroot / "usr/include").is_dir():
        musl_incs.append(f"-isystem{ohos_sysroot / 'usr/include'}")

    return {
        "llvm_root": llvm_root,
        "ohos_sysroot": ohos_sysroot,
        "ohos_libc": ohos_libc,
        "ohos_libcxx": ohos_libcxx,
        "ohos_ld_musl": ohos_ld_musl if ohos_ld_musl.is_file() else None,
        "android_ndk": android_ndk,
        "builtins": builtins,
        "musl_incs": musl_incs,
    }


def resolve_qemu_aarch64(args: argparse.Namespace, work_dir: Path) -> Path:
    if args.qemu_aarch64:
        p = Path(args.qemu_aarch64).resolve()
        if not p.is_file():
            raise FileNotFoundError(f"--qemu-aarch64 not found: {p}")
        return p
    sys_qa = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")
    if sys_qa:
        return Path(sys_qa)
    staged = work_dir / "tools/usr/bin/qemu-aarch64"
    if staged.is_file():
        return staged
    if not shutil.which("pacman") or not shutil.which("curl") or not shutil.which("bsdtar"):
        raise FileNotFoundError(
            "qemu-aarch64 not found in PATH and auto-staging requires pacman/curl/bsdtar; "
            "install qemu-user or pass --qemu-aarch64 <path>"
        )
    tools_dir = work_dir / "tools"
    tools_dir.mkdir(parents=True, exist_ok=True)
    _, urls = run_cmd(["pacman", "-Sp", "qemu-user"])
    url = urls.strip().splitlines()[-1]
    pkg = work_dir / "qemu-user.pkg.tar.zst"
    run_cmd(["curl", "-fsSL", url, "-o", pkg])
    run_cmd(["bsdtar", "-xf", pkg, "-C", tools_dir, "usr/bin/qemu-aarch64"])
    pkg.unlink(missing_ok=True)
    if not staged.is_file():
        raise RuntimeError("Failed to stage qemu-aarch64 from qemu-user package")
    return staged


def audit_aot_sources(aot_dir: Path) -> dict:
    errors: list[str] = []
    checked = 0
    for sub in ("include", "src", "tests"):
        is_prod = sub in ("include", "src")
        for fp in sorted((aot_dir / sub).glob("*")):
            if fp.suffix not in {".c", ".cc", ".h"}:
                continue
            checked += 1
            text = fp.read_text(encoding="utf-8")
            head = "\n".join(text.splitlines()[:5])
            if "SPDX-License-Identifier: Apache-2.0 OR MIT" not in head:
                errors.append(f"Missing 'Apache-2.0 OR MIT' SPDX in {sub}/{fp.name}")
            if MIDDLE_DOT in text:
                errors.append(f"Forbidden U+00B7 in {sub}/{fp.name}")
            if CROSS_GPL_RE.search(text):
                errors.append(f"Forbidden cross-GPL reference in {sub}/{fp.name}")
            if PROP_NPU_RE.search(text):
                errors.append(f"Forbidden proprietary NPU/OpenVX header or blob ref in {sub}/{fp.name}")
            if is_prod:
                for m in HEX_BYTE_ARRAY_RE.finditer(text):
                    cnt = len(HEX_TOKEN_RE.findall(m.group(1)))
                    if cnt >= 16:
                        errors.append(f"Suspicious >=16B hardcoded array ({cnt}B) in {sub}/{fp.name}")
                if HEX_STR_LITERAL_RE.search(text):
                    errors.append(f"Suspicious >=32-hex literal in {sub}/{fp.name}")
                if CHMOD_CALL_RE.search(text):
                    errors.append(f"Forbidden chmod/fchmod call in {sub}/{fp.name}")
    if errors:
        raise RuntimeError("npu-timvx-aot source audit failed:\n" + "\n".join(errors))
    return {"checked_source_files": checked, "error_count": 0}


def run_aot_hygiene_negative_mutations(repo_root: Path, work_dir: Path) -> dict:
    hygiene_script = repo_root / "scripts/check_repo_hygiene.py"
    base_copy = work_dir / "mut_base"
    shutil.copytree(
        repo_root,
        base_copy,
        ignore=shutil.ignore_patterns(".git", ".build_tmp", "build", "__pycache__"),
    )

    tok_gpl_spdx = "SPDX-License-Identifier: " + "GPL-2.0-only"
    tok_vx_inc = "#" + "include <VX/" + "vx.h>"
    tok_ovx_inc = "#" + 'include "ovx' + 'lib/vsi_nn_pub.h"'
    tok_blob = "libNNVXC" + "Binary.so"

    mutations: list[tuple[str, object]] = [
        (
            "missing_spdx_cc",
            lambda r: (r / "npu-timvx-aot/src/bad_nospdx.cc").write_text(
                "int bad_fn() { return 0; }\n", encoding="utf-8",
            ),
        ),
        (
            "gpl_spdx_leak_cc",
            lambda r: (r / "npu-timvx-aot/src/bad_gpl.cc").write_text(
                f"/* {tok_gpl_spdx} */\nint bad_gpl() {{ return 0; }}\n", encoding="utf-8",
            ),
        ),
        (
            "vx_header_include",
            lambda r: (r / "npu-timvx-aot/src/bad_vx.cc").write_text(
                f"/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n{tok_vx_inc}\n",
                encoding="utf-8",
            ),
        ),
        (
            "ovxlib_header_include",
            lambda r: (r / "npu-timvx-aot/include/bad_ovx.h").write_text(
                f"/* SPDX-License-Identifier: Apache-2.0 OR MIT */\n{tok_ovx_inc}\n",
                encoding="utf-8",
            ),
        ),
        (
            "fchmod_in_aot_src",
            lambda r: (r / "npu-timvx-aot/src/bad_chmod.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 OR MIT */\nint f(int d){return fchmod(d,0644);}\n",
                encoding="utf-8",
            ),
        ),
        (
            "closed_blob_ref_and_core",
            lambda r: (
                (r / "npu-timvx-aot/src/bad_blob.c").write_text(
                    f'/* SPDX-License-Identifier: Apache-2.0 OR MIT */\nconst char *s = "{tok_blob}";\n',
                    encoding="utf-8",
                ),
                (r / "npu-timvx-aot/qemu_bad.core").write_text("core\n", encoding="utf-8"),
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
            raise AssertionError(f"Negative mutation '{mname}' produced invalid JSON: {proc.stdout}")
        caught[mname] = int(rep["error_count"])
    return {"mutations_total": len(mutations), "mutations_caught": len(caught), "details": caught}


def audit_elf(name: str, elf_path: Path, expected_arch: str, abi_kind: str,
              is_shared: bool, objs: list[Path], expected_needed: list[str],
              llvm_bin: Path, expected_soname: str = "none") -> dict:
    readelf = llvm_bin / "llvm-readelf"
    objdump = llvm_bin / "llvm-objdump"
    nm = llvm_bin / "llvm-nm"

    _, hdr = run_cmd([readelf, "-h", elf_path])
    _, phdr = run_cmd([readelf, "-Wl", elf_path])
    _, dyn = run_cmd([readelf, "-Wd", elf_path], allow_rc=(0, 1))
    _, notes = run_cmd([readelf, "-n", elf_path], allow_rc=(0, 1))
    _, syms = run_cmd([readelf, "--dyn-syms", elf_path], allow_rc=(0, 1))
    raw = elf_path.read_bytes()

    if expected_arch not in hdr:
        raise AssertionError(f"{name}: expected arch '{expected_arch}' missing")
    if "TEXTREL" in dyn:
        raise AssertionError(f"{name}: forbidden TEXTREL found")
    if any(re.search(r"\bR?WE\b", ln) for ln in phdr.splitlines()):
        raise AssertionError(f"{name}: forbidden RWX segment found")
    if "GNU_RELRO" not in phdr:
        raise AssertionError(f"{name}: missing GNU_RELRO")
    has_bind_now = any(
        BIND_NOW_LINE_RE.search(ln) and BIND_NOW_WORD_RE.search(ln)
        for ln in dyn.splitlines()
    )
    if not has_bind_now:
        raise AssertionError(f"{name}: missing BIND_NOW / FLAGS_1 NOW")
    for pat in HOST_HOME_BYTES:
        if pat in raw:
            raise AssertionError(f"{name}: host home path leak ({pat!r})")

    for op in objs:
        _, u_nm = run_cmd([nm, "-a", op], allow_rc=(0, 1))
        for ln in u_nm.splitlines():
            parts = ln.split()
            if len(parts) >= 2 and parts[0] == "U":
                base = parts[1].split("@")[0]
                if base in FORBIDDEN_UNDEF_SYMS:
                    raise AssertionError(f"{name}: forbidden obj undef '{base}' in {op.name}")
            if "__emutls" in ln:
                raise AssertionError(f"{name}: forbidden emutls in {op.name}: {ln}")

    for ln in syms.splitlines():
        parts = ln.split()
        if len(parts) >= 8 and parts[6] == "UND":
            sym = parts[7].split("@")[0]
            if sym in FORBIDDEN_UNDEF_SYMS:
                raise AssertionError(f"{name}: forbidden ELF undef '{sym}'")

    needed = re.findall(r"Shared library:\s*\[([^\]]+)\]", dyn)
    soname_m = re.search(r"Library soname:\s*\[([^\]]+)\]", dyn)
    soname = soname_m.group(1) if soname_m else "none"
    interp_m = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", phdr)
    interp = interp_m.group(1).strip() if interp_m else "none"

    if soname != expected_soname:
        raise AssertionError(f"{name}: expected SONAME '{expected_soname}', got '{soname}'")
    if sorted(needed) != sorted(expected_needed):
        raise AssertionError(f"{name}: expected DT_NEEDED {expected_needed}, got {needed}")

    expected_interp = "none"
    if not is_shared:
        expected_interp = "/lib/ld-musl-aarch64.so.1" if abi_kind == "ohos" else "/system/bin/linker64"
    if interp != expected_interp:
        raise AssertionError(f"{name}: expected interp '{expected_interp}', got '{interp}'")

    _, dis = run_cmd([objdump, "-d", elf_path])
    bti_insns = len(re.findall(r"\bbti\b", dis))
    pac_insns = len(re.findall(r"\b(paciasp|autiasp|pacibsp|autibsp|paciaz|autiaz)\b", dis))
    bti_note = bool(re.search(r"\bBTI\b", notes))
    pac_note = bool(re.search(r"\bPAC\b", notes))
    if not (bti_note and pac_note and bti_insns > 0 and pac_insns > 0):
        raise AssertionError(
            f"{name}: BTI/PAC failed (bti_note={bti_note}, pac_note={pac_note}, "
            f"bti={bti_insns}, pac={pac_insns})"
        )
    if "AARCH64_PAC_PLT" in dyn:
        raise AssertionError(f"{name}: forbidden AARCH64_PAC_PLT")
    if re.search(r"\bautia1716\b", dis):
        raise AssertionError(f"{name}: forbidden autia1716")

    return {
        "name": name,
        "kind": "shared_lib" if is_shared else "pie_exec",
        "abi": abi_kind,
        "bytes": len(raw),
        "sha256": sha256_file(elf_path),
        "soname": soname,
        "interp": interp,
        "dt_needed": needed,
        "bti_note": bti_note,
        "pac_note": pac_note,
        "bti_insns": bti_insns,
        "pac_insns": pac_insns,
        "full_relro": True,
        "bind_now": True,
        "textrel": 0,
        "rwx": 0,
        "fchmod": 0,
        "abort": 0,
        "emutls": 0,
        "home_path_leak": 0,
    }


def stage1_inrepo_makefile_and_npu_semantics(repo_root: Path, work_dir: Path,
                                             llvm_bin: Path,
                                             dump_erofs: Path | None,
                                             os4_vendor_img: Path | None) -> dict:
    aot_dir = repo_root / "npu-timvx-aot"
    npu_dir = repo_root / "npu-nnrt"
    s1_dir = work_dir / "stage1"
    s1_dir.mkdir(parents=True, exist_ok=True)

    # 1. Verify standalone Makefile builds & tests cleanly against in-repo ../npu-nnrt
    mk_build = s1_dir / "mk_build"
    _, mk_out = run_cmd(
        ["make", "--no-print-directory", "-C", aot_dir, f"BUILD_DIR={mk_build}", "all", "test"],
        env=det_env(s1_dir / "tmp_mk"),
    )
    if "U3B_SECCOMP_SIDECAR_SUITE_PASS" not in mk_out or "U3B_TIMVX_ADAPTER_SUITE_PASS" not in mk_out:
        raise RuntimeError(f"Standalone npu-timvx-aot Makefile test failed:\n{mk_out}")

    # Verify host GNU-ld Makefile build of xring-timvx-aotc also preserves all 5 exported interposers
    _, mk_dsyms = run_cmd([llvm_bin / "llvm-readelf", "-W", "--dyn-syms", mk_build / "xring-timvx-aotc"])
    mk_exported: set[str] = set()
    for ln in mk_dsyms.splitlines():
        parts = ln.split()
        if (
            len(parts) >= 8
            and parts[3] == "FUNC"
            and parts[4] == "GLOBAL"
            and parts[5] == "DEFAULT"
            and parts[6] != "UND"
        ):
            mk_exported.add(parts[7].split("@")[0])
    req_mk_syms = (
        "gcoOS_QueryCurrentProcessName",
        "property_get",
        "__android_log_write",
        "__android_log_print",
        "__android_log_vprint",
    )
    missing_mk = [s for s in req_mk_syms if s not in mk_exported]
    if missing_mk:
        raise AssertionError(
            f"Standalone Makefile host xring-timvx-aotc missing exported interposers: {missing_mk}"
        )

    # 2. Extract optional real OS4 v0x00010020/v0x00010021 display .nb corpus for read-only semantics check
    os4_nb_dir = s1_dir / "os4_nbs"
    os4_nb_paths: list[str] = []
    if dump_erofs and os4_vendor_img and dump_erofs.is_file() and os4_vendor_img.is_file():
        os4_nb_dir.mkdir(parents=True, exist_ok=True)
        _, ls_out = run_cmd([dump_erofs, "--ls", "--path=/etc/display", os4_vendor_img])
        for ln in ls_out.splitlines():
            parts = ln.split()
            if parts and parts[-1].endswith(".nb"):
                nm = parts[-1]
                raw = subprocess.check_output(
                    [str(dump_erofs), "--cat", f"--path=/etc/display/{nm}", str(os4_vendor_img)]
                )
                ver = struct.unpack_from("<I", raw, 4)[0]
                if ver in (0x00010020, 0x00010021):
                    fp = os4_nb_dir / nm
                    fp.write_bytes(raw)
                    os4_nb_paths.append(str(fp))

    probe_c = s1_dir / "probe_inrepo_npu.c"
    probe_c.write_text(r'''
#include "xring_npu.h"
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int check_nb_file(const char *path) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return -1;
    fseek(fp, 0, SEEK_END);
    long sz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz <= 0) { fclose(fp); return -2; }
    uint8_t *buf = (uint8_t *)malloc((size_t)sz);
    if (!buf) { fclose(fp); return -3; }
    if (fread(buf, 1, (size_t)sz, fp) != (size_t)sz) { free(buf); fclose(fp); return -4; }
    fclose(fp);
    struct xring_npu_nbg_parse_opts opts;
    struct xring_npu_nbg_info info;
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    int rc = xring_npu_nbg_parse(buf, (size_t)sz, &opts, &info);
    free(buf);
    return rc;
}

int main(int argc, char **argv) {
    if (!xring_npu_sandbox_op_allowed("statx") || !xring_npu_sandbox_op_allowed("rseq") ||
        !xring_npu_sandbox_op_allowed("ioctl_tcgets") || xring_npu_sandbox_op_allowed("ioctl")) {
        fprintf(stderr, "SANDBOX_OP_MISMATCH\n");
        return 10;
    }
    if (!xring_npu_sandbox_env_allowed("VIV_GPU_FILE=/vendor/etc/npu/compiler/o1.config") ||
        xring_npu_sandbox_env_allowed("VIV_GPU_FILE=/dev/null")) {
        fprintf(stderr, "SANDBOX_ENV_MISMATCH\n");
        return 11;
    }
    struct xring_npu_nbg_synth_tensor t;
    memset(&t, 0, sizeof(t));
    t.dim_count = 4; t.dims[0] = 16; t.dims[1] = 16; t.dims[2] = 4; t.dims[3] = 1;
    t.format = XRING_NPU_FMT_FP16; t.scale_f32_bits = 0x3f800000u; strcpy(t.name, "t0");
    struct xring_npu_nbg_synth_spec sp;
    memset(&sp, 0, sizeof(sp));
    sp.input_count = 1; sp.output_count = 1; sp.inputs = &t; sp.outputs = &t; sp.embed_xcrc = true;
    uint8_t *buf = NULL; size_t len = 0;
    if (xring_npu_nbg_synth(&sp, &buf, &len) != 0) return 12;
    struct xring_npu_nbg_parse_opts opts;
    struct xring_npu_nbg_info info;
    memset(&opts, 0, sizeof(opts));
    opts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
    if (xring_npu_nbg_parse(buf, len, &opts, &info) != -EBADMSG) {
        fprintf(stderr, "FORBID_XCRC_FAIL_OPEN\n");
        xring_npu_free(buf);
        return 13;
    }
    xring_npu_free(buf);
    for (int i = 1; i < argc; i++) {
        int rc = check_nb_file(argv[i]);
        if (rc != 0) {
            fprintf(stderr, "OS4_NB_PARSE_FAIL %s rc=%d\n", argv[i], rc);
            return 20 + i;
        }
    }
    printf("INREPO_NPU_SEMANTICS_PASS os4_nb_count=%d\n", argc - 1);
    return 0;
}
''', encoding="utf-8")

    probe_bin = s1_dir / "probe_inrepo_npu"
    run_cmd([
        "/usr/bin/clang", "-std=c11", "-O1", "-g", "-fsanitize=address,undefined",
        "-Wall", "-Wextra", "-Werror", "-pthread", f"-I{npu_dir / 'include'}",
        probe_c, *(npu_dir / "src" / n for n in NPU_LIB_SRCS), "-o", probe_bin,
    ], env=det_env(s1_dir / "tmp_probe"))
    _, p_out = run_cmd([probe_bin, *os4_nb_paths], env=det_env(s1_dir / "tmp_probe", {
        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    }))
    if "INREPO_NPU_SEMANTICS_PASS" not in p_out:
        raise RuntimeError(f"In-repo npu-nnrt semantics probe failed:\n{p_out}")

    return {
        "standalone_makefile_host_test": "PASS",
        "inrepo_npu_semantics": p_out.strip(),
        "os4_v20_v21_nb_dir": str(os4_nb_dir) if os4_nb_paths else "",
    }


def stage2_host_multimode_suites(repo_root: Path, work_dir: Path, tsan_runs: int) -> dict:
    aot_dir = repo_root / "npu-timvx-aot"
    npu_dir = repo_root / "npu-nnrt"
    sdir = work_dir / "stage2_host"
    sdir.mkdir(parents=True, exist_ok=True)

    aot_inc = aot_dir / "include"
    npu_inc = npu_dir / "include"
    npu_srcs = [npu_dir / "src" / n for n in NPU_LIB_SRCS]
    seccomp_srcs = [
        aot_dir / "src/xring_aot_nbg_sidecar.c",
        aot_dir / "src/xring_aot_sandbox_seccomp.c",
        aot_dir / "src/xring_timvx_aotc.c",
        aot_dir / "tests/test_u3b_seccomp_and_sidecar.c",
    ]
    adapter_srcs = [
        aot_dir / "src/tim_vx_xring_nnrt_adapter.cc",
        aot_dir / "tests/test_u3b_timvx_adapter.cc",
    ]

    probe_dir = sdir / "flag_probe"
    probe_dir.mkdir(parents=True, exist_ok=True)
    gcc_pat = ["-ftrivial-auto-var-init=pattern"] if compiler_supports_flag(
        "/usr/bin/gcc", "-ftrivial-auto-var-init=pattern", probe_dir
    ) else []

    modes = [
        ("o2_fortify3_clang", "/usr/bin/clang", "/usr/bin/clang++",
         ["-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3", "-ftrivial-auto-var-init=pattern",
          "-Wall", "-Wextra", "-Werror", "-pthread"], {}),
        ("o2_fortify3_gcc", "/usr/bin/gcc", "/usr/bin/g++",
         ["-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3", *gcc_pat,
          "-Wall", "-Wextra", "-Werror", "-pthread"], {}),
        ("asan_ubsan_lsan", "/usr/bin/clang", "/usr/bin/clang++",
         ["-O1", "-g", "-fno-omit-frame-pointer", "-ftrivial-auto-var-init=pattern",
          "-fsanitize=address,undefined", "-Wall", "-Wextra", "-Werror", "-pthread"],
         {"ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
          "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}),
        ("tsan", "/usr/bin/clang", "/usr/bin/clang++",
         ["-O1", "-g", "-fno-omit-frame-pointer", "-ftrivial-auto-var-init=pattern",
          "-fsanitize=thread", "-Wall", "-Wextra", "-Werror", "-pthread"],
         {"TSAN_OPTIONS": "halt_on_error=1"}),
    ]

    mock_worker_bin = sdir / "test_b4_mock_worker"
    run_cmd([
        "/usr/bin/clang", "-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-Wall", "-Wextra", "-Werror",
        aot_dir / "tests/test_b4_mock_worker.c", "-o", mock_worker_bin,
    ], env=det_env(sdir / "tmp_mw"))

    def run_mode(item: tuple[str, str, str, list[str], dict[str, str]]) -> tuple[str, str, str]:
        mname, cc, cxx, flags, extra_env = item
        mdir = sdir / mname
        mdir.mkdir(parents=True, exist_ok=True)
        env = det_env(mdir / "tmp", extra_env)

        bin_s = mdir / f"test_seccomp_{mname}"
        run_cmd([cc, "-std=c11", *flags, "-DXRING_AOTC_NO_MAIN", f"-I{aot_inc}", *seccomp_srcs, "-o", bin_s], env=env)
        runs = tsan_runs if mname == "tsan" else 1
        s_last = ""
        for r in range(runs):
            ut_d = mdir / f"ut_s_{r}"
            ut_d.mkdir(parents=True, exist_ok=True)
            _, out = run_cmd([bin_s, str(ut_d), str(mock_worker_bin)], env=env)
            if "U3B_SECCOMP_SIDECAR_SUITE_PASS" not in out or "fd_delta=0" not in out:
                raise RuntimeError(f"Seccomp suite failed ({mname} run {r}):\n{out}")
            s_last = out.strip()

        npu_objs = []
        for sf in npu_srcs:
            ob = mdir / f"npu_{sf.stem}.o"
            run_cmd([cc, "-std=c11", *flags, f"-I{npu_inc}", "-c", sf, "-o", ob], env=env)
            npu_objs.append(ob)
        bin_a = mdir / f"test_adapter_{mname}"
        run_cmd([
            cxx, "-std=c++14", "-fno-exceptions", "-fno-rtti", *flags,
            f"-I{aot_inc}", f"-I{npu_inc}", *adapter_srcs, *npu_objs, "-o", bin_a,
        ], env=env)
        a_last = ""
        for r in range(runs):
            _, out = run_cmd([bin_a], env=env)
            if "U3B_TIMVX_ADAPTER_SUITE_PASS" not in out or "fd_delta=0" not in out:
                raise RuntimeError(f"Adapter suite failed ({mname} run {r}):\n{out}")
            a_last = out.strip()

        if mname in {"o2_fortify3_gcc", "asan_ubsan_lsan"}:
            l_bin = mdir / f"launcher_{mname}"
            run_cmd([
                cc, "-std=c11", *flags, f"-I{aot_inc}",
                aot_dir / "src/xring_aot_nbg_sidecar.c",
                aot_dir / "src/xring_aot_sandbox_seccomp.c",
                aot_dir / "src/xring_aot_sandbox_launcher.c",
                "-o", l_bin,
            ], env=env)
            aotc_bin = mdir / f"aotc_{mname}"
            run_cmd([
                cc, "-std=c11", *flags, "-rdynamic", f"-I{aot_inc}",
                aot_dir / "src/xring_aot_nbg_sidecar.c",
                aot_dir / "src/xring_aot_sandbox_seccomp.c",
                aot_dir / "src/xring_timvx_aotc.c",
                "-ldl", "-o", aotc_bin,
            ], env=env)

        return mname, s_last, a_last

    seccomp_res: dict[str, str] = {}
    adapter_res: dict[str, str] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(modes)) as ex:
        futs = [ex.submit(run_mode, m) for m in modes]
        for f in futs:
            mname, s_out, a_out = f.result()
            seccomp_res[mname] = s_out
            adapter_res[mname] = a_out

    host_launcher = sdir / "xring_aot_sandbox_launcher_host"
    run_cmd([
        "/usr/bin/clang", "-std=c11", "-O2", "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=3",
        "-Wall", "-Wextra", "-Werror", "-pthread", f"-I{aot_inc}",
        aot_dir / "src/xring_aot_nbg_sidecar.c",
        aot_dir / "src/xring_aot_sandbox_seccomp.c",
        aot_dir / "src/xring_aot_sandbox_launcher.c",
        "-o", host_launcher,
    ], env=det_env(sdir / "tmp_hl"))

    # Host adversarial CLI & env validation on xring-timvx-aotc (always runs, zero OS4 images needed)
    host_aotc = sdir / "o2_fortify3_gcc/aotc_o2_fortify3_gcc"
    fifo_out = sdir / "hostile_out.fifo"
    if fifo_out.exists():
        fifo_out.unlink()
    os.mkfifo(fifo_out, 0o644)
    aotc_host_adv: dict[str, str] = {}
    for label, extra_env, extra_args in (
        ("env_viv_gpu_dev_null", {"VIV_GPU_FILE": "/dev/null"}, ["--output", str(sdir / "adv1.nb")]),
        ("env_viv_gpu_traversal", {"VIV_GPU_FILE": "/vendor/../etc/passwd"}, ["--output", str(sdir / "adv2.nb")]),
        ("env_viv_gpu_overlong_95", {"VIV_GPU_FILE": "/" + "a" * 95 + ".cfg"}, ["--output", str(sdir / "adv3.nb")]),
        ("env_output_path_mismatch", {"XRING_AOT_OUTPUT_PATH": str(sdir / "env_other.nb")}, ["--output", str(sdir / "adv4.nb")]),
        ("output_existing_fifo", {}, ["--output", str(fifo_out)]),
    ):
        rc_a, _ = run_cmd(
            [host_aotc, "--op", "relu", *extra_args, "--allow-no-seccomp-for-qemu"],
            env=det_env(sdir / "tmp_hl", extra_env),
            allow_rc=(3,),
        )
        if rc_a != 3:
            raise AssertionError(f"Host aotc adversarial check '{label}' expected rc=3, got {rc_a}")
        aotc_host_adv[label] = f"REJECTED rc={rc_a}"
    fifo_out.unlink(missing_ok=True)

    return {
        "tsan_runs": tsan_runs,
        "seccomp_and_sidecar_multimode": seccomp_res,
        "timvx_adapter_multimode": adapter_res,
        "host_aotc_adversarial": aotc_host_adv,
        "host_launcher_bin": str(host_launcher),
    }


def build_dual_abi_round(repo_root: Path, rd: Path,
                         tc: dict[str, Path | list[str] | None]) -> dict[str, tuple[Path, list[Path]]]:
    aot_dir = repo_root / "npu-timvx-aot"
    npu_dir = repo_root / "npu-nnrt"
    llvm_root = tc["llvm_root"]
    ohos_libc = tc["ohos_libc"]
    ohos_libcxx = tc["ohos_libcxx"]
    android_ndk = tc["android_ndk"]
    builtins = tc["builtins"]
    musl_incs = tc["musl_incs"]
    if not (isinstance(llvm_root, Path) and isinstance(ohos_libc, Path)):
        raise RuntimeError("toolchain resolution missing llvm_root or ohos_libc")
    if not (isinstance(ohos_libcxx, Path) and isinstance(android_ndk, Path)):
        raise RuntimeError("toolchain resolution missing ohos_libcxx or android_ndk")
    if not (isinstance(builtins, Path) and isinstance(musl_incs, list)):
        raise RuntimeError("toolchain resolution missing builtins or musl_incs")

    llvm_bin = llvm_root / "bin"
    clang = llvm_bin / "clang"
    clangxx = llvm_bin / "clang++"
    llvm_ar = llvm_bin / "llvm-ar"
    llvm_strip = llvm_bin / "llvm-strip"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))
    cxx_inc = llvm_root / "include/c++/v1"

    ndk_bin = android_ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin"
    and_cc = ndk_bin / "aarch64-linux-android35-clang"
    and_strip = ndk_bin / "llvm-strip"

    obj_d = rd / "obj"
    bin_d = rd / "bin"
    obj_d.mkdir(parents=True, exist_ok=True)
    bin_d.mkdir(parents=True, exist_ok=True)
    env = det_env(rd / "tmp")

    pmaps = [
        f"-ffile-prefix-map={rd}=/u3b_bld",
        f"-ffile-prefix-map={repo_root}=/u3b_repo",
        f"-ffile-prefix-map={Path.home()}=/u3b_ext",
        "-fno-ident", "-g0",
    ]
    aot_inc = aot_dir / "include"
    npu_inc = npu_dir / "include"
    out: dict[str, tuple[Path, list[Path]]] = {}

    # 1. Outer OHOS musl PIE: xring_aot_sandbox_launcher-ohos-aarch64
    ohos_cf = [
        clang, "--target=aarch64-linux-ohos",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-nostdinc", f"-isystem{clang_inc}", *musl_incs,
        f"-I{aot_inc}", f"-I{npu_inc}", *pmaps, "-fPIC",
    ]
    launcher_objs: list[Path] = []
    for sf in (
        aot_dir / "src/ohos_crt_start.c",
        aot_dir / "src/xring_aot_nbg_sidecar.c",
        aot_dir / "src/xring_aot_sandbox_seccomp.c",
        aot_dir / "src/xring_aot_sandbox_launcher.c",
    ):
        op = obj_d / f"ohos_{sf.stem}.o"
        run_cmd([*ohos_cf, "-c", sf, "-o", op], env=env)
        launcher_objs.append(op)

    launcher_bin = bin_d / "xring_aot_sandbox_launcher-ohos-aarch64"
    run_cmd([
        clang, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
        "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *launcher_objs, ohos_libc, builtins, "-o", launcher_bin,
    ], env=env)
    run_cmd([llvm_strip, "--strip-unneeded", launcher_bin], env=env)
    out[launcher_bin.name] = (launcher_bin, launcher_objs)

    # 2. Outer OHOS musl C++14 adapter linked directly against in-repo npu-nnrt
    npu_objs: list[Path] = []
    for nm in NPU_LIB_SRCS:
        sf = npu_dir / "src" / nm
        op = obj_d / f"ohos_npu_{sf.stem}.o"
        run_cmd([*ohos_cf, "-c", sf, "-o", op], env=env)
        npu_objs.append(op)
    npu_so_tmp = rd / "tmp/libxring_npu_nnrt.so.1"
    run_cmd([
        clang, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
        "-Wl,-soname,libxring_npu_nnrt.so.1",
        "-Wl,--gc-sections", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *npu_objs, ohos_libc, builtins, "-o", npu_so_tmp,
    ], env=env)

    ohos_cxxf = [
        clangxx, "--target=aarch64-linux-ohos",
        "-std=c++14", "-fno-exceptions", "-fno-rtti",
        "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-fvisibility=hidden", "-fvisibility-inlines-hidden",
        "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-D_LIBCPP___CONFIG_SITE=1",
        "-D_LIBCPP_ABI_VERSION=1",
        "-D_LIBCPP_ABI_NAMESPACE=__n1",
        "-D_LIBCPP_HAS_MUSL_LIBC=1",
        "-D_LIBCPP_PROVIDES_DEFAULT_RUNE_TABLE=1",
        "-D_LIBCPP_HAS_NO_LOCALIZATION=1",
        "-D_LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS=1",
        "-D_LIBCPP_HAS_NO_STD_MODULES=1",
        "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL=1",
        "-D_LIBCPP_ENABLE_HARDENED_MODE_DEFAULT=0",
        "-D_LIBCPP_ENABLE_DEBUG_MODE_DEFAULT=0",
        "-D_LIBCPP_HAS_NO_EXCEPTIONS=1",
        "-D_LIBCPP_NO_EXCEPTIONS=1",
        "-nostdinc++", "-nostdinc",
        f"-isystem{cxx_inc}", f"-isystem{clang_inc}", *musl_incs,
        f"-I{aot_inc}", f"-I{npu_inc}", *pmaps, "-fPIC",
    ]
    adapter_obj = obj_d / "ohos_tim_vx_xring_nnrt_adapter.o"
    run_cmd([*ohos_cxxf, "-c", aot_dir / "src/tim_vx_xring_nnrt_adapter.cc", "-o", adapter_obj], env=env)

    adapter_a = bin_d / "libtim_vx_xring_nnrt-ohos-aarch64.a"
    run_cmd([llvm_ar, "rcsD", adapter_a, adapter_obj], env=env)
    out[adapter_a.name] = (adapter_a, [adapter_obj])

    adapter_so = bin_d / "libtim_vx_xring_nnrt-ohos-aarch64.so"
    run_cmd([
        clangxx, "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-shared",
        "-Wl,-soname,libtim_vx_xring_nnrt.so.1",
        "-Wl,--gc-sections", "-Wl,--as-needed", "-Wl,-z,max-page-size=4096",
        "-Wl,-z,defs,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        adapter_obj, npu_so_tmp, ohos_libcxx, ohos_libc, builtins, "-o", adapter_so,
    ], env=env)
    run_cmd([llvm_strip, "--strip-unneeded", adapter_so], env=env)
    out[adapter_so.name] = (adapter_so, [adapter_obj])

    # 3. Inner Android NDK r30 API 35 Bionic PIE: xring-timvx-aotc-android-aarch64
    and_cf = [
        and_cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-U_FORTIFY_SOURCE", "-D_FORTIFY_SOURCE=2",
        "-fvisibility=hidden", "-ffunction-sections", "-fdata-sections",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D_GNU_SOURCE", "-DNDEBUG",
        f"-I{aot_inc}", *pmaps, "-fPIC",
    ]
    aotc_objs: list[Path] = []
    for sf in (
        aot_dir / "src/xring_aot_nbg_sidecar.c",
        aot_dir / "src/xring_aot_sandbox_seccomp.c",
        aot_dir / "src/xring_timvx_aotc.c",
    ):
        op = obj_d / f"and_{sf.stem}.o"
        run_cmd([*and_cf, "-c", sf, "-o", op], env=env)
        aotc_objs.append(op)

    aotc_bin = bin_d / "xring-timvx-aotc-android-aarch64"
    run_cmd([
        and_cc, "-fuse-ld=lld", "-pie", "-rdynamic",
        "-Wl,--gc-sections", "-Wl,--as-needed",
        "-Wl,-rpath,/system/lib64:/vendor/lib64",
        "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        "-Wl,--build-id=none",
        *aotc_objs, "-ldl", "-o", aotc_bin,
    ], env=env)
    run_cmd([and_strip, "--strip-unneeded", aotc_bin], env=env)
    out[aotc_bin.name] = (aotc_bin, aotc_objs)

    return out


def stage3_dual_abi_r1_r2(repo_root: Path, work_dir: Path, out_dir: Path,
                          tc: dict[str, Path | list[str] | None]) -> dict:
    llvm_root = tc["llvm_root"]
    if not isinstance(llvm_root, Path):
        raise RuntimeError("toolchain resolution missing llvm_root")
    llvm_bin = llvm_root / "bin"

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        f1 = ex.submit(build_dual_abi_round, repo_root, work_dir / "r1", tc)
        f2 = ex.submit(build_dual_abi_round, repo_root, work_dir / "r2", tc)
        r1 = f1.result()
        r2 = f2.result()

    out_bin_dir = out_dir / "bin"
    out_bin_dir.mkdir(parents=True, exist_ok=True)
    audits: dict[str, dict] = {}

    for name, (p1, objs1) in sorted(r1.items()):
        p2, _ = r2[name]
        h1, h2 = sha256_file(p1), sha256_file(p2)
        if h1 != h2:
            raise AssertionError(f"R1 != R2 mismatch for {name}: {h1} != {h2}")
        dst = out_bin_dir / name
        shutil.copy2(p1, dst)
        os.chmod(dst, 0o644 if name.endswith(".a") else 0o755)

        if name.endswith(".a"):
            raw = dst.read_bytes()
            for pat in HOST_HOME_BYTES:
                if pat in raw:
                    raise AssertionError(f"{name}: host home path leak ({pat!r})")
            _, tv = run_cmd([llvm_bin / "llvm-ar", "tv", dst])
            for ln in tv.splitlines():
                if ln.strip() and " 0/0 " not in ln:
                    raise AssertionError(f"{name}: non-deterministic archive header: {ln}")
            for op in objs1:
                _, u_nm = run_cmd([llvm_bin / "llvm-nm", "-a", op], allow_rc=(0, 1))
                for ln in u_nm.splitlines():
                    parts = ln.split()
                    if len(parts) >= 2 and parts[0] == "U":
                        base = parts[1].split("@")[0]
                        if base in FORBIDDEN_UNDEF_SYMS:
                            raise AssertionError(f"{name}: forbidden obj undef '{base}' in {op.name}")
                    if "__emutls" in ln:
                        raise AssertionError(f"{name}: forbidden emutls in {op.name}: {ln}")
            audits[name] = {
                "name": name,
                "kind": "static_archive",
                "abi": "ohos",
                "bytes": len(raw),
                "sha256": h1,
                "r1_eq_r2": True,
                "fchmod": 0,
                "abort": 0,
                "emutls": 0,
                "home_path_leak": 0,
            }
        elif name == "xring_aot_sandbox_launcher-ohos-aarch64":
            rec = audit_elf(name, dst, "AArch64", "ohos", False, objs1, ["libc.so"], llvm_bin, "none")
            rec["r1_eq_r2"] = True
            audits[name] = rec
        elif name == "libtim_vx_xring_nnrt-ohos-aarch64.so":
            rec = audit_elf(
                name, dst, "AArch64", "ohos", True, objs1,
                ["libxring_npu_nnrt.so.1", "libc++_shared.so", "libc.so"],
                llvm_bin, "libtim_vx_xring_nnrt.so.1",
            )
            rec["r1_eq_r2"] = True
            audits[name] = rec
        elif name == "xring-timvx-aotc-android-aarch64":
            rec = audit_elf(
                name, dst, "AArch64", "android", False, objs1,
                ["libdl.so", "libc.so"], llvm_bin, "none",
            )
            _, dsyms = run_cmd([llvm_bin / "llvm-readelf", "-W", "--dyn-syms", dst])
            exported_global: set[str] = set()
            for ln in dsyms.splitlines():
                parts = ln.split()
                if (
                    len(parts) >= 8
                    and parts[3] == "FUNC"
                    and parts[4] == "GLOBAL"
                    and parts[5] == "DEFAULT"
                    and parts[6] != "UND"
                ):
                    exported_global.add(parts[7].split("@")[0])
            req_interposers = [
                "gcoOS_QueryCurrentProcessName",
                "property_get",
                "__android_log_write",
                "__android_log_print",
                "__android_log_vprint",
            ]
            missing_interposers = [s for s in req_interposers if s not in exported_global]
            if missing_interposers:
                raise AssertionError(
                    f"{name}: missing exported GLOBAL DEFAULT interposers: {missing_interposers}"
                )
            rec["exported_interposers"] = req_interposers
            rec["r1_eq_r2"] = True
            audits[name] = rec

    return audits


def stage4a_ohos_aarch64_live_qemu(repo_root: Path, work_dir: Path, out_dir: Path,
                                   qa: Path, tc: dict[str, Path | list[str] | None]) -> dict:
    ohos_ld = tc["ohos_ld_musl"]
    if not isinstance(ohos_ld, Path) or not ohos_ld.is_file():
        raise FileNotFoundError("OHOS ld-musl-aarch64.so.1 required for live qemu-aarch64 OHOS verification")

    aot_dir = repo_root / "npu-timvx-aot"
    npu_dir = repo_root / "npu-nnrt"
    llvm_root = tc["llvm_root"]
    ohos_libc = tc["ohos_libc"]
    ohos_libcxx = tc["ohos_libcxx"]
    builtins = tc["builtins"]
    musl_incs = tc["musl_incs"]
    if not (isinstance(llvm_root, Path) and isinstance(ohos_libc, Path)):
        raise RuntimeError("toolchain resolution missing llvm_root or ohos_libc")
    if not (isinstance(ohos_libcxx, Path) and isinstance(builtins, Path) and isinstance(musl_incs, list)):
        raise RuntimeError("toolchain resolution missing ohos_libcxx, builtins, or musl_incs")

    ohos_root = work_dir / "ohos_root"
    (ohos_root / "lib").mkdir(parents=True, exist_ok=True)
    for src, name in (
        (ohos_ld, "ld-musl-aarch64.so.1"),
        (ohos_ld, "libc.so"),
        (ohos_libcxx, "libc++_shared.so"),
        (work_dir / "r1/tmp/libxring_npu_nnrt.so.1", "libxring_npu_nnrt.so.1"),
        (out_dir / "bin/libtim_vx_xring_nnrt-ohos-aarch64.so", "libtim_vx_xring_nnrt.so.1"),
    ):
        dst = ohos_root / "lib" / name
        shutil.copy2(src, dst)
        if name.startswith("ld-musl"):
            os.chmod(dst, 0o755)

    ohos_launcher = out_dir / "bin/xring_aot_sandbox_launcher-ohos-aarch64"
    _, bpf_pre_out = run_cmd([qa, "-L", ohos_root, ohos_launcher, "dump-bpf", "--arch", "aarch64", "--stage", "pre"])
    _, bpf_post_out = run_cmd([qa, "-L", ohos_root, ohos_launcher, "dump-bpf", "--arch", "aarch64", "--stage", "post"])
    if "insns=101" not in bpf_pre_out or "insns=101" not in bpf_post_out:
        raise AssertionError(f"Unexpected OHOS dump-bpf output:\n{bpf_pre_out}\n{bpf_post_out}")

    # Synthesize a clean non-XCRC VPMN container using in-repo xring-npu-ctl and test OHOS launcher seal/verify/tamper/clobber
    synth_dir = work_dir / "ohos_synth"
    synth_dir.mkdir(parents=True, exist_ok=True)
    host_npu_ctl = synth_dir / "xring-npu-ctl-host"
    run_cmd([
        "/usr/bin/clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
        f"-I{npu_dir / 'include'}",
        *(npu_dir / "src" / n for n in NPU_LIB_SRCS),
        npu_dir / "src/xring_npu_ctl_main.c",
        "-o", host_npu_ctl,
    ], env=det_env(synth_dir / "tmp_ctl"))
    clean_nb = synth_dir / "clean_v20.nb"
    clean_sc = synth_dir / "clean_v20.nb.sha256"
    run_cmd([host_npu_ctl, "nbg-synth", "--out", clean_nb, "--no-crc", "--json"])
    _, seal_out = run_cmd([qa, "-L", ohos_root, ohos_launcher, "seal-nb", "--input", clean_nb, "--sidecar", clean_sc])
    _, ver_out = run_cmd([qa, "-L", ohos_root, ohos_launcher, "verify-nb", "--input", clean_nb, "--sidecar", clean_sc])
    clob_rc, _ = run_cmd(
        [qa, "-L", ohos_root, ohos_launcher, "seal-nb", "--input", clean_nb, "--sidecar", clean_nb],
        allow_rc=(1,),
    )
    if clob_rc != 1:
        raise AssertionError("OHOS launcher failed to reject seal-nb --sidecar == --input")
    # Real 1-byte payload tamper test (SAME basename in isolated dir: clean passes, 1B-flipped fails)
    tamper_dir = synth_dir / "tamper_chk"
    tamper_dir.mkdir(parents=True, exist_ok=True)
    same_name_nb = tamper_dir / clean_nb.name
    shutil.copy2(clean_nb, same_name_nb)
    run_cmd([qa, "-L", ohos_root, ohos_launcher, "verify-nb", "--input", same_name_nb, "--sidecar", clean_sc])
    tb = bytearray(same_name_nb.read_bytes())
    tb[-1] ^= 0x01
    same_name_nb.write_bytes(bytes(tb))
    t_rc, _ = run_cmd(
        [qa, "-L", ohos_root, ohos_launcher, "verify-nb", "--input", same_name_nb, "--sidecar", clean_sc],
        allow_rc=(1,),
    )
    if t_rc != 1:
        raise AssertionError("OHOS launcher failed to reject 1-byte tampered .nb (matching basename)")
    # Separate explicit cross-filename sidecar replay test (unmodified bytes, mismatched basename -> fail)
    renamed_nb = synth_dir / "renamed_v20.nb"
    shutil.copy2(clean_nb, renamed_nb)
    r_rc, _ = run_cmd(
        [qa, "-L", ohos_root, ohos_launcher, "verify-nb", "--input", renamed_nb, "--sidecar", clean_sc],
        allow_rc=(1,),
    )
    if r_rc != 1:
        raise AssertionError("OHOS launcher failed to reject cross-filename sidecar replay")

    # Verify OHOS AArch64 launcher CLI usage & --mem-mib boundaries (default 16384, accept 16/16384/65536, reject 0/15/65537)
    mem_checks: dict[str, str] = {}
    u_rc, u_out = run_cmd([qa, "-L", ohos_root, ohos_launcher], allow_rc=(2,))
    if u_rc != 2 or "default 16384, max 65536" not in u_out:
        raise AssertionError(f"OHOS launcher usage missing updated --mem-mib defaults:\n{u_out}")
    mem_checks["usage_default_16384_max_65536"] = "OK"

    d_rc, d_out = run_cmd([
        qa, "-L", ohos_root, ohos_launcher, "run",
        "--worker", "/dev/null", "--work-dir", synth_dir, "--output", synth_dir / "mem_chk.nb",
    ], allow_rc=(1,))
    if d_rc != 1 or "mem_limit_mib" in d_out or "worker_bin_path" not in d_out:
        raise AssertionError(f"OHOS launcher default --mem-mib unexpectedly rejected before worker check:\n{d_out}")
    mem_checks["accept_default_16384"] = "PASSED_MEM_AUDIT"

    for mem_val in ("0", "15", "65537"):
        m_rc, m_out = run_cmd([
            qa, "-L", ohos_root, ohos_launcher, "run",
            "--worker", "/dev/null", "--work-dir", synth_dir, "--output", synth_dir / "mem_chk.nb",
            "--mem-mib", mem_val,
        ], allow_rc=(1,))
        if m_rc != 1 or "rc=-22" not in m_out or "mem_limit_mib out of [16..65536]" not in m_out:
            raise AssertionError(f"OHOS launcher failed to reject --mem-mib {mem_val}:\n{m_out}")
        mem_checks[f"reject_{mem_val}"] = m_out.strip()
    for mem_val in ("16", "16384", "65536"):
        m_rc, m_out = run_cmd([
            qa, "-L", ohos_root, ohos_launcher, "run",
            "--worker", "/dev/null", "--work-dir", synth_dir, "--output", synth_dir / "mem_chk.nb",
            "--mem-mib", mem_val,
        ], allow_rc=(1,))
        if m_rc != 1 or "mem_limit_mib" in m_out or "worker_bin_path" not in m_out:
            raise AssertionError(
                f"OHOS launcher unexpectedly rejected --mem-mib {mem_val} before worker check:\n{m_out}"
            )
        mem_checks[f"accept_{mem_val}"] = "PASSED_MEM_AUDIT"

    # Cross-compile test_u3b_seccomp_and_sidecar.c for OHOS AArch64 musl to prove raw syscall(SYS_mmap) builds cleanly
    ohos_seccomp_ut = work_dir / "test_u3b_seccomp_and_sidecar-ohos-aarch64"
    clang_inc = next((llvm_root / "lib/clang").glob("*/include"))
    run_cmd([
        llvm_root / "bin/clang", "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
        "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-macro-redefined",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DXRING_AOTC_NO_MAIN",
        "-nostdinc", f"-isystem{clang_inc}", *musl_incs,
        f"-I{aot_dir / 'include'}",
        "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        aot_dir / "src/ohos_crt_start.c",
        aot_dir / "src/xring_aot_nbg_sidecar.c",
        aot_dir / "src/xring_aot_sandbox_seccomp.c",
        aot_dir / "src/xring_timvx_aotc.c",
        aot_dir / "tests/test_u3b_seccomp_and_sidecar.c",
        ohos_libc, builtins, "-o", ohos_seccomp_ut,
    ], env=det_env(work_dir / "tmp_ohos_seccomp_ut"))
    _, sec_ut_u = run_cmd([llvm_root / "bin/llvm-nm", "-D", "-u", ohos_seccomp_ut])
    if "syscall" not in sec_ut_u:
        raise AssertionError(f"OHOS musl seccomp test binary missing raw syscall import:\n{sec_ut_u}")
    mem_checks["ohos_musl_seccomp_ut_cross_compile"] = "PASS_RAW_SYSCALL_IMPORTED"

    # Verify 0 unresolved dynamic symbols on libtim_vx_xring_nnrt-ohos-aarch64.so
    llvm_bin = llvm_root / "bin"
    llvm_nm = llvm_bin / "llvm-nm"
    _, u_txt = run_cmd([llvm_nm, "-D", "-u", ohos_root / "lib/libtim_vx_xring_nnrt.so.1"])
    u_syms = {ln.split()[-1].split("@")[0] for ln in u_txt.splitlines() if ln.split()}
    d_syms: set[str] = set()
    for libn in ("libc++_shared.so", "libxring_npu_nnrt.so.1", "ld-musl-aarch64.so.1"):
        _, d_txt = run_cmd([llvm_nm, "-D", "--defined-only", ohos_root / "lib" / libn])
        for ln in d_txt.splitlines():
            if ln.split():
                d_syms.add(ln.split()[-1].split("@")[0])
    missing_syms = sorted(u_syms - d_syms)
    if missing_syms:
        raise AssertionError(f"Unresolved symbols in OHOS libtim_vx_xring_nnrt.so.1: {missing_syms}")

    # Cross-compile & run test_u3b_timvx_adapter.cc LIVE on AArch64 OHOS musl under qemu-aarch64
    cxx_inc = llvm_root / "include/c++/v1"
    ohos_ut_obj = work_dir / "ohos_adapter_ut.o"
    ohos_ut_bin = work_dir / "test_u3b_timvx_adapter-ohos-aarch64"
    run_cmd([
        llvm_bin / "clang++", "--target=aarch64-linux-ohos",
        "-std=c++14", "-fno-exceptions", "-fno-rtti", "-O2",
        "-mbranch-protection=pac-ret+b-key+bti", "-fno-emulated-tls",
        "-D__OHOS__=1", "-D_GNU_SOURCE", "-DNDEBUG",
        "-D_LIBCPP___CONFIG_SITE=1", "-D_LIBCPP_ABI_VERSION=1", "-D_LIBCPP_ABI_NAMESPACE=__n1",
        "-D_LIBCPP_HAS_MUSL_LIBC=1", "-D_LIBCPP_PROVIDES_DEFAULT_RUNE_TABLE=1",
        "-D_LIBCPP_HAS_NO_LOCALIZATION=1", "-D_LIBCPP_HAS_NO_VENDOR_AVAILABILITY_ANNOTATIONS=1",
        "-D_LIBCPP_HAS_NO_STD_MODULES=1", "-D_LIBCPP_PSTL_CPU_BACKEND_SERIAL=1",
        "-D_LIBCPP_ENABLE_HARDENED_MODE_DEFAULT=0", "-D_LIBCPP_ENABLE_DEBUG_MODE_DEFAULT=0",
        "-D_LIBCPP_HAS_NO_EXCEPTIONS=1", "-D_LIBCPP_NO_EXCEPTIONS=1",
        "-nostdinc++", "-nostdinc",
        f"-isystem{cxx_inc}", f"-isystem{clang_inc}", *musl_incs,
        f"-I{aot_dir / 'include'}", f"-I{npu_dir / 'include'}",
        "-fPIC", "-c", aot_dir / "tests/test_u3b_timvx_adapter.cc", "-o", ohos_ut_obj,
    ], env=det_env(work_dir / "tmp_ohos_ut"))
    run_cmd([
        llvm_bin / "clang++", "--target=aarch64-linux-ohos", "-fuse-ld=lld", "-nostdlib", "-pie",
        "-Wl,-e,_start", "-Wl,--dynamic-linker=/lib/ld-musl-aarch64.so.1",
        "-Wl,-rpath,/lib", "-Wl,--gc-sections", "-Wl,-z,relro,-z,now,-z,noexecstack,-z,force-bti",
        work_dir / "r1/obj/ohos_ohos_crt_start.o", ohos_ut_obj,
        ohos_root / "lib/libtim_vx_xring_nnrt.so.1",
        ohos_root / "lib/libxring_npu_nnrt.so.1",
        ohos_libcxx, ohos_libc, builtins, "-o", ohos_ut_bin,
    ], env=det_env(work_dir / "tmp_ohos_ut"))
    _, ohos_ut_out = run_cmd([qa, "-L", ohos_root, ohos_ut_bin])
    if "U3B_TIMVX_ADAPTER_SUITE_PASS" not in ohos_ut_out or "fd_delta=0" not in ohos_ut_out:
        raise AssertionError(f"Live OHOS AArch64 adapter test failed:\n{ohos_ut_out}")

    return {
        "executed": True,
        "launcher_dump_bpf_pre": bpf_pre_out.strip(),
        "launcher_dump_bpf_post": bpf_post_out.strip(),
        "launcher_seal_verify_synth": f"{seal_out.strip()} | {ver_out.strip()}",
        "launcher_seal_clobber_rejected": True,
        "launcher_tamper_rejected": True,
        "launcher_cross_filename_replay_rejected": True,
        "launcher_mem_mib_bounds": mem_checks,
        "adapter_so_undef_count": len(u_syms),
        "adapter_so_missing_syms": 0,
        "live_qemu_ohos_adapter_suite": ohos_ut_out.strip(),
        "ohos_root_dir": str(ohos_root),
    }


def stage4b_optional_os4_bionic_aot_probe(repo_root: Path, work_dir: Path, out_dir: Path,
                                          qa: Path, host_launcher: Path,
                                          ohos_root: Path,
                                          tc: dict[str, Path | list[str] | None],
                                          dump_erofs: Path, os4_system_img: Path,
                                          os4_vendor_img: Path, os4_nb_dir: Path | None) -> dict:
    aot_dir = repo_root / "npu-timvx-aot"
    npu_dir = repo_root / "npu-nnrt"
    root = work_dir / "bionic_root"
    root.mkdir(parents=True, exist_ok=True)

    _, s_ls = run_cmd([dump_erofs, "--ls", "--path=/", os4_system_img])
    s_pfx = "/system" if any(ln.split()[-1] == "system" for ln in s_ls.splitlines() if ln.strip()) else ""
    sys_files = [
        ("system/bin/linker64", f"{s_pfx}/bin/linker64", 0o755),
        ("system/lib64/libc.so", f"{s_pfx}/lib64/libc.so", 0o644),
        ("system/lib64/libdl.so", f"{s_pfx}/lib64/libdl.so", 0o644),
        ("system/lib64/libdl_android.so", f"{s_pfx}/lib64/libdl_android.so", 0o644),
        ("system/lib64/libm.so", f"{s_pfx}/lib64/libm.so", 0o644),
        ("system/lib64/libc++.so", f"{s_pfx}/lib64/libc++.so", 0o644),
        ("system/lib64/liblog.so", f"{s_pfx}/lib64/liblog.so", 0o644),
        ("system/lib64/libsync.so", f"{s_pfx}/lib64/libsync.so", 0o644),
    ]
    for dst_rel, src_p, mode in sys_files:
        dst = root / dst_rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        data = None
        for cand in (
            src_p,
            src_p.replace("/lib64/", "/lib64/bootstrap/"),
            src_p.replace("/bin/", "/bin/bootstrap/"),
        ):
            proc = subprocess.run(
                [str(dump_erofs), "--cat", f"--path={cand}", str(os4_system_img)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            if proc.returncode == 0 and len(proc.stdout) > 1000:
                data = proc.stdout
                break
        if data is None:
            raise RuntimeError(f"Failed to extract {dst_rel} from {os4_system_img}")
        dst.write_bytes(data)
        os.chmod(dst, mode)

    # Discover required vendor NPU runtime libraries dynamically via dump.erofs --ls
    _, v_ls = run_cmd([dump_erofs, "--ls", "--path=/lib64", os4_vendor_img])
    v_avail = {ln.split()[-1] for ln in v_ls.splitlines() if ln.strip()}
    ven_libs = [
        "libOpenVX.so",
        "libGAL.so",
        "libVSC.so",
        "libArchModelSw.so",
        "libNNArchPerf.so",
        "libcutils.so",
        "libbase.so",
    ]
    dyn_shader_libs = sorted(
        fn for fn in v_avail
        if fn.startswith("libNN") and fn.endswith("Binary.so") and "GPU" not in fn
    )
    ven_files = [f"lib64/{fn}" for fn in (*ven_libs, *dyn_shader_libs)] + [
        "etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config",
    ]
    for rel in ven_files:
        dst = root / "vendor" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        data = subprocess.check_output([str(dump_erofs), "--cat", f"--path=/{rel}", str(os4_vendor_img)])
        dst.write_bytes(data)
        os.chmod(dst, 0o644)

    worker_dst = root / "vendor/bin/xring-timvx-aotc"
    worker_dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(out_dir / "bin/xring-timvx-aotc-android-aarch64", worker_dst)
    os.chmod(worker_dst, 0o755)

    lc = root / "linkerconfig/ld.config.txt"
    lc.parent.mkdir(parents=True, exist_ok=True)
    lc.write_text(
        "dir.aot = /vendor/bin/\n"
        "[aot]\n"
        "namespace.default.isolated = false\n"
        "namespace.default.search.paths = /system/lib64:/vendor/lib64\n",
        encoding="utf-8",
    )

    aot_work = root / "work/stage4_aot"
    aot_work.mkdir(parents=True, exist_ok=True)
    ohos_launcher = out_dir / "bin/xring_aot_sandbox_launcher-ohos-aarch64"

    ops_to_compile = ["relu", "sigmoid", "softmax", "maxpool", "add_u8"]
    union_syscalls: collections.Counter[str] = collections.Counter()
    prctl_ops: collections.Counter[str] = collections.Counter()
    op_reports: dict[str, dict] = {}
    softmax_shader_lib: str | None = None
    proc_cmdline_opens: list[str] = []

    for op in ops_to_compile:
        nb_r1 = aot_work / f"{op}_r1.nb"
        nb_r2 = aot_work / f"{op}_r2.nb"
        sc_r1 = aot_work / f"{op}_r1.nb.sha256"
        sc_ohos = aot_work / f"{op}_ohos.nb.sha256"

        p1 = subprocess.run([
            str(qa), "-L", str(root), "-strace", str(worker_dst),
            "--op", op, "--output", str(nb_r1),
            "--gpu-config", "/vendor/etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config",
            "--allow-no-seccomp-for-qemu",
        ], cwd=str(aot_work), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        if p1.returncode != 0 or not nb_r1.is_file():
            raise RuntimeError(f"qemu-aarch64 AOT failed for {op} (rc={p1.returncode}):\n{p1.stdout}\n{p1.stderr}")

        p2 = subprocess.run([
            str(qa), "-L", str(root), str(worker_dst),
            "--op", op, "--output", str(nb_r2),
            "--gpu-config", "/vendor/etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config",
            "--allow-no-seccomp-for-qemu",
        ], cwd=str(aot_work), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
        if p2.returncode != 0 or not nb_r2.is_file():
            raise RuntimeError(f"qemu-aarch64 AOT R2 failed for {op}:\n{p2.stderr}")

        raw1, raw2 = nb_r1.read_bytes(), nb_r2.read_bytes()
        h1, h2 = hashlib.sha256(raw1).hexdigest(), hashlib.sha256(raw2).hexdigest()
        if raw1 != raw2:
            raise AssertionError(f"OS4 AOT .nb non-deterministic for {op}: {h1} != {h2}")

        scs: collections.Counter[str] = collections.Counter()
        loaded_sos: set[str] = set()
        ioctl_lines: list[str] = []
        socket_lines: list[str] = []
        for ln in p1.stderr.splitlines():
            m = re.match(r"^\d+\s+([a-zA-Z0-9_]+)\((.*)$", ln)
            if not m:
                continue
            sc, rest = m.group(1), m.group(2)
            scs[sc] += 1
            union_syscalls[sc] += 1
            if sc == "ioctl":
                ioctl_lines.append(ln)
            elif sc in ("socket", "connect", "bind", "listen", "accept", "accept4",
                        "sendto", "recvfrom", "sendmsg", "recvmsg", "socketpair"):
                socket_lines.append(ln)
            elif sc == "prctl":
                prctl_ops[rest.split(",", 1)[0]] += 1
            elif sc == "openat" and re.search(r'"/proc/\d+/cmdline"', ln):
                proc_cmdline_opens.append(f"{op}: {ln}")
            elif sc == "openat" and ".so" in ln and "= -1" not in ln:
                sm = re.search(r'"([^"]+\.so[^"]*)"', ln)
                if sm:
                    loaded_sos.add(Path(sm.group(1)).name)

        if op == "softmax":
            for cand in dyn_shader_libs:
                if cand in loaded_sos:
                    softmax_shader_lib = cand

        # Seal & verify on BOTH host and OHOS AArch64 launchers
        _, seal_out = run_cmd([host_launcher, "seal-nb", "--input", nb_r1, "--sidecar", sc_r1])
        _, ver_out = run_cmd([host_launcher, "verify-nb", "--input", nb_r1, "--sidecar", sc_r1])
        run_cmd([qa, "-L", ohos_root, ohos_launcher, "seal-nb", "--input", nb_r1, "--sidecar", sc_ohos])
        run_cmd([qa, "-L", ohos_root, ohos_launcher, "verify-nb", "--input", nb_r1, "--sidecar", sc_ohos])
        if nb_r1.read_bytes() != raw1 or raw1[0x148:0x150] != b"\x00" * 8:
            raise AssertionError(f"Zero-mutation / zero-XCRC invariant violated for {op}")

        # Real 1-byte payload tamper test with matching basename (clean passes, 1B-flipped fails)
        op_tdir = aot_work / f"tamper_{op}"
        op_tdir.mkdir(parents=True, exist_ok=True)
        nb_same = op_tdir / nb_r1.name
        nb_same.write_bytes(raw1)
        run_cmd([host_launcher, "verify-nb", "--input", nb_same, "--sidecar", sc_r1])
        tampered = bytearray(raw1)
        tampered[-1] ^= 0x01
        nb_same.write_bytes(bytes(tampered))
        t_rc, _ = run_cmd([host_launcher, "verify-nb", "--input", nb_same, "--sidecar", sc_r1], allow_rc=(1,))
        if t_rc != 1:
            raise AssertionError(f"1-byte tamper on {op} (matching basename) was NOT rejected")
        # Explicit cross-filename replay rejection (unmodified bytes, different basename)
        nb_ren = aot_work / f"{op}_renamed.nb"
        nb_ren.write_bytes(raw1)
        ren_rc, _ = run_cmd([host_launcher, "verify-nb", "--input", nb_ren, "--sidecar", sc_r1], allow_rc=(1,))
        if ren_rc != 1:
            raise AssertionError(f"Cross-filename sidecar replay on {op} was NOT rejected")

        _, ver, hw = struct.unpack_from("<III", raw1, 0)
        vip_sram = struct.unpack_from("<I", raw1, 0x174)[0]
        hdr_off = struct.unpack_from("<I", raw1, 0x178)[0]
        op_reports[op] = {
            "bytes": len(raw1),
            "sha256": h1,
            "r1_eq_r2": True,
            "version": f"0x{ver:08x}",
            "hw_target": f"0x{hw:08x}",
            "header_bytes": f"0x{hdr_off:x}",
            "vip_sram_bytes": vip_sram,
            "device_ioctls": sum(1 for x in ioctl_lines if "TCGETS" not in x),
            "socket_calls": len(socket_lines),
            "distinct_syscalls": len(scs),
            "loaded_so": sorted(loaded_sos),
            "seal_line": seal_out.strip(),
            "verify_line": ver_out.strip(),
            "tamper_rejected": True,
        }

    # Negative control: hide the dynamically discovered softmax shader binary and prove softmax fails
    neg_ctrl: dict[str, object] = {"executed": False}
    if softmax_shader_lib:
        sh_path = root / "vendor/lib64" / softmax_shader_lib
        sh_bak = root / "vendor/lib64" / (softmax_shader_lib + ".hidden_tmp")
        sh_path.rename(sh_bak)
        try:
            p_neg = subprocess.run([
                str(qa), "-L", str(root), str(worker_dst),
                "--op", "softmax", "--output", str(aot_work / "softmax_no_shader.nb"),
                "--gpu-config", "/vendor/etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config",
                "--allow-no-seccomp-for-qemu",
            ], cwd=str(aot_work), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
            neg_ctrl = {
                "executed": True,
                "hidden_lib": softmax_shader_lib,
                "rc": p_neg.returncode,
                "failed_as_expected": p_neg.returncode != 0,
            }
            if p_neg.returncode == 0:
                raise AssertionError(f"Negative control unexpectedly passed without {softmax_shader_lib}")
        finally:
            sh_bak.rename(sh_path)

    expected_allow = {
        "clock_gettime", "close", "exit", "exit_group", "faccessat", "fcntl", "fstat",
        "fstatfs", "fsync", "futex", "getpid", "getrandom", "gettid", "gettimeofday", "getuid",
        "ioctl", "madvise", "mmap", "mprotect", "munmap", "newfstatat", "openat",
        "prctl", "pread64", "read", "readlinkat", "renameat", "renameat2",
        "rt_sigaction", "rt_sigprocmask", "sched_getaffinity", "sched_getscheduler",
        "set_tid_address", "sigaltstack", "statx", "rseq", "unlinkat", "write", "writev",
    }
    unexpected_scs = sorted(set(union_syscalls.keys()) - expected_allow)
    if unexpected_scs:
        raise AssertionError(f"Unexpected guest syscalls outside P0-6 allowlist: {unexpected_scs}")
    if proc_cmdline_opens:
        raise AssertionError(
            "gcoOS_QueryCurrentProcessName interposer did not eliminate /proc/*/cmdline opens:\n"
            + "\n".join(proc_cmdline_opens)
        )

    # Verify Bionic linker64 global symbol interposition order across a transitive DT_NEEDED chain
    # (xring-timvx-aotc -> dlopen(libmock_openvx_interpose.so) -> DT_NEEDED libmock_gal_interpose.so),
    # mirroring OS4 libOpenVX.so -> libGAL.so: main PIE MUST preempt libmock_gal_interpose.so's -7 stub.
    android_ndk = tc["android_ndk"]
    llvm_root = tc["llvm_root"]
    if not (isinstance(android_ndk, Path) and isinstance(llvm_root, Path)):
        raise RuntimeError("toolchain resolution missing android_ndk or llvm_root")
    and_cc = android_ndk / "toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android35-clang"
    mock_gal_c = work_dir / "mock_gal_interpose.c"
    mock_gal_c.write_text(r'''
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

__attribute__((visibility("default"), noinline))
int gcoOS_QueryCurrentProcessName(char *name, size_t size)
{
    (void)name;
    (void)size;
    return -7; /* Must be preempted by xring-timvx-aotc's independent interposer! */
}

__attribute__((visibility("default")))
int mock_gal_verify_procname_interposition(void)
{
    unsigned char buf[520];
    if (gcoOS_QueryCurrentProcessName(NULL, 16u) != -1) { fprintf(stderr, "MOCK_FAIL_NULL\n"); return -1; }
    memset(buf, 0x5A, sizeof(buf));
    if (gcoOS_QueryCurrentProcessName((char *)buf, 0u) != -1 || buf[0] != 0x5Au) { fprintf(stderr, "MOCK_FAIL_ZERO\n"); return -2; }
    memset(buf, 0x5A, sizeof(buf));
    if (gcoOS_QueryCurrentProcessName((char *)buf, 1u) != 0 || buf[0] != '\0' || buf[1] != 0x5Au) { fprintf(stderr, "MOCK_FAIL_ONE\n"); return -3; }
    memset(buf, 0x5A, sizeof(buf));
    if (gcoOS_QueryCurrentProcessName((char *)buf, 5u) != 0 || strcmp((char *)buf, "xrin") != 0 || buf[5] != 0x5Au) { fprintf(stderr, "MOCK_FAIL_FIVE\n"); return -4; }
    memset(buf, 0x5A, sizeof(buf));
    if (gcoOS_QueryCurrentProcessName((char *)buf, 16u) != 0 || strcmp((char *)buf, "xring-timvx-aot") != 0 || buf[16] != 0x5Au) { fprintf(stderr, "MOCK_FAIL_16\n"); return -5; }
    memset(buf, 0x5A, sizeof(buf));
    if (gcoOS_QueryCurrentProcessName((char *)buf, 17u) != 0 || strcmp((char *)buf, "xring-timvx-aotc") != 0 || buf[17] != 0x5Au) { fprintf(stderr, "MOCK_FAIL_17\n"); return -6; }
    memset(buf, 0x5A, sizeof(buf));
    if (gcoOS_QueryCurrentProcessName((char *)buf, 512u) != 0 || strcmp((char *)buf, "xring-timvx-aotc") != 0 || buf[512] != 0x5Au) { fprintf(stderr, "MOCK_FAIL_512\n"); return -7; }
    memset(buf, 0x5A, sizeof(buf));
    if (gcoOS_QueryCurrentProcessName((char *)buf, SIZE_MAX) != 0 || strcmp((char *)buf, "xring-timvx-aotc") != 0 || buf[17] != 0x5Au) { fprintf(stderr, "MOCK_FAIL_SIZEMAX\n"); return -8; }
    return 0;
}
''', encoding="utf-8")
    mock_vx_c = work_dir / "mock_openvx_interpose.c"
    mock_vx_c.write_text(r'''
#include <stddef.h>
#include <stdint.h>
#include <string.h>

extern int mock_gal_verify_procname_interposition(void);

static int g_dummy_ctx = 1, g_dummy_g = 2, g_dummy_t = 3, g_dummy_n = 4;

__attribute__((visibility("default")))
void *vxCreateContext(void)
{
    if (mock_gal_verify_procname_interposition() != 0)
        return NULL;
    return &g_dummy_ctx;
}
__attribute__((visibility("default"))) int32_t vxReleaseContext(void **p) { if (p) *p = NULL; return 0; }
__attribute__((visibility("default"))) void *vxCreateGraph(void *c) { (void)c; return &g_dummy_g; }
__attribute__((visibility("default"))) int32_t vxReleaseGraph(void **p) { if (p) *p = NULL; return 0; }
__attribute__((visibility("default"))) void *vxCreateTensor2(void *c, const void *tp, size_t sz) { (void)c; (void)tp; (void)sz; return &g_dummy_t; }
__attribute__((visibility("default"))) int32_t vxReleaseTensor(void **p) { if (p) *p = NULL; return 0; }
__attribute__((visibility("default"))) void *vxActivationLayer(void *g, void *i, int32_t a, float p1, float p2, void *o) { (void)g; (void)i; (void)a; (void)p1; (void)p2; (void)o; return &g_dummy_n; }
__attribute__((visibility("default"))) int32_t vxReleaseNode(void **p) { if (p) *p = NULL; return 0; }
__attribute__((visibility("default"))) int32_t vxIdentifyGraphInputsAndOutputs(void *g, uint32_t ni, void **i, uint32_t no, void **o) { (void)g; (void)ni; (void)i; (void)no; (void)o; return 0; }
__attribute__((visibility("default"))) int32_t vxSetReferenceName(void *r, const char *n) { (void)r; (void)n; return 0; }
__attribute__((visibility("default"))) int32_t vxGenerateNBG(void *g, void *buf, size_t *sz)
{
    (void)g;
    if (!sz) return -1;
    if (!buf) { *sz = 16u; return 0; }
    if (*sz < 16u) return -1;
    memset(buf, 0x42, 16u);
    *sz = 16u;
    return 0;
}
''', encoding="utf-8")
    mock_gal_so = root / "vendor/lib64/libmock_gal_interpose.so"
    mock_vx_so = root / "vendor/lib64/libmock_openvx_interpose.so"
    run_cmd([
        and_cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-fsemantic-interposition", "-shared", "-Wl,-soname,libmock_gal_interpose.so",
        mock_gal_c, "-o", mock_gal_so,
    ], env=det_env(work_dir / "tmp_mock_gal"))
    run_cmd([
        and_cc, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        "-fPIC", "-shared", "-Wl,-soname,libmock_openvx_interpose.so",
        mock_vx_c, mock_gal_so, "-o", mock_vx_so,
    ], env=det_env(work_dir / "tmp_mock_gal"))
    _, mock_rels = run_cmd([llvm_root / "bin/llvm-readelf", "-rW", mock_gal_so])
    if "R_AARCH64_JUMP_SLOT" not in mock_rels or "gcoOS_QueryCurrentProcessName" not in mock_rels:
        raise AssertionError(
            f"libmock_gal_interpose.so missing R_AARCH64_JUMP_SLOT for gcoOS_QueryCurrentProcessName:\n{mock_rels}"
        )
    mock_out_nb = aot_work / "mock_gal_interpose.nb"
    try:
        p_mock = subprocess.run([
            str(qa), "-L", str(root), str(worker_dst),
            "--op", "relu", "--output", str(mock_out_nb),
            "--openvx-lib", "libmock_openvx_interpose.so",
            "--allow-no-seccomp-for-qemu",
        ], cwd=str(aot_work), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, timeout=60)
    finally:
        mock_vx_so.unlink(missing_ok=True)
        mock_gal_so.unlink(missing_ok=True)
    if p_mock.returncode != 0 or "AOTC_OK op=relu bytes=16" not in p_mock.stdout:
        raise AssertionError(
            f"Bionic linker64 transitive gcoOS_QueryCurrentProcessName interposition check failed "
            f"(rc={p_mock.returncode}):\n{p_mock.stdout}\n{p_mock.stderr}"
        )

    # Empirical PTY TCGETS proof
    pty_tcgets_lines: list[str] = []
    master_fd, slave_fd = pty.openpty()
    try:
        pty_nb = aot_work / "pty_relu.nb"
        p_pty = subprocess.Popen([
            str(qa), "-L", str(root), "-strace", str(worker_dst),
            "--op", "relu", "--output", str(pty_nb),
            "--gpu-config", "/vendor/etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config",
            "--allow-no-seccomp-for-qemu",
        ], stdout=slave_fd, stderr=subprocess.PIPE, text=True, cwd=str(aot_work))
        os.close(slave_fd)
        slave_fd = -1
        pty_err = p_pty.stderr.read() if p_pty.stderr else ""
        p_pty.wait(timeout=60)
        pty_tcgets_lines = [ln for ln in pty_err.splitlines() if "ioctl(" in ln and "TCGETS" in ln]
        if p_pty.returncode != 0 or not pty_tcgets_lines:
            raise AssertionError(f"PTY TCGETS check failed (rc={p_pty.returncode})")
    finally:
        if slave_fd >= 0:
            os.close(slave_fd)
        os.close(master_fd)

    # Adversarial CLI & env checks on Bionic worker
    cli_adv: dict[str, str] = {}
    for label, bad_args, extra_env in (
        ("path_dlopen", ["--openvx-lib", "/vendor/lib64/libOpenVX.so", "--gpu-config", "/vendor/etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config"], {}),
        ("empty_name", ["--name", "", "--gpu-config", "/vendor/etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config"], {}),
        ("long_name_70", ["--name", "A" * 70, "--gpu-config", "/vendor/etc/npu/compiler/VIP9000NANOQI_MP6_PID0X1000002B.config"], {}),
        ("long_gpu_cfg_95", ["--gpu-config", "/" + "a" * 95 + ".config"], {}),
        ("env_viv_gpu_dev_null", [], {"VIV_GPU_FILE": "/dev/null"}),
        ("env_viv_gpu_traversal", [], {"VIV_GPU_FILE": "/vendor/../etc/passwd"}),
    ):
        adv_env = det_env(aot_work / "tmp_adv", extra_env)
        p_adv = subprocess.run([
            str(qa), "-L", str(root), str(worker_dst),
            "--op", "relu", "--output", str(aot_work / f"adv_{label}.nb"),
            *bad_args, "--allow-no-seccomp-for-qemu",
        ], cwd=str(aot_work), env=adv_env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=30)
        if p_adv.returncode != 3:
            raise AssertionError(f"aotc CLI check '{label}' expected rc=3, got {p_adv.returncode}")
        cli_adv[label] = f"REJECTED rc={p_adv.returncode}"

    # Validate 20/20 real OS4 display .nb models via host_launcher seal/verify
    os4_validated = 0
    if os4_nb_dir and os4_nb_dir.is_dir():
        for nb_f in sorted(os4_nb_dir.glob("*.nb")):
            sc_f = nb_f.with_suffix(".nb.sha256")
            run_cmd([host_launcher, "seal-nb", "--input", nb_f, "--sidecar", sc_f])
            run_cmd([host_launcher, "verify-nb", "--input", nb_f, "--sidecar", sc_f])
            os4_validated += 1
        if os4_validated != 20:
            raise AssertionError(f"Expected 20 real OS4 v20/v21 .nb validated, got {os4_validated}")

    # Cross-ABI E2E: load all 5 freshly compiled OS4 v0x00010021 .nb into in-repo adapter -> in-repo npu-nnrt
    e2e_c = work_dir / "stage4_cross_abi_e2e.cc"
    e2e_c.write_text(r'''
#include "tim_vx_xring_nnrt_adapter.h"
#include <cstdio>
#include <fstream>
#include <string>
#include <unistd.h>
#include <vector>

using namespace tim::vx;
using namespace tim::vx::platform;

static DataType FmtToDt(enum xring_npu_tensor_format fmt) {
    switch (fmt) {
        case XRING_NPU_FMT_FP16: return DataType::FLOAT16;
        case XRING_NPU_FMT_UINT8: return DataType::UINT8;
        case XRING_NPU_FMT_FP32: return DataType::FLOAT32;
        default: return DataType::UNKNOWN;
    }
}

int main(int argc, char **argv) {
    if (argc < 3 || ((argc - 1) % 2) != 0) return 2;
    struct xring_npu_mock_dev mock;
    struct xring_npu_dev_ops ops;
    struct xring_npu_session_cfg cfg{};
    if (xring_npu_mock_dev_init(&mock) != 0) return 3;
    xring_npu_mock_dev_ops(&mock, &ops);
    cfg.ops = &ops;

    auto dev = XringNnrtDevice::Open(&cfg);
    if (!dev) return 4;
    auto exec = std::static_pointer_cast<XringNnrtExecutor>(dev->CreateExecutor(0, 6));
    if (!exec) return 5;

    int ran = 0;
    for (int i = 1; i < argc; i += 2) {
        std::ifstream fn(argv[i], std::ios::binary);
        std::vector<char> bin((std::istreambuf_iterator<char>(fn)), std::istreambuf_iterator<char>());
        std::string sha_hex(argv[i + 1]);
        struct xring_npu_nbg_parse_opts popts{};
        struct xring_npu_nbg_info pinfo{};
        popts.flags = XRING_NPU_NBG_F_FORBID_XCRC;
        if (xring_npu_nbg_parse(reinterpret_cast<const uint8_t*>(bin.data()), bin.size(), &popts, &pinfo) != 0)
            return 10 + i;
        auto exe_b = exec->CreateExecutableWithSha256(bin, sha_hex, pinfo.input_count, pinfo.output_count);
        if (!exe_b) return 30 + i;
        auto exe = std::static_pointer_cast<XringNnrtExecutable>(exe_b);
        std::vector<int> fds_to_close;
        for (uint32_t k = 0; k < pinfo.input_count; ++k) {
            ShapeType sh(pinfo.inputs[k].dims, pinfo.inputs[k].dims + pinfo.inputs[k].dim_count);
            TensorSpec sp(FmtToDt(pinfo.inputs[k].format), sh, TensorAttribute::INPUT);
            int pfd[2]; if (pipe(pfd) != 0) return 50;
            fds_to_close.push_back(pfd[0]); fds_to_close.push_back(pfd[1]);
            DmaBufferDesc dm{ pfd[0] };
            auto h = exe->ImportDmaBufTensor(sp, dm, 0u, static_cast<uint32_t>(pinfo.inputs[k].byte_size), true);
            if (!h) return 51;
            exe->SetInput(h);
        }
        for (uint32_t k = 0; k < pinfo.output_count; ++k) {
            ShapeType sh(pinfo.outputs[k].dims, pinfo.outputs[k].dims + pinfo.outputs[k].dim_count);
            TensorSpec sp(FmtToDt(pinfo.outputs[k].format), sh, TensorAttribute::OUTPUT);
            int pfd[2]; if (pipe(pfd) != 0) return 52;
            fds_to_close.push_back(pfd[0]); fds_to_close.push_back(pfd[1]);
            DmaBufferDesc dm{ pfd[0] };
            auto h = exe->ImportDmaBufTensor(sp, dm, 0u, static_cast<uint32_t>(pinfo.outputs[k].byte_size), true);
            if (!h) return 53;
            exe->SetOutput(h);
        }
        if (!exe->Verify() || !exe->Trigger(false) || exe->LastJobInfo().state != XRING_NPU_JOB_COMPLETED)
            return 60 + i;
        exe.reset(); exe_b.reset();
        for (int fd : fds_to_close) close(fd);
        ran++;
    }
    exec.reset();
    dev->WaitDeviceIdle();
    if (!dev->DeviceExit()) return 70;
    dev.reset();
    if (mock.powered_on || mock.voted_min_hz != 0u || mock.open_fd_count != 0u) return 71;
    xring_npu_mock_dev_destroy(&mock);
    std::printf("CROSS_ABI_AOT_TO_NNRT_E2E_PASS models=%d\n", ran);
    return 0;
}
''', encoding="utf-8")

    e2e_objs = []
    for nm in NPU_LIB_SRCS:
        ob = work_dir / f"s4_npu_{nm}.o"
        run_cmd([
            "/usr/bin/clang", "-std=c11", "-O1", "-g", "-fsanitize=address,undefined",
            "-Wall", "-Wextra", "-Werror", "-pthread", f"-I{npu_dir / 'include'}",
            "-c", npu_dir / "src" / nm, "-o", ob,
        ], env=det_env(work_dir / "tmp_e2e_bld"))
        e2e_objs.append(ob)
    e2e_bin = work_dir / "stage4_cross_abi_e2e"
    run_cmd([
        "/usr/bin/clang++", "-std=c++14", "-fno-exceptions", "-fno-rtti",
        "-O1", "-g", "-fsanitize=address,undefined", "-Wall", "-Wextra", "-Werror", "-pthread",
        f"-I{aot_dir / 'include'}", f"-I{npu_dir / 'include'}",
        e2e_c, aot_dir / "src/tim_vx_xring_nnrt_adapter.cc", *e2e_objs, "-o", e2e_bin,
    ], env=det_env(work_dir / "tmp_e2e_bld"))
    e2e_args = []
    for op in ops_to_compile:
        e2e_args.extend([str(aot_work / f"{op}_r1.nb"), op_reports[op]["sha256"]])
    _, e2e_out = run_cmd([e2e_bin, *e2e_args], env=det_env(work_dir / "tmp_e2e", {
        "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1",
        "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1",
    }))
    if "CROSS_ABI_AOT_TO_NNRT_E2E_PASS models=5" not in e2e_out:
        raise RuntimeError(f"Cross-ABI E2E failed:\n{e2e_out}")

    return {
        "executed": True,
        "ops_compiled": list(op_reports.keys()),
        "all_r1_eq_r2": all(r["r1_eq_r2"] for r in op_reports.values()),
        "total_device_ioctls": sum(r["device_ioctls"] for r in op_reports.values()),
        "total_socket_calls": sum(r["socket_calls"] for r in op_reports.values()),
        "pty_tcgets_captured": len(pty_tcgets_lines),
        "union_distinct_syscalls": len(union_syscalls),
        "unexpected_syscalls": unexpected_scs,
        "proc_cmdline_opens": len(proc_cmdline_opens),
        "bionic_linker64_gal_interposition": p_mock.stdout.strip(),
        "prctl_ops": dict(sorted(prctl_ops.items())),
        "aotc_cli_adversarial": cli_adv,
        "os4_vendor_display_v20_v21_validated": os4_validated,
        "cross_abi_aot_to_nnrt_e2e": e2e_out.strip(),
        "shader_negative_control": neg_ctrl,
        "op_details": op_reports,
    }


def stage5_live_kernel_landlock_seccomp_e2e(repo_root: Path, work_dir: Path,
                                            host_launcher: Path) -> dict:
    aot_dir = repo_root / "npu-timvx-aot"
    edir = work_dir / "stage5_e2e"
    ro_d = edir / "ro"
    rw_d = edir / "rw"
    ro_d.mkdir(parents=True, exist_ok=True)
    rw_d.mkdir(parents=True, exist_ok=True)

    worker_c = edir / "adv_worker.c"
    worker_c.write_text(r'''
#define _GNU_SOURCE
#include "xring_aot_sandbox_seccomp.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

static void wr32(uint8_t *p, uint32_t v) {
    p[0]=v&0xff; p[1]=(v>>8)&0xff; p[2]=(v>>16)&0xff; p[3]=(v>>24)&0xff;
}

int main(int argc, char **argv) {
    const char *mode = (argc > 1) ? argv[1] : "ok";
    const char *outp = (argc > 2) ? argv[2] : "out.nb";
    const char *escape_target = (argc > 3 && argv[3][0] != '\0') ? argv[3] : NULL;
    unsigned long exp_mib = (argc > 4) ? strtoul(argv[4], NULL, 10) : 16384ul;
    struct termios tio;
    struct rlimit rl;

    if (getrlimit(RLIMIT_CORE, &rl) != 0 || rl.rlim_cur != 0) return 10;
    if (strcmp(mode, "check_rlimit") == 0) {
        rlim_t exp_bytes = (rlim_t)exp_mib * ((rlim_t)1024ul * (rlim_t)1024ul);
        if (getrlimit(RLIMIT_AS, &rl) != 0 || rl.rlim_cur != exp_bytes || rl.rlim_max != exp_bytes)
            return 11;
    } else {
        if (getrlimit(RLIMIT_AS, &rl) != 0 || rl.rlim_cur > 256ul * 1024ul * 1024ul) return 11;
    }
    if (getrlimit(RLIMIT_FSIZE, &rl) != 0 || rl.rlim_cur > 1ul * 1024ul * 1024ul) return 12;
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur > 64ul) return 13;
    if (getrlimit(RLIMIT_NPROC, &rl) != 0 || rl.rlim_cur > 16ul) return 14;
    if (prctl(PR_GET_DUMPABLE, 0L, 0L, 0L, 0L) < 0) return 16;
    {
        char ch;
        if (read(0, &ch, 1) != 0) return 17;
    }

    if (xring_aot_seccomp_install(XRING_AOT_STAGE_POST_EXEC) != 0) return 15;
    errno = 0;
    if (prctl(PR_SET_DUMPABLE, 1L, 0L, 0L, 0L) != -1 || errno != EINVAL) return 16;

    errno = 0;
    if (openat(AT_FDCWD, "/dev/null", O_RDONLY) != -1 || errno != EACCES) return 18;
    errno = 0;
    if (openat(AT_FDCWD, "/etc/hostname", O_RDONLY) != -1 || errno != EACCES) return 19;
    if (escape_target) {
        errno = 0;
        if (openat(AT_FDCWD, escape_target, O_WRONLY | O_CREAT | O_TRUNC, 0644) != -1 || errno != EACCES)
            return 26;
    }

    errno = 0;
    if (syscall(SYS_ioctl, 1, 0x5401UL, &tio) != -1 || errno != ENOTTY) return 20;
    errno = 0;
    if (syscall(SYS_ioctl, 1, 0x5800UL, 0) != -1 || errno != EPERM) return 21;
    errno = 0;
    if (socket(AF_INET, SOCK_STREAM, 0) != -1 || errno != EPERM) return 22;
    errno = 0;
    if (syscall(SYS_mmap, (void *)0, (size_t)4096u, PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, (off_t)0) != -1L || errno != EPERM)
        return 23;
    errno = 0;
    if (syscall(SYS_mmap, (void *)0, (size_t)4096u, PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS, -1, (off_t)0) != -1L || errno != EPERM)
        return 27;
    {
        char *av[2] = { (char *)"/bin/true", NULL };
        char *ev[1] = { NULL };
        errno = 0;
        if (execve("/bin/true", av, ev) != -1 || errno != EPERM) return 24;
    }
    if (strcmp(mode, "check_rlimit") == 0) {
        /* 1. Simulate OS4 Bionic Scudo 8,448 MiB (8,650,752 KiB) PROT_NONE|MAP_NORESERVE reservation: MUST succeed. */
        size_t scudo_sz = 8448ul * 1024ul * 1024ul;
        void *scudo_p = mmap(NULL, scudo_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
        if (scudo_p == MAP_FAILED)
            return 28;
        if (munmap(scudo_p, scudo_sz) != 0)
            return 29;
        /* 2. Over-ceiling (exp_mib + 64 MiB) reservation MUST fail with ENOMEM under live kernel RLIMIT_AS! */
        errno = 0;
        size_t over_sz = (exp_mib + 64ul) * 1024ul * 1024ul;
        if (mmap(NULL, over_sz, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0) != MAP_FAILED ||
            errno != ENOMEM)
            return 25;
    } else {
        errno = 0;
        if (mmap(NULL, 512ul * 1024ul * 1024ul, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS, -1, 0) != MAP_FAILED ||
            errno != ENOMEM)
            return 25;
    }

    if (strcmp(mode, "oversize") == 0) {
        int fd = open(outp, O_WRONLY|O_CREAT|O_TRUNC, 0644);
        if (fd < 0) return 30;
        static uint8_t blk[65536];
        for (int i = 0; i < 64; i++) {
            if (write(fd, blk, sizeof(blk)) != (ssize_t)sizeof(blk)) { close(fd); return 31; }
        }
        close(fd);
        return 0;
    }

    if (strcmp(mode, "symlink_out") == 0) {
        (void)symlink("/etc/hostname", outp);
        return 0;
    }

    if (strcmp(mode, "noop_no_write") == 0) {
        return 0;
    }

    if (strcmp(mode, "wait_ro_fail") == 0) {
        const char *flagp = (argc > 4 && argv[4][0] != '\0') ? argv[4] : NULL;
        if (flagp) {
            int ffd = open(flagp, O_WRONLY|O_CREAT|O_TRUNC, 0644);
            if (ffd >= 0) close(ffd);
        }
        for (int i = 0; i < 400; i++) {
            if (syscall(SYS_faccessat, AT_FDCWD, ".", W_OK) != 0)
                break;
            struct timespec slp = { 0, 5L * 1000000L };
            (void)nanosleep(&slp, NULL);
        }
        return 7;
    }

    uint32_t hdr = 0x3b8;
    uint32_t total = hdr + 116 + 116 + 76 + 32 + 64;
    uint8_t *b = calloc(1, total);
    wr32(b+0x00, 0x4E4D5056u); wr32(b+0x04, 0x00010021u); wr32(b+0x08, 0x1000002Bu);
    if (strcmp(mode, "ok_tag") == 0 && argc > 4 && argv[4][0] != '\0') {
        size_t tlen = strlen(argv[4]);
        if (tlen > 31u) tlen = 31u;
        memcpy(b+0x0c, argv[4], tlen);
    } else {
        memcpy(b+0x0c, "e2e_launcher_net", 16);
    }
    wr32(b+0x4c, 1); wr32(b+0x50, 1); wr32(b+0x54, 1); wr32(b+0x58, 1); wr32(b+0x60, 1);
    wr32(b+0x15c, 4096); wr32(b+0x160, 64); wr32(b+0x174, 4096);
    uint32_t o0 = hdr, o1 = o0+116, o2 = o1+116, o3 = o2+76, o5 = o3+32;
    wr32(b+0x178, o0); wr32(b+0x17c, 116);
    wr32(b+0x180, o1); wr32(b+0x184, 116);
    wr32(b+0x188, o2); wr32(b+0x18c, 76);
    wr32(b+0x190, o3); wr32(b+0x194, 32);
    wr32(b+0x1a0, o5); wr32(b+0x1a4, 64);
    wr32(b+o0, 4); wr32(b+o0+4,16); wr32(b+o0+8,16); wr32(b+o0+12,4); wr32(b+o0+16,1);
    wr32(b+o0+0x1c, 1); wr32(b+o0+0x2c, 0x3f800000u); memcpy(b+o0+0x34, "in0", 3);
    wr32(b+o1, 4); wr32(b+o1+4,16); wr32(b+o1+8,16); wr32(b+o1+12,4); wr32(b+o1+16,1);
    wr32(b+o1+0x1c, 1); wr32(b+o1+0x2c, 0x3f800000u); memcpy(b+o1+0x34, "out0", 4);
    b[o5] = 0x5A;

    if (strcmp(mode, "xcrc_bad") == 0) wr32(b+0x148, 0x43524358u);

    int fd = open(outp, O_WRONLY|O_CREAT|O_TRUNC, 0644);
    if (fd < 0) { free(b); return 40; }
    if (write(fd, b, total) != (ssize_t)total) { close(fd); free(b); return 41; }
    close(fd);
    free(b);
    if (strcmp(mode, "wait_ro_ok") == 0 && argc > 4 && argv[4][0] != '\0') {
        int ffd = open(argv[4], O_WRONLY|O_CREAT|O_TRUNC, 0644);
        if (ffd >= 0) close(ffd);
        for (int i = 0; i < 400; i++) {
            if (syscall(SYS_faccessat, AT_FDCWD, ".", W_OK) != 0)
                break;
            struct timespec slp = { 0, 5L * 1000000L };
            (void)nanosleep(&slp, NULL);
        }
    }
    return 0;
}
''', encoding="utf-8")

    worker_bin = ro_d / "adv_worker"
    run_cmd([
        "/usr/bin/clang", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
        f"-I{aot_dir / 'include'}",
        worker_c,
        aot_dir / "src/xring_aot_nbg_sidecar.c",
        aot_dir / "src/xring_aot_sandbox_seccomp.c",
        "-o", worker_bin,
    ], env=det_env(edir / "tmp_w"))

    out_ok = rw_d / "clean.nb"
    outside_probe = edir / "ESCAPE_BLOCKED.txt"
    _, txt_ok = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_ok,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "ok", str(out_ok), str(outside_probe),
    ])
    if "LAUNCHER_OK" not in txt_ok or "landlock=1" not in txt_ok or not (rw_d / "clean.nb.sha256").is_file():
        raise AssertionError(f"E2E clean run failed:\n{txt_ok}")
    if outside_probe.exists():
        raise AssertionError("Landlock failed to prevent file creation outside work_dir")

    out_big = rw_d / "big.nb"
    rc_big, txt_big = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_big,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "oversize", str(out_big),
    ], allow_rc=(1,))
    if rc_big != 1:
        raise AssertionError("E2E oversize write was NOT blocked by RLIMIT_FSIZE")

    out_xcrc = rw_d / "xcrc.nb"
    rc_xcrc, txt_xcrc = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_xcrc,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "xcrc_bad", str(out_xcrc),
    ], allow_rc=(1,))
    if rc_xcrc != 1:
        raise AssertionError("E2E forbidden XCRC output was NOT rejected")

    out_sym = rw_d / "sym.nb"
    rc_sym, txt_sym = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_sym,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "symlink_out", str(out_sym),
    ], allow_rc=(1,))
    if rc_sym != 1 or "sig=31" not in txt_sym:
        raise AssertionError(f"E2E hostile symlink() was NOT killed by seccomp SIGSYS:\n{txt_sym}")

    out_scsym = rw_d / "scsym.nb"
    sc_sym = rw_d / "scsym.nb.sha256"
    sc_sym.symlink_to("/etc/hostname")
    rc_scsym, txt_scsym = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_scsym,
        "--sidecar", sc_sym,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "ok", str(out_scsym),
    ], allow_rc=(1,))
    sc_sym.unlink()
    if rc_scsym != 1 or "rc=-40" not in txt_scsym:
        raise AssertionError(f"E2E pre-planted sidecar symlink was NOT rejected:\n{txt_scsym}")

    out_defsym = rw_d / "defsym.nb"
    def_sc_sym = rw_d / "defsym.nb.sha256"
    def_sc_sym.symlink_to("/etc/hostname")
    rc_defsym, txt_defsym = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_defsym,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "ok", str(out_defsym),
    ], allow_rc=(1,))
    def_sc_sym.unlink()
    if rc_defsym != 1 or "rc=-40" not in txt_defsym or out_defsym.exists():
        raise AssertionError(f"E2E pre-planted default sidecar symlink was NOT rejected pre-fork:\n{txt_defsym}")

    # Live kernel RLIMIT_AS verification: Scudo 8,448 MiB reservation OK + over-ceiling ENOMEM + Landlock escape blocked
    out_defmem = rw_d / "rlimit_default_16384.nb"
    _, txt_defmem = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_defmem,
        "--timeout", "5", "--max-out-mib", "1",
        "--", "check_rlimit", str(out_defmem), str(outside_probe), "16384",
    ])
    if "LAUNCHER_OK" not in txt_defmem or "landlock=1" not in txt_defmem or outside_probe.exists():
        raise AssertionError(f"E2E default RLIMIT_AS=16384 MiB failed:\n{txt_defmem}")

    out_16g = rw_d / "rlimit_16384.nb"
    _, txt_16g = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_16g,
        "--timeout", "5", "--mem-mib", "16384", "--max-out-mib", "1",
        "--", "check_rlimit", str(out_16g), str(outside_probe), "16384",
    ])
    if "LAUNCHER_OK" not in txt_16g or "landlock=1" not in txt_16g or outside_probe.exists():
        raise AssertionError(f"E2E explicit --mem-mib 16384 failed:\n{txt_16g}")

    out_64g = rw_d / "rlimit_65536.nb"
    _, txt_64g = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_64g,
        "--timeout", "5", "--mem-mib", "65536", "--max-out-mib", "1",
        "--", "check_rlimit", str(out_64g), str(outside_probe), "65536",
    ])
    if "LAUNCHER_OK" not in txt_64g or "landlock=1" not in txt_64g or outside_probe.exists():
        raise AssertionError(f"E2E explicit --mem-mib 65536 failed:\n{txt_64g}")

    out_over = rw_d / "rlimit_65537.nb"
    rc_over, txt_over = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_over,
        "--timeout", "5", "--mem-mib", "65537", "--max-out-mib", "1",
        "--", "check_rlimit", str(out_over), str(outside_probe), "65537",
    ], allow_rc=(1,))
    if rc_over != 1 or "rc=-22" not in txt_over or "mem_limit_mib out of [16..65536]" not in txt_over or out_over.exists():
        raise AssertionError(f"E2E --mem-mib 65537 was NOT rejected:\n{txt_over}")

    out_under = rw_d / "rlimit_15.nb"
    rc_under, txt_under = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", out_under,
        "--timeout", "5", "--mem-mib", "15", "--max-out-mib", "1",
        "--", "check_rlimit", str(out_under), str(outside_probe), "15",
    ], allow_rc=(1,))
    if rc_under != 1 or "rc=-22" not in txt_under or "mem_limit_mib out of [16..65536]" not in txt_under or out_under.exists():
        raise AssertionError(f"E2E --mem-mib 15 was NOT rejected:\n{txt_under}")

    # P1-24: Stale pre-existing valid .nb MUST NOT masquerade as fresh output when worker exits 0 without writing!
    stale_nb = rw_d / "stale_guard.nb"
    stale_sc = rw_d / "stale_guard.nb.sha256"
    shutil.copy2(out_ok, stale_nb)
    orig_stale_bytes = stale_nb.read_bytes()
    rc_stale, txt_stale = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", stale_nb,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "noop_no_write", str(stale_nb),
    ], allow_rc=(1,))
    if rc_stale != 1 or "rc=-2" not in txt_stale or stale_sc.exists() or stale_nb.read_bytes() != orig_stale_bytes:
        raise AssertionError(f"P1-24 stale .nb spoofing was NOT blocked or old file altered:\n{txt_stale}")

    # P1-24: Divergent worker --output rejected pre-fork
    rc_div, txt_div = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", stale_nb,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "--output", str(rw_d / "divergent.nb"),
    ], allow_rc=(1,))
    if rc_div != 1 or "rc=-22" not in txt_div or "diverges" not in txt_div:
        raise AssertionError(f"P1-24 divergent worker --output was NOT rejected:\n{txt_div}")

    # P1-25: Failing compilation over existing valid .nb preserves old artifact intact
    rc_keep, txt_keep = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", rw_d, "--output", stale_nb,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "xcrc_bad", str(stale_nb),
    ], allow_rc=(1,))
    if rc_keep != 1 or stale_nb.read_bytes() != orig_stale_bytes:
        raise AssertionError(f"P1-25 existing valid .nb was NOT preserved on failed run:\n{txt_keep}")
    stale_nb.unlink(missing_ok=True)

    # B4-1: Concurrent compilation to the SAME official target with zero disappearance window
    conc_d = edir / "b4_conc"
    conc_d.mkdir(parents=True, exist_ok=True)
    conc_nb = conc_d / "shared_target.nb"
    shutil.copy2(out_ok, conc_nb)
    orig_conc_bytes = conc_nb.read_bytes()
    reader_stop = threading.Event()
    reader_stats = {"reads": 0, "enoent": 0, "bad_magic": 0}

    def _conc_reader() -> None:
        while not reader_stop.is_set():
            try:
                blob = conc_nb.read_bytes()
                if len(blob) != len(orig_conc_bytes) or blob[:4] != b"VPMN":
                    reader_stats["bad_magic"] += 1
                else:
                    reader_stats["reads"] += 1
            except FileNotFoundError:
                reader_stats["enoent"] += 1

    def _conc_worker(idx: int) -> str:
        _, out_t = run_cmd([
            host_launcher, "run", "--require-landlock",
            "--worker", worker_bin, "--work-dir", conc_d, "--output", conc_nb,
            "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
            "--", "ok_tag", str(conc_nb), "", "conc_net_v2_new",
        ])
        if "LAUNCHER_OK" not in out_t or "fresh=1" not in out_t or "landlock=1" not in out_t:
            raise AssertionError(f"B4 concurrent worker {idx} failed:\n{out_t}")
        return out_t.strip()

    rth = threading.Thread(target=_conc_reader, daemon=True)
    rth.start()
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
            conc_outs = list(ex.map(_conc_worker, range(4)))
    finally:
        reader_stop.set()
        rth.join(timeout=2.0)

    if reader_stats["enoent"] != 0 or reader_stats["bad_magic"] != 0 or reader_stats["reads"] == 0:
        raise AssertionError(f"B4 concurrent reader observed missing/corrupt official target: {reader_stats}")
    if conc_nb.read_bytes() == orig_conc_bytes or b"conc_net_v2_new" not in conc_nb.read_bytes():
        raise AssertionError("B4 concurrent compile did not atomically publish new network artifact")
    leftover_conc = list(conc_d.glob(".xring_aot_stage.*"))
    if leftover_conc:
        raise AssertionError(f"B4 leftover staged files after concurrent build: {leftover_conc}")
    run_cmd([host_launcher, "verify-nb", "--input", conc_nb, "--sidecar", conc_d / "shared_target.nb.sha256"])

    # B4-2: Publish renameat() failure (--no-vpmn, -EACCES on RO parent dir) preserves old official target & propagates cleanup_rc
    b4_ro_d = edir / "b4_pub_fail"
    b4_ro_d.mkdir(parents=True, exist_ok=True)
    b4_ro_nb = b4_ro_d / "official_keep.nb"
    b4_ro_sc = b4_ro_d / "official_keep.nb.sha256"
    b4_ready_ok = b4_ro_d / "ready_ok.flag"
    shutil.copy2(out_ok, b4_ro_nb)
    run_cmd([host_launcher, "seal-nb", "--input", b4_ro_nb, "--sidecar", b4_ro_sc])
    orig_ro_bytes = b4_ro_nb.read_bytes()
    orig_ro_sc_bytes = b4_ro_sc.read_bytes()

    def _flip_dir_ro(flag_path: Path, target_dir: Path) -> None:
        dl = time.monotonic() + 3.0
        while time.monotonic() < dl:
            if flag_path.exists():
                os.chmod(target_dir, 0o555)
                return
            time.sleep(0.005)

    t_ro1 = threading.Thread(target=_flip_dir_ro, args=(b4_ready_ok, b4_ro_d), daemon=True)
    t_ro1.start()
    try:
        rc_pubf, txt_pubf = run_cmd([
            host_launcher, "run", "--require-landlock", "--no-vpmn",
            "--worker", worker_bin, "--work-dir", b4_ro_d, "--output", b4_ro_nb,
            "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
            "--", "wait_ro_ok", str(b4_ro_nb), "", str(b4_ready_ok),
        ], allow_rc=(1,))
    finally:
        t_ro1.join(timeout=2.0)
        os.chmod(b4_ro_d, 0o755)
    if (rc_pubf != 1 or " rc=-13 " not in txt_pubf or " exit=0 sig=0 " not in txt_pubf
            or " cleanup_rc=-13 " not in txt_pubf
            or "atomic renameat publish to output_nbg_path failed" not in txt_pubf):
        raise AssertionError(f"B4 publish renameat failure / cleanup_rc not propagated:\n{txt_pubf}")
    if b4_ro_nb.read_bytes() != orig_ro_bytes or b4_ro_sc.read_bytes() != orig_ro_sc_bytes:
        raise AssertionError("B4 old official target was altered when publish renameat failed")
    for lf in b4_ro_d.glob(".xring_aot_stage.*"):
        lf.unlink(missing_ok=True)
    b4_ready_ok.unlink(missing_ok=True)

    # B4-2b: Sidecar pre-stage failure (validate_vpmn=1, -EACCES on RO parent dir) aborts before touching .nb
    b4_ready_sc = b4_ro_d / "ready_sc.flag"
    t_ro_sc = threading.Thread(target=_flip_dir_ro, args=(b4_ready_sc, b4_ro_d), daemon=True)
    t_ro_sc.start()
    try:
        rc_scf, txt_scf = run_cmd([
            host_launcher, "run", "--require-landlock",
            "--worker", worker_bin, "--work-dir", b4_ro_d, "--output", b4_ro_nb,
            "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
            "--", "wait_ro_ok", str(b4_ro_nb), "", str(b4_ready_sc),
        ], allow_rc=(1,))
    finally:
        t_ro_sc.join(timeout=2.0)
        os.chmod(b4_ro_d, 0o755)
    if (rc_scf != 1 or " rc=-13 " not in txt_scf or " exit=0 sig=0 " not in txt_scf
            or " cleanup_rc=-13 " not in txt_scf
            or "failed to pre-stage verified sidecar" not in txt_scf):
        raise AssertionError(f"B4 sidecar pre-stage failure / cleanup_rc not propagated:\n{txt_scf}")
    if b4_ro_nb.read_bytes() != orig_ro_bytes or b4_ro_sc.read_bytes() != orig_ro_sc_bytes:
        raise AssertionError("B4 old official target or sidecar was altered when sidecar pre-stage failed")
    for lf in b4_ro_d.glob(".xring_aot_stage.*"):
        lf.unlink(missing_ok=True)
    b4_ready_sc.unlink(missing_ok=True)

    # B4-4: 174-byte .nb + 181-byte default .sha256 rejected pre-publish with -ENAMETOOLONG (-36)
    b4_174_nb = b4_ro_d / ("m" * 171 + ".nb")
    b4_181_sc = b4_ro_d / ("m" * 171 + ".nb.sha256")
    shutil.copy2(out_ok, b4_174_nb)
    b4_181_sc.write_bytes(orig_ro_sc_bytes)
    orig_174_bytes = b4_174_nb.read_bytes()
    rc_174, txt_174 = run_cmd([
        host_launcher, "run", "--require-landlock",
        "--worker", worker_bin, "--work-dir", b4_ro_d, "--output", b4_174_nb,
        "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
        "--", "ok_tag", str(b4_174_nb), "", "must_not_replace_174",
    ], allow_rc=(1,))
    if rc_174 != 1 or " rc=-36 " not in txt_174 or " cleanup_rc=0 " not in txt_174:
        raise AssertionError(f"B4 174B .nb / 181B .sha256 was NOT rejected with -ENAMETOOLONG:\n{txt_174}")
    if b4_174_nb.read_bytes() != orig_174_bytes or b4_181_sc.read_bytes() != orig_ro_sc_bytes:
        raise AssertionError("B4 174B .nb or 181B .sha256 was altered despite -ENAMETOOLONG rejection")
    b4_174_nb.unlink(missing_ok=True)
    b4_181_sc.unlink(missing_ok=True)

    # B4-3: Worker failure + RO parent dir propagates cleanup unlinkat failure (rc=-10, exit=7, cleanup_rc=-13)
    b4_ready_fail = b4_ro_d / "ready_fail.flag"
    t_ro2 = threading.Thread(target=_flip_dir_ro, args=(b4_ready_fail, b4_ro_d), daemon=True)
    t_ro2.start()
    try:
        rc_clnf, txt_clnf = run_cmd([
            host_launcher, "run", "--require-landlock",
            "--worker", worker_bin, "--work-dir", b4_ro_d, "--output", b4_ro_nb,
            "--timeout", "5", "--mem-mib", "256", "--max-out-mib", "1",
            "--", "wait_ro_fail", str(b4_ro_nb), "", str(b4_ready_fail),
        ], allow_rc=(1,))
    finally:
        t_ro2.join(timeout=2.0)
        os.chmod(b4_ro_d, 0o755)
    if (rc_clnf != 1 or " rc=-10 " not in txt_clnf or " exit=7 sig=0 " not in txt_clnf
            or " cleanup_rc=-13 " not in txt_clnf or "(cleanup_rc=-13)" not in txt_clnf):
        raise AssertionError(f"B4 worker-fail cleanup error not propagated:\n{txt_clnf}")
    if b4_ro_nb.read_bytes() != orig_ro_bytes:
        raise AssertionError("B4 old official target was altered on worker failure + cleanup failure")
    for lf in b4_ro_d.glob(".xring_aot_stage.*"):
        lf.unlink(missing_ok=True)
    b4_ready_fail.unlink(missing_ok=True)

    return {
        "clean_seccomp_landlock_run": txt_ok.strip(),
        "landlock_dev_etc_outside_blocked": True,
        "oversize_rlimit_fsize_blocked": txt_big.strip(),
        "inplace_xcrc_rejected": txt_xcrc.strip(),
        "hostile_symlink_killed_sigsys": txt_sym.strip(),
        "sidecar_symlink_rejected": txt_scsym.strip(),
        "default_sidecar_symlink_rejected_prefork": txt_defsym.strip(),
        "rlimit_as_default_16384_mib": txt_defmem.strip(),
        "rlimit_as_explicit_16384_mib": txt_16g.strip(),
        "rlimit_as_explicit_65536_mib": txt_64g.strip(),
        "rlimit_as_65537_rejected": txt_over.strip(),
        "rlimit_as_15_rejected": txt_under.strip(),
        "p1_24_stale_nb_spoofing_blocked": txt_stale.strip(),
        "p1_24_divergent_worker_output_rejected": txt_div.strip(),
        "p1_25_existing_nb_preserved_on_fail": txt_keep.strip(),
        "b4_concurrent_same_target_zero_gap": {"workers": len(conc_outs), "reader": reader_stats},
        "b4_publish_rename_fail_preserves_old": txt_pubf.strip(),
        "b4_sidecar_stage_fail_preserves_old": txt_scf.strip(),
        "b4_174b_nb_181b_sidecar_enametoolong_preserves_old": txt_174.strip(),
        "b4_cleanup_error_propagated": txt_clnf.strip(),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Run full verification pipeline for npu-timvx-aot (U-3b).")
    ap.add_argument("--out-dir", required=True, help="Isolated output directory for binaries, logs, SHA256SUMS, JSON.")
    ap.add_argument("--work-dir", help="NVMe scratch directory (cleaned up on exit).")
    ap.add_argument("--tsan-runs", type=int, default=3, help="TSan stress runs per host suite (default: 3).")
    ap.add_argument("--llvm-root", help="Path to Clang/LLVM 18+ toolchain root.")
    ap.add_argument("--ohos-sysroot", help="Path to OpenHarmony native sysroot.")
    ap.add_argument("--ohos-libc", help="Optional explicit OHOS libc.so path.")
    ap.add_argument("--ohos-libcxx", help="Optional explicit OHOS libc++_shared.so path.")
    ap.add_argument("--ohos-ld-musl", help="Optional explicit OHOS ld-musl-aarch64.so.1 path.")
    ap.add_argument("--android-ndk", help="Path to Android NDK r30+ root.")
    ap.add_argument("--qemu-aarch64", help="Optional explicit qemu-aarch64 binary path.")
    ap.add_argument("--dump-erofs", help="Optional dump.erofs binary path for external OS4 probe.")
    ap.add_argument("--os4-system-img", help="Optional external OS4 system.img for Bionic AOT probe.")
    ap.add_argument("--os4-vendor-img", help="Optional external OS4 vendor.img for Bionic AOT & .nb corpus probe.")
    ap.add_argument("--skip-os4-probe", action="store_true", help="Skip optional external OS4 Bionic AOT probe.")
    args = ap.parse_args()

    aot_dir = Path(__file__).resolve().parent.parent
    repo_root = aot_dir.parent
    ws_root = repo_root.parent.parent if repo_root.parent.name == "src" else repo_root
    out_dir = Path(args.out_dir).resolve()
    work_base = Path(args.work_dir).resolve() if args.work_dir else (ws_root / ".build_tmp/u3b-timvx-aot")

    # Guard: allow --out-dir / --work-dir outside repo_root OR strictly inside gitignored repo_root/.build_tmp/
    repo_build_tmp = (repo_root / ".build_tmp").resolve()
    for label, target_dir in (("--out-dir", out_dir), ("--work-dir", work_base)):
        in_repo = (target_dir == repo_root or repo_root in target_dir.parents)
        in_repo_tmp = (target_dir == repo_build_tmp or repo_build_tmp in target_dir.parents)
        if in_repo and not in_repo_tmp:
            raise ValueError(
                f"{label} must be outside the git repository (or under {repo_build_tmp}): {target_dir}"
            )

    out_dir.mkdir(parents=True, exist_ok=True)
    work_base.mkdir(parents=True, exist_ok=True)

    tc = resolve_toolchains(args)
    dump_arg = args.dump_erofs or os.environ.get("XRING_DUMP_EROFS")
    os4_sys_arg = args.os4_system_img or os.environ.get("XRING_OS4_SYSTEM_IMG")
    os4_ven_arg = args.os4_vendor_img or os.environ.get("XRING_OS4_VENDOR_IMG")

    if args.os4_system_img and not Path(args.os4_system_img).is_file():
        raise FileNotFoundError(f"--os4-system-img not found: {args.os4_system_img}")
    if args.os4_vendor_img and not Path(args.os4_vendor_img).is_file():
        raise FileNotFoundError(f"--os4-vendor-img not found: {args.os4_vendor_img}")
    if args.dump_erofs and not Path(args.dump_erofs).is_file():
        raise FileNotFoundError(f"--dump-erofs not found: {args.dump_erofs}")

    sys_dump = shutil.which("dump.erofs")
    dump_erofs = (
        Path(dump_arg).resolve()
        if dump_arg
        else (Path(sys_dump) if sys_dump else (ws_root / "tools/erofs-utils-1.9.4/dump.erofs"))
    )
    os4_sys = Path(os4_sys_arg).resolve() if os4_sys_arg else None
    os4_ven = Path(os4_ven_arg).resolve() if os4_ven_arg else None
    have_os4 = (
        (not args.skip_os4_probe)
        and dump_erofs.is_file()
        and os4_sys is not None and os4_sys.is_file()
        and os4_ven is not None and os4_ven.is_file()
    )

    td = Path(tempfile.mkdtemp(prefix="timvx_aot_gate_", dir=str(work_base)))
    try:
        # 0. Pre-build repository hygiene & source audit
        _, hyg_out = run_cmd(
            [sys.executable, "-B", repo_root / "scripts/check_repo_hygiene.py", "--root", repo_root],
            env=det_env(td / "env_hyg"),
        )
        hyg_rep = json.loads(hyg_out)
        if not hyg_rep.get("passed"):
            raise RuntimeError(f"Repository hygiene gate failed:\n{hyg_out}")
        src_audit = audit_aot_sources(aot_dir)
        neg_mut_audit = run_aot_hygiene_negative_mutations(repo_root, td / "neg_mut")

        # 1. Standalone Makefile + in-repo npu-nnrt semantics
        llvm_root = tc["llvm_root"]
        if not isinstance(llvm_root, Path):
            raise RuntimeError("toolchain resolution missing llvm_root")
        s1 = stage1_inrepo_makefile_and_npu_semantics(
            repo_root, td, llvm_root / "bin", dump_erofs if have_os4 else None, os4_ven if have_os4 else None
        )

        # 2. Host multi-mode suites (Clang O2/FORTIFY=3, GCC O2/FORTIFY=3, ASan+UBSan+LSan, TSan x N)
        s2 = stage2_host_multimode_suites(repo_root, td, args.tsan_runs)

        # 3. Dual-ABI Clean R1 == R2 cross-build & ELF/BTI/PAC/RELRO audit
        s3 = stage3_dual_abi_r1_r2(repo_root, td, out_dir, tc)

        # 4a. Live qemu-aarch64 OHOS musl execution (launcher + C++14 adapter .so)
        qa = resolve_qemu_aarch64(args, td)
        s4a = stage4a_ohos_aarch64_live_qemu(repo_root, td, out_dir, qa, tc)

        # 4b. Optional external OS4 Bionic AOT -strace + 20 OS4 .nb + Cross-ABI E2E
        if have_os4:
            if os4_sys is None or os4_ven is None:
                raise RuntimeError("OS4 probe enabled but os4_sys or os4_ven is None")
            os4_nb_d = Path(s1["os4_v20_v21_nb_dir"]) if s1["os4_v20_v21_nb_dir"] else None
            s4b = stage4b_optional_os4_bionic_aot_probe(
                repo_root, td, out_dir, qa, Path(s2["host_launcher_bin"]),
                Path(s4a["ohos_root_dir"]), tc, dump_erofs, os4_sys, os4_ven, os4_nb_d,
            )
        else:
            s4b = {"executed": False, "reason": "skipped_or_no_external_os4_images"}

        # 5. Live Linux kernel Landlock LSM + stacked seccomp + RLIMITs adversarial E2E
        s5 = stage5_live_kernel_landlock_seccomp_e2e(repo_root, td, Path(s2["host_launcher_bin"]))

        # 6. Post-run hygiene, zero stray core dumps, SHA256SUMS
        _, hyg_post_out = run_cmd(
            [sys.executable, "-B", repo_root / "scripts/check_repo_hygiene.py", "--root", repo_root, "--check-dco"],
            env=det_env(td / "env_hyg_post"),
        )
        hyg_post = json.loads(hyg_post_out)
        if not hyg_post.get("passed"):
            raise RuntimeError(f"Post-build hygiene + DCO gate failed:\n{hyg_post_out}")
        hyg_post["root"] = "<repo_root>"

        stray_cores: list[str] = []
        for chk_dir in {ws_root, repo_root, Path.cwd()}:
            stray_cores.extend(str(p) for p in sorted(chk_dir.glob("qemu_*aotc*.core")))
        if stray_cores:
            raise AssertionError(f"Stray QEMU core dumps found: {stray_cores}")

        repo_pyc = [
            str(p) for p in sorted(repo_root.rglob("*"))
            if ".git" not in p.parts and ".build_tmp" not in p.parts
            and (p.name == "__pycache__" or p.suffix in {".pyc", ".pyo"})
        ]
        if repo_pyc:
            raise AssertionError(f"Stray Python bytecode in repo: {repo_pyc}")

        out_errors: list[str] = []
        for p in sorted(out_dir.rglob("*")):
            if p.is_dir() and p.name == "__pycache__":
                out_errors.append(f"Forbidden __pycache__: {p}")
            elif p.is_file():
                if p.suffix in {".pyc", ".pyo", ".nb", ".hap", ".bin"}:
                    out_errors.append(f"Forbidden output artifact: {p}")
                if p.suffix == ".so" and not p.name.startswith("libtim_vx_xring_nnrt"):
                    out_errors.append(f"Unexpected .so in out_dir: {p}")
        if out_errors:
            raise AssertionError("Output hygiene failed:\n" + "\n".join(out_errors))

        sha_lines = [f"{v['sha256']}  bin/{k}" for k, v in sorted(s3.items())]
        (out_dir / "SHA256SUMS").write_text("\n".join(sha_lines) + "\n", encoding="utf-8")
        run_cmd(["sha256sum", "-c", "--quiet", "SHA256SUMS"], env=det_env(td / "env_sha"), cwd=out_dir)

        summary = {
            "passed": True,
            "station": "U-3b-timvx-aot",
            "license": "Apache-2.0 OR MIT",
            "source_audit": src_audit,
            "negative_hygiene_mutations": neg_mut_audit,
            "stage1_inrepo_npu_and_makefile": {k: v for k, v in s1.items() if k != "os4_v20_v21_nb_dir"},
            "stage2_host_multimode": {k: v for k, v in s2.items() if k != "host_launcher_bin"},
            "stage3_dual_abi_r1_r2": s3,
            "stage4a_ohos_aarch64_live_qemu": {k: v for k, v in s4a.items() if k != "ohos_root_dir"},
            "stage4b_optional_os4_bionic_aot": s4b,
            "stage5_live_kernel_landlock_seccomp": s5,
            "stage6_post_hygiene_and_dco": hyg_post,
            "stray_root_cores": 0,
            "sha256_entries": len(sha_lines),
        }
        summary_txt = json.dumps(summary, indent=2) + "\n"
        summary_bytes = summary_txt.encode("utf-8")
        for pat in HOST_HOME_BYTES:
            if pat in summary_bytes:
                raise AssertionError(f"build-gate-report.json leaked host home path ({pat!r})")
        (out_dir / "build-gate-report.json").write_text(summary_txt, encoding="utf-8")
        print(summary_txt, end="")
        return 0
    finally:
        if td.exists():
            shutil.rmtree(td)


if __name__ == "__main__":
    raise SystemExit(main())
