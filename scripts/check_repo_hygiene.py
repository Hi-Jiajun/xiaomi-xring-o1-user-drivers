#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Repository hygiene, zero-key, zero-PII, SPDX, and GPL-2.0 isolation gate."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

sys.dont_write_bytecode = True

SKIP_DIRS = {".git", ".build_tmp", "build", "__pycache__", ".pytest_cache"}

FORBIDDEN_EXTS = {
    ".ko", ".o", ".a", ".so", ".img", ".bin", ".ta", ".nb", ".wmfw", ".fw", ".mbn",
    ".raw", ".hex", ".srec", ".apk", ".hap", ".elf", ".core",
    ".key", ".keys", ".pem", ".p12", ".pfx", ".jks", ".keystore", ".pyc",
    ".zip", ".tar", ".gz", ".xz", ".zst", ".7z", ".rar", ".dylib", ".dll",
}

DCO_LINE_RE = re.compile(
    r"^Signed-off-by:\s+\S(?:.*\S)?\s+<([^<>\s@]+@[^<>\s@]+)>\s*$",
    re.MULTILINE,
)
DCO_PREFIX_RE = re.compile(r"^Signed-off-by:(?:\s|$)", re.MULTILINE | re.IGNORECASE)
NOREPLY_EMAIL_RE = re.compile(
    r"^(?!.*\.\.)[A-Za-z0-9](?:[A-Za-z0-9._+-]*[A-Za-z0-9])?@users\.noreply\.github\.com$",
    re.IGNORECASE,
)

# Frozen pre-hardening historical commits (hash-only baseline; NEVER embed emails here,
# and NEVER append new commits -- all new commits must use @users.noreply.github.com).
LEGACY_NON_NOREPLY_DCO_COMMITS: frozenset[str] = frozenset()

SPDX_REQUIRED_EXTS = {".c", ".cc", ".cpp", ".h", ".hpp", ".py", ".sh"}
SPDX_REQUIRED_NAMES = {"Makefile", "GNUmakefile"}

REQUIRED_TOP_FILES = ["LICENSE", "LICENSE-MIT", "README.md", "README.zh-CN.md"]
REQUIRED_SUBDIRS = [
    "open-batterysecret", "vpu-stateless", "npu-nnrt", "npu-timvx-aot",
    "camera-cdi", "modem-gpl2",
]

# Construct sensitive patterns dynamically so this script never contains literal PII or U+00B7
MIDDLE_DOT = "\u00b7"
HOST_HOME_RE = re.compile(r"/" + r"home/[A-Za-z0-9._-]+|/" + r"Users/[A-Za-z0-9._-]+")
MODEL_PII_RE = re.compile(r"25042" + r"PN24C", re.IGNORECASE)
PRIV_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
TOKEN_RE = re.compile(r"\b(?:gh" + r"p_[A-Za-z0-9]{20,}|github_" + r"pat_[A-Za-z0-9_]{20,})\b")

# Detect any hardcoded 16+ byte array literal or 32+ hex string literal in C production sources/headers
HEX_BYTE_ARRAY_RE = re.compile(
    r"\b(?:uint8_t|unsigned\s+char)\b[^;=]{0,80}\[[^\]]*\]\s*=\s*\{([^}]{40,})\}",
    re.DOTALL,
)
HEX_TOKEN_RE = re.compile(r"\b0[xX][0-9a-fA-F]{2}\b")
HEX_STR_LITERAL_RE = re.compile(r'"[0-9a-fA-F]{32,}"')

# Ban chmod/fchmod/fchmodat invocations in production C sources
CHMOD_CALL_RE = re.compile(r"\b(?:fchmod|fchmodat|chmod)\s*\(")

# Ban any permissive code/build file from referencing GPL-2.0 isolated dirs or their headers/libs
GPL_ISOLATED_DIRS = ("modem-gpl2", "vpu-enc-gpl2")
GPL_REF_RE = re.compile(
    r"\bmodem-gpl2\b|\bvpu-enc-gpl2\b|\bmipc_proto\.h\b|\bthinmd_rfs_proto\.h\b"
    r"|\bspeech_ccci_proto\.h\b|\bmodem_common\.h\b|\bxcap_proto\.h\b|\bvowifi_proto\.h\b"
    r"|-lopen(?:mipc|thinmd|speechccci)\b|-lxring_(?:modem_xcap|wfc)\b"
)
# Ban proprietary VeriSilicon/Hantro SDK headers and static LGPL FFmpeg linkage in vpu-stateless/
VPU_PROP_OR_STATIC_LGPL_RE = re.compile(
    r"imx-vpu-" + r"hantro-vc|khadas/" + r"libencoder|omx_" + r"il_g"
    r"|\b(?:dwl_defs|decapicommon|hantrodec_regs)\.h\b"
    r"|-Wl,-Bstatic[^\n]*-lav(?:codec|format|util)\b|\blibav(?:codec|format|util)\.a\b",
    re.IGNORECASE,
)
# Ban proprietary NPU SDK headers and closed offline compiler binaries in npu-nnrt/ and npu-timvx-aot/
NPU_PROP_RE = re.compile(
    r"libNNVXC" + r"Binary|gc_vip_" + r"nbg_format\.h|vip_lite_" + r"common\.h"
    r"|#\s*include\s*[<\"](?:VX/vx|ovxlib/)",
    re.IGNORECASE,
)
GPL_SPDX_RE = re.compile(r"SPDX-License-Identifier:\s*GPL-")
GPL2_ONLY_SPDX = "SPDX-License-Identifier: GPL-2.0-only"
# Ban modem-gpl2 Makefiles from creating shared/static libraries (standalone executables only)
LIB_BUILD_RE = re.compile(
    r"(?:^|\s)-shared(?:\s|$)"
    r"|-Wl,[^\s]*-shared\b"
    r"|-Wl,[^\s]*-soname\b"
    r"|\b(?:[a-z0-9_-]*-)?ar\s+[a-z]*[rq][a-z]*\s+"
    r"|\$[\(\{]AR[\)\}]\s+[a-z]*[rq][a-z]*\s+"
    r"|\.(?:so|a)(?:\b|$)"
)
# Ban literal device subscriber/IMEI/ICCID PII assignments (digits >= 14 after explicit label)
PII_ID_RE = re.compile(r"\b(?:IMEI|IMSI|ICCID|MEID)\s*[:=]\s*['\"]?[0-9]{14,20}['\"]?", re.IGNORECASE)


def iter_repo_entries(root: Path) -> tuple[list[Path], list[Path]]:
    files: list[Path] = []
    dir_symlinks: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        base = Path(dirpath)
        kept: list[str] = []
        for d in sorted(dirnames):
            if d in SKIP_DIRS:
                continue
            dp = base / d
            if dp.is_symlink():
                dir_symlinks.append(dp)
                continue
            kept.append(d)
        dirnames[:] = kept
        for fn in sorted(filenames):
            files.append(base / fn)
    return files, dir_symlinks


def _is_noreply_email(addr: str) -> bool:
    return bool(NOREPLY_EMAIL_RE.match(addr.strip()))


def check_dco_history(
    root: Path,
    rev_range: str | None = None,
    *,
    strict_dco_since: str | None = None,
    allow_legacy_baseline: bool = True,
    legacy_commits: frozenset[str] | None = None,
    require_noreply: bool = True,
) -> dict:
    """Verify full git history for valid DCO Signed-off-by and noreply email hygiene.

    Never echoes raw email addresses in error messages or JSON output.
    """
    since_sha: str | None = None
    at_or_before_since: set[str] | None = None
    if strict_dco_since is not None:
        if not strict_dco_since.strip():
            return {
                "passed": False,
                "commits_checked": 0,
                "strict_noreply_checked": 0,
                "noreply_compliant": 0,
                "legacy_exempt_commits": 0,
                "missing_dco": 0,
                "non_noreply_dco": 0,
                "strict_dco_since": None,
                "legacy_baseline_enabled": allow_legacy_baseline,
                "errors": ["Empty --strict-dco-since revision is not allowed"],
            }
        rp = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--verify", "--quiet", f"{strict_dco_since}^{{commit}}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if rp.returncode != 0 or not rp.stdout.strip():
            return {
                "passed": False,
                "commits_checked": 0,
                "strict_noreply_checked": 0,
                "noreply_compliant": 0,
                "legacy_exempt_commits": 0,
                "missing_dco": 0,
                "non_noreply_dco": 0,
                "strict_dco_since": None,
                "legacy_baseline_enabled": allow_legacy_baseline,
                "errors": [f"Invalid --strict-dco-since commit revision: {strict_dco_since}"],
            }
        since_sha = rp.stdout.strip().lower()
        rl = subprocess.run(
            ["git", "-C", str(root), "rev-list", since_sha],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        if rl.returncode != 0:
            return {
                "passed": False,
                "commits_checked": 0,
                "strict_noreply_checked": 0,
                "noreply_compliant": 0,
                "legacy_exempt_commits": 0,
                "missing_dco": 0,
                "non_noreply_dco": 0,
                "strict_dco_since": since_sha,
                "legacy_baseline_enabled": allow_legacy_baseline,
                "errors": [f"git rev-list failed for --strict-dco-since: {rl.stderr.strip()}"],
            }
        at_or_before_since = {ln.strip().lower() for ln in rl.stdout.splitlines() if ln.strip()}

    legacy_set = (
        legacy_commits
        if legacy_commits is not None
        else (LEGACY_NON_NOREPLY_DCO_COMMITS if allow_legacy_baseline else frozenset())
    )

    cmd = ["git", "-C", str(root), "log", "--no-merges", "--format=%H%x1f%ae%x1f%ce%x1f%B%x1e"]
    if rev_range:
        cmd.append(rev_range)
    proc = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if proc.returncode != 0:
        return {
            "passed": False,
            "commits_checked": 0,
            "strict_noreply_checked": 0,
            "noreply_compliant": 0,
            "legacy_exempt_commits": 0,
            "missing_dco": 0,
            "non_noreply_dco": 0,
            "strict_dco_since": since_sha,
            "legacy_baseline_enabled": allow_legacy_baseline,
            "errors": [proc.stderr.strip()],
        }

    errs: list[str] = []
    checked = 0
    strict_checked = 0
    noreply_ok = 0
    legacy_exempt = 0
    missing_dco = 0
    non_noreply_dco = 0

    for rec in proc.stdout.split("\x1e"):
        if not rec.strip():
            continue
        parts = rec.lstrip("\r\n").split("\x1f", 3)
        if len(parts) != 4:
            continue
        sha = parts[0].strip().lower()
        author_email = parts[1].strip()
        committer_email = parts[2].strip()
        body = parts[3]
        checked += 1

        prefix_hits = len(DCO_PREFIX_RE.findall(body))
        sob_emails = DCO_LINE_RE.findall(body)
        if not sob_emails:
            missing_dco += 1
            errs.append(f"Missing valid Signed-off-by DCO line in commit {sha[:12]}")
            continue
        if prefix_hits != len(sob_emails):
            missing_dco += 1
            errs.append(f"Malformed Signed-off-by DCO line in commit {sha[:12]}")
            continue

        if not require_noreply:
            continue

        all_noreply = (
            _is_noreply_email(author_email)
            and _is_noreply_email(committer_email)
            and all(_is_noreply_email(em) for em in sob_emails)
        )

        if at_or_before_since is not None:
            is_exempt = allow_legacy_baseline and (sha in at_or_before_since)
        else:
            is_exempt = allow_legacy_baseline and (sha in legacy_set)

        if is_exempt and not all_noreply:
            legacy_exempt += 1
            continue

        strict_checked += 1
        if all_noreply:
            noreply_ok += 1
        else:
            non_noreply_dco += 1
            if not _is_noreply_email(author_email):
                errs.append(
                    f"Non-noreply author email in commit {sha[:12]} "
                    "(must use @users.noreply.github.com)"
                )
            if not _is_noreply_email(committer_email):
                errs.append(
                    f"Non-noreply committer email in commit {sha[:12]} "
                    "(must use @users.noreply.github.com)"
                )
            if any(not _is_noreply_email(em) for em in sob_emails):
                errs.append(
                    f"Non-noreply Signed-off-by email in commit {sha[:12]} "
                    "(must use @users.noreply.github.com)"
                )

    if checked == 0:
        errs.append("No git commits found for DCO verification")
    return {
        "passed": len(errs) == 0,
        "commits_checked": checked,
        "strict_noreply_checked": strict_checked,
        "noreply_compliant": noreply_ok,
        "legacy_exempt_commits": legacy_exempt,
        "missing_dco": missing_dco,
        "non_noreply_dco": non_noreply_dco,
        "strict_dco_since": since_sha,
        "legacy_baseline_enabled": allow_legacy_baseline,
        "errors": errs,
    }


def check_hygiene(root: Path) -> dict:
    errors: list[str] = []
    checked_files = 0
    spdx_checked = 0

    for req in REQUIRED_TOP_FILES:
        if not (root / req).is_file():
            errors.append(f"Missing required top-level file: {req}")
    for sub in REQUIRED_SUBDIRS:
        if not (root / sub).is_dir():
            errors.append(f"Missing required subdirectory: {sub}")

    # Independent GPL-2.0-only LICENSE required inside modem-gpl2/ and optional vpu-enc-gpl2/
    active_gpl_dirs = [d for d in GPL_ISOLATED_DIRS if d == "modem-gpl2" or (root / d).is_dir()]
    for gdir in active_gpl_dirs:
        gpl_lic = root / gdir / "LICENSE"
        if not gpl_lic.is_file():
            errors.append(f"Missing independent GPL-2.0-only license file: {gdir}/LICENSE")
        else:
            gpl_txt = gpl_lic.read_text(encoding="utf-8", errors="replace")
            if "GNU GENERAL PUBLIC LICENSE" not in gpl_txt or "Version 2, June 1991" not in gpl_txt:
                errors.append(f"{gdir}/LICENSE does not contain full GNU GPL Version 2 text")

    files, dir_symlinks = iter_repo_entries(root)
    for dp in dir_symlinks:
        rel = dp.relative_to(root).as_posix()
        errors.append(f"Forbidden directory symlink in repo: {rel}")
    gpl_headers = sorted(
        fp.name for fp in files
        if any(fp.relative_to(root).as_posix().startswith(f"{d}/include/") for d in active_gpl_dirs)
        and fp.suffix == ".h"
    )
    if gpl_headers:
        hdr_alt = "|".join(rf"\b{re.escape(h)}\b" for h in gpl_headers)
        dyn_gpl_ref_re = re.compile(GPL_REF_RE.pattern + "|" + hdr_alt)
    else:
        dyn_gpl_ref_re = GPL_REF_RE
    for fp in files:
        rel = fp.relative_to(root).as_posix()
        checked_files += 1

        if fp.is_symlink():
            errors.append(f"Forbidden symlink in repo: {rel}")
            continue

        # 1. Forbidden binary / key extensions (including versioned .so.N)
        if fp.suffix.lower() in FORBIDDEN_EXTS or ".so." in fp.name.lower():
            errors.append(f"Forbidden binary/key artifact in repo: {rel}")
            continue

        raw = fp.read_bytes()
        if b"\x00" in raw:
            errors.append(f"NUL byte (binary file) detected: {rel}")
            continue

        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"Non-UTF-8 file detected: {rel}")
            continue

        # 2. Zero U+00B7 middle-dot character
        if MIDDLE_DOT in text:
            errors.append(f"Forbidden U+00B7 middle-dot found in: {rel}")

        # 3. Zero host paths / PII / credentials (allow self-regex lines in this script)
        if rel != "scripts/check_repo_hygiene.py":
            if HOST_HOME_RE.search(text):
                errors.append(f"Host home path leak found in: {rel}")
            if MODEL_PII_RE.search(text):
                errors.append(f"Device model/PII identifier found in: {rel}")
            if PRIV_KEY_RE.search(text):
                errors.append(f"Private key block found in: {rel}")
            if TOKEN_RE.search(text):
                errors.append(f"Credential token pattern found in: {rel}")
            if PII_ID_RE.search(text):
                errors.append(f"Potential subscriber/modem PII literal found in: {rel}")

        # 4. 100% SPDX header coverage & strict license boundary for code/scripts/Makefiles
        if fp.suffix in SPDX_REQUIRED_EXTS or fp.name in SPDX_REQUIRED_NAMES:
            spdx_checked += 1
            head = "\n".join(text.splitlines()[:5])
            if "SPDX-License-Identifier:" not in head:
                errors.append(f"Missing SPDX-License-Identifier in first 5 lines: {rel}")
            elif any(rel.startswith(f"{d}/") for d in active_gpl_dirs):
                if GPL2_ONLY_SPDX not in head:
                    errors.append(f"File under GPL-isolated dir must declare '{GPL2_ONLY_SPDX}': {rel}")
            else:
                if GPL_SPDX_RE.search(head):
                    errors.append(f"GPL SPDX leaked outside GPL-isolated dirs: {rel}")

        # 5. Production C/C++ source/header checks: zero OEM key arrays/hex strings & zero fchmod/chmod calls
        is_prod_c = (
            rel.startswith("open-batterysecret/src/")
            or rel.startswith("open-batterysecret/include/")
            or rel.startswith("camera-cdi/src/")
            or rel.startswith("camera-cdi/include/")
            or rel.startswith("modem-gpl2/src/")
            or rel.startswith("modem-gpl2/include/")
            or rel.startswith("vpu-stateless/src/")
            or rel.startswith("vpu-stateless/include/")
            or rel.startswith("npu-nnrt/src/")
            or rel.startswith("npu-nnrt/include/")
            or rel.startswith("npu-timvx-aot/src/")
            or rel.startswith("npu-timvx-aot/include/")
        )
        if is_prod_c and fp.suffix in {".c", ".cc", ".cpp", ".h", ".hpp"}:
            for m in HEX_BYTE_ARRAY_RE.finditer(text):
                hex_count = len(HEX_TOKEN_RE.findall(m.group(1)))
                if hex_count >= 16:
                    errors.append(f"Suspicious >=16-byte hardcoded array ({hex_count} bytes) in: {rel}")
            if HEX_STR_LITERAL_RE.search(text):
                errors.append(f"Suspicious >=32-hex-char string literal in: {rel}")
            if CHMOD_CALL_RE.search(text):
                errors.append(f"Forbidden chmod/fchmod/fchmodat call in: {rel}")

        # 6. GPL-2.0 isolation: non-doc code/scripts/Makefile outside GPL dirs must not reference them
        in_gpl_dir = any(rel.startswith(f"{d}/") for d in active_gpl_dirs)
        if (
            not in_gpl_dir
            and rel != "scripts/check_repo_hygiene.py"
            and (fp.suffix in {".c", ".cc", ".cpp", ".h", ".hpp", ".sh", ".py"} or fp.name in SPDX_REQUIRED_NAMES)
        ):
            if dyn_gpl_ref_re.search(text):
                errors.append(f"GPL-2.0 isolation violation (references GPL-isolated dir): {rel}")

        # 7. Mere-aggregation gate: GPL-isolated Makefiles must build standalone executables only
        if in_gpl_dir and fp.name in SPDX_REQUIRED_NAMES:
            for ln in text.splitlines():
                if ln.lstrip().startswith("#"):
                    continue
                if LIB_BUILD_RE.search(ln):
                    errors.append(f"Mere-aggregation violation (library build rule) in: {rel}")
                    break

        # 8. VPU proprietary SDK / static LGPL linkage guard in vpu-stateless/
        if (
            rel.startswith("vpu-stateless/")
            and (fp.suffix in {".c", ".h", ".sh", ".py"} or fp.name in SPDX_REQUIRED_NAMES)
        ):
            if VPU_PROP_OR_STATIC_LGPL_RE.search(text):
                errors.append(f"Forbidden proprietary VPU header or static LGPL link in: {rel}")

        # 9. NPU proprietary SDK / closed compiler reference guard in npu-nnrt/ and npu-timvx-aot/
        if (
            (rel.startswith("npu-nnrt/") or rel.startswith("npu-timvx-aot/"))
            and (fp.suffix in {".c", ".cc", ".cpp", ".h", ".hpp", ".sh", ".py"} or fp.name in SPDX_REQUIRED_NAMES)
        ):
            if NPU_PROP_RE.search(text) or VPU_PROP_OR_STATIC_LGPL_RE.search(text):
                errors.append(f"Forbidden proprietary NPU/VPU header or closed compiler ref in: {rel}")

    return {
        "passed": len(errors) == 0,
        "root": str(root),
        "checked_files": checked_files,
        "spdx_checked": spdx_checked,
        "error_count": len(errors),
        "errors": errors,
    }


def _copy_clean_tree(src: Path, dst: Path) -> None:
    def _ignore(_cur: str, names: list[str]) -> set[str]:
        return {n for n in names if n in SKIP_DIRS}

    shutil.copytree(src, dst, ignore=_ignore, symlinks=True)


def _git_commit_fixture(
    repo_dir: Path,
    filename: str,
    content: str,
    msg: str,
    *,
    author_email: str,
    committer_email: str,
) -> str:
    env = dict(os.environ)
    env.update({
        "GIT_AUTHOR_NAME": "Test Bot",
        "GIT_AUTHOR_EMAIL": author_email,
        "GIT_COMMITTER_NAME": "Test Bot",
        "GIT_COMMITTER_EMAIL": committer_email,
        "GIT_AUTHOR_DATE": "1764806400 +0000",
        "GIT_COMMITTER_DATE": "1764806400 +0000",
    })
    (repo_dir / filename).write_text(content, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", filename], check=True, env=env)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-q", "-m", msg], check=True, env=env)
    return subprocess.check_output(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"], text=True, env=env
    ).strip().lower()


def _init_git_fixture(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "-C", str(repo_dir), "init", "-q"], check=True)


def run_dco_self_tests(scratch: Path) -> list[dict]:
    """Run positive and negative DCO + noreply email self-tests in isolated git dirs."""
    cases: list[dict] = []
    good_nr = "ci-bot" + "@" + "users.noreply.github.com"
    good_nr_id = "123456+ci-bot" + "@" + "users.noreply.github.com"
    bad_priv = "personal.secret.local" + "@" + "example.invalid"
    spoof_1 = "ci-bot" + "@" + "evil-users.noreply.github.com"
    spoof_2 = "ci-bot" + "@" + "users.noreply.github.com.invalid"

    def assert_no_email_leak(rep: dict, *secret_emails: str) -> None:
        blob = json.dumps(rep)
        for em in secret_emails:
            if em in blob or em.split("@", 1)[0] in blob:
                raise AssertionError(f"DCO report leaked email text: {blob}")

    # 1. Positive: valid noreply author/committer/SoB (both username and id+username)
    d = scratch / "dco_valid_noreply"
    _init_git_fixture(d)
    _git_commit_fixture(
        d, "a.txt", "1\n",
        f"feat: valid noreply\n\nSigned-off-by: Test Bot <{good_nr}>\n",
        author_email=good_nr, committer_email=good_nr,
    )
    _git_commit_fixture(
        d, "b.txt", "2\n",
        f"feat: numeric id noreply\n\nSigned-off-by: Test Bot <{good_nr_id}>\n",
        author_email=good_nr_id, committer_email=good_nr_id,
    )
    rep = check_dco_history(d)
    if not rep["passed"] or rep["commits_checked"] != 2 or rep["noreply_compliant"] != 2:
        raise AssertionError(f"dco_valid_noreply failed: {rep}")
    cases.append({"case": "dco_valid_noreply_pass", "caught": True, "errors": 0})
    shutil.rmtree(d)

    # 2. Negative: missing Signed-off-by even with valid noreply author/committer
    d = scratch / "dco_missing_sob"
    _init_git_fixture(d)
    _git_commit_fixture(
        d, "a.txt", "1\n", "chore: missing signoff\n",
        author_email=good_nr, committer_email=good_nr,
    )
    rep = check_dco_history(d)
    if rep["passed"] or not any("Missing valid Signed-off-by" in e for e in rep["errors"]):
        raise AssertionError(f"dco_missing_sob not caught: {rep}")
    cases.append({"case": "dco_missing_sob", "caught": True, "errors": len(rep["errors"])})
    shutil.rmtree(d)

    # 3. Negative: malformed extra Signed-off-by line
    d = scratch / "dco_malformed_sob"
    _init_git_fixture(d)
    _git_commit_fixture(
        d, "a.txt", "1\n",
        f"chore: bad line\n\nSigned-off-by: Test Bot <{good_nr}>\nSigned-off-by: broken\n",
        author_email=good_nr, committer_email=good_nr,
    )
    rep = check_dco_history(d)
    if rep["passed"] or not any("Malformed Signed-off-by" in e for e in rep["errors"]):
        raise AssertionError(f"dco_malformed_sob not caught: {rep}")
    cases.append({"case": "dco_malformed_sob", "caught": True, "errors": len(rep["errors"])})
    shutil.rmtree(d)

    # 4. Negative: non-noreply author / committer / SoB / mixed SoB / spoofed domains
    neg_matrix = [
        ("dco_non_noreply_author", bad_priv, good_nr, [good_nr], "Non-noreply author email"),
        ("dco_non_noreply_committer", good_nr, bad_priv, [good_nr], "Non-noreply committer email"),
        ("dco_non_noreply_sob", good_nr, good_nr, [bad_priv], "Non-noreply Signed-off-by email"),
        ("dco_mixed_sob_leak", good_nr, good_nr, [good_nr, bad_priv], "Non-noreply Signed-off-by email"),
        ("dco_spoofed_prefix_domain", spoof_1, good_nr, [good_nr], "Non-noreply author email"),
        ("dco_spoofed_suffix_domain", good_nr, good_nr, [spoof_2], "Non-noreply Signed-off-by email"),
    ]
    for cname, ae, ce, sobs, expect in neg_matrix:
        d = scratch / cname
        _init_git_fixture(d)
        trailers = "\n".join(f"Signed-off-by: Test Bot <{em}>" for em in sobs)
        _git_commit_fixture(
            d, "a.txt", "1\n", f"chore: {cname}\n\n{trailers}\n",
            author_email=ae, committer_email=ce,
        )
        rep = check_dco_history(d)
        if rep["passed"] or not any(expect in e for e in rep["errors"]):
            raise AssertionError(f"{cname} not caught: {rep}")
        assert_no_email_leak(rep, bad_priv, spoof_1, spoof_2)
        cases.append({"case": cname, "caught": True, "errors": len(rep["errors"])})
        shutil.rmtree(d)

    # 5. Positive + Negative: --strict-dco-since & legacy hash allowlist semantics
    d = scratch / "dco_strict_since"
    _init_git_fixture(d)
    c1 = _git_commit_fixture(
        d, "a.txt", "1\n",
        f"chore: legacy base\n\nSigned-off-by: Test Bot <{bad_priv}>\n",
        author_email=bad_priv, committer_email=bad_priv,
    )
    c2 = _git_commit_fixture(
        d, "b.txt", "2\n",
        f"feat: new noreply\n\nSigned-off-by: Test Bot <{good_nr}>\n",
        author_email=good_nr, committer_email=good_nr,
    )
    # Without since/allowlist, legacy commit fails closed
    rep_fail = check_dco_history(d)
    if rep_fail["passed"]:
        raise AssertionError(f"unlisted legacy commit should fail: {rep_fail}")
    assert_no_email_leak(rep_fail, bad_priv)
    # With exact legacy allowlist hash, c1 exempt & c2 verified
    rep_allow = check_dco_history(d, legacy_commits=frozenset({c1}))
    if not rep_allow["passed"] or rep_allow["legacy_exempt_commits"] != 1 or rep_allow["noreply_compliant"] != 1:
        raise AssertionError(f"legacy allowlist should pass c1+c2: {rep_allow}")
    # With --strict-dco-since c1, c1 exempt & c2 verified
    rep_since_ok = check_dco_history(d, strict_dco_since=c1)
    if not rep_since_ok["passed"] or rep_since_ok["legacy_exempt_commits"] != 1:
        raise AssertionError(f"strict_dco_since={c1} should pass c1+c2: {rep_since_ok}")
    # With --no-legacy-dco-allowlist, c1 fails closed
    rep_noleg = check_dco_history(d, allow_legacy_baseline=False)
    if rep_noleg["passed"]:
        raise AssertionError(f"allow_legacy_baseline=False should reject c1: {rep_noleg}")
    # Invalid --strict-dco-since fails closed
    rep_badref = check_dco_history(d, strict_dco_since="nonexistent_ref_xyz")
    if rep_badref["passed"] or not any("Invalid --strict-dco-since" in e for e in rep_badref["errors"]):
        raise AssertionError(f"invalid strict_dco_since should fail: {rep_badref}")
    # Adding a new non-noreply commit c3 after c1 must FAIL under both allowlist and strict_dco_since
    c3 = _git_commit_fixture(
        d, "c.txt", "3\n",
        f"chore: regression non-noreply\n\nSigned-off-by: Test Bot <{bad_priv}>\n",
        author_email=bad_priv, committer_email=bad_priv,
    )
    rep_c3_allow = check_dco_history(d, legacy_commits=frozenset({c1}))
    rep_c3_since = check_dco_history(d, strict_dco_since=c1)
    rep_c3_since_override = check_dco_history(d, strict_dco_since=c2, legacy_commits=frozenset({c1, c3}))
    if rep_c3_allow["passed"] or rep_c3_since["passed"] or rep_c3_since_override["passed"]:
        raise AssertionError("new non-noreply commit c3 was NOT blocked")
    assert_no_email_leak(rep_c3_allow, bad_priv)
    assert_no_email_leak(rep_c3_since, bad_priv)
    cases.append({"case": "dco_strict_since_and_legacy_allowlist", "caught": True, "errors": 0})
    shutil.rmtree(d)

    # 6. Negative: allowlisted hash with missing Signed-off-by is STILL rejected
    d = scratch / "dco_legacy_missing_sob"
    _init_git_fixture(d)
    c_nosob = _git_commit_fixture(
        d, "a.txt", "1\n", "chore: legacy no signoff\n",
        author_email=bad_priv, committer_email=bad_priv,
    )
    rep_nosob = check_dco_history(d, legacy_commits=frozenset({c_nosob}))
    if rep_nosob["passed"] or not any("Missing valid Signed-off-by" in e for e in rep_nosob["errors"]):
        raise AssertionError(f"allowlisted commit without SoB must fail: {rep_nosob}")
    cases.append({"case": "dco_legacy_missing_sob_blocked", "caught": True, "errors": len(rep_nosob["errors"])})
    shutil.rmtree(d)

    return cases


def run_negative_self_test(repo_root: Path, work_dir: Path) -> dict:
    """Run isolated negative hygiene & DCO mutation self-tests on NVMe scratch."""
    work_dir.mkdir(parents=True, exist_ok=True)
    scratch = Path(tempfile.mkdtemp(prefix="ud_hyg_selftest_", dir=str(work_dir)))
    cases: list[dict] = []

    def expect_fail(name: str, expected_substr: str, mutate_fn) -> None:
        case_dir = scratch / name
        _copy_clean_tree(repo_root, case_dir)
        mutate_fn(case_dir)
        rep = check_hygiene(case_dir)
        matched = any(expected_substr in e for e in rep["errors"])
        if rep["passed"] or not matched:
            raise AssertionError(
                f"Negative mutation '{name}' was NOT caught (expected '{expected_substr}'): {rep}"
            )
        cases.append({"case": name, "caught": True, "errors": len(rep["errors"])})
        shutil.rmtree(case_dir)

    try:
        expect_fail(
            "missing_spdx",
            "Missing SPDX-License-Identifier",
            lambda d: (d / "scripts/bad_no_spdx.py").write_text("print('hi')\n", encoding="utf-8"),
        )
        expect_fail(
            "gpl_spdx_leak",
            "GPL SPDX leaked outside",
            lambda d: (d / "open-batterysecret/src/bad_gpl.c").write_text(
                "/* SPDX-License-Identifier: GPL-2.0-only */\nint x = 0;\n", encoding="utf-8"
            ),
        )
        expect_fail(
            "forbidden_bin",
            "Forbidden binary/key artifact",
            lambda d: (d / "open-batterysecret/fake.bin").write_bytes(b"BIN"),
        )
        expect_fail(
            "forbidden_so_versioned",
            "Forbidden binary/key artifact",
            lambda d: (d / "open-batterysecret/libfake.so.1").write_bytes(b"ELF"),
        )
        expect_fail(
            "nul_byte",
            "NUL byte",
            lambda d: (d / "open-batterysecret/disguised.txt").write_bytes(b"a\x00b"),
        )
        expect_fail(
            "host_home_leak",
            "Host home path leak",
            lambda d: (d / "open-batterysecret/leak.txt").write_text(
                "/" + "home/alice/leak\n", encoding="utf-8"
            ),
        )
        expect_fail(
            "middle_dot",
            "Forbidden U+00B7",
            lambda d: (d / "open-batterysecret/dot.txt").write_text(
                f"a{MIDDLE_DOT}b\n", encoding="utf-8"
            ),
        )
        expect_fail(
            "prod_chmod_call",
            "Forbidden chmod/fchmod/fchmodat",
            lambda d: (d / "open-batterysecret/src/bad_chmod.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 */\nvoid f(int fd){ fchmod(fd, 0600); }\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "hardcoded_16b_array",
            "Suspicious >=16-byte hardcoded array",
            lambda d: (d / "open-batterysecret/src/bad_key.c").write_text(
                "/* SPDX-License-Identifier: Apache-2.0 */\n"
                "static const uint8_t k[16] = {"
                + ", ".join(f"0x{i:02x}" for i in range(16))
                + "};\n",
                encoding="utf-8",
            ),
        )
        expect_fail(
            "hardcoded_32hex_str",
            "Suspicious >=32-hex-char string literal",
            lambda d: (d / "open-batterysecret/src/bad_hex.c").write_text(
                '/* SPDX-License-Identifier: Apache-2.0 */\nstatic const char *s = "'
                + ("a1" * 16) + '";\n',
                encoding="utf-8",
            ),
        )
        expect_fail(
            "symlink_in_repo",
            "Forbidden symlink",
            lambda d: os.symlink("README.md", d / "bad_link.md"),
        )
        expect_fail(
            "gpl_isolation_ref",
            "GPL-2.0 isolation violation",
            lambda d: (d / "open-batterysecret/src/bad_ref.c").write_text(
                '/* SPDX-License-Identifier: Apache-2.0 */\n#include "mipc_proto.h"\n',
                encoding="utf-8",
            ),
        )
        cases.extend(run_dco_self_tests(scratch))
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)

    return {"passed": True, "mutation_cases_caught": len(cases), "cases": cases}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run xiaomi-xring-o1-user-drivers repository hygiene audit.")
    ap.add_argument("--root", default=".", help="Repository root directory.")
    ap.add_argument("--check-dco", action="store_true", help="Verify Signed-off-by DCO and noreply emails in full git log.")
    ap.add_argument("--dco-range", help="Optional git revision range for --check-dco.")
    ap.add_argument(
        "--strict-dco-since",
        help="Require @users.noreply.github.com for every commit strictly after this revision.",
    )
    ap.add_argument(
        "--no-legacy-dco-allowlist",
        action="store_true",
        help="Disable the frozen legacy commit-hash baseline and require noreply across all checked commits.",
    )
    ap.add_argument("--self-test", action="store_true", help="Run isolated negative hygiene and DCO self-tests.")
    ap.add_argument(
        "--work-dir",
        help="NVMe scratch directory for --self-test (default: <root>/.build_tmp).",
    )
    ap.add_argument("--require-noreply", action="store_true", help="Also require @users.noreply.github.com on author, committer, and Signed-off-by.")
    ap.add_argument("--json-out", help="Optional path to write JSON report.")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    report = check_hygiene(root)
    if args.check_dco:
        dco = check_dco_history(
            root,
            args.dco_range,
            strict_dco_since=args.strict_dco_since,
            allow_legacy_baseline=not args.no_legacy_dco_allowlist,
            require_noreply=args.require_noreply,
        )
        report["dco"] = dco
        if not dco["passed"]:
            report["passed"] = False
            report["errors"].extend(dco["errors"])
            report["error_count"] = len(report["errors"])
    if args.self_test:
        if not report["passed"]:
            payload = json.dumps(report, indent=2) + "\n"
            if args.json_out:
                Path(args.json_out).write_text(payload, encoding="utf-8")
            print(payload, end="")
            return 1
        wdir = Path(args.work_dir).resolve() if args.work_dir else (root / ".build_tmp")
        wstr = str(wdir)
        if wstr == "/tmp" or wstr.startswith("/tmp/") or wstr == "/dev/shm" or wstr.startswith("/dev/shm/"):
            raise SystemExit("Refusing to use /tmp or /dev/shm; pass an NVMe --work-dir.")
        report["self_test"] = run_negative_self_test(root, wdir)
    payload = json.dumps(report, indent=2) + "\n"
    if args.json_out:
        Path(args.json_out).write_text(payload, encoding="utf-8")
    print(payload, end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
