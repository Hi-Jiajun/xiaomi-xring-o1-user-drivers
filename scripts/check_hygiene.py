#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Public repository CI hygiene & DCO 1.1 gate for Hi-Jiajun/xiaomi-xring-o1-user-drivers."""
from __future__ import annotations

import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path

sys.dont_write_bytecode = True

FORBIDDEN_EXTS = (
    ".so", ".ko", ".img", ".erofs", ".hap", ".apk", ".ta", ".bin", ".fw",
    ".wmfw", ".mbn", ".dtb", ".dtbo", ".aml", ".o", ".a", ".pyc", ".pyo",
    ".key", ".keys", ".pem", ".der", ".p12", ".pfx", ".ttf", ".otf", ".sdf",
    ".zip", ".tar", ".gz", ".xz", ".zst", ".7z", ".rar", ".elf", ".exe", ".dll",
)
IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".bmp", ".gif", ".ico")
BAT_EXTS = (".bat", ".cmd")
ALLOW_DOC_IMAGES = False
FORBID_GPL_SPDX = True
ALLOW_LINUX_SYSCALL_NOTE = True
ALLOW_GPL_DIRS = ("modem-" + "gpl2", "vpu-enc-" + "gpl2",)
ALLOW_GPL_FILES = ()

RX_HOST_HOME = re.compile(
    r"(?<![A-Za-z0-9_./-])/home/(?!(?:runner|ubuntu|user|debian|paeonia|paeoniaos|uniohos|builder|dev|yourname)(?![A-Za-z0-9._-])|<)[A-Za-z0-9._-]+"
)
RX_MACOS_HOME = re.compile(
    r"(?<![A-Za-z0-9_./-])/Users/(?!(?:runner|user|yourname|currentUser)(?![A-Za-z0-9._-])|<)[A-Za-z0-9._-]+"
)
RX_PRIV_KEY = re.compile(r"-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY(?: BLOCK)?-----")
RX_TOKEN = re.compile(
    r"\b(?:gh[pous]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35})\b"
)
RX_EN_ZH_SWITCHER_LINK = re.compile(r"\[简体中文\]\([^)]+\.zh-CN\.md\)|^\s*text:\s*\x22简体中文\x22\s*$", re.M)
RX_CJK = re.compile(r"[\u4e00-\u9fff]")
RX_BAT_CHCP_65001 = re.compile(r'(?:^|[\s&|(@\\])"?chcp(?:\.com)?"?\s+65001\b', re.I | re.M)
RX_BAT_SET_P = re.compile(r"(?:^|[\s&|(@])set\s*/p\b", re.I)
RX_BAT_CARET = re.compile(r"\^[()&|<>%]")


def _extract_spdx(text: str) -> list[str]:
    tok = "SPDX-License-Identifier:"
    last_pos = text.rfind(tok)
    if last_pos == -1:
        return []
    nl_after = text.find("\n", last_pos)
    prefix_text = text[:nl_after + 1] if nl_after != -1 else text

    out: list[str] = []
    in_c_block = False
    in_html_block = False

    def collect(seg: str) -> None:
        pos = 0
        while True:
            idx = seg.find(tok, pos)
            if idx == -1:
                break
            expr = seg[idx + len(tok):].split("*/", 1)[0].split("-->", 1)[0].strip()
            if expr:
                out.append(expr)
            pos = idx + len(tok)

    for ln in prefix_text.splitlines():
        n = len(ln)
        i = 0
        in_sq = False
        in_dq = False
        esc = False
        stripped = ln.lstrip()
        if not in_c_block and not in_html_block:
            if stripped.startswith(tok):
                collect(stripped)
                continue
            if re.match(r"^REM(?:\s|$)", stripped, re.IGNORECASE):
                collect(stripped)
                continue
        while i < n:
            if in_c_block:
                end = ln.find("*/", i)
                if end == -1:
                    collect(ln[i:])
                    break
                collect(ln[i:end])
                in_c_block = False
                i = end + 2
                continue
            if in_html_block:
                end = ln.find("-->", i)
                if end == -1:
                    collect(ln[i:])
                    break
                collect(ln[i:end])
                in_html_block = False
                i = end + 3
                continue
            ch = ln[i]
            if in_sq or in_dq:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif in_sq and ch == "'":
                    in_sq = False
                elif in_dq and ch == '"':
                    in_dq = False
                i += 1
                continue
            if ch == "'":
                in_sq = True
                i += 1
                continue
            if ch == '"':
                in_dq = True
                i += 1
                continue
            if ln.startswith("/*", i):
                in_c_block = True
                i += 2
                continue
            if ln.startswith("<!--", i):
                in_html_block = True
                i += 4
                continue
            if ln.startswith("//", i) or ch == "#" or ch == ";" or ln.startswith("--", i):
                collect(ln[i:])
                break
            i += 1
    return out


def _is_gpl_violation(expr: str) -> bool:
    s = expr.strip().rstrip("*/").strip()
    if not re.search(r"\b(?:L?GPL|AGPL)-(?:1|2|3)\.[0-9]", s, re.I):
        return False
    tokens = re.findall(r"\(|\)|[^\s()]+", s)
    pos = 0

    def peek() -> str | None:
        return tokens[pos] if pos < len(tokens) else None

    def consume() -> str:
        nonlocal pos
        t = tokens[pos]
        pos += 1
        return t

    def parse_or() -> bool:
        ok = parse_and()
        while (p := peek()) is not None and p.upper() == "OR":
            consume()
            ok = parse_and() or ok
        return ok

    def parse_and() -> bool:
        ok = parse_atom()
        while (p := peek()) is not None and p.upper() == "AND":
            consume()
            ok = parse_atom() and ok
        return ok

    def parse_atom() -> bool:
        p = peek()
        if p is None:
            return False
        if p == "(":
            consume()
            v = parse_or()
            if peek() == ")":
                consume()
            return v
        lic = consume()
        exc = ""
        if (nxt := peek()) is not None and nxt.upper() == "WITH":
            consume()
            if peek() is not None and peek() != ")":
                exc = consume()
        if re.match(r"^(?:L?GPL|AGPL)-(?:1|2|3)\.[0-9]", lic, re.I):
            return bool(
                ALLOW_LINUX_SYSCALL_NOTE
                and re.match(r"^GPL-2\.0(?:$|[-+])", lic, re.I)
                and exc == "Linux-syscall-note"
            )
        return bool(re.match(r"^(?:Apache-2\.0|MIT|BSD-[23]-Clause|ISC|CC0-1\.0|BSL-1\.0|Zlib|Unlicense|CC-BY-4\.0|OFL-1\.1)$", lic, re.I))

    ok_without_gpl = parse_or()
    if pos < len(tokens):
        return True
    return not ok_without_gpl


def _audit_bat(rel: str, raw: bytes) -> list[str]:
    errs: list[str] = []
    if raw.startswith(b"\xef\xbb\xbf"):
        errs.append(f"bat_utf8_bom:{rel}")
    if any(b > 0x7F for b in raw):
        errs.append(f"bat_non_ascii:{rel}")
    idx = 0
    n = len(raw)
    lone = False
    while idx < n:
        ch = raw[idx]
        if ch == 0x0D:
            if idx + 1 < n and raw[idx + 1] == 0x0A:
                idx += 2
                continue
            lone = True
            break
        if ch == 0x0A:
            lone = True
            break
        idx += 1
    if lone:
        errs.append(f"bat_non_crlf:{rel}")
    txt = raw.decode("ascii", errors="ignore")
    if RX_BAT_CHCP_65001.search(txt):
        errs.append(f"bat_chcp_65001:{rel}")
    for ln in txt.splitlines():
        if RX_BAT_SET_P.search(ln):
            for q in re.findall(r'"([^"]*)"', ln):
                if RX_BAT_CARET.search(q):
                    errs.append(f"bat_set_p_caret:{rel}")
                    break
            else:
                continue
            break
    return errs


def _detect_symlink_dir_cycles(smap: dict[str, str]) -> list[str]:
    if not smap:
        return []
    adj: dict[str, set[str]] = {}

    def add_ancestors(node: str) -> None:
        cur = node
        while cur and cur != ".":
            parent = posixpath.dirname(cur) or "."
            adj.setdefault(parent, set()).add(cur)
            if parent == ".":
                break
            cur = parent

    for rel, raw_tgt in smap.items():
        clean_t = raw_tgt.strip("\r\n")
        if not clean_t or clean_t.startswith("/") or clean_t.startswith("~"):
            continue
        norm = posixpath.normpath(posixpath.join(posixpath.dirname(rel), clean_t))
        if norm == ".." or norm.startswith("../"):
            continue
        add_ancestors(rel)
        adj.setdefault(rel, set()).add(norm)
        if norm != ".":
            add_ancestors(norm)

    color: dict[str, int] = {}
    cycles: list[str] = []

    def dfs(u: str) -> None:
        color[u] = 1
        for v in sorted(adj.get(u, ())):
            st = color.get(v, 0)
            if st == 1:
                cycles.append(f"{u}->{v}")
            elif st == 0:
                dfs(v)
        color[u] = 2

    for node in sorted(adj):
        if color.get(node, 0) == 0:
            dfs(node)
    return cycles


def _validate_symlink(rel: str, target: str, file_set: set[str], dir_set: set[str], smap: dict[str, str]) -> str | None:
    cur_rel = rel
    cur_tgt = target.strip("\r\n")
    if not cur_tgt:
        return f"symlink_escape:{rel}->empty"
    visited = {rel}
    for _hop in range(16):
        if cur_tgt.startswith("/") or cur_tgt.startswith("~"):
            return f"symlink_escape:{rel}->{cur_tgt}"
        norm = posixpath.normpath(posixpath.join(posixpath.dirname(cur_rel), cur_tgt))
        if norm == ".." or norm.startswith("../"):
            return f"symlink_escape:{rel}->{cur_tgt}"
        if norm == "." or rel.startswith(norm + "/"):
            return f"symlink_escape:{rel}->{cur_tgt}"
        if norm not in file_set and norm not in dir_set:
            return f"broken_symlink:{rel}->{cur_tgt}"
        if norm in smap:
            if norm in visited:
                return f"symlink_escape:{rel}->cycle:{norm}"
            visited.add(norm)
            cur_rel = norm
            cur_tgt = smap[norm].strip("\r\n")
            continue
        return None
    return f"symlink_escape:{rel}->max_hops"


def main() -> int:
    root = Path(__file__).resolve().parents[1]
    raw_list = subprocess.check_output(["git", "-C", str(root), "ls-files", "-z"])
    files = [x.decode("utf-8") for x in raw_list.split(b"\x00") if x]
    file_set = set(files)
    dir_set = {"."}
    smap: dict[str, str] = {}
    for rel in files:
        parts = rel.split("/")
        for i in range(1, len(parts)):
            dir_set.add("/".join(parts[:i]))
        p = root / rel
        if p.is_symlink():
            smap[rel] = os.readlink(p)

    gpl_dirs = set(ALLOW_GPL_DIRS)
    issues: list[str] = []
    for cyc in _detect_symlink_dir_cycles(smap):
        issues.append(f"symlink_dir_cycle:{cyc}")
    for rel in files:
        p = root / rel
        if p.is_symlink():
            err = _validate_symlink(rel, smap[rel], file_set, dir_set, smap)
            if err:
                issues.append(err)
            continue
        if not p.is_file():
            continue
        ext = p.suffix.lower()
        if ext in FORBIDDEN_EXTS or ".so." in p.name.lower():
            issues.append(f"forbidden_ext:{rel}")
            continue
        if ext in IMAGE_EXTS:
            if not (ALLOW_DOC_IMAGES and rel.startswith(("docs/", "brand/", "assets/"))):
                issues.append(f"forbidden_image:{rel}")
            continue
        raw = p.read_bytes()
        if b"\x00" in raw:
            issues.append(f"binary_nul:{rel}")
            continue
        if ext in BAT_EXTS:
            issues.extend(_audit_bat(rel, raw))
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            issues.append(f"non_utf8:{rel}")
            continue
        is_self_gate = rel in ("scripts/check_hygiene.py", "scripts/check_repo_hygiene.py")
        if not is_self_gate:
            if RX_HOST_HOME.search(txt) or RX_MACOS_HOME.search(txt):
                issues.append(f"host_home:{rel}")
            if RX_PRIV_KEY.search(txt) or RX_TOKEN.search(txt):
                issues.append(f"secret_or_key:{rel}")
            if FORBID_GPL_SPDX and rel not in ALLOW_GPL_FILES and not any(rel.startswith(d + "/") for d in gpl_dirs):
                if any(_is_gpl_violation(e) for e in _extract_spdx(txt)):
                    issues.append(f"gpl_in_permissive:{rel}")
        if rel.endswith(".md") and not (rel.endswith(".zh-CN.md") or "/zh/" in rel or rel.startswith("docs/zh/")):
            body_checked = RX_EN_ZH_SWITCHER_LINK.sub("", txt)
            if RX_CJK.search(body_checked):
                issues.append(f"cjk_in_en_md:{rel}")

    base_ref = os.environ.get("GITHUB_BASE_REF", "").strip()
    rev_range = f"origin/{base_ref}..HEAD" if base_ref else "HEAD~20..HEAD"
    try:
        revs = subprocess.check_output(
            ["git", "-C", str(root), "rev-list", "--no-merges", rev_range],
            stderr=subprocess.DEVNULL,
            text=True,
        ).splitlines()
    except subprocess.CalledProcessError:
        revs = subprocess.check_output(
            ["git", "-C", str(root), "rev-list", "--no-merges", "--all"],
            text=True,
        ).splitlines()
    for rev in revs:
        if not rev.strip():
            continue
        body = subprocess.check_output(["git", "-C", str(root), "show", "-s", "--format=%B", rev], text=True)
        if not re.search(r"^Signed-off-by:[ \t]+.+[ \t]+<[^<>\s@]+@[^<>\s@.]+(?:\.[^<>\s@.]+)+>[ \t\r]*$", body, re.M):
            issues.append(f"missing_dco:{rev[:12]}")

    if issues:
        for item in issues[:30]:
            print(f"HYGIENE_FAIL: {item}", file=sys.stderr)
        return 1
    print(f"HYGIENE_PASS repo=Hi-Jiajun/xiaomi-xring-o1-user-drivers scanned={len(files)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
