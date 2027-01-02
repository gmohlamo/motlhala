"""Reconstruct files written via shell/PowerShell/SQL/encoding commands in logs (zero dependencies).

Supports:
- Multi-line heredocs (`cat << 'EOF' > /path`, `cat > /path << EOF`, `tee [-a] /path << EOF`, `sudo tee`)
- Chained decoder pipelines (`echo/printf <data> | base64 -d [| base64 -d | gzip -d | xxd -r | tr -d ...] > /path`,
  `base64 -d <<< <b64> [| ...] > /path`, `openssl base64 -d`, `gunzip`/`zcat`, `[sudo] tee [-a]`)
- Deeply nested Base64 layers (layer-by-layer pre-substitution decoding up to depth 10)
- Outer-layer redirects of deeply-decoded shell stdout (`... | sh >> /path`, `sh -c '...' > /path`,
  `( ... ) > /path`, `echo "$(...)" >> /path`)
- PowerShell Base64 & UTF-8 text writes (`WriteAllBytes`, `WriteAllText`/`AppendAllText` with optional
  encoding arg, `Set-Content`/`Add-Content`/`Out-File` with flags like `-Encoding utf8`, here-strings `@'...'@`)
- Shell `echo` / `printf` (including `printf '%s\\n'`, `printf '%b'`, `\\xNN`, `\\uXXXX`, octal escapes,
  multi-line quoted strings, unquoted multi-word `echo`) redirected (`>`, `>>`) or piped to `[sudo] tee [-a]`
- MySQL / binlog SQL file writes (`SELECT FROM_BASE64(...) / UNHEX(...) / '...' INTO OUTFILE|DUMPFILE '...'`)

All exported files are written with path-traversal neutralization and mode `0o644`
strictly inside the chosen output directory alongside `manifest.csv` and `manifest.json`.
"""

from __future__ import annotations

import base64
import csv
from dataclasses import dataclass, field
import gzip
import hashlib
import json
import os
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple
import urllib.parse
import zlib

from . import mitre_attack, payloads
from .trace_rules import Finding, TraceEvent

_IGNORED_PATHS: Set[str] = {
    "/dev/null",
    "/dev/stdout",
    "/dev/stderr",
    "/dev/stdin",
    "/dev/tty",
    "nul",
    "$null",
}

_MAX_EVAL_DEPTH = 10

_RE_HEREDOC_A = re.compile(
    r"\b(?:cat|(?:sudo\s+)?tee)\b[^\n]*?<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\1[^\n]*?(>>?|-a\s+)\s*(['\"]?)([^\s'\"`;&|<>]+)\4",
    re.IGNORECASE,
)
_RE_HEREDOC_B = re.compile(
    r"\b(?:cat|(?:sudo\s+)?tee)\b[^\n]*?(>>?|-a\s+)\s*(['\"]?)([^\s'\"`;&|<>]+)\2[^\n]*?<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\4",
    re.IGNORECASE,
)
_RE_HEREDOC_TEE_A = re.compile(
    r"\b(?:sudo\s+)?tee\b(?:\s+-[ip]+)*\s+(['\"]?)([^\s'\"`;&|<>-][^\s'\"`;&|<>]*)\1\s*<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\3",
    re.IGNORECASE,
)
_RE_HEREDOC_TEE_B = re.compile(
    r"\b(?:sudo\s+)?tee\b[^\n]*?<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\1(?:\s+-[ip]+)*\s+(['\"]?)([^\s'\"`;&|<>-][^\s'\"`;&|<>]*)\3",
    re.IGNORECASE,
)
_RE_PS_WRITE_B64 = re.compile(
    r"\[(?:System\.)?IO\.File\]::WriteAllBytes\(\s*(['\"])([^'\"]+)\1\s*,\s*\[(?:System\.)?Convert\]::FromBase64String\(\s*(['\"])([A-Za-z0-9+/=\s]+)\3\s*\)\s*\)",
    re.IGNORECASE,
)
_RE_PS_WRITE_TEXT = re.compile(
    r"\[(?:System\.)?IO\.File\]::(WriteAllText|AppendAllText)\(\s*(['\"])([^'\"]+)\2\s*,\s*(['\"])(.*?)\4(?:\s*,\s*[^)]+)?\s*\)",
    re.IGNORECASE | re.DOTALL,
)
_RE_PS_CONTENT_PV = re.compile(
    r"\b(Set-Content|Add-Content|Out-File)\b[^\n]*?-(?:Path|FilePath)\s+(['\"]?)([^\s'\"`;&|]+)\2[^\n]*?-Value\s+(['\"])(.*?)\4",
    re.IGNORECASE,
)
_RE_PS_CONTENT_VP = re.compile(
    r"\b(Set-Content|Add-Content|Out-File)\b[^\n]*?-Value\s+(['\"])(.*?)\2[^\n]*?-(?:Path|FilePath)\s+(['\"]?)([^\s'\"`;&|]+)\4",
    re.IGNORECASE,
)
_RE_PS_PIPE_CONTENT = re.compile(
    r"(['\"])(.*?)\1\s*\|\s*(Set-Content|Add-Content|Out-File)\b(?:\s+-(?:Encoding|NoNewline|Force|Confirm|WhatIf|Append|Width|InputObject|Delimiter)(?:\s+[^\s'\"`;&|]+)?)?\s*(?:-(?:Path|FilePath)\s+)?(?:\s+-(?:Encoding|NoNewline|Force|Append)(?:\s+[^\s'\"`;&|]+)?\s*)*(['\"]?)([^\s'\"`;&|-][^\s'\"`;&|]*)\4",
    re.IGNORECASE | re.DOTALL,
)
_RE_PS_HERESTRING_PIPE = re.compile(
    r"(?:@'\r?\n(.*?)\r?\n'@|@\"\r?\n(.*?)\r?\n\"@)\s*\|\s*(Set-Content|Add-Content|Out-File)\b(?:\s+-(?:Encoding|NoNewline|Force|Append)(?:\s+[^\s'\"`;&|]+)?)*\s+(?:-(?:Path|FilePath)\s+)?(['\"]?)([^\s'\"`;&|-][^\s'\"`;&|]*)\4",
    re.IGNORECASE | re.DOTALL,
)
_RE_SQL_B64_OUT = re.compile(
    r"\bSELECT\s+FROM_BASE64\(\s*'((?:\\.|''|[^'])*)'\s*\)\s+INTO\s+(?:OUTFILE|DUMPFILE)\s+'((?:\\.|''|[^'])+)'",
    re.IGNORECASE | re.DOTALL,
)
_RE_SQL_HEX_OUT = re.compile(
    r"\bSELECT\s+UNHEX\(\s*'([0-9a-fA-F\s]+)'\s*\)\s+INTO\s+(?:OUTFILE|DUMPFILE)\s+'((?:\\.|''|[^'])+)'",
    re.IGNORECASE | re.DOTALL,
)
_RE_SQL_STR_OUT = re.compile(
    r"\bSELECT\s+'((?:\\.|''|[^'])+)'\s+INTO\s+(?:OUTFILE|DUMPFILE)\s+'((?:\\.|''|[^'])+)'",
    re.IGNORECASE | re.DOTALL,
)
_RE_LOG_PREFIX = re.compile(
    r"^(?:\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)(?:\S+\s+)?(?:\S+\[\d+\]:\s+)?"
)
_RE_SHELL_INTERP = re.compile(
    r"^(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|dash|zsh)(?:\s+-[a-zA-Z]+)*$"
)
_RE_SHELL_DASH_C = re.compile(
    r"^(?:sudo\s+)?(?:/(?:usr/)?bin/)?(?:sh|bash|dash|zsh)\s+-[a-zA-Z]*c[a-zA-Z]*\s+([\s\S]+)$"
)
_RE_EVAL_CMD = re.compile(r"^(?:sudo\s+)?eval\s+([\s\S]+)$")
_RE_B64_HERESTR_CMD = re.compile(
    r"^(?:/(?:usr/)?bin/)?base64\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)\s*<<<\s*([\s\S]+)$",
    re.IGNORECASE,
)
_RE_B64_STAGE = re.compile(
    r"^(?:/(?:usr/)?bin/)?base64(?:\s+-[a-zA-Z]*[dD][a-zA-Z]*|\s+--decode)(?:\s+-[a-zA-Z0-9-]+)*$",
    re.IGNORECASE,
)
_RE_OPENSSL_B64_STAGE = re.compile(
    r"^(?:/(?:usr/)?bin/)?openssl\s+(?:enc\s+)?(?:-base64|-a)\b.*\s-d\b",
    re.IGNORECASE,
)
_RE_GZIP_STAGE = re.compile(
    r"^(?:/(?:usr/)?bin/)?(?:gzip\s+-[a-zA-Z]*d[a-zA-Z]*|gunzip|zcat)(?:\s+-[a-zA-Z]+)*$",
    re.IGNORECASE,
)
_RE_XXD_STAGE = re.compile(
    r"^(?:/(?:usr/)?bin/)?xxd(?:\s+-[a-zA-Z]*r[a-zA-Z]*)(?:\s+-[a-zA-Z]+)*$",
    re.IGNORECASE,
)
_RE_TR_DEL_STAGE = re.compile(
    r"^(?:/(?:usr/)?bin/)?tr\s+-d\s+(['\"]?)([^'\"]+)\1$",
    re.IGNORECASE,
)
_RE_CAT_STAGE = re.compile(r"^(?:/(?:usr/)?bin/)?cat(?:\s+-)?$", re.IGNORECASE)
_RE_TEE_STAGE = re.compile(
    r"^(?:sudo\s+)?(?:/(?:usr/)?bin/)?tee((?:\s+-[aip]+)*)\s+(['\"]?)([^\s'\"`;&|<>-]+[^\s'\"`;&|<>]*)\2(?:\s+2>(?:/dev/null|&1))?$",
    re.IGNORECASE,
)
_RE_TRAILING_DEV_NULL = re.compile(r"\s+\d*>\s*(?:/dev/null|&\d+)\s*$")
_RE_CSV_KV_SPLIT = re.compile(r"\s+\|\s+(?=[A-Za-z_][A-Za-z0-9_.-]*=)")
_RE_LEADING_KV = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]*=")
_RE_LEADING_CMD_PREFIX = re.compile(r"^(?:COMMAND|CMD)\s*[:=]\s*", re.IGNORECASE)
_RE_LEADING_SUDO = re.compile(
    r"^sudo(?:\s+-[A-Za-z]+(?:\s+\S+)?)*\s+(?=(?:/(?:usr/)?bin/)?(?:echo|printf|base64|sh|bash|dash|zsh|tee|eval)\b)",
    re.IGNORECASE,
)
_RE_EMBEDDED_SHELL_START = re.compile(
    r"\b(?:echo|printf|base64|bash|sh|dash|zsh|eval)\b",
    re.IGNORECASE,
)
_RE_STARTS_SHELL_KW = re.compile(
    r"^(?:(?:/(?:usr/)?bin/)?(?:echo|printf|base64|sh|bash|dash|zsh|eval)\b|\()",
    re.IGNORECASE,
)
# Lightweight embedded regex fallbacks for JSON/CEF/multi-command lines with trailing metadata
_RE_FB_B64_PIPE = re.compile(
    r"\b(?:echo|printf)(?:\s+-[enE]+|\s+--|\s+['\"]%[sb]\\?n?['\"])*\s+(['\"]?)([A-Za-z0-9+/=_\s-]{8,})\1\s*\|\s*(?:base64\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)|openssl\s+(?:enc\s+)?(?:-base64|-a)\b[^\n|]*-d)(?:\s+-[a-zA-Z]+)*\s*(?:(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\4|\|\s*(?:sudo\s+)?tee\s+(-a\s+)?(['\"]?)([^\s'\"`;&|<>]+)\7)",
    re.IGNORECASE,
)
_RE_FB_B64_HERESTR = re.compile(
    r"\bbase64\s+(?:-[a-zA-Z]*[dD][a-zA-Z]*|--decode)\s*<<<\s*(['\"]?)([A-Za-z0-9+/=_-]{8,})\1\s*(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\4",
    re.IGNORECASE,
)
_RE_FB_HEX_PIPE = re.compile(
    r"\b(?:echo|printf)(?:\s+-[enE]+|\s+--|\s+['\"]%[sb]\\?n?['\"])*\s+(['\"]?)([0-9a-fA-F\s]{4,})\1\s*\|\s*xxd\s+-r(?:\s+-p)?\s*(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\4",
    re.IGNORECASE,
)
_RE_FB_ECHO_TEE = re.compile(
    r"\b(echo|printf)((?:\s+-[enE]+)*)(?:\s+--)?"
    r"(?:\s+['\"]%([sb])(\\n)?['\"])?\s+"
    r"(?:'([^']*)'|\"((?:\\.|[^\"])*)\"|([^\s|;&<>]+))"
    r"(?:\s*\|\s*(?:sudo\s+)?tee\s+(-a\s+)?(['\"]?)([^\s'\"`;&|<>]+)\9|\s*(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\12)",
    re.IGNORECASE,
)


@dataclass
class RebuiltChunk:
    """Single write/append operation contributing to a reconstructed file."""

    ts: str
    event_id: int
    op: str  # "write" or "append"
    method: str
    byte_len: int
    preview: str


@dataclass
class RebuiltFile:
    """File reconstructed from chronological log write operations."""

    key: str
    host: str
    path: str
    content_bytes: bytes
    is_binary: bool
    sha256: str
    size_bytes: int
    first_seen: str
    last_seen: str
    write_count: int
    overwritten_versions: int
    methods: Tuple[str, ...]
    event_ids: Tuple[int, ...]
    mitre_tactics: str = ""
    mitre_techniques: str = ""
    mitre_urls: str = ""
    preview: str = ""
    chunks: List[RebuiltChunk] = field(default_factory=list)


def _is_valid_target_path(raw_path: str) -> bool:
    p = (raw_path or "").strip()
    if not p:
        return False
    low = p.lower()
    if low in _IGNORED_PATHS:
        return False
    if low.startswith(("/dev/tcp/", "/dev/udp/", "&", "http://", "https://")):
        return False
    if p.isdigit():
        return False
    # Ignore bare redirect fd artifacts like 2>&1
    if re.match(r"^\d+>&\d+$", p):
        return False
    return True


def _unescape_c(text: str) -> bytes:
    """Decode common backslash escapes (`\\n`, `\\t`, `\\r`, `\\\\`, `\\xNN`, `\\uXXXX`, `\\NNN`) into bytes."""
    out = bytearray()
    i = 0
    n = len(text)
    simple = {
        "n": 0x0A,
        "r": 0x0D,
        "t": 0x09,
        "a": 0x07,
        "b": 0x08,
        "f": 0x0C,
        "v": 0x0B,
        "\\": 0x5C,
        '"': 0x22,
        "'": 0x27,
    }
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt in simple:
                out.append(simple[nxt])
                i += 2
                continue
            if nxt == "x" and i + 3 < n:
                hx = text[i + 2 : i + 4]
                if re.match(r"^[0-9a-fA-F]{2}$", hx):
                    out.append(int(hx, 16))
                    i += 4
                    continue
            if nxt == "u" and i + 5 < n:
                hx = text[i + 2 : i + 6]
                if re.match(r"^[0-9a-fA-F]{4}$", hx):
                    cp = int(hx, 16)
                    if not (0xD800 <= cp <= 0xDFFF):
                        out.extend(chr(cp).encode("utf-8"))
                        i += 6
                        continue
            if nxt == "U" and i + 9 < n:
                hx = text[i + 2 : i + 10]
                if re.match(r"^[0-9a-fA-F]{8}$", hx):
                    cp = int(hx, 16)
                    if 0 <= cp <= 0x10FFFF and not (0xD800 <= cp <= 0xDFFF):
                        out.extend(chr(cp).encode("utf-8"))
                        i += 10
                        continue
            if "0" <= nxt <= "7":
                j = i + 1
                while j < n and j < i + 4 and "0" <= text[j] <= "7":
                    j += 1
                out.append(int(text[i + 1 : j], 8) & 0xFF)
                i = j
                continue
        out.extend(ch.encode("utf-8", errors="replace"))
        i += 1
    return bytes(out)


def _unescape_sql_str(text: str) -> str:
    """Unescape MySQL single-quoted string literals (`''`, `\\'`, `\\n`, `\\r`, `\\t`, `\\\\`)."""
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "'" and i + 1 < n and text[i + 1] == "'":
            out.append("'")
            i += 2
            continue
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "t":
                out.append("\t")
            else:
                out.append(nxt)
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _decode_b64_safe(blob: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", blob or "")
    if len(compact) < 4 or len(compact) % 4 == 1:
        return None
    pad = (-len(compact)) % 4
    padded = compact + ("=" * pad)
    is_urlsafe = ("-" in padded or "_" in padded) and ("+" not in padded and "/" not in padded)
    try:
        if is_urlsafe:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded, validate=False)
        return raw if raw else None
    except Exception:
        return None


def _make_preview(data: bytes, *, max_chars: int = 4000) -> Tuple[bool, str]:
    if not data:
        return False, ""
    if b"\x00" in data:
        is_bin = True
    else:
        try:
            txt = data.decode("utf-8")
            # Treat high concentration of non-printable control chars as binary
            bad = sum(1 for c in txt[:512] if ord(c) < 32 and c not in "\n\r\t")
            is_bin = bad > max(2, len(txt[:512]) // 10)
            if not is_bin:
                return False, txt[:max_chars]
        except UnicodeDecodeError:
            is_bin = True
    # Hex preview for binary payloads
    lines: List[str] = []
    slice_b = data[: min(len(data), 256)]
    for off in range(0, len(slice_b), 16):
        chunk = slice_b[off : off + 16]
        hx = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{off:04x}: {hx:<47}  {asc}")
    if len(data) > len(slice_b):
        lines.append(f"... ({len(data) - len(slice_b)} more byte(s))")
    return True, "\n".join(lines)


def _strip_log_prefix(line: str, ref_ts: str) -> str:
    if ref_ts and line.startswith(ref_ts):
        return line[len(ref_ts) :].lstrip()
    return _RE_LOG_PREFIX.sub("", line, count=1)


def _sanitize_export_segment(seg: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", (seg or "").strip())
    cleaned = cleaned.strip(".")
    return cleaned or "file"


def _safe_relative_export_path(raw_path: str) -> str:
    p = (raw_path or "").replace("\\", "/").strip()
    # Drop Windows drive prefix like C:
    p = re.sub(r"^[A-Za-z]:", "", p)
    parts: List[str] = []
    for part in p.split("/"):
        if not part or part in (".", ".."):
            continue
        parts.append(_sanitize_export_segment(part))
    if not parts:
        return "reconstructed.bin"
    return os.path.join(*parts)


# ---------------------------------------------------------------------------
# Lightweight quote-aware shell parsing & nested decoder evaluation
# ---------------------------------------------------------------------------


def _find_matching_paren(s: str, open_idx: int) -> int:
    """Return index of `)` matching `(` at `open_idx`, respecting quotes and escapes."""
    depth = 0
    in_sq = False
    in_dq = False
    i = open_idx
    n = len(s)
    while i < n:
        ch = s[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
                i += 1
                continue
            if ch == "$" and i + 1 < n and s[i + 1] == "(":
                end_p = _find_matching_paren(s, i + 1)
                if end_p > i:
                    i = end_p + 1
                    continue
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
    return -1


def _strip_outer_parens(s: str) -> str:
    cur = s.strip()
    while cur.startswith("(") and cur.endswith(")"):
        if _find_matching_paren(cur, 0) == len(cur) - 1:
            cur = cur[1:-1].strip()
        else:
            break
    return cur


def _split_shell_words(s: str) -> List[Tuple[str, str]]:
    """Split a shell command into (value, quote_kind) tokens; quote_kind in ('', \"'\", '\"')."""
    tokens: List[Tuple[str, str]] = []
    i = 0
    n = len(s)
    while i < n:
        while i < n and s[i] in " \t":
            i += 1
        if i >= n:
            break
        qkind = ""
        buf: List[str] = []
        while i < n and s[i] not in " \t":
            ch = s[i]
            if ch == "'":
                if not buf:
                    qkind = "'"
                i += 1
                while i < n and s[i] != "'":
                    buf.append(s[i])
                    i += 1
                if i < n:
                    i += 1
            elif ch == '"':
                if not buf:
                    qkind = '"'
                i += 1
                while i < n and s[i] != '"':
                    if s[i] == "\\" and i + 1 < n and s[i + 1] in ('"', "\\", "$", "`"):
                        buf.append(s[i + 1])
                        i += 2
                        continue
                    if s[i] == "$" and i + 1 < n and s[i + 1] == "(":
                        end_p = _find_matching_paren(s, i + 1)
                        if end_p > i:
                            buf.append(s[i : end_p + 1])
                            i = end_p + 1
                            continue
                    buf.append(s[i])
                    i += 1
                if i < n:
                    i += 1
            elif ch == "\\" and i + 1 < n:
                buf.append(s[i + 1])
                i += 2
            elif ch == "$" and i + 1 < n and s[i + 1] == "(":
                end_p = _find_matching_paren(s, i + 1)
                if end_p > i:
                    buf.append(s[i : end_p + 1])
                    i = end_p + 1
                    continue
                buf.append(ch)
                i += 1
            else:
                buf.append(ch)
                i += 1
        tokens.append(("".join(buf), qkind))
    return tokens


def _split_shell_statements(text: str) -> List[str]:
    """Split a shell block on unquoted `\\n`, `;`, or `&&` (outside quotes and `$(...)`)."""
    out: List[str] = []
    cur: List[str] = []
    in_sq = False
    in_dq = False
    paren_depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            cur.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                cur.append(ch)
                cur.append(text[i + 1])
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(ch)
            cur.append(text[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            cur.append(ch)
            i += 1
            continue
        if paren_depth == 0:
            if ch in ("\n", ";"):
                seg = "".join(cur).strip()
                if seg:
                    out.append(seg)
                cur = []
                i += 1
                continue
            if ch == "&" and i + 1 < n and text[i + 1] == "&":
                seg = "".join(cur).strip()
                if seg:
                    out.append(seg)
                cur = []
                i += 2
                continue
        cur.append(ch)
        i += 1
    seg = "".join(cur).strip()
    if seg:
        out.append(seg)
    return out


def _split_shell_pipes(stmt: str) -> List[str]:
    """Split a statement on unquoted single `|` (ignoring `||`, quotes, and parens)."""
    out: List[str] = []
    cur: List[str] = []
    in_sq = False
    in_dq = False
    paren_depth = 0
    i = 0
    n = len(stmt)
    while i < n:
        ch = stmt[i]
        if in_sq:
            cur.append(ch)
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                cur.append(ch)
                cur.append(stmt[i + 1])
                i += 2
                continue
            cur.append(ch)
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            cur.append(ch)
            cur.append(stmt[i + 1])
            i += 2
            continue
        if ch == "'":
            in_sq = True
            cur.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            cur.append(ch)
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            cur.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            cur.append(ch)
            i += 1
            continue
        if paren_depth == 0 and ch == "|":
            if i + 1 < n and stmt[i + 1] == "|":
                cur.append("||")
                i += 2
                continue
            out.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    out.append("".join(cur).strip())
    return [p for p in out if p]


def _unquote_single_arg(arg: str) -> str:
    s = arg.strip()
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1]
    if len(s) >= 2 and s[0] == '"' and s[-1] == '"':
        inner = s[1:-1]
        out: List[str] = []
        i = 0
        n = len(inner)
        while i < n:
            if inner[i] == "\\" and i + 1 < n and inner[i + 1] in ('"', "\\", "$", "`"):
                out.append(inner[i + 1])
                i += 2
            else:
                out.append(inner[i])
                i += 1
        return "".join(out)
    return s


def _expand_cmd_subst(text: str, depth: int) -> str:
    """Expand `$(...)` command substitutions inside double-quoted/unquoted text."""
    if "$(" not in text or depth >= _MAX_EVAL_DEPTH:
        return text
    out: List[str] = []
    i = 0
    n = len(text)
    while i < n:
        if text[i] == "$" and i + 1 < n and text[i + 1] == "(":
            end_p = _find_matching_paren(text, i + 1)
            if end_p > i:
                inner_cmd = text[i + 2 : end_p]
                res = _eval_stdout_command(inner_cmd, depth=depth + 1)
                if res is not None:
                    # POSIX command substitution $(...) strips trailing newlines
                    out.append(res.decode("utf-8", errors="replace").rstrip("\n"))
                    i = end_p + 1
                    continue
        out.append(text[i])
        i += 1
    return "".join(out)


def _eval_echo_or_printf(cmd: str, flags: str, fmt_arg: Optional[str], payload_str: str) -> bytes:
    cmd_low = cmd.lower()
    if cmd_low == "echo":
        if "e" in flags:
            data = _unescape_c(payload_str)
        else:
            data = payload_str.encode("utf-8", errors="replace")
        if "n" not in flags:
            data += b"\n"
        return data
    # printf
    if fmt_arg is None:
        return _unescape_c(payload_str)
    out = bytearray()
    i = 0
    n = len(fmt_arg)
    used_arg = False
    while i < n:
        if fmt_arg[i] == "%" and i + 1 < n:
            spec = fmt_arg[i + 1]
            if spec == "s":
                out.extend(payload_str.encode("utf-8", errors="replace"))
                used_arg = True
                i += 2
                continue
            if spec == "b":
                out.extend(_unescape_c(payload_str))
                used_arg = True
                i += 2
                continue
            if spec == "%":
                out.append(0x25)
                i += 2
                continue
        if fmt_arg[i] == "\\" and i + 1 < n:
            j = i + 2
            if fmt_arg[i + 1] == "x" and i + 3 < n:
                j = i + 4
            elif fmt_arg[i + 1] == "u" and i + 5 < n:
                j = i + 6
            elif fmt_arg[i + 1] == "U" and i + 9 < n:
                j = i + 10
            elif "0" <= fmt_arg[i + 1] <= "7":
                k = i + 1
                while k < n and k < i + 4 and "0" <= fmt_arg[k] <= "7":
                    k += 1
                j = k
            out.extend(_unescape_c(fmt_arg[i:j]))
            i = j
            continue
        out.extend(fmt_arg[i].encode("utf-8", errors="replace"))
        i += 1
    if not used_arg and payload_str:
        out.extend(_unescape_c(payload_str))
    return bytes(out)


def _parse_echo_printf(stage: str, *, depth: int = 0) -> Optional[Tuple[bytes, str]]:
    """Parse an `echo` or `printf` command into (output_bytes, method_name)."""
    toks = _split_shell_words(stage)
    if not toks:
        return None
    cmd_tok = toks[0][0].lower()
    if cmd_tok.startswith(("/bin/", "/usr/bin/")):
        cmd_tok = os.path.basename(cmd_tok)
    if cmd_tok not in ("echo", "printf"):
        return None

    idx = 1
    flags = ""
    if cmd_tok == "echo":
        while idx < len(toks) and toks[idx][1] == "" and re.match(r"^-[enE]+$", toks[idx][0]):
            flags += toks[idx][0][1:].lower()
            idx += 1
        rest_parts: List[str] = []
        for val, qk in toks[idx:]:
            if qk != "'" and "$(" in val:
                val = _expand_cmd_subst(val, depth)
            rest_parts.append(val)
        payload_str = " ".join(rest_parts)
        return _eval_echo_or_printf("echo", flags, None, payload_str), "echo"

    # printf
    if idx < len(toks) and toks[idx][1] == "" and toks[idx][0] == "--":
        idx += 1
    if idx >= len(toks):
        return None
    first_val, first_q = toks[idx]
    if first_q != "'" and "$(" in first_val:
        first_val = _expand_cmd_subst(first_val, depth)
    idx += 1
    if idx >= len(toks):
        return _eval_echo_or_printf("printf", "", None, first_val), "printf"
    # Format string + 1 or more args
    out = bytearray()
    for arg_val, arg_q in toks[idx:]:
        if arg_q != "'" and "$(" in arg_val:
            arg_val = _expand_cmd_subst(arg_val, depth)
        out.extend(_eval_echo_or_printf("printf", "", first_val, arg_val))
    return bytes(out), "printf"


def _apply_decoder_stages(data: bytes, stages: Sequence[str]) -> Optional[Tuple[bytes, str]]:
    """Sequentially decode bytes through chained pipeline stages."""
    cur = data
    primary_method = "base64_decode"
    seen_method = False
    for raw_st in stages:
        st = raw_st.strip()
        if not st:
            continue
        if _RE_B64_STAGE.match(st) or _RE_OPENSSL_B64_STAGE.match(st):
            dec = _decode_b64_safe(cur.decode("ascii", errors="ignore"))
            if dec is None:
                return None
            cur = dec
            if not seen_method:
                primary_method = "base64_decode"
                seen_method = True
            continue
        if _RE_GZIP_STAGE.match(st):
            try:
                cur = gzip.decompress(cur)
            except Exception:
                try:
                    cur = zlib.decompress(cur, 16 + zlib.MAX_WBITS)
                except Exception:
                    return None
            if not seen_method:
                primary_method = "gzip_decode"
                seen_method = True
            continue
        if _RE_XXD_STAGE.match(st):
            hx = re.sub(r"\s+", "", cur.decode("ascii", errors="ignore"))
            if len(hx) < 2 or len(hx) % 2 != 0:
                return None
            try:
                cur = bytes.fromhex(hx)
            except ValueError:
                return None
            if not seen_method:
                primary_method = "hex_decode"
                seen_method = True
            continue
        tr_m = _RE_TR_DEL_STAGE.match(st)
        if tr_m:
            drop_b = set(_unescape_c(tr_m.group(2)))
            cur = bytes(b for b in cur if b not in drop_b)
            continue
        if _RE_CAT_STAGE.match(st):
            continue
        return None
    return cur, primary_method


def _eval_stdout_command(cmd_text: str, depth: int = 0) -> Optional[bytes]:
    """Recursively evaluate shell command/decoder pipelines to recover emitted stdout bytes."""
    res = _eval_stdout_with_method(cmd_text, depth=depth)
    return res[0] if res is not None else None


def _eval_stdout_with_method(cmd_text: str, depth: int = 0) -> Optional[Tuple[bytes, str]]:
    if depth > _MAX_EVAL_DEPTH:
        return None
    cur = _strip_outer_parens(cmd_text)
    if not cur:
        return None

    # Multi-statement block (newlines, `;`, `&&`)
    stmts = _split_shell_statements(cur)
    if len(stmts) > 1:
        acc = bytearray()
        method = ""
        got_any = False
        for st in stmts:
            if not st or st.startswith("#"):
                continue
            r = _eval_stdout_with_method(st, depth=depth + 1)
            if r is not None:
                acc.extend(r[0])
                if not method:
                    method = r[1]
                got_any = True
        return (bytes(acc), method or "shell_eval") if got_any else None

    if cur.startswith("#"):
        return None

    # sh -c '...' / bash -c "..." / eval '...'
    mc = _RE_SHELL_DASH_C.match(cur)
    if mc:
        inner = _unquote_single_arg(mc.group(1))
        return _eval_stdout_with_method(inner, depth=depth + 1)
    me = _RE_EVAL_CMD.match(cur)
    if me:
        inner = _unquote_single_arg(me.group(1))
        return _eval_stdout_with_method(inner, depth=depth + 1)

    stages = _split_shell_pipes(cur)
    if len(stages) >= 2:
        # Pipeline ending in `| sh` / `| bash`
        if _RE_SHELL_INTERP.match(stages[-1]):
            upstream = _eval_stdout_with_method(" | ".join(stages[:-1]), depth=depth + 1)
            if upstream is None:
                return None
            try:
                script_txt = upstream[0].decode("utf-8")
            except UnicodeDecodeError:
                return None
            inner_res = _eval_stdout_with_method(script_txt, depth=depth + 1)
            return (inner_res[0], upstream[1]) if inner_res is not None else None

        # Chained decoder pipeline (echo/printf/base64 -d <<< ... | base64 -d | ...)
        src_res = _eval_stdout_with_method(stages[0], depth=depth + 1)
        if src_res is None:
            return None
        dec_res = _apply_decoder_stages(src_res[0], stages[1:])
        return dec_res

    # Single stage: base64 -d <<< <b64>
    mh = _RE_B64_HERESTR_CMD.match(cur)
    if mh:
        dec = _decode_b64_safe(_unquote_single_arg(mh.group(1)))
        return (dec, "base64_decode") if dec is not None else None

    # Single stage: echo / printf (with optional $(...) command substitution)
    ep = _parse_echo_printf(cur, depth=depth)
    if ep is not None:
        return ep
    return None


def _strip_wrapper_punct(path: str) -> str:
    """Trim unbalanced trailing wrapper chars (e.g. JSON/CSV quotes/braces) from redirect targets."""
    p = (path or "").strip()
    pairs = {")": "(", "]": "[", "}": "{"}
    while p:
        last = p[-1]
        if last in ("'", '"', ",", ";"):
            if last in ("'", '"') and p.startswith(last) and len(p) > 1:
                break
            p = p[:-1]
            continue
        if last in pairs and p.count(last) > p.count(pairs[last]):
            p = p[:-1]
            continue
        break
    return p


def _strip_arbitrary_prefix(line: str, ref_ts: str = "") -> str:
    s = _strip_log_prefix(line.strip(), ref_ts)
    s = _RE_LEADING_KV.sub("", s).strip()
    s = _RE_LEADING_CMD_PREFIX.sub("", s).strip()
    return s


def _unwrap_candidate_commands(raw_text: str, ev_ts: str) -> List[str]:
    """Unwrap CSV `k=v | k2=v2` columns, syslog/sudo/CMD prefixes, and embedded shell commands."""
    raw = (raw_text or "").strip()
    if not raw:
        return []
    segments = _RE_CSV_KV_SPLIT.split(raw)
    if len(segments) == 1:
        segments = [raw]
    out: List[str] = []
    seen: Set[str] = set()

    def _push(cand: str) -> None:
        c = cand.strip()
        if c and c not in seen:
            seen.add(c)
            out.append(c)

    for seg in segments:
        cleaned = _strip_arbitrary_prefix(seg, ev_ts)
        cleaned = _RE_LEADING_SUDO.sub("", cleaned).strip()
        # Unwrap JSON-string values like {"cmd": "echo ... > /tmp/x"} by also yielding inner text
        if cleaned:
            _push(cleaned)
        if cleaned and not _RE_STARTS_SHELL_KW.match(cleaned):
            m_emb = _RE_EMBEDDED_SHELL_START.search(cleaned)
            if m_emb:
                _push(cleaned[m_emb.start() :])
        # Also handle JSON-encoded string literals inside a segment (`"cmd": "echo ... > /tmp/x"`)
        if '\\"' in seg or '"cmd"' in seg.lower() or '"command"' in seg.lower():
            for jm in re.finditer(r'"((?:\\.|[^"\\])+)"', seg):
                val = jm.group(1)
                if not _RE_EMBEDDED_SHELL_START.search(val):
                    continue
                try:
                    unesc = json.loads(f'"{val}"')
                except Exception:
                    unesc = val.replace('\\"', '"').replace("\\\\", "\\")
                unesc_c = _RE_LEADING_SUDO.sub("", _strip_arbitrary_prefix(unesc, ev_ts)).strip()
                _push(unesc_c)
                if unesc_c and not _RE_STARTS_SHELL_KW.match(unesc_c):
                    m_emb2 = _RE_EMBEDDED_SHELL_START.search(unesc_c)
                    if m_emb2:
                        _push(unesc_c[m_emb2.start() :])
    return out


def _split_trailing_redirect(stmt: str) -> Optional[Tuple[str, str, str, bool]]:
    """Split a shell statement ending in `> path`, `>> path`, or `| [sudo] tee [-a] path`."""
    s = _RE_TRAILING_DEV_NULL.sub("", stmt.strip()).strip()
    if not s:
        return None

    # 1. Check `| [sudo] tee [-a] <path>`
    stages = _split_shell_pipes(s)
    if len(stages) >= 2:
        tm = _RE_TEE_STAGE.match(stages[-1])
        if tm:
            flags = (tm.group(1) or "").lower()
            path = _strip_wrapper_punct(tm.group(3))
            if _is_valid_target_path(path):
                op = "append" if "a" in flags else "write"
                return " | ".join(stages[:-1]), op, path, True

    # 2. Check trailing unquoted `>` or `>>`
    in_sq = False
    in_dq = False
    paren_depth = 0
    last_redir: Optional[Tuple[int, int, str]] = None
    i = 0
    n = len(s)
    while i < n:
        ch = s[i]
        if in_sq:
            if ch == "'":
                in_sq = False
            i += 1
            continue
        if in_dq:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == '"':
                in_dq = False
            i += 1
            continue
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == '"':
            in_dq = True
            i += 1
            continue
        if ch == "(":
            paren_depth += 1
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            i += 1
            continue
        if paren_depth == 0 and ch == ">":
            # Skip `2>` / `1>` / `<<<` / `>&` / `<>`
            if i > 0 and s[i - 1] in ("<", "1", "2") and (i == 1 or s[i - 2] in " \t"):
                if s[i - 1] == "2":
                    i += 1
                    continue
            if i + 1 < n and s[i + 1] == "&":
                i += 2
                continue
            if i + 1 < n and s[i + 1] == ">":
                last_redir = (i, i + 2, "append")
                i += 2
                continue
            last_redir = (i, i + 1, "write")
            i += 1
            continue
        i += 1

    if last_redir is None:
        return None
    r_start, r_end, op = last_redir
    lhs = s[:r_start].strip()
    rhs = s[r_end:].strip()
    if not lhs or not rhs:
        return None
    toks = _split_shell_words(rhs)
    if not toks:
        return None
    path = _strip_wrapper_punct(toks[0][0])
    if not _is_valid_target_path(path):
        return None
    return lhs, op, path, False


def _collect_event_layers(ev: TraceEvent) -> List[Tuple[str, bool]]:
    """Collect (text, is_decoded) layers ordered shallowest-first before substitution."""
    layers: List[Tuple[str, bool]] = []
    seen: Set[str] = set()

    def _add(txt: Optional[str], is_dec: bool) -> None:
        if not txt or txt in seen:
            return
        seen.add(txt)
        layers.append((txt, is_dec))

    _add(ev.text, False)

    extracted_from_text = False
    if ev.text and payloads.has_encoded_payload_hint(ev.text):
        variants = [ev.text]
        if "%" in ev.text and payloads.RE_URLENC_STR_HINT.search(ev.text):
            unq = urllib.parse.unquote_plus(ev.text)
            if unq != ev.text:
                variants.append(unq)
        if "\\" in ev.text and payloads.RE_JSON_ESC_STR_HINT.search(ev.text):
            unesc = payloads._unescape_json_payload_hints(ev.text)
            if unesc != ev.text:
                variants.append(unesc)
        for v in variants:
            res = payloads.decode_text_recursively(v, max_depth=10, max_payloads=48)
            for p in sorted(res.payloads, key=lambda x: x.depth):
                txt = p.decompressed_text if p.decompressed_text is not None else p.text_preview
                if txt:
                    _add(txt, True)
                    extracted_from_text = True

    # Only fall back to substituted ev.decoded_text when direct layer extraction produced nothing
    # (prevents mixing outer `echo ... | sh` wrappers with substituted inner redirects).
    if not extracted_from_text:
        _add(ev.decoded_text, True)
    return layers


def reconstruct_files(
    events: Sequence[TraceEvent],
    findings: Sequence[Finding] = (),
) -> List[RebuiltFile]:
    """Reconstruct files written in chronological log events (including deeply nested Base64)."""
    by_ev_findings: Dict[int, List[Finding]] = {}
    for f in findings:
        by_ev_findings.setdefault(f.event.event_id, []).append(f)

    # key -> mutable accumulator
    files: Dict[str, Dict[str, object]] = {}
    # (host, file) -> pending heredoc state
    pending_heredocs: Dict[Tuple[str, str], Dict[str, object]] = {}

    def _apply_write(
        host: str,
        path: str,
        data: bytes,
        op: str,
        method: str,
        ev: TraceEvent,
        *,
        ev_emitted: Optional[Set[Tuple[str, str, str, bytes]]] = None,
        layer_emitted: Optional[List[Tuple[str, str, str, bytes]]] = None,
    ) -> None:
        if not _is_valid_target_path(path):
            return
        h_clean = (host or "").strip() or "unknown"
        dedup_k = (h_clean, path, op, data)
        if ev_emitted is not None and dedup_k in ev_emitted:
            return
        if layer_emitted is not None:
            layer_emitted.append(dedup_k)

        key = f"{h_clean}:{path}"
        acc = files.get(key)
        if acc is None:
            acc = {
                "key": key,
                "host": h_clean,
                "path": path,
                "buf": bytearray(),
                "first_seen": ev.ts,
                "last_seen": ev.ts,
                "write_count": 0,
                "overwritten_versions": 0,
                "methods": [],
                "event_ids": [],
                "chunks": [],
            }
            files[key] = acc

        buf: bytearray = acc["buf"]  # type: ignore[assignment]
        if op == "write":
            if int(acc["write_count"]) > 0 and buf:
                acc["overwritten_versions"] = int(acc["overwritten_versions"]) + 1
            buf.clear()
            buf.extend(data)
        else:
            buf.extend(data)

        acc["write_count"] = int(acc["write_count"]) + 1
        if ev.ts:
            if not acc["first_seen"] or ev.ts < str(acc["first_seen"]):
                acc["first_seen"] = ev.ts
            if not acc["last_seen"] or ev.ts > str(acc["last_seen"]):
                acc["last_seen"] = ev.ts
        methods: List[str] = acc["methods"]  # type: ignore[assignment]
        if method not in methods:
            methods.append(method)
        ev_ids: List[int] = acc["event_ids"]  # type: ignore[assignment]
        if ev.event_id and ev.event_id not in ev_ids:
            ev_ids.append(ev.event_id)
        _, pvw = _make_preview(data, max_chars=240)
        acc["chunks"].append(  # type: ignore[union-attr]
            RebuiltChunk(
                ts=ev.ts,
                event_id=ev.event_id,
                op=op,
                method=method,
                byte_len=len(data),
                preview=pvw,
            )
        )

    def _scan_text_block(
        raw_text: str,
        ev: TraceEvent,
        *,
        is_decoded: bool = False,
        ev_emitted: Optional[Set[Tuple[str, str, str, bytes]]] = None,
    ) -> None:
        h_key = (ev.host or "").strip().lower() or "__default__"
        pend_key = (h_key, ev.file) if not is_decoded else (h_key, f"__dec__:{ev.file}:{ev.event_id}")
        layer_emitted: List[Tuple[str, str, str, bytes]] = []

        # Block-level patterns that can span multiple lines inside a single event / decoded payload
        matched_block_ps = False
        for pm in _RE_PS_HERESTRING_PIPE.finditer(raw_text):
            body = pm.group(1) if pm.group(1) is not None else (pm.group(2) or "")
            cmdlet, path = pm.group(3).lower(), pm.group(5)
            op = "append" if cmdlet == "add-content" else "write"
            if _is_valid_target_path(path):
                _apply_write(
                    ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev,
                    ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                )
                matched_block_ps = True

        for pm in _RE_PS_WRITE_TEXT.finditer(raw_text):
            fn, path, body = pm.group(1).lower(), pm.group(3), pm.group(5)
            op = "append" if fn.startswith("append") else "write"
            if _is_valid_target_path(path):
                _apply_write(
                    ev.host, path, body.encode("utf-8", errors="replace"), op, "ps_write", ev,
                    ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                )
                matched_block_ps = True

        for pm in _RE_PS_PIPE_CONTENT.finditer(raw_text):
            body, cmdlet, path = pm.group(2), pm.group(3).lower(), pm.group(5)
            if "\n" in body or "-encoding" in pm.group(0).lower():
                op = "append" if cmdlet == "add-content" else "write"
                if _is_valid_target_path(path):
                    _apply_write(
                        ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev,
                        ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                    )
                    matched_block_ps = True

        # MySQL / binlog SQL file writes
        for sm in _RE_SQL_B64_OUT.finditer(raw_text):
            dec = _decode_b64_safe(_unescape_sql_str(sm.group(1)))
            path = _unescape_sql_str(sm.group(2))
            if dec is not None and _is_valid_target_path(path):
                _apply_write(
                    ev.host, path, dec, "write", "sql_outfile", ev,
                    ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                )
        for sm in _RE_SQL_HEX_OUT.finditer(raw_text):
            hx = re.sub(r"\s+", "", sm.group(1))
            path = _unescape_sql_str(sm.group(2))
            if len(hx) >= 2 and len(hx) % 2 == 0 and _is_valid_target_path(path):
                try:
                    _apply_write(
                        ev.host, path, bytes.fromhex(hx), "write", "sql_outfile", ev,
                        ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                    )
                except ValueError:
                    pass
        for sm in _RE_SQL_STR_OUT.finditer(raw_text):
            body = _unescape_sql_str(sm.group(1))
            path = _unescape_sql_str(sm.group(2))
            if _is_valid_target_path(path):
                _apply_write(
                    ev.host, path, body.encode("utf-8", errors="replace"), "write", "sql_outfile", ev,
                    ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                )

        # Multi-line shell statements (e.g., heredocs or multi-line quoted echo/printf)
        raw_lines = raw_text.splitlines()
        has_active_heredoc_in_text = bool(
            _RE_HEREDOC_A.search(raw_text)
            or _RE_HEREDOC_B.search(raw_text)
            or _RE_HEREDOC_TEE_A.search(raw_text)
            or _RE_HEREDOC_TEE_B.search(raw_text)
            or (pend_key in pending_heredocs)
        )

        if not has_active_heredoc_in_text and not matched_block_ps:
            cands = _unwrap_candidate_commands(raw_text, ev.ts)
            for cand in cands:
                stmts = _split_shell_statements(cand)
                for stmt in stmts:
                    if not stmt or stmt.startswith("#"):
                        continue
                    stmt = _RE_LEADING_SUDO.sub("", _strip_arbitrary_prefix(stmt, ev.ts)).strip()
                    handled = False

                    # PowerShell single-line checks
                    for pm in _RE_PS_WRITE_B64.finditer(stmt):
                        path = pm.group(2)
                        dec = _decode_b64_safe(pm.group(4))
                        if dec is not None and _is_valid_target_path(path):
                            _apply_write(
                                ev.host, path, dec, "write", "ps_b64_write", ev,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                            handled = True
                    for pm in _RE_PS_CONTENT_PV.finditer(stmt):
                        cmdlet, path, body = pm.group(1).lower(), pm.group(3), pm.group(5)
                        op = "append" if cmdlet == "add-content" else "write"
                        if _is_valid_target_path(path):
                            _apply_write(
                                ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                            handled = True
                    for pm in _RE_PS_CONTENT_VP.finditer(stmt):
                        cmdlet, body, path = pm.group(1).lower(), pm.group(3), pm.group(5)
                        op = "append" if cmdlet == "add-content" else "write"
                        if _is_valid_target_path(path):
                            _apply_write(
                                ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                            handled = True
                    for pm in _RE_PS_PIPE_CONTENT.finditer(stmt):
                        body, cmdlet, path = pm.group(2), pm.group(3).lower(), pm.group(5)
                        op = "append" if cmdlet == "add-content" else "write"
                        if _is_valid_target_path(path):
                            _apply_write(
                                ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                            handled = True
                    if handled:
                        continue

                    # Generalized shell redirect / tee sink (handles chained decoders, nested sh, echo, printf)
                    redir = _split_trailing_redirect(stmt)
                    if redir is not None:
                        lhs, op, path, is_tee = redir
                        eval_res = _eval_stdout_with_method(lhs, depth=0)
                        if eval_res is not None:
                            data, meth = eval_res
                            if is_tee and meth in ("echo", "printf"):
                                meth = "tee"
                            _apply_write(
                                ev.host, path, data, op, meth, ev,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                            if ev_emitted is not None:
                                # Prevent duplicate writes across unwrapped candidate variants of the same stmt
                                break
        else:
            # Line-by-line scan preserving multi-line heredoc state
            for line_idx, ln in enumerate(raw_lines):
                pend = pending_heredocs.get(pend_key)
                if pend is not None:
                    body_ln = _strip_arbitrary_prefix(ln, ev.ts)
                    stripped = body_ln.strip()
                    is_delim = stripped == str(pend["delim"])
                    can_continue = True
                    if line_idx == 0 and not is_delim:
                        last_ln = int(pend["last_line_no"])  # type: ignore[arg-type]
                        is_undated = (not ev.ts) and (ev.ts_epoch is None)
                        is_contiguous = last_ln <= 0 or ev.line_no <= 0 or ev.line_no == last_ln + 1
                        can_continue = is_undated and is_contiguous
                    if not can_continue:
                        if pend["lines"]:  # type: ignore[truthy-bool]
                            ev_p: TraceEvent = pend["ev"]  # type: ignore[assignment]
                            content = ("\n".join(pend["lines"]) + "\n").encode("utf-8", errors="replace")  # type: ignore[arg-type]
                            _apply_write(
                                ev_p.host, str(pend["path"]), content, str(pend["op"]), "heredoc", ev_p,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                        del pending_heredocs[pend_key]
                    else:
                        if is_delim:
                            ev_p = pend["ev"]  # type: ignore[assignment]
                            content = ("\n".join(pend["lines"]) + ("\n" if pend["lines"] else "")).encode("utf-8", errors="replace")  # type: ignore[arg-type]
                            _apply_write(
                                ev_p.host, str(pend["path"]), content, str(pend["op"]), "heredoc", ev_p,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                            del pending_heredocs[pend_key]
                            continue
                        pend["lines"].append(body_ln)  # type: ignore[union-attr]
                        pend["last_line_no"] = ev.line_no
                        continue

                # 1. Heredoc opening line
                hdr_ln = _strip_arbitrary_prefix(ln, ev.ts)
                hm = _RE_HEREDOC_A.search(hdr_ln)
                if hm:
                    delim, redir_tok, path = hm.group(2), hm.group(3).strip(), _strip_wrapper_punct(hm.group(5))
                    if _is_valid_target_path(path):
                        op = "append" if redir_tok in (">>", "-a") else "write"
                        pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": op, "lines": [], "ev": ev, "last_line_no": ev.line_no}
                        continue
                hm = _RE_HEREDOC_B.search(hdr_ln)
                if hm:
                    redir_tok, path, delim = hm.group(1).strip(), _strip_wrapper_punct(hm.group(3)), hm.group(5)
                    if _is_valid_target_path(path):
                        op = "append" if redir_tok in (">>", "-a") else "write"
                        pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": op, "lines": [], "ev": ev, "last_line_no": ev.line_no}
                        continue
                hm = _RE_HEREDOC_TEE_A.search(hdr_ln)
                if hm:
                    path, delim = _strip_wrapper_punct(hm.group(2)), hm.group(4)
                    if _is_valid_target_path(path):
                        pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": "write", "lines": [], "ev": ev, "last_line_no": ev.line_no}
                        continue
                hm = _RE_HEREDOC_TEE_B.search(hdr_ln)
                if hm:
                    delim, path = hm.group(2), _strip_wrapper_punct(hm.group(4))
                    if _is_valid_target_path(path):
                        pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": "write", "lines": [], "ev": ev, "last_line_no": ev.line_no}
                        continue

                # 2. Inline non-heredoc commands on lines surrounding a heredoc
                for cmd_ln in _unwrap_candidate_commands(ln, ev.ts):
                    for pm in _RE_PS_WRITE_B64.finditer(cmd_ln):
                        path = pm.group(2)
                        dec = _decode_b64_safe(pm.group(4))
                        if dec is not None and _is_valid_target_path(path):
                            _apply_write(
                                ev.host, path, dec, "write", "ps_b64_write", ev,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )
                    redir = _split_trailing_redirect(cmd_ln)
                    if redir is not None:
                        lhs, op, path, is_tee = redir
                        eval_res = _eval_stdout_with_method(lhs, depth=0)
                        if eval_res is not None:
                            data, meth = eval_res
                            if is_tee and meth in ("echo", "printf"):
                                meth = "tee"
                            _apply_write(
                                ev.host, path, data, op, meth, ev,
                                ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                            )

        # Embedded regex fallback pass ONLY when the primary structured parser found nothing in this layer
        # (prevents single-stage fallback regexes from mis-decoding multi-stage `| base64 -d | sh` or `$(...)` commands).
        if not layer_emitted:
            fb_seen: Set[Tuple[str, str, str, bytes]] = set(ev_emitted) if ev_emitted is not None else set()
            fb_texts = [raw_text]
            for ln in raw_lines:
                if '\\"' in ln:
                    for jm in re.finditer(r'"((?:\\.|[^"\\])+)"', ln):
                        val = jm.group(1)
                        if _RE_EMBEDDED_SHELL_START.search(val):
                            try:
                                fb_texts.append(json.loads(f'"{val}"'))
                            except Exception:
                                fb_texts.append(val.replace('\\"', '"').replace("\\\\", "\\"))
            for fbt in fb_texts:
                for fln in fbt.splitlines():
                    for bm in _RE_FB_B64_PIPE.finditer(fln):
                        dec = _decode_b64_safe(bm.group(2))
                        if bm.group(5):
                            op, path = ("append" if bm.group(3) == ">>" else "write"), _strip_wrapper_punct(bm.group(5))
                        else:
                            op, path = ("append" if bm.group(6) else "write"), _strip_wrapper_punct(bm.group(8))
                        if dec is not None and _is_valid_target_path(path):
                            _apply_write(ev.host, path, dec, op, "base64_decode", ev, ev_emitted=fb_seen, layer_emitted=layer_emitted)
                            fb_seen.add(((ev.host or "").strip() or "unknown", path, op, dec))
                    for bm in _RE_FB_B64_HERESTR.finditer(fln):
                        dec = _decode_b64_safe(bm.group(2))
                        op, path = ("append" if bm.group(3) == ">>" else "write"), _strip_wrapper_punct(bm.group(5))
                        if dec is not None and _is_valid_target_path(path):
                            _apply_write(ev.host, path, dec, op, "base64_decode", ev, ev_emitted=fb_seen, layer_emitted=layer_emitted)
                            fb_seen.add(((ev.host or "").strip() or "unknown", path, op, dec))
                    for xm in _RE_FB_HEX_PIPE.finditer(fln):
                        hx = re.sub(r"\s+", "", xm.group(2))
                        op, path = ("append" if xm.group(3) == ">>" else "write"), _strip_wrapper_punct(xm.group(5))
                        if len(hx) >= 4 and len(hx) % 2 == 0 and _is_valid_target_path(path):
                            try:
                                raw_x = bytes.fromhex(hx)
                                _apply_write(ev.host, path, raw_x, op, "hex_decode", ev, ev_emitted=fb_seen, layer_emitted=layer_emitted)
                                fb_seen.add(((ev.host or "").strip() or "unknown", path, op, raw_x))
                            except ValueError:
                                pass
                    for em in _RE_FB_ECHO_TEE.finditer(fln):
                        cmd = em.group(1).lower()
                        flags = (em.group(2) or "").lower()
                        fmt_spec, fmt_nl = em.group(3), em.group(4)
                        sq, dq, uq = em.group(5), em.group(6), em.group(7)
                        raw_payload = sq if sq is not None else (dq if dq is not None else (uq or ""))
                        if sq is None and "$(" in raw_payload:
                            continue
                        if em.group(10):
                            op, path, meth = ("append" if em.group(8) else "write"), _strip_wrapper_punct(em.group(10)), "tee"
                        else:
                            op, path, meth = ("append" if em.group(11) == ">>" else "write"), _strip_wrapper_punct(em.group(13)), cmd
                        if not _is_valid_target_path(path):
                            continue
                        fmt_arg = (f"%{fmt_spec}" + (fmt_nl or "")) if fmt_spec else None
                        payload_b = _eval_echo_or_printf(cmd, flags, fmt_arg, raw_payload)
                        _apply_write(ev.host, path, payload_b, op, meth, ev, ev_emitted=fb_seen, layer_emitted=layer_emitted)
                        fb_seen.add(((ev.host or "").strip() or "unknown", path, op, payload_b))

        # Do not let a heredoc opened inside a decoded payload leak into subsequent events
        if is_decoded and pend_key in pending_heredocs:
            pend_d = pending_heredocs.pop(pend_key)
            if pend_d["lines"]:  # type: ignore[truthy-bool]
                ev_p = pend_d["ev"]  # type: ignore[assignment]
                content = ("\n".join(pend_d["lines"]) + "\n").encode("utf-8", errors="replace")  # type: ignore[arg-type]
                _apply_write(
                    ev_p.host, str(pend_d["path"]), content, str(pend_d["op"]), "heredoc", ev_p,
                    ev_emitted=ev_emitted, layer_emitted=layer_emitted,
                )

        if ev_emitted is not None and layer_emitted:
            ev_emitted.update(layer_emitted)

    # Propagate each file's last dated timestamp forward onto subsequent undated
    # lines so cross-file overwrites stay chronological while heredoc bodies stay contiguous.
    by_file: Dict[str, List[TraceEvent]] = {}
    for ev in events:
        by_file.setdefault(ev.file, []).append(ev)
    effective_ts: Dict[int, float] = {}
    for fpath, f_events in by_file.items():
        f_sorted = sorted(f_events, key=lambda e: (e.line_no if e.line_no > 0 else 0, e.event_id))
        last_ep: Optional[float] = None
        for ev in f_sorted:
            if ev.ts_epoch is not None:
                last_ep = ev.ts_epoch
                effective_ts[id(ev)] = ev.ts_epoch
            else:
                effective_ts[id(ev)] = last_ep if last_ep is not None else 9e18
    ordered_events = sorted(
        events,
        key=lambda e: (
            effective_ts.get(id(e), 9e18),
            e.file,
            e.line_no if e.line_no > 0 else 0,
            e.event_id,
        ),
    )

    for ev in ordered_events:
        ev_emitted: Set[Tuple[str, str, str, bytes]] = set()
        for layer_txt, is_dec in _collect_event_layers(ev):
            _scan_text_block(layer_txt, ev, is_decoded=is_dec, ev_emitted=ev_emitted)

    # Flush any unclosed heredocs collected before EOF
    for pend in list(pending_heredocs.values()):
        if pend["lines"]:  # type: ignore[truthy-bool]
            ev_p = pend["ev"]  # type: ignore[assignment]
            content = ("\n".join(pend["lines"]) + "\n").encode("utf-8", errors="replace")  # type: ignore[arg-type]
            _apply_write(ev_p.host, str(pend["path"]), content, str(pend["op"]), "heredoc", ev_p)

    out: List[RebuiltFile] = []
    for acc in files.values():
        data = bytes(acc["buf"])  # type: ignore[arg-type]
        is_bin, prev = _make_preview(data)
        digest = hashlib.sha256(data).hexdigest()
        ev_ids: List[int] = list(acc["event_ids"])  # type: ignore[arg-type]

        merged_tags: List[str] = []
        seen_t: Set[str] = set()
        primary_cat = ""
        for eid in ev_ids:
            for f in by_ev_findings.get(eid, ()):
                if not primary_cat:
                    primary_cat = f.category
                for t in f.tags:
                    if t not in seen_t:
                        seen_t.add(t)
                        merged_tags.append(t)

        out.append(
            RebuiltFile(
                key=str(acc["key"]),
                host=str(acc["host"]),
                path=str(acc["path"]),
                content_bytes=data,
                is_binary=is_bin,
                sha256=digest,
                size_bytes=len(data),
                first_seen=str(acc["first_seen"] or ""),
                last_seen=str(acc["last_seen"] or ""),
                write_count=int(acc["write_count"]),
                overwritten_versions=int(acc["overwritten_versions"]),
                methods=tuple(acc["methods"]),  # type: ignore[arg-type]
                event_ids=tuple(ev_ids),
                mitre_tactics=mitre_attack.format_attack_tactics(merged_tags, category=primary_cat) if merged_tags else "",
                mitre_techniques=mitre_attack.format_attack_labeled(merged_tags, category=primary_cat) if merged_tags else "",
                mitre_urls=mitre_attack.format_attack_urls(merged_tags) if merged_tags else "",
                preview=prev,
                chunks=list(acc["chunks"]),  # type: ignore[arg-type]
            )
        )

    out.sort(key=lambda rf: (rf.first_seen or "9999", rf.host.lower(), rf.path.lower()))
    return out


def export_rebuilt_files(
    rebuilt: Sequence[RebuiltFile],
    out_dir: str,
    *,
    selected_keys: Optional[Set[str]] = None,
) -> Dict[str, object]:
    """Safely export reconstructed files (mode 0o644) plus manifest.csv and manifest.json."""
    abs_dir = os.path.abspath(out_dir or "rebuilt_files")
    os.makedirs(abs_dir, exist_ok=True)

    chosen = [rf for rf in rebuilt if selected_keys is None or rf.key in selected_keys]
    manifest_rows: List[Dict[str, object]] = []
    used_files: Set[str] = set()
    used_dirs: Set[str] = set()

    for rf in chosen:
        safe_host = _sanitize_export_segment(rf.host)
        safe_rel = _safe_relative_export_path(rf.path)
        raw_parts = [safe_host, *[p for p in safe_rel.split(os.sep) if p]]

        # Avoid collisions where an ancestor directory matches an already-exported file
        resolved_parts: List[str] = []
        for seg in raw_parts[:-1]:
            cand_seg = seg
            prefix_rel = os.path.join(*resolved_parts, cand_seg) if resolved_parts else cand_seg
            counter = 2
            while prefix_rel.lower() in used_files or os.path.isfile(os.path.join(abs_dir, prefix_rel)):
                cand_seg = f"{seg}_dir" if counter == 2 else f"{seg}_dir_{counter - 1}"
                prefix_rel = os.path.join(*resolved_parts, cand_seg) if resolved_parts else cand_seg
                counter += 1
            resolved_parts.append(cand_seg)

        leaf = raw_parts[-1]
        base_rel = os.path.join(*resolved_parts, leaf) if resolved_parts else leaf
        # Ensure unique filename if two sanitized paths or a file/directory collide
        cand_rel = base_rel
        counter = 2
        while (
            cand_rel.lower() in used_files
            or cand_rel.lower() in used_dirs
            or os.path.isdir(os.path.join(abs_dir, cand_rel))
        ):
            stem, ext = os.path.splitext(base_rel)
            cand_rel = f"{stem}_{counter}{ext}"
            counter += 1

        dest = os.path.abspath(os.path.join(abs_dir, cand_rel))
        if os.path.commonpath([abs_dir, dest]) != abs_dir or dest == abs_dir:
            raise ValueError(f"Refusing to write outside output directory: {dest!r}")
        for idx in range(len(resolved_parts)):
            used_dirs.add(os.path.join(*resolved_parts[: idx + 1]).lower())
        used_files.add(cand_rel.lower())
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        with open(dest, "wb") as fh:
            fh.write(rf.content_bytes)
        os.chmod(dest, 0o644)

        manifest_rows.append(
            {
                "host": rf.host,
                "original_path": rf.path,
                "exported_path": cand_rel,
                "size_bytes": rf.size_bytes,
                "sha256": rf.sha256,
                "is_binary": rf.is_binary,
                "write_count": rf.write_count,
                "overwritten_versions": rf.overwritten_versions,
                "first_seen": rf.first_seen,
                "last_seen": rf.last_seen,
                "methods": "; ".join(rf.methods),
                "mitre_tactics": rf.mitre_tactics,
                "mitre_techniques": rf.mitre_techniques,
                "mitre_urls": rf.mitre_urls,
                "event_ids": "; ".join(str(x) for x in rf.event_ids),
            }
        )

    manifest_csv = os.path.join(abs_dir, "manifest.csv")
    csv_cols = [
        "host",
        "original_path",
        "exported_path",
        "size_bytes",
        "sha256",
        "is_binary",
        "write_count",
        "overwritten_versions",
        "first_seen",
        "last_seen",
        "methods",
        "mitre_tactics",
        "mitre_techniques",
        "mitre_urls",
        "event_ids",
    ]
    with open(manifest_csv, "w", encoding="utf-8", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=csv_cols)
        writer.writeheader()
        writer.writerows(manifest_rows)

    manifest_json = os.path.join(abs_dir, "manifest.json")
    with open(manifest_json, "w", encoding="utf-8") as fh:
        json.dump(
            {"out_dir": abs_dir, "count": len(manifest_rows), "files": manifest_rows},
            fh,
            indent=2,
            ensure_ascii=False,
        )

    return {
        "out_dir": abs_dir,
        "count": len(manifest_rows),
        "manifest_csv": manifest_csv,
        "manifest_json": manifest_json,
        "files": manifest_rows,
    }
