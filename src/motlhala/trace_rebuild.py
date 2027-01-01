"""Reconstruct files written via shell/PowerShell/encoding commands in logs (zero dependencies).

Supports:
- Multi-line heredocs (`cat << 'EOF' > /path`, `cat > /path << EOF`, `tee -a /path << EOF`)
- Base64 decode-to-file (`echo <b64> | base64 -d > /path`, `base64 -d <<< <b64> > /path`,
  and PowerShell `[IO.File]::WriteAllBytes(path, [Convert]::FromBase64String(b64))`)
- Hex decode-to-file (`echo <hex> | xxd -r [-p] > /path`)
- PowerShell text writes (`[IO.File]::WriteAllText/AppendAllText`, `Set-Content`, `Add-Content`, `Out-File`)
- Shell `echo` / `printf` redirected (`>`, `>>`) or piped to `tee [-a]`
- Nested writes inside decoded Base64 payloads (`ev.decoded_text`)

All exported files are written with path-traversal neutralization and mode `0o644`
strictly inside the chosen output directory alongside `manifest.csv` and `manifest.json`.
"""

from __future__ import annotations

import base64
import csv
from dataclasses import dataclass, field
import hashlib
import json
import os
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import mitre_attack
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

_RE_HEREDOC_A = re.compile(
    r"\b(?:cat|tee)\b[^\n]*?<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\1[^\n]*?(>>?|-a\s+)\s*(['\"]?)([^\s'\"`;&|<>]+)\4",
    re.IGNORECASE,
)
_RE_HEREDOC_B = re.compile(
    r"\b(?:cat|tee)\b[^\n]*?(>>?|-a\s+)\s*(['\"]?)([^\s'\"`;&|<>]+)\2[^\n]*?<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\4",
    re.IGNORECASE,
)
_RE_HEREDOC_TEE_A = re.compile(
    r"\btee\b(?:\s+-[ip]+)*\s+(['\"]?)([^\s'\"`;&|<>-][^\s'\"`;&|<>]*)\1\s*<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\3",
    re.IGNORECASE,
)
_RE_HEREDOC_TEE_B = re.compile(
    r"\btee\b[^\n]*?<<-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_-]*)\1(?:\s+-[ip]+)*\s+(['\"]?)([^\s'\"`;&|<>-][^\s'\"`;&|<>]*)\3",
    re.IGNORECASE,
)
_RE_B64_PIPE = re.compile(
    r"\b(?:echo|printf)(?:\s+-[en]+|\s+['\"]%s['\"])?\s+(['\"]?)([A-Za-z0-9+/=\s]{12,})\1\s*\|\s*base64\s+(?:-d|--decode)\b[^\n]*?(?:(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\4|\|\s*tee\s+(-a\s+)?(['\"]?)([^\s'\"`;&|<>]+)\7)",
    re.IGNORECASE,
)
_RE_B64_HERESTR = re.compile(
    r"\bbase64\s+(?:-d|--decode)\s*<<<\s*(['\"]?)([A-Za-z0-9+/=]{12,})\1\s*(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\4",
    re.IGNORECASE,
)
_RE_PS_WRITE_B64 = re.compile(
    r"\[(?:System\.)?IO\.File\]::WriteAllBytes\(\s*(['\"])([^'\"]+)\1\s*,\s*\[(?:System\.)?Convert\]::FromBase64String\(\s*(['\"])([A-Za-z0-9+/=\s]+)\3\s*\)\s*\)",
    re.IGNORECASE,
)
_RE_HEX_PIPE = re.compile(
    r"\b(?:echo|printf)(?:\s+-[en]+)?\s+(['\"]?)([0-9a-fA-F\s]{8,})\1\s*\|\s*xxd\s+-r(?:\s+-p)?\s*(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\4",
    re.IGNORECASE,
)
_RE_PS_WRITE_TEXT = re.compile(
    r"\[(?:System\.)?IO\.File\]::(WriteAllText|AppendAllText)\(\s*(['\"])([^'\"]+)\2\s*,\s*(['\"])(.*?)\4\s*\)",
    re.IGNORECASE,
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
    r"(['\"])(.*?)\1\s*\|\s*(Set-Content|Add-Content|Out-File)\s+(?:-(?:Path|FilePath)\s+)?(['\"]?)([^\s'\"`;&|]+)\4",
    re.IGNORECASE,
)
_RE_ECHO_TEE = re.compile(
    r"\b(echo|printf)((?:\s+-[en]+)*)\s+(?:'([^']*)'|\"((?:\\.|[^\"])*)\"|([^\s|;&<>]+))(?:\s*\|\s*tee\s+(-a\s+)?(['\"]?)([^\s'\"`;&|<>]+)\7|\s*(>>?)\s*(['\"]?)([^\s'\"`;&|<>]+)\10)",
    re.IGNORECASE,
)
_RE_LOG_PREFIX = re.compile(
    r"^(?:\d{4}[-/]\d{2}[-/]\d{2}[T\s]\d{2}:\d{2}:\d{2}(?:\.\d+)?Z?\s+|[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+)(?:\S+\s+)?(?:\S+\[\d+\]:\s+)?"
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
    """Decode common backslash escapes (`\\n`, `\\t`, `\\r`, `\\\\`, `\\xNN`) into bytes."""
    out = bytearray()
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            nxt = text[i + 1]
            if nxt == "n":
                out.append(0x0A)
                i += 2
                continue
            if nxt == "r":
                out.append(0x0D)
                i += 2
                continue
            if nxt == "t":
                out.append(0x09)
                i += 2
                continue
            if nxt == "\\":
                out.append(0x5C)
                i += 2
                continue
            if nxt == '"':
                out.append(0x22)
                i += 2
                continue
            if nxt == "'":
                out.append(0x27)
                i += 2
                continue
            if nxt == "x" and i + 3 < n:
                hx = text[i + 2 : i + 4]
                if re.match(r"^[0-9a-fA-F]{2}$", hx):
                    out.append(int(hx, 16))
                    i += 4
                    continue
        out.extend(ch.encode("utf-8", errors="replace"))
        i += 1
    return bytes(out)


def _decode_b64_safe(blob: str) -> Optional[bytes]:
    compact = re.sub(r"\s+", "", blob or "")
    if len(compact) < 8:
        return None
    pad = (-len(compact)) % 4
    try:
        raw = base64.b64decode(compact + ("=" * pad), validate=False)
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


def reconstruct_files(
    events: Sequence[TraceEvent],
    findings: Sequence[Finding] = (),
) -> List[RebuiltFile]:
    """Reconstruct files written in chronological log events (including decoded Base64)."""
    by_ev_findings: Dict[int, List[Finding]] = {}
    for f in findings:
        by_ev_findings.setdefault(f.event.event_id, []).append(f)

    # key -> mutable accumulator
    files: Dict[str, Dict[str, object]] = {}
    # (host, file) -> pending heredoc state
    pending_heredocs: Dict[Tuple[str, str], Dict[str, object]] = {}

    def _apply_write(host: str, path: str, data: bytes, op: str, method: str, ev: TraceEvent) -> None:
        if not _is_valid_target_path(path):
            return
        h_clean = (host or "").strip() or "unknown"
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

    def _scan_text_block(raw_text: str, ev: TraceEvent) -> None:
        h_key = (ev.host or "").strip().lower() or "__default__"
        pend_key = (h_key, ev.file)

        # Process multi-line blocks (e.g., heredocs inside a single event or decoded Base64 script)
        for line_idx, ln in enumerate(raw_text.splitlines()):
            pend = pending_heredocs.get(pend_key)
            if pend is not None:
                stripped = ln.strip()
                body_ln = ln
                if ev.ts and ln.startswith(ev.ts):
                    body_ln = _strip_log_prefix(ln, ev.ts)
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
                        _apply_write(ev_p.host, str(pend["path"]), content, str(pend["op"]), "heredoc", ev_p)
                    del pending_heredocs[pend_key]
                else:
                    if is_delim:
                        ev_p = pend["ev"]  # type: ignore[assignment]
                        content = ("\n".join(pend["lines"]) + ("\n" if pend["lines"] else "")).encode("utf-8", errors="replace")  # type: ignore[arg-type]
                        _apply_write(ev_p.host, str(pend["path"]), content, str(pend["op"]), "heredoc", ev_p)
                        del pending_heredocs[pend_key]
                        continue
                    pend["lines"].append(body_ln)  # type: ignore[union-attr]
                    pend["last_line_no"] = ev.line_no
                    continue

            # 1. Heredoc opening line
            hm = _RE_HEREDOC_A.search(ln)
            if hm:
                delim, redir, path = hm.group(2), hm.group(3).strip(), hm.group(5)
                if _is_valid_target_path(path):
                    op = "append" if redir in (">>", "-a") else "write"
                    pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": op, "lines": [], "ev": ev, "last_line_no": ev.line_no}
                    continue
            hm = _RE_HEREDOC_B.search(ln)
            if hm:
                redir, path, delim = hm.group(1).strip(), hm.group(3), hm.group(5)
                if _is_valid_target_path(path):
                    op = "append" if redir in (">>", "-a") else "write"
                    pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": op, "lines": [], "ev": ev, "last_line_no": ev.line_no}
                    continue
            hm = _RE_HEREDOC_TEE_A.search(ln)
            if hm:
                path, delim = hm.group(2), hm.group(4)
                if _is_valid_target_path(path):
                    pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": "write", "lines": [], "ev": ev, "last_line_no": ev.line_no}
                    continue
            hm = _RE_HEREDOC_TEE_B.search(ln)
            if hm:
                delim, path = hm.group(2), hm.group(4)
                if _is_valid_target_path(path):
                    pending_heredocs[pend_key] = {"delim": delim, "path": path, "op": "write", "lines": [], "ev": ev, "last_line_no": ev.line_no}
                    continue

            matched_specific = False

            # 2. Base64 decode to file (shell pipe, here-string, PowerShell WriteAllBytes)
            for bm in _RE_B64_PIPE.finditer(ln):
                raw_b64 = bm.group(2)
                if bm.group(5):
                    op = "append" if bm.group(3) == ">>" else "write"
                    path = bm.group(5)
                else:
                    op = "append" if bm.group(6) else "write"
                    path = bm.group(8)
                dec = _decode_b64_safe(raw_b64)
                if dec is not None and _is_valid_target_path(path):
                    _apply_write(ev.host, path, dec, op, "base64_decode", ev)
                    matched_specific = True

            for bm in _RE_B64_HERESTR.finditer(ln):
                dec = _decode_b64_safe(bm.group(2))
                op = "append" if bm.group(3) == ">>" else "write"
                path = bm.group(5)
                if dec is not None and _is_valid_target_path(path):
                    _apply_write(ev.host, path, dec, op, "base64_decode", ev)
                    matched_specific = True

            for bm in _RE_PS_WRITE_B64.finditer(ln):
                path = bm.group(2)
                dec = _decode_b64_safe(bm.group(4))
                if dec is not None and _is_valid_target_path(path):
                    _apply_write(ev.host, path, dec, "write", "ps_b64_write", ev)
                    matched_specific = True

            # 3. Hex decode to file (`xxd -r`)
            for xm in _RE_HEX_PIPE.finditer(ln):
                hx = re.sub(r"\s+", "", xm.group(2))
                op = "append" if xm.group(3) == ">>" else "write"
                path = xm.group(5)
                if len(hx) >= 4 and len(hx) % 2 == 0 and _is_valid_target_path(path):
                    try:
                        _apply_write(ev.host, path, bytes.fromhex(hx), op, "hex_decode", ev)
                        matched_specific = True
                    except ValueError:
                        pass

            # 4. PowerShell text writes
            for pm in _RE_PS_WRITE_TEXT.finditer(ln):
                fn, path, body = pm.group(1).lower(), pm.group(3), pm.group(5)
                op = "append" if fn.startswith("append") else "write"
                if _is_valid_target_path(path):
                    _apply_write(ev.host, path, body.encode("utf-8", errors="replace"), op, "ps_write", ev)
                    matched_specific = True

            for pm in _RE_PS_CONTENT_PV.finditer(ln):
                cmdlet, path, body = pm.group(1).lower(), pm.group(3), pm.group(5)
                op = "append" if cmdlet == "add-content" else "write"
                if _is_valid_target_path(path):
                    _apply_write(ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev)
                    matched_specific = True

            for pm in _RE_PS_CONTENT_VP.finditer(ln):
                cmdlet, body, path = pm.group(1).lower(), pm.group(3), pm.group(5)
                op = "append" if cmdlet == "add-content" else "write"
                if _is_valid_target_path(path):
                    _apply_write(ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev)
                    matched_specific = True

            for pm in _RE_PS_PIPE_CONTENT.finditer(ln):
                body, cmdlet, path = pm.group(2), pm.group(3).lower(), pm.group(5)
                op = "append" if cmdlet == "add-content" else "write"
                if _is_valid_target_path(path):
                    _apply_write(ev.host, path, (body + "\n").encode("utf-8", errors="replace"), op, "ps_write", ev)
                    matched_specific = True

            if matched_specific:
                continue

            # 5. Shell echo / printf -> file or tee
            for em in _RE_ECHO_TEE.finditer(ln):
                cmd = em.group(1).lower()
                flags = (em.group(2) or "").lower()
                sq, dq, uq = em.group(3), em.group(4), em.group(5)
                raw_payload = sq if sq is not None else (dq if dq is not None else (uq or ""))
                if em.group(8):
                    op = "append" if em.group(6) else "write"
                    path = em.group(8)
                    method = "tee"
                else:
                    op = "append" if em.group(9) == ">>" else "write"
                    path = em.group(11)
                    method = cmd
                if not _is_valid_target_path(path):
                    continue
                if cmd == "printf":
                    payload_b = _unescape_c(raw_payload)
                elif "e" in flags:
                    payload_b = _unescape_c(raw_payload)
                    if "n" not in flags:
                        payload_b += b"\n"
                else:
                    payload_b = raw_payload.encode("utf-8", errors="replace")
                    if "n" not in flags:
                        payload_b += b"\n"
                _apply_write(ev.host, path, payload_b, op, method, ev)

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
        if ev.text:
            _scan_text_block(ev.text, ev)
        if ev.decoded_text and ev.decoded_text != ev.text:
            _scan_text_block(ev.decoded_text, ev)

    # Flush any unclosed heredocs collected before EOF
    for pend in list(pending_heredocs.values()):
        if pend["lines"]:  # type: ignore[truthy-bool]
            ev_p: TraceEvent = pend["ev"]  # type: ignore[assignment]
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
        for idx, seg in enumerate(raw_parts[:-1]):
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
