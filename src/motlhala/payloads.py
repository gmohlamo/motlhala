"""Payload decoding, magic-byte file classification, custom Python/shell line parsers, wrapping, and export helpers."""

from __future__ import annotations

import base64
import binascii
import bz2
import codecs
import contextlib
from dataclasses import dataclass, field
import gzip
import hashlib
import html
import importlib.util
import inspect
import io
import json
import lzma
import os
import re
import shutil
import subprocess
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple
import urllib.parse
import zipfile
import zlib

MAX_B64_TOKEN_LEN = 2 * 1024 * 1024
MAX_PREVIEW_DECOMPRESS_BYTES = 2 * 1024 * 1024
MAX_SHELL_LINE_ARG_BYTES = 32_768
DEFAULT_MAX_B64_DEPTH = 5
MAX_B64_DEPTH_LIMIT = 20

RE_ANSI_SEQ = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
RE_B64_CANDIDATE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{18,}={0,2}(?![A-Za-z0-9+/=_-])")
RE_B64_CANDIDATE_NESTED = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{12,}={0,2}(?![A-Za-z0-9+/=_-])")
RE_MULTILINE_B64 = re.compile(r"^[A-Za-z0-9+/_=\r\n \t-]+$")
RE_HEX_ONLY = re.compile(r"^[0-9a-fA-F]+$")
RE_B64_BYTES_HINT = re.compile(rb"[A-Za-z0-9+/_-]{18,}")
RE_URLENC_BYTES_HINT = re.compile(rb"%[0-9A-Fa-f]{2}")
RE_URLENC_STR_HINT = re.compile(r"%[0-9A-Fa-f]{2}")
RE_JSON_ESC_BYTES_HINT = re.compile(rb"\\/|\\u00[0-9a-fA-F]{2}")
RE_JSON_ESC_STR_HINT = re.compile(r"\\/|\\u00[0-9a-fA-F]{2}")
RE_JSON_U00_SEQ = re.compile(r"\\u00([0-9a-fA-F]{2})")


@dataclass
class DecodedPayload:
    source_label: str
    raw_bytes: bytes
    kind: str
    extension: str
    is_binary: bool
    sha256: str
    text_preview: Optional[str] = None
    decompressed_bytes: Optional[bytes] = None
    decompressed_kind: str = ""
    decompressed_ext: str = ""
    decompressed_text: Optional[str] = None
    decompressed_truncated: bool = False
    archive_members: List[str] = field(default_factory=list)
    depth: int = 1
    parent_sha256: str = ""
    raw_token: str = ""
    token_start: int = -1
    token_end: int = -1
    chain: List[str] = field(default_factory=list)


@dataclass
class RecursiveDecodeResult:
    original_text: str
    decoded_text: str
    payloads: List[DecodedPayload]
    top_level_decoded: List[str]
    max_depth: int


@dataclass
class ParsedLineResult:
    ok: bool
    kind: str
    text: str = ""
    payload: Optional[DecodedPayload] = None
    error: str = ""


# ---------------------------------------------------------------------------
# ANSI-aware line wrapping
# ---------------------------------------------------------------------------


def wrap_ansi_line(line: str, width: int) -> List[str]:
    """Wrap a single line cleanly at visible column width while preserving ANSI SGR styling."""
    if width < 16 or not line:
        return [line]

    segments: List[str] = []
    cur: List[str] = []
    vis = 0
    active_sgr = ""
    i = 0
    n = len(line)

    while i < n:
        ch = line[i]
        if ch == "\x1b" and i + 1 < n and line[i + 1] == "[":
            m = RE_ANSI_SEQ.match(line, i)
            if m:
                seq = m.group(0)
                cur.append(seq)
                if seq.endswith("m"):
                    if seq in ("\x1b[0m", "\x1b[m"):
                        active_sgr = ""
                    else:
                        active_sgr += seq
                i = m.end()
                continue

        step = 4 if ch == "\t" else 1
        chunk_ch = "    " if ch == "\t" else ch
        if vis + step > width and vis > 0:
            if active_sgr:
                cur.append("\x1b[0m")
            segments.append("".join(cur))
            cur = [active_sgr] if active_sgr else []
            vis = 0

        cur.append(chunk_ch)
        vis += step
        i += 1

    if cur or not segments:
        if active_sgr and cur != [active_sgr]:
            cur.append("\x1b[0m")
        segments.append("".join(cur))
    return segments


def wrap_ansi_text(text: str, width: int) -> str:
    """Wrap all lines in multi-line text cleanly to visible column width."""
    if width < 16:
        return text
    out: List[str] = []
    for raw_ln in text.splitlines():
        out.extend(wrap_ansi_line(raw_ln, width))
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Magic-byte classification & safe decompression
# ---------------------------------------------------------------------------


def _is_printable_text(text: str, min_ratio: float = 0.90) -> bool:
    if not text:
        return False
    sample = text[:2048]
    printable = sum(1 for ch in sample if ch.isprintable() or ch in "\r\n\t")
    return (printable / len(sample)) >= min_ratio


def _looks_like_text(raw: bytes) -> Tuple[Optional[str], str, str]:
    """Return (decoded_text, kind, extension) if bytes look like clean UTF-8 or UTF-16LE text."""
    if not raw:
        return None, "Binary data", ".bin"

    # Check UTF-8 / ASCII text first
    if b"\x00" not in raw[: min(len(raw), 512)]:
        try:
            txt = raw.decode("utf-8")
        except UnicodeDecodeError:
            txt = ""
        if txt and _is_printable_text(txt):
            stripped = txt.strip()
            if (stripped.startswith("{") and stripped.endswith("}")) or (
                stripped.startswith("[") and stripped.endswith("]")
            ):
                try:
                    json.loads(stripped)
                    return txt, "JSON", ".json"
                except ValueError:
                    pass
            if stripped.startswith("<") and stripped.endswith(">") and "</" in stripped:
                return txt, "XML", ".xml"
            return txt, "UTF-8 text", ".txt"

    # Check UTF-16LE (common in PowerShell -EncodedCommand)
    if len(raw) >= 8 and (len(raw) % 2 == 0):
        sample_even_odd = raw[: min(len(raw), 512)]
        odd_zeros = sum(1 for b in sample_even_odd[1::2] if b == 0)
        even_zeros = sum(1 for b in sample_even_odd[0::2] if b == 0)
        if odd_zeros > (len(sample_even_odd) // 2) * 0.35 and even_zeros < (len(sample_even_odd) // 2) * 0.25:
            try:
                txt16 = raw.decode("utf-16le").rstrip("\x00")
            except UnicodeDecodeError:
                txt16 = ""
            if txt16 and _is_printable_text(txt16):
                stripped = txt16.strip()
                if (stripped.startswith("{") and stripped.endswith("}")) or (
                    stripped.startswith("[") and stripped.endswith("]")
                ):
                    try:
                        json.loads(stripped)
                        return txt16, "JSON (UTF-16LE)", ".json"
                    except ValueError:
                        pass
                return txt16, "UTF-16LE text", ".txt"

    return None, "Binary data", ".bin"


def _bounded_decompress_stream(reader_fn: Callable[[], bytes], limit: int = MAX_PREVIEW_DECOMPRESS_BYTES) -> Tuple[bytes, bool]:
    """Read up to limit bytes incrementally so compressed bombs stay bounded."""
    chunks: List[bytes] = []
    total = 0
    truncated = False
    while True:
        chunk = reader_fn()
        if not chunk:
            break
        rem = limit - total
        if len(chunk) > rem:
            chunks.append(chunk[:rem])
            truncated = True
            break
        chunks.append(chunk)
        total += len(chunk)
        if total >= limit:
            # Peek 1 byte to know whether more data remains
            extra = reader_fn()
            if extra:
                truncated = True
            break
    return b"".join(chunks), truncated


def _safe_decompress(raw: bytes, kind: str) -> Tuple[Optional[bytes], bool]:
    """Safely decompress GZIP, BZIP2, XZ, or ZLIB streams up to MAX_PREVIEW_DECOMPRESS_BYTES."""
    limit = MAX_PREVIEW_DECOMPRESS_BYTES
    try:
        if kind == "gzip":
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as gzf:
                return _bounded_decompress_stream(lambda: gzf.read(65536), limit)
        if kind == "bz2":
            dec_bz = bz2.BZ2Decompressor()
            chunks_bz: List[bytes] = []
            total = 0
            truncated = False
            for off in range(0, len(raw), 65536):
                part = dec_bz.decompress(raw[off : off + 65536], max_length=limit - total + 1)
                if total + len(part) > limit:
                    chunks_bz.append(part[: limit - total])
                    truncated = True
                    break
                chunks_bz.append(part)
                total += len(part)
                if total >= limit:
                    truncated = True
                    break
            return b"".join(chunks_bz), truncated
        if kind == "xz":
            dec_xz = lzma.LZMADecompressor()
            chunks_xz: List[bytes] = []
            total = 0
            truncated = False
            for off in range(0, len(raw), 65536):
                part = dec_xz.decompress(raw[off : off + 65536], max_length=limit - total + 1)
                if total + len(part) > limit:
                    chunks_xz.append(part[: limit - total])
                    truncated = True
                    break
                chunks_xz.append(part)
                total += len(part)
                if total >= limit:
                    truncated = True
                    break
            return b"".join(chunks_xz), truncated
        if kind == "zlib":
            dec_z = zlib.decompressobj()
            chunks_z: List[bytes] = []
            total = 0
            truncated = False
            for off in range(0, len(raw), 65536):
                part = dec_z.decompress(raw[off : off + 65536], limit - total + 1)
                if total + len(part) > limit:
                    chunks_z.append(part[: limit - total])
                    truncated = True
                    break
                chunks_z.append(part)
                total += len(part)
                if dec_z.unconsumed_tail:
                    truncated = True
                    break
            if not truncated:
                tail = dec_z.flush(max(1, limit - total))
                if tail:
                    rem = limit - total
                    if len(tail) > rem:
                        chunks_z.append(tail[:rem])
                        truncated = True
                    else:
                        chunks_z.append(tail)
            return b"".join(chunks_z), truncated
    except (OSError, EOFError, zlib.error, lzma.LZMAError, ValueError):
        return None, False
    return None, False


def format_hex_preview(raw: bytes, max_bytes: int = 64) -> List[str]:
    """Format up to max_bytes into a compact hex + ASCII preview."""
    head = raw[:max_bytes]
    lines: List[str] = []
    for off in range(0, len(head), 16):
        chunk = head[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        lines.append(f"{off:04x}: {hex_part:<47}  |{ascii_part}|")
    return lines


def _inspect_decompressed(
    dec_bytes: bytes,
    dec_trunc: bool,
    allow_decompress: bool,
    _decomp_depth: int,
) -> Tuple[bytes, str, str, Optional[str], bool]:
    """Inspect decompressed bytes, recursively unwrapping nested compression up to 3 layers."""
    dec_text, dec_kind, dec_ext = _looks_like_text(dec_bytes)
    if dec_text is not None:
        return dec_bytes, dec_kind, dec_ext, dec_text, dec_trunc

    can_recurse = allow_decompress and not dec_trunc and _decomp_depth < 2
    inner_cls = classify_bytes(
        dec_bytes,
        source_label="decompressed",
        allow_decompress=can_recurse,
        _decomp_depth=_decomp_depth + 1,
    )
    if inner_cls.decompressed_bytes is not None:
        chained_kind = (
            f"{inner_cls.kind} -> {inner_cls.decompressed_kind}"
            if inner_cls.decompressed_kind
            else inner_cls.kind
        )
        return (
            inner_cls.decompressed_bytes,
            chained_kind,
            inner_cls.decompressed_ext or inner_cls.extension,
            inner_cls.decompressed_text,
            dec_trunc or inner_cls.decompressed_truncated,
        )
    return dec_bytes, inner_cls.kind, inner_cls.extension, None, dec_trunc


def classify_bytes(
    raw: bytes,
    source_label: str = "payload",
    allow_decompress: bool = True,
    _decomp_depth: int = 0,
) -> DecodedPayload:
    """Inspect magic bytes and text heuristics to classify a raw byte payload."""
    sha = hashlib.sha256(raw).hexdigest()

    kind = ""
    ext = ".bin"
    comp_algo: Optional[str] = None
    members: List[str] = []

    if raw.startswith(b"\x1f\x8b"):
        kind, ext, comp_algo = "GZIP archive", ".gz", "gzip"
    elif raw.startswith(b"BZh"):
        kind, ext, comp_algo = "BZIP2 archive", ".bz2", "bz2"
    elif raw.startswith(b"\xfd7zXZ\x00"):
        kind, ext, comp_algo = "XZ archive", ".xz", "xz"
    elif raw.startswith(b"PK\x03\x04"):
        kind, ext = "ZIP/JAR archive", ".zip"
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                members = zf.namelist()[:20]
        except (zipfile.BadZipFile, OSError, ValueError):
            members = []
    elif raw.startswith((b"\x78\x9c", b"\x78\xda", b"\x78\x01")) and allow_decompress:
        z_out, z_trunc = _safe_decompress(raw, "zlib")
        if z_out is not None:
            z_bytes, z_kind, z_ext, z_text, z_final_trunc = _inspect_decompressed(
                z_out, z_trunc, allow_decompress, _decomp_depth
            )
            return DecodedPayload(
                source_label=source_label,
                raw_bytes=raw,
                kind="ZLIB stream",
                extension=".zlib",
                is_binary=True,
                sha256=sha,
                decompressed_bytes=z_bytes,
                decompressed_kind=z_kind,
                decompressed_ext=z_ext,
                decompressed_text=z_text,
                decompressed_truncated=z_final_trunc,
            )

    if not kind:
        if raw.startswith(b"\xac\xed\x00\x05"):
            kind, ext = "Java serialized object", ".ser"
        elif raw.startswith(b"\x7fELF"):
            kind, ext = "ELF executable", ".elf"
        elif len(raw) >= 64 and raw.startswith(b"MZ"):
            kind, ext = "PE/DOS executable", ".exe"
        elif raw.startswith(b"%PDF-"):
            kind, ext = "PDF document", ".pdf"
        elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
            kind, ext = "PNG image", ".png"
        elif raw.startswith(b"\xff\xd8\xff"):
            kind, ext = "JPEG image", ".jpg"
        elif raw.startswith(b"SQLite format 3\x00"):
            kind, ext = "SQLite database", ".db"

    if kind:
        dec_bytes: Optional[bytes] = None
        dec_trunc = False
        dec_kind = ""
        dec_ext = ""
        dec_text: Optional[str] = None
        if comp_algo and allow_decompress:
            raw_dec, raw_trunc = _safe_decompress(raw, comp_algo)
            if raw_dec is not None:
                dec_bytes, dec_kind, dec_ext, dec_text, dec_trunc = _inspect_decompressed(
                    raw_dec, raw_trunc, allow_decompress, _decomp_depth
                )
        return DecodedPayload(
            source_label=source_label,
            raw_bytes=raw,
            kind=kind,
            extension=ext,
            is_binary=True,
            sha256=sha,
            decompressed_bytes=dec_bytes,
            decompressed_kind=dec_kind,
            decompressed_ext=dec_ext,
            decompressed_text=dec_text,
            decompressed_truncated=dec_trunc,
            archive_members=members,
        )

    txt, t_kind, t_ext = _looks_like_text(raw)
    if txt is not None:
        return DecodedPayload(
            source_label=source_label,
            raw_bytes=raw,
            kind=t_kind,
            extension=t_ext,
            is_binary=False,
            sha256=sha,
            text_preview=txt,
        )

    return DecodedPayload(
        source_label=source_label,
        raw_bytes=raw,
        kind="Binary data",
        extension=".bin",
        is_binary=True,
        sha256=sha,
    )


# ---------------------------------------------------------------------------
# Base64 extraction
# ---------------------------------------------------------------------------

_KNOWN_BINARY_KINDS = {
    "GZIP archive",
    "BZIP2 archive",
    "XZ archive",
    "ZIP/JAR archive",
    "ZLIB stream",
    "Java serialized object",
    "ELF executable",
    "PE/DOS executable",
    "PDF document",
    "PNG image",
    "JPEG image",
    "SQLite database",
}


def _try_decode_b64_token(tok: str, *, min_bytes: int = 12) -> Optional[bytes]:
    """Decode standard or URL-safe base64 string if structurally valid."""
    if not tok or len(tok) > MAX_B64_TOKEN_LEN:
        return None
    if len(tok) % 4 == 1:
        return None
    # Skip pure hex hashes (MD5=32, SHA1=40, SHA224=56, SHA256=64, SHA384=96, SHA512=128)
    if "=" not in tok and len(tok) in (32, 40, 56, 64, 96, 128) and RE_HEX_ONLY.match(tok):
        return None

    padded = tok + ("=" * ((4 - len(tok) % 4) % 4))
    is_urlsafe = ("-" in padded) or ("_" in padded)
    if is_urlsafe and ("+" in padded or "/" in padded):
        return None
    try:
        if is_urlsafe:
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
        else:
            raw = base64.b64decode(padded.encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) >= min_bytes else None


def _meaningful_decoded_text(text: str) -> bool:
    """Reject accidental random ASCII collisions from normal words/identifiers."""
    s = text.strip()
    if not s:
        return False
    # Valid UTF-8 CJK / non-ASCII text (e.g. Chinese Markdown without ASCII spaces)
    non_ascii_printable = sum(1 for ch in s if ord(ch) > 127 and ch != "\ufffd" and ch.isprintable())
    if non_ascii_printable >= 2 and len(s.encode("utf-8")) >= 6:
        return True
    if len(s) < 8:
        return False
    # Structured/code/natural text usually contains whitespace or punctuation delimiters.
    if any(
        ch in s
        for ch in (
            " ", "\t", "\n", "\r", ":", "=", "{", "}", "<", ">", "/", ".", ";", "(", ")",
            "#", "-", "*", "`", "_", "[", "]", "|", "，", "。", "：", "；", "（", "）",
        )
    ):
        return True
    # Pure alphanumeric single token decoded from random base64 needs at least mixed case + digits
    has_digit = any(ch.isdigit() for ch in s)
    has_upper = any(ch.isupper() for ch in s)
    has_lower = any(ch.islower() for ch in s)
    return has_digit and has_upper and has_lower


def _format_binary_inline_tag(p: DecodedPayload) -> str:
    """Build a compact inline placeholder describing an extracted binary payload."""
    parts = [f"[BINARY:{p.kind}", f"{len(p.raw_bytes)}B", f"sha256:{p.sha256[:12]}"]
    if p.archive_members:
        parts.append(f"members:{','.join(p.archive_members[:5])}")
    return " ".join(parts) + "]"


def decode_text_recursively(
    text: str,
    *,
    max_payloads: int = 24,
    max_depth: int = DEFAULT_MAX_B64_DEPTH,
) -> RecursiveDecodeResult:
    """Recursively detect, decode, and inline-substitute Base64 (and nested GZIP/ZLIB) payloads."""
    eff_depth = max(1, min(int(max_depth), MAX_B64_DEPTH_LIMIT))
    if not text or len(text) < 12:
        return RecursiveDecodeResult(
            original_text=text,
            decoded_text=text,
            payloads=[],
            top_level_decoded=[],
            max_depth=0,
        )

    ops_budget = [256]

    def _decode_layer(
        cur_text: str,
        *,
        depth: int,
        parent_label: str,
        parent_sha: str,
        parent_chain: List[str],
        ancestors: set[str],
    ) -> Tuple[str, List[str], List[DecodedPayload]]:
        if not cur_text or depth > eff_depth or ops_budget[0] <= 0:
            return cur_text, [], []

        min_b = 12 if depth == 1 else 8
        rx = RE_B64_CANDIDATE if depth == 1 else RE_B64_CANDIDATE_NESTED

        def _evaluate_candidate(
            tok: str,
            start: int,
            end: int,
        ) -> Optional[Tuple[str, List[DecodedPayload]]]:
            if ops_budget[0] <= 0:
                return None
            if "=" not in tok and tok.isalpha() and (tok.islower() or tok.isupper()):
                return None
            raw = _try_decode_b64_token(tok, min_bytes=min_b)
            if raw is None:
                return None
            ops_budget[0] -= 1

            label = f"b64@{start}" if depth == 1 else f"{parent_label}>b64@{start}"
            cls = classify_bytes(raw, source_label=label)
            if cls.sha256 in ancestors:
                return None

            cur_chain = [*parent_chain, "b64", cls.kind] + (
                [cls.decompressed_kind] if cls.decompressed_kind else []
            )
            inner_text = cls.decompressed_text if cls.decompressed_text is not None else cls.text_preview

            nested_payloads: List[DecodedPayload] = []
            rewritten_inner: Optional[str] = None
            is_known_bin = cls.kind in _KNOWN_BINARY_KINDS
            is_meaningful = cls.text_preview is not None and _meaningful_decoded_text(cls.text_preview)

            if inner_text is not None and depth < eff_depth:
                next_parent = f"{label}>decomp" if cls.decompressed_text is not None else label
                rewritten_inner, _, nested_payloads = _decode_layer(
                    inner_text,
                    depth=depth + 1,
                    parent_label=next_parent,
                    parent_sha=cls.sha256,
                    parent_chain=cur_chain,
                    ancestors=ancestors | {cls.sha256},
                )

            if not is_known_bin and not is_meaningful and not nested_payloads:
                return None

            cls.depth = depth
            cls.parent_sha256 = parent_sha
            cls.raw_token = tok
            cls.token_start = start
            cls.token_end = end
            cls.chain = cur_chain

            if rewritten_inner is not None:
                replacement = rewritten_inner
            elif inner_text is not None:
                replacement = inner_text
            else:
                replacement = _format_binary_inline_tag(cls)

            return replacement, [cls, *nested_payloads]

        # Support multi-line / MIME-wrapped Base64 blocks encountered inside decoded inner payloads.
        if depth >= 2 and "\n" in cur_text:
            stripped_blk = cur_text.strip()
            if RE_MULTILINE_B64.match(stripped_blk):
                collapsed = re.sub(r"\s+", "", stripped_blk)
                if len(collapsed) >= 12:
                    whole_res = _evaluate_candidate(collapsed, 0, len(cur_text))
                    if whole_res is not None:
                        rep, p_list = whole_res
                        return rep, [rep], p_list

        spans: List[Tuple[int, int, str]] = []
        frags: List[str] = []
        layer_payloads: List[DecodedPayload] = []
        for m in rx.finditer(cur_text):
            if ops_budget[0] <= 0:
                break
            ev = _evaluate_candidate(m.group(0), m.start(), m.end())
            if ev is None:
                continue
            rep, p_list = ev
            spans.append((m.start(), m.end(), rep))
            frags.append(rep)
            layer_payloads.extend(p_list)

        if not spans:
            return cur_text, [], []

        out_parts: List[str] = []
        cursor = 0
        for st, en, rep in spans:
            if st < cursor:
                continue
            out_parts.append(cur_text[cursor:st])
            out_parts.append(rep)
            cursor = en
        out_parts.append(cur_text[cursor:])
        return "".join(out_parts), frags, layer_payloads

    decoded_text, top_frags, raw_payloads = _decode_layer(
        text,
        depth=1,
        parent_label="",
        parent_sha="",
        parent_chain=[],
        ancestors=set(),
    )

    deduped: List[DecodedPayload] = []
    seen_sha: set[str] = set()
    for p in raw_payloads:
        if p.sha256 in seen_sha:
            continue
        seen_sha.add(p.sha256)
        deduped.append(p)
        if len(deduped) >= max_payloads:
            break

    max_seen_depth = max((p.depth for p in deduped), default=0)
    return RecursiveDecodeResult(
        original_text=text,
        decoded_text=decoded_text,
        payloads=deduped,
        top_level_decoded=top_frags,
        max_depth=max_seen_depth,
    )


def _unescape_json_payload_hints(text: str) -> str:
    """Unescape JSON-encoded slashes (\\/) and printable ASCII \\u00XX sequences."""
    if "\\" not in text:
        return text
    out = text.replace("\\/", "/")

    def _repl(m: re.Match[str]) -> str:
        code = int(m.group(1), 16)
        return chr(code) if 0x20 <= code <= 0x7E else m.group(0)

    return RE_JSON_U00_SEQ.sub(_repl, out)


def has_encoded_payload_hint_bytes(raw: bytes) -> bool:
    """Fast byte-level check for potential Base64, URL-encoded, or JSON-escaped payloads."""
    if not raw:
        return False
    if len(raw) >= 18 and RE_B64_BYTES_HINT.search(raw):
        return True
    if b"%" in raw and RE_URLENC_BYTES_HINT.search(raw):
        return True
    return b"\\" in raw and bool(RE_JSON_ESC_BYTES_HINT.search(raw))


def has_encoded_payload_hint(text: str) -> bool:
    """Fast string-level check for potential Base64, URL-encoded, or JSON-escaped payloads."""
    if not text:
        return False
    if len(text) >= 18 and RE_B64_CANDIDATE.search(text):
        return True
    if "%" in text and RE_URLENC_STR_HINT.search(text):
        return True
    return "\\" in text and bool(RE_JSON_ESC_STR_HINT.search(text))


def _extract_zip_searchable_text(
    raw: bytes,
    *,
    max_members: int = 20,
    max_total_bytes: int = 262_144,
) -> str:
    """Safely extract bounded member names and text snippets from a ZIP/JAR archive."""
    parts: List[str] = []
    remaining = max(0, max_total_bytes)
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            for info in zf.infolist()[:max_members]:
                parts.append(info.filename)
                if info.is_dir() or remaining <= 0:
                    continue
                cap = min(65_536, remaining)
                try:
                    with zf.open(info, "r") as mf:
                        chunk = mf.read(cap)
                except (OSError, ValueError, RuntimeError, zipfile.BadZipFile):
                    continue
                if not chunk:
                    continue
                remaining -= len(chunk)
                txt, _, _ = _looks_like_text(chunk)
                if txt:
                    parts.append(txt)
    except (zipfile.BadZipFile, OSError, ValueError, RuntimeError):
        return ""
    return "\n".join(parts)


def extract_searchable_payload_text(
    text: str,
    *,
    max_depth: int = DEFAULT_MAX_B64_DEPTH,
    max_payloads: int = 24,
) -> Tuple[str, List[DecodedPayload]]:
    """Extract searchable decoded text from Base64, compressed streams, ZIP/JAR, and URL-encoded payloads."""
    if not text or not has_encoded_payload_hint(text):
        return "", []

    chunks: List[str] = []
    res = decode_text_recursively(text, max_payloads=max_payloads, max_depth=max_depth)
    payloads: List[DecodedPayload] = list(res.payloads)
    seen_sha: set[str] = {p.sha256 for p in payloads}

    if res.payloads:
        chunks.append(res.decoded_text)
        for p in res.payloads:
            if p.kind == "ZIP/JAR archive":
                zt = _extract_zip_searchable_text(p.raw_bytes)
                if zt:
                    chunks.append(zt)
            elif p.decompressed_bytes and p.decompressed_bytes.startswith(b"PK\x03\x04"):
                zt = _extract_zip_searchable_text(p.decompressed_bytes)
                if zt:
                    chunks.append(zt)

    if "%" in text and RE_URLENC_STR_HINT.search(text):
        unq = urllib.parse.unquote_plus(text)
        if unq != text:
            chunks.append(unq)
            res_u = decode_text_recursively(unq, max_payloads=max_payloads, max_depth=max_depth)
            if res_u.payloads:
                chunks.append(res_u.decoded_text)
                for p in res_u.payloads:
                    if p.sha256 not in seen_sha:
                        seen_sha.add(p.sha256)
                        p.source_label = f"url:{p.source_label}"
                        payloads.append(p)
                        if p.kind == "ZIP/JAR archive":
                            zt = _extract_zip_searchable_text(p.raw_bytes)
                            if zt:
                                chunks.append(zt)

    if "\\" in text and RE_JSON_ESC_STR_HINT.search(text):
        unesc = _unescape_json_payload_hints(text)
        if unesc != text:
            chunks.append(unesc)
            res_j = decode_text_recursively(unesc, max_payloads=max_payloads, max_depth=max_depth)
            if res_j.payloads:
                chunks.append(res_j.decoded_text)
                for p in res_j.payloads:
                    if p.sha256 not in seen_sha:
                        seen_sha.add(p.sha256)
                        p.source_label = f"json:{p.source_label}"
                        payloads.append(p)
                        if p.kind == "ZIP/JAR archive":
                            zt = _extract_zip_searchable_text(p.raw_bytes)
                            if zt:
                                chunks.append(zt)

    if not chunks:
        return "", []
    return "\n".join(c for c in chunks if c), payloads


def summarize_decoded_payloads(
    text: str,
    *,
    max_depth: int = DEFAULT_MAX_B64_DEPTH,
    max_chars: int = 2500,
) -> str:
    """Build a compact single-line summary of decoded payloads for browser list search/display."""
    searchable, payloads = extract_searchable_payload_text(text, max_depth=max_depth)
    if not searchable:
        return ""

    parts: List[str] = []
    seen_parts: set[str] = set()

    def _add_part(val: str) -> None:
        cleaned = " ".join(val.split())
        if cleaned and cleaned not in seen_parts:
            seen_parts.add(cleaned)
            parts.append(cleaned)

    if payloads:
        max_d = max((p.depth for p in payloads), default=1)
        leaf_payloads = [p for p in payloads if p.depth == max_d] or payloads
        for p in leaf_payloads:
            ptxt = p.decompressed_text if p.decompressed_text is not None else p.text_preview
            if ptxt:
                _add_part(ptxt)
            elif p.kind == "ZIP/JAR archive":
                zt = _extract_zip_searchable_text(p.raw_bytes)
                if zt:
                    _add_part(zt)
            elif p.decompressed_bytes and p.decompressed_bytes.startswith(b"PK\x03\x04"):
                zt = _extract_zip_searchable_text(p.decompressed_bytes)
                if zt:
                    _add_part(zt)
        if not parts:
            for p in payloads:
                ptxt = p.decompressed_text if p.decompressed_text is not None else p.text_preview
                if ptxt:
                    _add_part(ptxt)
        if not parts:
            _add_part(searchable)
        # Also include URL-unquoted / JSON-unescaped outer text when it differs from the raw line
        # so words like JSON-escaped URLs (https:\/\/...) remain searchable alongside Base64 payloads.
        if "%" in text and RE_URLENC_STR_HINT.search(text):
            unq = urllib.parse.unquote_plus(text)
            if unq != text:
                _add_part(unq)
        if "\\" in text and RE_JSON_ESC_STR_HINT.search(text):
            unesc = _unescape_json_payload_hints(text)
            if unesc != text:
                _add_part(unesc)
    else:
        _add_part(searchable)

    summary = " | ".join(parts)
    if max_chars > 3 and len(summary) > max_chars:
        return summary[: max_chars - 3] + "..."
    return summary


def extract_base64_payloads(
    text: str,
    max_payloads: int = 24,
    max_depth: int = DEFAULT_MAX_B64_DEPTH,
) -> List[DecodedPayload]:
    """Find and recursively decode Base64-encoded binary files or text payloads inside a log line."""
    return decode_text_recursively(text, max_payloads=max_payloads, max_depth=max_depth).payloads


# ---------------------------------------------------------------------------
# Custom Python & Shell line parsers
# ---------------------------------------------------------------------------

_PY_PARSER_CACHE: Dict[str, Tuple[str, object]] = {}


def _resolve_shell(explicit_shell: Optional[str]) -> str:
    if explicit_shell:
        found = shutil.which(explicit_shell) if os.sep not in explicit_shell else explicit_shell
        if found and os.path.isfile(found):
            return found
        return explicit_shell
    env_shell = os.environ.get("SHELL", "").strip()
    if env_shell and os.path.isfile(env_shell) and os.access(env_shell, os.X_OK):
        if os.path.basename(env_shell) not in ("nologin", "false"):
            return env_shell
    return shutil.which("bash") or shutil.which("sh") or "/bin/sh"


def _load_python_parser_spec(spec: str) -> Tuple[str, object]:
    cached = _PY_PARSER_CACHE.get(spec)
    if cached is not None:
        return cached

    if os.path.isfile(spec):
        mod_name = f"_motlhala_user_parser_{hashlib.sha256(spec.encode()).hexdigest()[:12]}"
        mod_spec = importlib.util.spec_from_file_location(mod_name, spec)
        if mod_spec is not None and mod_spec.loader is not None:
            mod = importlib.util.module_from_spec(mod_spec)
            mod_spec.loader.exec_module(mod)
            for fn_name in ("parse", "transform", "parse_line"):
                fn = getattr(mod, fn_name, None)
                if callable(fn):
                    res = ("fn", fn)
                    _PY_PARSER_CACHE[spec] = res
                    return res
        res = ("py_subproc", spec)
        _PY_PARSER_CACHE[spec] = res
        return res

    try:
        code = compile(spec, "<py-parser>", "eval")
        res = ("eval", code)
    except SyntaxError:
        code = compile(spec, "<py-parser>", "exec")
        res = ("exec", code)
    _PY_PARSER_CACHE[spec] = res
    return res


def _call_user_fn(fn: object, line: str, record: Dict[str, object]) -> object:
    assert callable(fn)
    try:
        sig = inspect.signature(fn)
        params = list(sig.parameters.values())
        has_var = any(p.kind == inspect.Parameter.VAR_POSITIONAL for p in params)
        pos_count = sum(
            1
            for p in params
            if p.kind in (inspect.Parameter.POSITIONAL_ONLY, inspect.Parameter.POSITIONAL_OR_KEYWORD)
        )
        if has_var or pos_count >= 2:
            return fn(line, record)
        if pos_count == 1:
            return fn(line)
        return fn()
    except (ValueError, TypeError):
        return fn(line)


def _normalize_py_output(val: object) -> ParsedLineResult:
    if isinstance(val, (bytes, bytearray)):
        raw = bytes(val)
        cls = classify_bytes(raw, source_label="py-parser")
        txt = cls.decompressed_text or cls.text_preview or ""
        return ParsedLineResult(ok=True, kind="python", text=txt, payload=cls if cls.is_binary else None)
    if val is None:
        return ParsedLineResult(ok=True, kind="python", text="")
    if isinstance(val, (dict, list)):
        return ParsedLineResult(ok=True, kind="python", text=json.dumps(val, indent=2, ensure_ascii=False))
    return ParsedLineResult(ok=True, kind="python", text=str(val))


def _parser_subprocess_env(record: Dict[str, object]) -> Dict[str, str]:
    env = os.environ.copy()
    env["MOTLHALA_FILE"] = str(record.get("file") or "")
    env["MOTLHALA_LINE_NO"] = str(record.get("line_no") or "")
    env["MOTLHALA_TS"] = str(record.get("ts") or "")
    env["MOTLHALA_SOURCE"] = str(record.get("source") or "")
    env["MOTLHALA_HOST"] = str(record.get("hostname") or "")
    env["MOTLHALA_KEYWORD"] = str(record.get("keyword") or "")
    return env


def run_line_parser(
    line: str,
    record: Dict[str, object],
    kind: str,
    spec: str,
    *,
    shell: Optional[str] = None,
    timeout: float = 5.0,
) -> ParsedLineResult:
    """Execute a user-supplied Python or shell line parser safely."""
    try:
        if kind == "python":
            mode, compiled = _load_python_parser_spec(spec)
            if mode == "fn":
                return _normalize_py_output(_call_user_fn(compiled, line, record))
            if mode == "py_subproc":
                proc = subprocess.run(
                    [sys.executable, "-B", spec],
                    input=line.encode("utf-8", errors="replace"),
                    capture_output=True,
                    env=_parser_subprocess_env(record),
                    timeout=timeout,
                )
                if proc.returncode != 0:
                    err_s = proc.stderr.decode("utf-8", errors="replace").strip()
                    return ParsedLineResult(ok=False, kind="python", error=err_s or f"exit code {proc.returncode}")
                cls = classify_bytes(proc.stdout, source_label="py-parser")
                if cls.is_binary:
                    return ParsedLineResult(
                        ok=True,
                        kind="python",
                        text=cls.decompressed_text or "",
                        payload=cls,
                    )
                return ParsedLineResult(
                    ok=True,
                    kind="python",
                    text=proc.stdout.decode("utf-8", errors="replace").rstrip("\n"),
                )

            ns: Dict[str, object] = {
                "re": re,
                "json": json,
                "base64": base64,
                "gzip": gzip,
                "bz2": bz2,
                "lzma": lzma,
                "zlib": zlib,
                "urllib": urllib.parse,
                "html": html,
                "hashlib": hashlib,
                "binascii": binascii,
                "codecs": codecs,
                "line": line,
                "record": record,
            }
            if mode == "eval":
                return _normalize_py_output(eval(compiled, ns, ns))  # type: ignore[arg-type]

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                exec(compiled, ns, ns)  # type: ignore[arg-type]
            for fn_name in ("parse", "transform", "parse_line"):
                fn = ns.get(fn_name)
                if callable(fn):
                    return _normalize_py_output(_call_user_fn(fn, line, record))
            if "result" in ns:
                return _normalize_py_output(ns["result"])
            if "out" in ns:
                return _normalize_py_output(ns["out"])
            return ParsedLineResult(ok=True, kind="python", text=buf.getvalue().rstrip("\n"))

        if kind == "shell":
            shell_bin = _resolve_shell(shell)
            env = _parser_subprocess_env(record)
            raw_in = line.encode("utf-8", errors="replace")
            if os.path.isfile(spec):
                cmd = [spec] if os.access(spec, os.X_OK) else [shell_bin, spec]
            elif os.path.basename(shell_bin) == "fish":
                cmd = [shell_bin, "-c", spec]
            else:
                line_arg = line if len(raw_in) <= MAX_SHELL_LINE_ARG_BYTES else ""
                cmd = [shell_bin, "-c", spec, "motlhala_parser", line_arg]
            proc = subprocess.run(cmd, input=raw_in, capture_output=True, env=env, timeout=timeout)
            if proc.returncode != 0:
                err_s = proc.stderr.decode("utf-8", errors="replace").strip()
                return ParsedLineResult(ok=False, kind="shell", error=err_s or f"exit code {proc.returncode}")
            cls = classify_bytes(proc.stdout, source_label="sh-parser")
            if cls.is_binary:
                return ParsedLineResult(
                    ok=True,
                    kind="shell",
                    text=cls.decompressed_text or "",
                    payload=cls,
                )
            return ParsedLineResult(
                ok=True,
                kind="shell",
                text=proc.stdout.decode("utf-8", errors="replace").rstrip("\n"),
            )

        return ParsedLineResult(ok=False, kind=kind, error=f"Unsupported parser kind: {kind}")
    except subprocess.TimeoutExpired:
        return ParsedLineResult(ok=False, kind=kind, error=f"Timed out after {timeout:.1f}s")
    except Exception as exc:
        return ParsedLineResult(ok=False, kind=kind, error=str(exc))


# ---------------------------------------------------------------------------
# Payload exporter (interactive Ctrl-E & batch --export-payloads)
# ---------------------------------------------------------------------------


def collect_record_payloads(
    line: str,
    record: Dict[str, object],
    *,
    decode_b64: bool = True,
    max_depth: int = DEFAULT_MAX_B64_DEPTH,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell: Optional[str] = None,
) -> Tuple[Optional[ParsedLineResult], List[DecodedPayload]]:
    """Run optional parser + recursive Base64 extraction for one event and return deduplicated payloads."""
    parsed_res: Optional[ParsedLineResult] = None
    payloads: List[DecodedPayload] = []
    seen_sha: set[str] = set()

    if parser_kind and parser_spec:
        parsed_res = run_line_parser(line, record, parser_kind, parser_spec, shell=shell)
        if parsed_res.ok and parsed_res.payload is not None:
            payloads.append(parsed_res.payload)
            seen_sha.add(parsed_res.payload.sha256)

    if decode_b64:
        for p in extract_base64_payloads(line, max_depth=max_depth):
            if p.sha256 not in seen_sha:
                seen_sha.add(p.sha256)
                payloads.append(p)
        if parsed_res and parsed_res.ok and parsed_res.text:
            for p in extract_base64_payloads(parsed_res.text, max_depth=max_depth):
                if p.sha256 not in seen_sha:
                    seen_sha.add(p.sha256)
                    p.source_label = f"parsed:{p.source_label}"
                    payloads.append(p)

    return parsed_res, payloads


def export_payloads(
    *,
    export_dir: str,
    event_index: int,
    record: Dict[str, object],
    line: str,
    decode_b64: bool = True,
    max_depth: int = DEFAULT_MAX_B64_DEPTH,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell: Optional[str] = None,
    fallback_raw_if_none: bool = True,
) -> List[Dict[str, object]]:
    """Write decoded payloads (and decompressed inner files) to export_dir + manifest.jsonl."""
    os.makedirs(export_dir, exist_ok=True)
    parsed_res, payloads = collect_record_payloads(
        line,
        record,
        decode_b64=decode_b64,
        max_depth=max_depth,
        parser_kind=parser_kind,
        parser_spec=parser_spec,
        shell=shell,
    )

    if not payloads and fallback_raw_if_none:
        txt = parsed_res.text if (parsed_res and parsed_res.ok and parsed_res.text) else line
        raw_fb = txt.encode("utf-8", errors="replace")
        cls_fb = classify_bytes(raw_fb, source_label="parsed_text" if (parsed_res and parsed_res.text) else "raw_line")
        payloads = [cls_fb]

    manifest_path = os.path.join(export_dir, "manifest.jsonl")
    exported: List[Dict[str, object]] = []
    with open(manifest_path, "a", encoding="utf-8") as mfh:
        for p_idx, p in enumerate(payloads, 1):
            base = f"event_{event_index:05d}_p{p_idx}_{p.sha256[:12]}"
            raw_path = os.path.join(export_dir, f"{base}{p.extension}")
            with open(raw_path, "wb") as out_fh:
                out_fh.write(p.raw_bytes)

            dec_path = ""
            if p.decompressed_bytes is not None:
                dec_ext = p.decompressed_ext or ".bin"
                dec_path = os.path.join(export_dir, f"{base}_decompressed{dec_ext}")
                with open(dec_path, "wb") as dfh:
                    dfh.write(p.decompressed_bytes)

            entry: Dict[str, object] = {
                "event_index": event_index,
                "ts": record.get("ts") or "",
                "hostname": record.get("hostname") or "",
                "source": record.get("source") or "",
                "file": record.get("file") or "",
                "line_no": record.get("line_no") or 0,
                "payload_source": p.source_label,
                "depth": p.depth,
                "parent_sha256": p.parent_sha256,
                "chain": p.chain,
                "kind": p.kind,
                "raw_bytes": len(p.raw_bytes),
                "sha256": p.sha256,
                "exported_path": raw_path,
                "decompressed_kind": p.decompressed_kind,
                "decompressed_path": dec_path,
            }
            mfh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            exported.append(entry)
    return exported
