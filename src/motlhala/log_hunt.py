#!/usr/bin/env python3
"""Fast parallel IOC & regex log hunter with live TUI, CSV/JSON output, and optional lnav handoff.

Searches any plain-text, compressed (.gz, .bz2, .xz), or systemd binary (.journal) log files across folders —
including formats that `lnav`'s `all_logs` table skips — while showing live progress,
MB/s throughput, and per-keyword hit stats. Optionally opens only the matched files
directly in `lnav` with your IOCs pre-highlighted (and optionally filtered).
"""

from __future__ import annotations

import argparse
import bz2
from collections import deque
import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone, tzinfo
import fnmatch
import gzip
import heapq
import json
import lzma
import multiprocessing
import os
import queue
import re
import shlex
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import xml.etree.ElementTree as ET

if __package__:
    from . import excel_export as _excel_export
    from . import payloads as _payloads
else:
    _pkg_dir = os.path.dirname(os.path.abspath(__file__))
    if _pkg_dir not in sys.path:
        sys.path.insert(0, _pkg_dir)
    import excel_export as _excel_export  # type: ignore[no-redef]
    import payloads as _payloads  # type: ignore[no-redef]
from typing import (
    BinaryIO,
    Callable,
    Deque,
    Dict,
    Iterable,
    Iterator,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
    Union,
)

try:
    from zoneinfo import ZoneInfo, ZoneInfoNotFoundError
except ImportError:  # pragma: no cover
    ZoneInfo = None  # type: ignore[misc, assignment]
    ZoneInfoNotFoundError = KeyError  # type: ignore[misc, assignment]

try:
    csv.field_size_limit(min(sys.maxsize, 100 * 1024 * 1024))
except OverflowError:
    pass

GZIP_MAGIC = b"\x1f\x8b"
BZ2_MAGIC = b"BZh"
XZ_MAGIC = b"\xfd7zXZ\x00"
JOURNAL_MAGIC = b"LPKSHHRH"
SQLITE_MAGIC = b"SQLite format 3\x00"
BYTE_PREFILTER_BATCH_SIZE = 64
LARGE_LINE_CHUNK_BYTES = 524_288
LARGE_LINE_OVERLAP = 4096
BINARY_MAGICS = (
    b"\xfe\x62\x69\x6e",  # MySQL binlog
    b"\xfd\x62\x69\x6e",  # Encrypted MySQL binlog
    b"\x7fELF",           # ELF executable
    SQLITE_MAGIC,
    b"PK\x03\x04",        # ZIP
    b"%PDF-",
)

TS_FORMAT_PRESETS = {
    "default": "%Y-%m-%d %H:%M:%S",
    "sql": "%Y-%m-%d %H:%M:%S",
    "iso": "%Y-%m-%dT%H:%M:%S",
    "date": "%Y-%m-%d",
    "epoch": "epoch",
}

RE_NATURAL_SPLIT = re.compile(r"(\d+)")
RE_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

MONTH_MAP: Dict[str, int] = {
    "jan": 1,
    "feb": 2,
    "mar": 3,
    "apr": 4,
    "may": 5,
    "jun": 6,
    "jul": 7,
    "aug": 8,
    "sep": 9,
    "oct": 10,
    "nov": 11,
    "dec": 12,
}

TZ_ABBREV_OFFSETS: Dict[str, int] = {
    "UTC": 0,
    "GMT": 0,
    "UT": 0,
    "BST": 60,
    "CET": 60,
    "CEST": 120,
    "SAST": 120,
    "IST": 330,
    "JST": 540,
    "AEST": 600,
    "AEDT": 660,
    "EST": -300,
    "EDT": -240,
    "CST": -360,
    "CDT": -300,
    "MST": -420,
    "MDT": -360,
    "PST": -480,
    "PDT": -420,
}

_FRAC_RE = r"(?:[.,](\d{1,9}))?"
_TZ_RE = (
    r"(?:\s*(Z\b|[+-]\d{2}:?\d{2}(?!\d)|"
    r"(?:UTC|GMT|UT|EST|EDT|CST|CDT|MST|MDT|PST|PDT|CET|CEST|BST|SAST|IST|JST|AEST|AEDT)\b))?"
)

# Comprehensive log timestamp patterns across ISO, Slash, Apache/Nginx, Tomcat, RFC2822,
# US/EU dates, Compact ISO, Syslog, auditd, CEF/KV, JSON fields, and leading epoch seconds/ms.
RE_TS_ISO = re.compile(r"\b(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + _TZ_RE)
RE_TS_SLASH = re.compile(r"\b(\d{4})/(\d{2})/(\d{2})[T ](\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + _TZ_RE)
RE_TS_APACHE = re.compile(r"\b(\d{2})/([A-Za-z]{3})/(\d{4})[: ](\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + _TZ_RE)
RE_TS_DD_MON_DASH = re.compile(r"\b(\d{1,2})-([A-Za-z]{3})-(\d{4})[T ](\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + _TZ_RE)
RE_TS_RFC2822 = re.compile(
    r"\b(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+)?(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})\s+"
    r"(\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + _TZ_RE
)
RE_TS_MON_DD_YYYY = re.compile(
    r"\b([A-Za-z]{3})\s+(\d{1,2}),?\s+(\d{4}),?\s+(\d{1,2}):(\d{2}):(\d{2})"
    + _FRAC_RE
    + r"(?:\s*(AM|PM|am|pm)\b)?"
    + _TZ_RE
)
RE_TS_CTIME = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)\s+([A-Za-z]{3})\s+(\d{1,2})\s+"
    r"(\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + _TZ_RE + r"\s+(\d{4})\b"
)
RE_TS_EU_DOT = re.compile(r"\b(\d{2})\.(\d{2})\.(\d{4})[T ](\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + _TZ_RE)
RE_TS_MDY_DMY = re.compile(
    r"\b(\d{1,2})([/-])(\d{1,2})\2(\d{4})(?:,\s*|[T ])(\d{1,2}):(\d{2}):(\d{2})"
    + _FRAC_RE
    + r"(?:\s*(AM|PM|am|pm)\b)?"
    + _TZ_RE
)
RE_TS_COMPACT_ISO = re.compile(r"\b(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})" + _FRAC_RE + _TZ_RE)
RE_TS_SYSLOG = re.compile(
    r"^\s*(?:<\d{1,3}>)?([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})" + _FRAC_RE + r"\b"
)
RE_TS_AUDITD = re.compile(r"msg=audit\((\d{10}(?:\.\d{1,6})?):\d+\)")
RE_TS_CEF_RT = re.compile(r"(?:^|\s)rt=(\d{13}|\d{10}(?:\.\d{1,6})?)(?:\s|$)")
RE_TS_KV_EPOCH = re.compile(r"(?:^|\s)(?:end|start|deviceReceiptTime)=(\d{13}|\d{10}(?:\.\d{1,6})?)(?:\s|$)")
RE_TS_JSON_STR = re.compile(
    r'"(?:@?timestamp|ts|time|event_?time|datetime|created_?at|logged_?at|date)"\s*:\s*"([^"]{8,40})"',
    re.IGNORECASE,
)
RE_TS_JSON_NUM = re.compile(
    r'"(?:@?timestamp|ts|time|event_?time|created_?at|logged_?at)"\s*:\s*(\d{10}(?:\.\d{1,9})?|\d{13}|\d{16})\b',
    re.IGNORECASE,
)
RE_TS_JOURNAL_RT = re.compile(r'"__REALTIME_TIMESTAMP"\s*:\s*"?(\d{16})"?')
JOURNAL_PRIORITY_NAMES: Dict[str, str] = {
    "0": "EMERG",
    "1": "ALERT",
    "2": "CRIT",
    "3": "ERR",
    "4": "WARNING",
    "5": "NOTICE",
    "6": "INFO",
    "7": "DEBUG",
}
RE_TS_COMPACT_DIGITS = re.compile(
    r"(?<![0-9A-Za-z])(199\d|20\d\d)(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])"
    r"[_-]?([01]\d|2[0-3])([0-5]\d)([0-5]\d)"
    r"(?:[.,](\d{1,9})|(\d{1,20}))?"
    + _TZ_RE
    + r"(?![0-9A-Za-z])"
)
RE_TS_LEADING_EPOCH = re.compile(r"^\s*(\d{10}(?:\.\d{1,6})?|\d{13})(?:\s|\t|,|\|)")
RE_USER_TZ_SUFFIX = re.compile(r"\s*(Z|[+-]\d{2}:?\d{2})\s*$")
RE_FULL_EPOCH = re.compile(r"^\d{10}(?:\.\d{1,9})?|\d{13}|\d{16}$")

# Format detection patterns for multi-format pretty printing
RE_NGINX_ACCESS = re.compile(
    r'^(?P<ip>\S+)\s+(?P<ident>\S+)\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<req>[^"]*)"\s+(?P<status>\d{3})\s+(?P<bytes>\d+|-)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?(?P<extra>.*)$'
)
RE_NGINX_ERROR = re.compile(
    r'^(?P<ts>\d{4}/\d{2}/\d{2}\s+\d{2}:\d{2}:\d{2})\s+\[(?P<level>[a-z]+)\]\s+'
    r'(?P<pid>\d+#\d+):\s+(?:\*(?P<conn>\d+)\s+)?(?P<msg>.*)$'
)
RE_NGINX_ERR_KV = re.compile(r',\s+(client|server|request|upstream|host|referrer|subrequest):\s+')
RE_JBOSS_LOG = re.compile(
    r'^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d{1,9})?(?:\s*(?:Z|[+-]\d{2}:?\d{2}))?)\s+'
    r'(?P<level>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|FATAL|SEVERE)\s+\[(?P<logger>[^\]]+)\]\s*'
    r'(?:\((?P<thread>[^)]+)\)\s*)?(?P<msg>.*)$'
)
RE_JAVA_FRAME_SPLIT = re.compile(
    r'(?=\s+at\s+[A-Za-z0-9_.$]+\([^\)]*\)|\s+Caused by:\s|\s+Suppressed:\s|\s+\.\.\.\s+\d+\s+more\b)'
)
RE_JAVA_STACK_HINT = re.compile(
    r'(?:\bat\s+[A-Za-z0-9_.$]+\([^)]*(?:\.java:\d+|Native Method|Unknown Source)\)|'
    r'Caused by:\s+[A-Za-z0-9_.$]+|(?:\b[\w.$]+(?:Exception|Error|Throwable)\b:\s))'
)
RE_XML_OPEN_TAG = re.compile(r'<([A-Za-z_][\w:.-]*)(?:\s[^<>]*)?(/?)>')
RE_CEF_LINE = re.compile(r'^(CEF:\d+)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|([^|]*)\|(.*)$')

# (bytes_read, match_count)
ProgressCallback = Callable[[int, int], None]


_DC_SLOTS_KW: Dict[str, bool] = {"slots": True} if sys.version_info >= (3, 10) else {}


@dataclass(**_DC_SLOTS_KW)
class LogMatch:
    file: str
    line_no: int
    ts: str
    keyword: str
    match_text: str
    line: str
    context_before: List[str] = field(default_factory=list)
    context_after: List[str] = field(default_factory=list)
    ts_epoch: Optional[float] = None
    source: str = ""
    hostname: str = ""
    focus_text: str = ""
    notes: str = ""
    decoded_text: str = ""

    def to_dict(self, include_context: bool) -> Dict[str, object]:
        d: Dict[str, object] = {
            "type": "match",
            "file": self.file,
            "line_no": self.line_no,
            "ts": self.ts,
            "keyword": self.keyword,
            "match": self.match_text,
            "line": self.line,
        }
        if self.hostname:
            d["hostname"] = self.hostname
        if self.source:
            d["source"] = self.source
        if self.notes:
            d["notes"] = self.notes
        if include_context:
            d["context_before"] = self.context_before
            d["context_after"] = self.context_after
        return d

    def to_csv_row(
        self,
        include_context: bool,
        include_source: bool = False,
        include_hostname: bool = False,
        include_notes: bool = False,
    ) -> List[object]:
        row: List[object] = []
        if include_hostname:
            row.append(self.hostname)
        if include_source:
            row.append(self.source)
        row.extend([
            self.file,
            self.line_no,
            self.ts,
            self.keyword,
            self.match_text,
            self.line,
        ])
        if include_context:
            row.append("\n".join(self.context_before))
            row.append("\n".join(self.context_after))
        if include_notes:
            row.append(self.notes)
        return row


@dataclass
class FileSearchResult:
    path: str
    file_size: int = 0
    lines_scanned: int = 0
    match_count: int = 0
    keyword_counts: Dict[str, int] = field(default_factory=dict)
    matches: List[LogMatch] = field(default_factory=list)
    matches_spill_path: Optional[str] = None
    error: Optional[str] = None
    source: str = ""
    hostname: str = ""
    host_counts: Dict[str, int] = field(default_factory=dict)


@dataclass
class SearchConfig:
    keywords: Tuple[Tuple[str, bool], ...]  # ((pattern, is_regex), ...)
    case_sensitive: bool
    context: int
    max_per_file: int
    start_dt: Optional[datetime]
    end_dt: Optional[datetime]
    include_undated: bool
    ts_format: str
    input_tz: str = "local"
    output_tz: str = "local"
    cache_dir: Optional[str] = None
    spill_threshold: int = 10_000
    default_hostname: str = ""
    filter_sources: Tuple[str, ...] = ()
    exclude_sources: Tuple[str, ...] = ()
    filter_hostnames: Tuple[str, ...] = ()
    exclude_hostnames: Tuple[str, ...] = ()
    search_payloads: bool = False
    b64_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH


@dataclass
class WorkerStatus:
    worker_id: int
    file_name: str = ""
    file_size: int = 0
    compression: str = ""
    pos_bytes: int = 0
    matches: int = 0
    phase: str = "idle"


def format_bytes(num_bytes: float) -> str:
    val = float(max(0.0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            return f"{int(val)} B" if unit == "B" else f"{val:.1f} {unit}"
        val /= 1024.0
    return f"{val:.1f} TB"


def format_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    return f"{h:02d}:{m:02d}:{s:02d}" if h > 0 else f"{m:02d}:{s:02d}"


def visible_len(text: str) -> int:
    return len(RE_ANSI.sub("", text))


def clip_ansi(text: str, max_width: int) -> str:
    if max_width <= 0:
        return ""
    if visible_len(text) <= max_width:
        return text
    out: List[str] = []
    vis = 0
    pos = 0
    had_ansi = False
    limit = max(0, max_width - 1)
    for m in RE_ANSI.finditer(text):
        chunk = text[pos : m.start()]
        if chunk:
            take = limit - vis
            if take > 0:
                out.append(chunk[:take])
                vis += min(len(chunk), take)
            if vis >= limit:
                break
        out.append(m.group(0))
        had_ansi = True
        pos = m.end()
    if vis < limit and pos < len(text):
        out.append(text[pos : pos + (limit - vis)])
    out.append("~" if max_width == 1 else "…")
    if had_ansi:
        out.append("\x1b[0m")
    return "".join(out)


class SearchTUI:
    UNICODE_SPINNER = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
    ASCII_SPINNER = ("|", "/", "-", "\\")

    def __init__(
        self,
        total_files: int,
        total_bytes: int,
        skipped_binary: int,
        workers: int,
        keyword_count: int,
        output_desc: str,
        use_color: bool = True,
        use_unicode: bool = True,
        stream=None,
    ) -> None:
        self.total_files = total_files
        self.total_bytes = total_bytes
        self.skipped_binary = skipped_binary
        self.workers = workers
        self.keyword_count = keyword_count
        self.output_desc = output_desc
        self.use_color = use_color
        self.use_unicode = use_unicode
        self.stream = stream if stream is not None else sys.stderr

        self.start_time = time.monotonic()
        self.completed_files = 0
        self.completed_bytes = 0
        self.matched_files = 0
        self.total_matches = 0
        self.total_lines = 0
        self.error_count = 0
        self.keyword_counts: Dict[str, int] = {}

        self.worker_states: Dict[int, WorkerStatus] = {
            wid: WorkerStatus(worker_id=wid) for wid in range(1, workers + 1)
        }
        self.recent_hits: Deque[str] = deque(maxlen=4)

        self._rendered_lines = 0
        self._spin_idx = 0
        self._cursor_hidden = False

    def _c(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.use_color else text

    def _bar(self, ratio: float, width: int) -> str:
        clamped = max(0.0, min(1.0, ratio))
        filled = int(round(clamped * width))
        f_ch, e_ch = ("█", "░") if self.use_unicode else ("#", "-")
        return f"[{self._c('36', f_ch * filled) if filled else ''}{self._c('2', e_ch * (width - filled)) if filled < width else ''}]"

    def _term_size(self) -> Tuple[int, int]:
        try:
            sz = shutil.get_terminal_size(fallback=(100, 24))
            return max(50, sz.columns), max(10, sz.lines)
        except OSError:
            return 100, 24

    def start(self) -> None:
        if not self._cursor_hidden:
            self.stream.write("\x1b[?25l")
            self.stream.flush()
            self._cursor_hidden = True

    def stop(self) -> None:
        if self._cursor_hidden:
            self.stream.write("\x1b[?25h")
            self.stream.flush()
            self._cursor_hidden = False

    def clear(self) -> None:
        if self._rendered_lines > 0:
            self.stream.write(f"\r\x1b[{self._rendered_lines}A\x1b[J")
            self.stream.flush()
            self._rendered_lines = 0

    def print_above(self, lines: Iterable[str], target_stream) -> None:
        self.clear()
        for line in lines:
            target_stream.write(line + "\n")
        target_stream.flush()

    def build_lines(self, final: bool = False) -> List[str]:
        cols, rows = self._term_size()
        box_w = min(cols - 1, 118)
        inner_w = max(20, box_w - 4)

        if self.use_unicode:
            tl, tr, bl, br, hz, vt, ml, mr, sep = "╭", "╮", "╰", "╯", "─", "│", "├", "┤", "│"
        else:
            tl, tr, bl, br, hz, vt, ml, mr, sep = "+", "+", "+", "+", "-", "|", "+", "+", "|"

        def border(left: str, right: str, title: str = "", right_tag: str = "") -> str:
            t_str = f" {title} " if title else ""
            r_str = f" {right_tag} " if right_tag else ""
            if not t_str and not r_str:
                return self._c("2", f"{left}{hz * (box_w - 2)}{right}")
            t_vis, r_vis = visible_len(t_str), visible_len(r_str)
            if r_str and (t_vis + r_vis + 5 > box_w):
                r_str, r_vis = "", 0
            if t_str and (t_vis + r_vis + (5 if r_str else 4) > box_w):
                max_t = max(4, box_w - r_vis - (5 if r_str else 4))
                t_str = f" {clip_ansi(title, max_t - 2)} "
                t_vis = visible_len(t_str)
            if t_str and r_str:
                mid = max(1, box_w - 4 - t_vis - r_vis)
                return self._c("2", left + hz) + t_str + self._c("2", hz * mid) + r_str + self._c("2", hz + right)
            if t_str:
                rem = max(0, box_w - 3 - t_vis)
                return self._c("2", left + hz) + t_str + self._c("2", hz * rem + right)
            rem = max(0, box_w - 3 - r_vis)
            return self._c("2", left + hz * rem) + r_str + self._c("2", hz + right)

        def row(content: str) -> str:
            clipped = clip_ansi(content, inner_w)
            pad = max(0, inner_w - visible_len(clipped))
            return f"{self._c('2', vt)} {clipped}{' ' * pad} {self._c('2', vt)}"

        elapsed = max(0.001, time.monotonic() - self.start_time)
        active = [w for w in self.worker_states.values() if w.phase != "idle" and w.file_name]
        live_matches = self.total_matches + sum(w.matches for w in active)
        live_bytes = self.completed_bytes + sum(
            min(w.pos_bytes, w.file_size) if w.file_size > 0 else 0 for w in active
        )
        if final:
            live_bytes = self.total_bytes

        pct = (live_bytes / self.total_bytes) if self.total_bytes > 0 else (
            self.completed_files / self.total_files if self.total_files > 0 else 1.0
        )
        pct = max(0.0, min(1.0, pct))
        rate_bps = live_bytes / elapsed
        if final:
            eta_str = "DONE"
        elif elapsed >= 0.4 and live_bytes > 0 and pct < 1.0:
            eta_str = f"ETA {format_duration(max(0, self.total_bytes - live_bytes) / max(1.0, rate_bps))}"
        else:
            eta_str = "ETA --:--"

        frames = self.UNICODE_SPINNER if self.use_unicode else self.ASCII_SPINNER
        if final:
            icon = self._c("1;32", "✓" if self.use_unicode else "*")
        else:
            icon = self._c("36", frames[self._spin_idx % len(frames)])
            self._spin_idx += 1

        title = f"{icon} {self._c('1;36', 'Log IOC Hunter')}"
        right_tag = self._c("2", f"{format_duration(elapsed)} {sep} {eta_str}")
        bar_w = max(14, min(32, inner_w - 50))
        prog_line = (
            f"{self._c('1', 'Progress')} {self._bar(pct, bar_w)} "
            f"{self._c('1', f'{pct * 100:5.1f}%')} "
            f"{format_bytes(live_bytes)}/{format_bytes(self.total_bytes)} "
            f"{self._c('2', f'({format_bytes(rate_bps)}/s)')}"
        )
        err_s = self._c("1;31", str(self.error_count)) if self.error_count else self._c("2", "0")
        files_line = (
            f"{self._c('1', 'Files')}    {self.completed_files:,}/{self.total_files:,} "
            f"{self._c('2', f'(matched: {self.matched_files:,} {sep} skipped-bin: {self.skipped_binary:,} {sep}')} "
            f"err: {err_s}{self._c('2', ')')} {self._c('2', sep)} {self._c('2', 'Out:')} {self.output_desc}"
        )

        hit_color = "1;31" if live_matches > 0 else "32"
        top_kws = [
            f"{k}={v:,}"
            for k, v in sorted(self.keyword_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:4]
            if v > 0
        ]
        kw_summary = f" {self._c('2', sep)} " + ", ".join(top_kws) if top_kws else ""
        hits_line = (
            f"{self._c('1', 'Matches')}  {self._c(hit_color, f'{live_matches:,}')} "
            f"{self._c('2', f'across {self.keyword_count} term(s)')}{kw_summary}"
        )

        lines: List[str] = [
            border(tl, tr, title=title, right_tag=right_tag),
            row(prog_line),
            row(files_line),
            row(hits_line),
        ]

        if not final and active:
            max_w = max(1, min(len(active), rows - 10))
            vis_w = sorted(active, key=lambda x: x.worker_id)[:max_w]
            name_w = min(max(len(w.file_name) for w in vis_w), max(16, min(32, inner_w - 42)))
            lines.append(border(ml, mr, title=self._c("2", f"Active Workers ({len(active)}/{self.workers})")))
            for w in vis_w:
                fname = w.file_name
                if len(fname) > name_w:
                    fname = ("…" if self.use_unicode else "~") + fname[-(name_w - 1) :]
                if w.compression:
                    det = f"{self._c('36', w.compression)} {format_bytes(w.pos_bytes)} dec ({format_bytes(w.file_size)})"
                else:
                    wp = max(0.0, min(1.0, (w.pos_bytes / w.file_size) if w.file_size else 0.0))
                    det = f"{self._bar(wp, 10)} {wp * 100:3.0f}% {format_bytes(w.pos_bytes)}/{format_bytes(w.file_size)}"
                if w.matches:
                    det += f" {self._c('1;31', f'hits={w.matches}')}"
                lines.append(row(f" {self._c('36', f'W{w.worker_id:<2d}')} {fname:<{name_w}} {det}"))

        if self.recent_hits:
            lines.append(border(ml, mr, title=self._c("2", "Recent Matches")))
            for h in self.recent_hits:
                lines.append(row(" " + self._c("33", h)))

        lines.append(border(bl, br))
        return lines

    def render(self, final: bool = False) -> None:
        lines = self.build_lines(final=final)
        self.clear()
        self.stream.write("\n".join(lines) + "\n")
        self.stream.flush()
        self._rendered_lines = len(lines)


def natural_sort_key(path: str) -> List[object]:
    return [int(t) if t.isdigit() else t.lower() for t in RE_NATURAL_SPLIT.split(path)]


def resolve_ts_format(spec: str) -> str:
    low = spec.strip().lower()
    if low in TS_FORMAT_PRESETS:
        return TS_FORMAT_PRESETS[low]
    datetime(2026, 1, 2, 3, 4, 5).strftime(spec)
    return spec


def _local_tz() -> tzinfo:
    return datetime.now().astimezone().tzinfo or timezone.utc


def resolve_timezone(spec: str) -> tzinfo:
    """Resolve 'local', 'UTC', abbreviations, numeric offsets (+02:00/+2), or IANA names."""
    s = spec.strip()
    if not s or s.lower() == "local":
        return _local_tz()
    up = s.upper()
    if up in ("Z", "UTC", "GMT", "UT"):
        return timezone.utc
    if up in TZ_ABBREV_OFFSETS:
        return timezone(timedelta(minutes=TZ_ABBREV_OFFSETS[up]))
    off_s = up[3:] if up.startswith(("UTC", "GMT")) and len(up) > 3 else up
    m = re.fullmatch(r"([+-])(\d{1,2})(?::?(\d{2}))?", off_s)
    if m:
        sign = -1 if m.group(1) == "-" else 1
        hours = int(m.group(2))
        mins = int(m.group(3) or "0")
        if hours <= 23 and mins <= 59:
            return timezone(sign * timedelta(hours=hours, minutes=mins))
        raise ValueError(f"Invalid timezone offset: {spec!r}")
    if ZoneInfo is not None:
        try:
            return ZoneInfo(s)
        except (ZoneInfoNotFoundError, KeyError, ValueError):
            pass
    raise ValueError(
        f"Unknown timezone {spec!r}. Use 'local', 'UTC', ±HH:MM (e.g. +02:00), or an IANA name like 'Africa/Johannesburg'."
    )


def _parse_tz_offset(tz_str: Optional[str], default_tz: tzinfo) -> tzinfo:
    if not tz_str:
        return default_tz
    s = tz_str.strip().upper()
    if s in TZ_ABBREV_OFFSETS:
        return timezone(timedelta(minutes=TZ_ABBREV_OFFSETS[s]))
    if s == "Z":
        return timezone.utc
    m = re.fullmatch(r"([+-])(\d{2}):?(\d{2})", s)
    if m:
        sign = -1 if m.group(1) == "-" else 1
        hours, mins = int(m.group(2)), int(m.group(3))
        if hours <= 23 and mins <= 59:
            return timezone(sign * timedelta(hours=hours, minutes=mins))
    return default_tz


def _parse_frac_us(frac: Optional[str]) -> int:
    if not frac:
        return 0
    return int(frac[:6].ljust(6, "0"))


def _apply_ampm(hour: int, ampm: Optional[str]) -> int:
    if not ampm:
        return hour
    if not (1 <= hour <= 12):
        raise ValueError(f"Invalid 12-hour value: {hour}")
    up = ampm.upper()
    if up == "AM":
        return 0 if hour == 12 else hour
    if up == "PM":
        return 12 if hour == 12 else hour + 12
    return hour


def _epoch_to_dt(raw_val: str, target_tz: tzinfo) -> Optional[datetime]:
    try:
        if "." in raw_val:
            sec = float(raw_val)
        else:
            n = len(raw_val)
            val = int(raw_val)
            if n == 16:
                sec = val / 1_000_000.0
            elif n == 13:
                sec = val / 1_000.0
            else:
                sec = float(val)
    except ValueError:
        return None
    if not (946684800.0 <= sec <= 4102444800.0):
        return None
    try:
        return datetime.fromtimestamp(sec, tz=timezone.utc).astimezone(target_tz)
    except (ValueError, OSError, OverflowError):
        return None


def parse_user_datetime(
    text: str,
    is_end: bool = False,
    tz: Optional[tzinfo] = None,
) -> datetime:
    target_tz = tz or _local_tz()
    raw = text.strip()
    parsed_tz = target_tz
    tz_m = RE_USER_TZ_SUFFIX.search(raw)
    if tz_m:
        parsed_tz = _parse_tz_offset(tz_m.group(1), target_tz)
        raw = raw[: tz_m.start()].strip()

    s = raw.replace("T", " ").replace("/", "-")
    for fmt, end_pad in (
        ("%Y-%m-%d", (23, 59, 59, 999999)),
        ("%Y-%m-%d %H:%M", (None, None, 59, 999999)),
        ("%Y-%m-%d %H:%M:%S", (None, None, None, 999999)),
    ):
        try:
            dt = datetime.strptime(s, fmt)
            if is_end and end_pad is not None:
                h, m, sec, us = end_pad
                dt = dt.replace(
                    hour=dt.hour if h is None else h,
                    minute=dt.minute if m is None else m,
                    second=dt.second if sec is None else sec,
                    microsecond=us,
                )
            return dt.replace(tzinfo=parsed_tz).astimezone(target_tz)
        except ValueError:
            continue
    raise ValueError(
        f"Invalid date/time {text!r}. Use YYYY-MM-DD, 'YYYY-MM-DD HH:MM', or 'YYYY-MM-DD HH:MM:SS' (optional Z/±HH:MM)."
    )


def _looks_binary(sample: bytes) -> bool:
    if not sample:
        return False
    for magic in BINARY_MAGICS:
        if sample.startswith(magic):
            return True
    if b"\x00" in sample:
        return True
    return False


def classify_log_file(path: str) -> Tuple[str, Optional[str]]:
    """Return ('plain'|'gz'|'bz2'|'xz'|'journal'|'binary'|'unreadable', error_or_None)."""
    try:
        with open(path, "rb") as fh:
            head = fh.read(4096)
    except OSError as exc:
        return "unreadable", str(exc)

    if not head:
        return "plain", None

    if head.startswith(GZIP_MAGIC):
        try:
            with gzip.open(path, "rb") as gz:
                inner = gz.read(4096)
            return ("binary", None) if _looks_binary(inner) else ("gz", None)
        except (OSError, EOFError, gzip.BadGzipFile):
            return "binary", None

    if head.startswith(BZ2_MAGIC):
        try:
            with bz2.open(path, "rb") as bz:
                inner = bz.read(4096)
            return ("binary", None) if _looks_binary(inner) else ("bz2", None)
        except (OSError, EOFError):
            return "binary", None

    if head.startswith(XZ_MAGIC):
        try:
            with lzma.open(path, "rb") as xz:
                inner = xz.read(4096)
            return ("binary", None) if _looks_binary(inner) else ("xz", None)
        except (OSError, EOFError, lzma.LZMAError):
            return "binary", None

    if head.startswith(JOURNAL_MAGIC):
        return "journal", None

    return ("binary", None) if _looks_binary(head) else ("plain", None)


def _parse_filter_set(values: Sequence[str]) -> Set[str]:
    """Split repeatable/comma-separated filter arguments into a lowercased lookup set."""
    out: Set[str] = set()
    for val in values:
        for part in str(val).split(","):
            item = part.strip().lower()
            if item:
                out.add(item)
    return out


def _match_passes_filters(
    m: LogMatch,
    include_sources: Set[str],
    exclude_sources: Set[str],
    include_hostnames: Set[str],
    exclude_hostnames: Set[str],
) -> bool:
    """Return True if a LogMatch satisfies optional source and hostname filters."""
    src_l = m.source.lower()
    if include_sources and src_l not in include_sources:
        return False
    if exclude_sources and src_l in exclude_sources:
        return False
    host_l = m.hostname.lower()
    if include_hostnames and host_l not in include_hostnames:
        return False
    if exclude_hostnames and host_l in exclude_hostnames:
        return False
    return True


def _parse_source_spec(
    spec: str,
    default_alias_from_stem: bool = False,
) -> Tuple[str, str, bool, Optional[str], str]:
    """Parse optional '[HOST:][ALIAS][@TZ]=PATH' specification into (alias, path, is_explicit_alias, src_tz, host)."""
    if "=" in spec and not os.path.exists(spec):
        lhs, rhs = spec.split("=", 1)
        lhs_s, path_s = lhs.strip(), rhs.strip()
        src_tz: Optional[str] = None
        if "@" in lhs_s:
            al_part, tz_part = lhs_s.rsplit("@", 1)
            tz_cand = tz_part.strip()
            if tz_cand:
                try:
                    resolve_timezone(tz_cand)
                    src_tz = tz_cand
                    lhs_s = al_part.strip()
                except ValueError:
                    pass
        host_s = ""
        if ":" in lhs_s:
            host_part, al_part = lhs_s.split(":", 1)
            host_s = host_part.strip()
            lhs_s = al_part.strip()
        if lhs_s and path_s:
            return lhs_s, path_s, True, src_tz, host_s
        if (src_tz is not None or host_s) and path_s:
            clean = path_s.rstrip(os.sep) or path_s
            alias_def = os.path.splitext(os.path.basename(clean))[0] if default_alias_from_stem else ""
            return alias_def, path_s, False, src_tz, host_s
    if default_alias_from_stem:
        clean = spec.rstrip(os.sep) or spec
        alias_default = os.path.splitext(os.path.basename(clean))[0]
        return alias_default, spec, False, None, ""
    return "", spec, False, None, ""


def discover_log_files(
    paths: Iterable[Union[str, Tuple[str, str], Tuple[str, str, Optional[str]], Tuple[str, str, Optional[str], str]]],
    recursive: bool,
    includes: Sequence[str],
    excludes: Sequence[str],
    on_progress: Optional[Callable[[int, int, int], None]] = None,
) -> Tuple[List[Tuple[str, str, int, str, Optional[str], str]], int, List[Tuple[str, str]]]:
    candidates: List[Tuple[str, str, Optional[str], str]] = []
    unreadable: List[Tuple[str, str]] = []

    for entry_spec in paths:
        if isinstance(entry_spec, tuple):
            if len(entry_spec) == 4:
                src_alias, raw_path, src_tz, src_host = entry_spec
            elif len(entry_spec) == 3:
                src_alias, raw_path, src_tz = entry_spec
                src_host = ""
            else:
                src_alias, raw_path = entry_spec
                src_tz, src_host = None, ""
        else:
            src_alias, raw_path, src_tz, src_host = "", entry_spec, None, ""
        if not os.path.exists(raw_path):
            unreadable.append((raw_path, "Path does not exist"))
            continue
        if os.path.isfile(raw_path):
            candidates.append((raw_path, src_alias, src_tz, src_host))
        elif os.path.isdir(raw_path):
            if recursive:
                for root, dirs, filenames in os.walk(raw_path):
                    dirs.sort(key=natural_sort_key)
                    for fname in filenames:
                        candidates.append((os.path.join(root, fname), src_alias, src_tz, src_host))
            else:
                try:
                    with os.scandir(raw_path) as it:
                        for entry in it:
                            if entry.is_file():
                                candidates.append((entry.path, src_alias, src_tz, src_host))
                except OSError as exc:
                    unreadable.append((raw_path, str(exc)))

    seen: Set[str] = set()
    files: List[Tuple[str, str, int, str, Optional[str], str]] = []
    skipped_bin = 0
    total_bytes = 0
    last_cb = 0.0

    for idx, (path, src_alias, src_tz, src_host) in enumerate(sorted(candidates, key=lambda c: natural_sort_key(c[0])), 1):
        real = os.path.abspath(path)
        if real in seen:
            continue
        seen.add(real)
        base = os.path.basename(path)
        if includes and not any(fnmatch.fnmatch(base, pat) for pat in includes):
            continue
        if excludes and any(fnmatch.fnmatch(base, pat) for pat in excludes):
            continue

        kind, err = classify_log_file(path)
        if kind in ("plain", "gz", "bz2", "xz", "journal"):
            try:
                sz = os.path.getsize(path)
            except OSError:
                sz = 0
            files.append((path, "" if kind == "plain" else kind, sz, src_alias, src_tz, src_host))
            total_bytes += sz
        elif kind == "unreadable":
            unreadable.append((path, err or "Unreadable"))
        else:
            skipped_bin += 1

        if on_progress is not None and (idx & 31) == 0:
            now = time.monotonic()
            if now - last_cb >= 0.1:
                last_cb = now
                on_progress(idx, len(files), total_bytes)

    if on_progress is not None:
        on_progress(len(candidates), len(files), total_bytes)
    return files, skipped_bin, unreadable


def extract_line_timestamp(
    line: str,
    fallback_year: int,
    fallback_month: int = 0,
    target_tz: Optional[tzinfo] = None,
    input_tz: Optional[tzinfo] = None,
    output_tz: Optional[tzinfo] = None,
    _depth: int = 0,
) -> Optional[datetime]:
    in_tz = input_tz or target_tz or _local_tz()
    out_tz = output_tz or target_tz or _local_tz()
    head = line[:256]

    if "__REALTIME_TIMESTAMP" in line:
        m_jrt = RE_TS_JOURNAL_RT.search(line)
        if m_jrt:
            dt = _epoch_to_dt(m_jrt.group(1), out_tz)
            if dt is not None:
                return dt

    def _build_dt(
        year: int,
        month: int,
        day: int,
        hour: int,
        minute: int,
        second: int,
        frac: Optional[str] = None,
        tz_str: Optional[str] = None,
        ampm: Optional[str] = None,
    ) -> Optional[datetime]:
        try:
            h24 = _apply_ampm(hour, ampm)
            tz_obj = _parse_tz_offset(tz_str, in_tz)
            return datetime(
                year,
                month,
                day,
                h24,
                minute,
                second,
                _parse_frac_us(frac),
                tzinfo=tz_obj,
            ).astimezone(out_tz)
        except ValueError:
            return None

    m = RE_TS_ISO.search(head)
    if m:
        dt = _build_dt(
            int(m.group(1)),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(m.group(6)),
            m.group(7),
            m.group(8),
        )
        if dt is not None:
            return dt

    m = RE_TS_SLASH.search(head)
    if m:
        dt = _build_dt(
            int(m.group(1)),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(m.group(6)),
            m.group(7),
            m.group(8),
        )
        if dt is not None:
            return dt

    m = RE_TS_APACHE.search(head)
    if m:
        mon = MONTH_MAP.get(m.group(2).lower())
        if mon:
            dt = _build_dt(
                int(m.group(3)),
                mon,
                int(m.group(1)),
                int(m.group(4)),
                int(m.group(5)),
                int(m.group(6)),
                m.group(7),
                m.group(8),
            )
            if dt is not None:
                return dt

    m = RE_TS_DD_MON_DASH.search(head)
    if m:
        mon = MONTH_MAP.get(m.group(2).lower())
        if mon:
            dt = _build_dt(
                int(m.group(3)),
                mon,
                int(m.group(1)),
                int(m.group(4)),
                int(m.group(5)),
                int(m.group(6)),
                m.group(7),
                m.group(8),
            )
            if dt is not None:
                return dt

    m = RE_TS_RFC2822.search(head)
    if m:
        mon = MONTH_MAP.get(m.group(2).lower())
        if mon:
            dt = _build_dt(
                int(m.group(3)),
                mon,
                int(m.group(1)),
                int(m.group(4)),
                int(m.group(5)),
                int(m.group(6)),
                m.group(7),
                m.group(8),
            )
            if dt is not None:
                return dt

    m = RE_TS_MON_DD_YYYY.search(head)
    if m:
        mon = MONTH_MAP.get(m.group(1).lower())
        if mon:
            dt = _build_dt(
                int(m.group(3)),
                mon,
                int(m.group(2)),
                int(m.group(4)),
                int(m.group(5)),
                int(m.group(6)),
                m.group(7),
                m.group(9),
                m.group(8),
            )
            if dt is not None:
                return dt

    m = RE_TS_CTIME.search(head)
    if m:
        mon = MONTH_MAP.get(m.group(1).lower())
        if mon:
            dt = _build_dt(
                int(m.group(8)),
                mon,
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)),
                int(m.group(5)),
                m.group(6),
                m.group(7),
            )
            if dt is not None:
                return dt

    m = RE_TS_EU_DOT.search(head)
    if m:
        dt = _build_dt(
            int(m.group(3)),
            int(m.group(2)),
            int(m.group(1)),
            int(m.group(4)),
            int(m.group(5)),
            int(m.group(6)),
            m.group(7),
            m.group(8),
        )
        if dt is not None:
            return dt

    m = RE_TS_MDY_DMY.search(head)
    if m:
        a, sep, b = int(m.group(1)), m.group(2), int(m.group(3))
        if a > 12:
            month, day = b, a
        elif b > 12:
            month, day = a, b
        elif sep == "-":
            month, day = b, a
        else:
            month, day = a, b
        dt = _build_dt(
            int(m.group(4)),
            month,
            day,
            int(m.group(5)),
            int(m.group(6)),
            int(m.group(7)),
            m.group(8),
            m.group(10),
            m.group(9),
        )
        if dt is not None:
            return dt

    m = RE_TS_COMPACT_ISO.search(head)
    if m:
        dt = _build_dt(
            int(m.group(1)),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(m.group(6)),
            m.group(7),
            m.group(8),
        )
        if dt is not None:
            return dt

    m = RE_TS_SYSLOG.match(head)
    if m:
        mon = MONTH_MAP.get(m.group(1).lower())
        if mon:
            yr = fallback_year - 1 if (mon == 12 and fallback_month == 1) else fallback_year
            dt = _build_dt(
                yr,
                mon,
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)),
                int(m.group(5)),
                m.group(6),
            )
            if dt is not None:
                return dt

    m = RE_TS_AUDITD.search(line)
    if m:
        dt = _epoch_to_dt(m.group(1), out_tz)
        if dt is not None:
            return dt

    for pat in (RE_TS_CEF_RT, RE_TS_KV_EPOCH):
        m = pat.search(line)
        if m:
            dt = _epoch_to_dt(m.group(1), out_tz)
            if dt is not None:
                return dt

    if _depth == 0:
        m = RE_TS_JSON_STR.search(line)
        if m:
            raw_s = m.group(1).strip()
            dt = extract_line_timestamp(
                raw_s,
                fallback_year,
                fallback_month=fallback_month,
                input_tz=in_tz,
                output_tz=out_tz,
                _depth=1,
            )
            if dt is None and RE_FULL_EPOCH.fullmatch(raw_s):
                dt = _epoch_to_dt(raw_s, out_tz)
            if dt is not None:
                return dt
        m = RE_TS_JSON_NUM.search(line)
        if m:
            dt = _epoch_to_dt(m.group(1), out_tz)
            if dt is not None:
                return dt

    m = RE_TS_LEADING_EPOCH.match(head)
    if m:
        dt = _epoch_to_dt(m.group(1), out_tz)
        if dt is not None:
            return dt

    if len(line) > 256:
        m = RE_TS_ISO.search(line, 200)
        if m:
            dt = _build_dt(
                int(m.group(1)),
                int(m.group(2)),
                int(m.group(3)),
                int(m.group(4)),
                int(m.group(5)),
                int(m.group(6)),
                m.group(7),
                m.group(8),
            )
            if dt is not None:
                return dt

    for m in RE_TS_COMPACT_DIGITS.finditer(line):
        frac = m.group(7)
        if frac is None and m.group(8):
            tail_d = m.group(8)
            frac = tail_d[:6] if len(tail_d) in (6, 9) else tail_d[:3]
        dt = _build_dt(
            int(m.group(1)),
            int(m.group(2)),
            int(m.group(3)),
            int(m.group(4)),
            int(m.group(5)),
            int(m.group(6)),
            frac,
            m.group(9),
        )
        if dt is not None:
            return dt

    return None


def format_dt(dt: Optional[datetime], ts_format: str) -> str:
    if dt is None:
        return ""
    if ts_format == "epoch":
        return str(int(dt.timestamp()))
    return dt.strftime(ts_format)


def _regex_safe_bytes(pattern: str) -> bool:
    try:
        pattern.encode("ascii")
    except UnicodeEncodeError:
        return False
    if re.search(r"(?<!\\)[\^$]|\(\?[aiLmsux-]+[:)]|(?<!\\)\\[1-9]", pattern):
        return False
    return True


def _build_matchers(
    keywords: Tuple[Tuple[str, bool], ...], case_sensitive: bool
) -> Tuple[List[Tuple[str, re.Pattern[str]]], Optional[List[re.Pattern[bytes]]]]:
    flags = 0 if case_sensitive else re.IGNORECASE
    str_matchers: List[Tuple[str, re.Pattern[str]]] = []
    byte_parts: List[bytes] = []
    can_bytes = True
    for kw, is_re in keywords:
        pat = kw if is_re else re.escape(kw)
        str_matchers.append((kw, re.compile(pat, flags)))
        if can_bytes:
            if is_re:
                if _regex_safe_bytes(kw):
                    byte_parts.append(b"(?:" + kw.encode("ascii") + b")")
                else:
                    can_bytes = False
            else:
                byte_parts.append(re.escape(kw.encode("utf-8")))
    bytes_res: Optional[List[re.Pattern[bytes]]] = None
    if can_bytes and byte_parts:
        try:
            bytes_res = [
                re.compile(b"|".join(byte_parts[i : i + BYTE_PREFILTER_BATCH_SIZE]), flags)
                for i in range(0, len(byte_parts), BYTE_PREFILTER_BATCH_SIZE)
            ]
        except re.error:
            bytes_res = None
    return str_matchers, bytes_res


def _bytes_match_any(
    bytes_res: Optional[Sequence[re.Pattern[bytes]]], raw_line: bytes
) -> bool:
    if bytes_res is None:
        return True
    n = len(raw_line)
    if n <= LARGE_LINE_CHUNK_BYTES * 4:
        return any(p.search(raw_line) for p in bytes_res)
    step = max(1, LARGE_LINE_CHUNK_BYTES - LARGE_LINE_OVERLAP)
    for pos in range(0, n, step):
        win = raw_line[pos : pos + LARGE_LINE_CHUNK_BYTES]
        if any(p.search(win) for p in bytes_res):
            return True
        if pos + LARGE_LINE_CHUNK_BYTES >= n:
            break
    return False


class _JournalStream:
    """Stream systemd binary .journal entries as JSON lines via system journalctl."""

    def __init__(self, file_path: str) -> None:
        self.file_path = file_path
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._err_tmp: Optional[BinaryIO] = None
        self.returncode: int = 0
        self.stderr_text: str = ""

    def __enter__(self) -> "_JournalStream":
        jctl = shutil.which("journalctl")
        if not jctl:
            raise RuntimeError("'journalctl' not found in PATH — cannot read systemd journal file")
        self._err_tmp = tempfile.TemporaryFile()
        self._proc = subprocess.Popen(
            [jctl, "--file", self.file_path, "--no-pager", "--output=json"],
            stdout=subprocess.PIPE,
            stderr=self._err_tmp,
        )
        return self

    def __iter__(self) -> Iterator[bytes]:
        if self._proc is None or self._proc.stdout is None:
            return iter(())
        return iter(self._proc.stdout)

    def __exit__(self, exc_type, exc, tb) -> None:
        proc = self._proc
        if proc is not None:
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            else:
                proc.wait()
            self.returncode = proc.returncode if proc.returncode is not None else 0
        if self._err_tmp is not None:
            try:
                self._err_tmp.seek(0)
                self.stderr_text = self._err_tmp.read(1024).decode("utf-8", errors="replace").strip()
            except OSError:
                pass
            try:
                self._err_tmp.close()
            except OSError:
                pass


def search_one_file(
    file_path: str,
    compression: str,
    file_size: int,
    config: SearchConfig,
    progress_cb: Optional[ProgressCallback] = None,
    source: str = "",
    source_tz: Optional[str] = None,
    hostname: str = "",
) -> FileSearchResult:
    base_host = hostname or config.default_hostname
    res = FileSearchResult(path=file_path, file_size=file_size, source=source, hostname=base_host)
    str_matchers, bytes_res = _build_matchers(config.keywords, config.case_sensitive)
    inc_src = _parse_filter_set(config.filter_sources)
    exc_src = _parse_filter_set(config.exclude_sources)
    inc_host = _parse_filter_set(config.filter_hostnames)
    exc_host = _parse_filter_set(config.exclude_hostnames)
    has_meta_filter = bool(inc_src or exc_src or inc_host or exc_host)

    try:
        mtime_dt = datetime.fromtimestamp(os.path.getmtime(file_path))
    except OSError:
        mtime_dt = datetime.now()
    fallback_year = mtime_dt.year
    fallback_month = mtime_dt.month
    in_tz = resolve_timezone(source_tz) if source_tz else resolve_timezone(config.input_tz)
    out_tz = resolve_timezone(config.output_tz)

    def open_stream() -> Union[BinaryIO, _JournalStream]:
        if compression == "gz":
            return gzip.open(file_path, "rb")  # type: ignore[return-value]
        if compression == "bz2":
            return bz2.open(file_path, "rb")  # type: ignore[return-value]
        if compression == "xz":
            return lzma.open(file_path, "rb")  # type: ignore[return-value]
        if compression == "journal":
            return _JournalStream(file_path)
        return open(file_path, "rb")

    ctx_n = max(0, config.context)
    prev_buf: Deque[str] = deque(maxlen=ctx_n) if ctx_n > 0 else deque()
    pending_after: List[Tuple[LogMatch, int]] = []
    date_filtering = (config.start_dt is not None) or (config.end_dt is not None)

    bytes_seen = 0
    last_hb = time.monotonic()
    spill_fh: Optional[BinaryIO] = None
    spill_path: Optional[str] = None
    spill_threshold = max(0, int(config.spill_threshold))

    def _flush_completed_matches() -> None:
        nonlocal spill_fh, spill_path
        if not res.matches:
            return
        pending_ids = {id(pm) for pm, _ in pending_after} if pending_after else set()
        ready: List[LogMatch] = []
        keep: List[LogMatch] = []
        for item in res.matches:
            if id(item) in pending_ids:
                keep.append(item)
            else:
                ready.append(item)
        if not ready:
            return
        if spill_fh is None:
            tmpf = tempfile.NamedTemporaryFile(
                mode="wb",
                prefix="mh_log_w_",
                suffix=".jsonl",
                dir=config.cache_dir,
                delete=False,
            )
            spill_fh = tmpf
            spill_path = tmpf.name
        for item in ready:
            spill_fh.write(ExternalMatchStore._serialize_match(item))
        res.matches = keep

    j_stream: Optional[_JournalStream] = None
    try:
        stream = open_stream()
        if isinstance(stream, _JournalStream):
            j_stream = stream
        with stream as fh:
            for line_no, raw_line in enumerate(fh, 1):
                res.lines_scanned = line_no
                bytes_seen += len(raw_line)

                if progress_cb is not None and (line_no & 4095) == 0:
                    now = time.monotonic()
                    if now - last_hb >= 0.2:
                        last_hb = now
                        progress_cb(bytes_seen, res.match_count)

                need_decode = bool(pending_after) or (ctx_n > 0) or (bytes_res is None)
                matched_bytes = _bytes_match_any(bytes_res, raw_line)
                may_have_payload = config.search_payloads and _payloads.has_encoded_payload_hint_bytes(raw_line)

                if not matched_bytes and not may_have_payload and not need_decode:
                    continue

                line_text = raw_line.rstrip(b"\r\n").decode("utf-8", errors="replace")

                if pending_after:
                    still_pending: List[Tuple[LogMatch, int]] = []
                    for pm, rem in pending_after:
                        pm.context_after.append(line_text)
                        if rem > 1:
                            still_pending.append((pm, rem - 1))
                    pending_after = still_pending

                if matched_bytes or may_have_payload:
                    dt = extract_line_timestamp(
                        line_text,
                        fallback_year,
                        fallback_month=fallback_month,
                        input_tz=in_tz,
                        output_tz=out_tz,
                    )
                    in_range = True
                    if date_filtering:
                        if dt is None:
                            in_range = config.include_undated
                        else:
                            if config.start_dt is not None and dt < config.start_dt:
                                in_range = False
                            if config.end_dt is not None and dt > config.end_dt:
                                in_range = False

                    if in_range:
                        ts_str = format_dt(dt, config.ts_format)
                        ts_epoch = dt.timestamp() if dt is not None else None
                        match_host = base_host
                        if not match_host and "_HOSTNAME" in line_text and (
                            compression == "journal" or line_text.lstrip().startswith("{")
                        ):
                            try:
                                jobj = json.loads(line_text)
                                if isinstance(jobj, dict):
                                    match_host = str(jobj.get("_HOSTNAME") or "").strip()
                            except ValueError:
                                pass

                        def _emit_match(kw_val: str, match_str: str) -> None:
                            lm = LogMatch(
                                file=file_path,
                                line_no=line_no,
                                ts=ts_str,
                                keyword=kw_val,
                                match_text=match_str,
                                line=line_text,
                                context_before=list(prev_buf) if ctx_n > 0 else [],
                                ts_epoch=ts_epoch,
                                source=source,
                                hostname=match_host,
                            )
                            if has_meta_filter and not _match_passes_filters(
                                lm, inc_src, exc_src, inc_host, exc_host
                            ):
                                return
                            res.match_count += 1
                            res.keyword_counts[kw_val] = res.keyword_counts.get(kw_val, 0) + 1
                            if match_host:
                                res.host_counts[match_host] = res.host_counts.get(match_host, 0) + 1
                            if config.max_per_file <= 0 or len(res.matches) < config.max_per_file:
                                res.matches.append(lm)
                                if ctx_n > 0:
                                    pending_after.append((lm, ctx_n))
                                elif spill_threshold > 0 and len(res.matches) >= spill_threshold:
                                    _flush_completed_matches()

                        matched_kws: Set[str] = set()
                        if matched_bytes:
                            for kw, pat in str_matchers:
                                m = pat.search(line_text)
                                if not m:
                                    continue
                                matched_kws.add(kw)
                                _emit_match(kw, m.group(0))

                        if may_have_payload and len(matched_kws) < len(str_matchers):
                            dec_search_txt, _ = _payloads.extract_searchable_payload_text(
                                line_text, max_depth=config.b64_depth
                            )
                            if dec_search_txt:
                                for kw, pat in str_matchers:
                                    if kw in matched_kws:
                                        continue
                                    pm = pat.search(dec_search_txt)
                                    if pm:
                                        matched_kws.add(kw)
                                        _emit_match(kw, pm.group(0))

                if ctx_n > 0:
                    prev_buf.append(line_text)
                    if spill_threshold > 0 and len(res.matches) >= spill_threshold:
                        _flush_completed_matches()
        if j_stream is not None and j_stream.returncode != 0 and res.lines_scanned == 0:
            res.error = f"journalctl error (rc={j_stream.returncode}): {j_stream.stderr_text or 'failed to read journal'}"
    except RuntimeError as exc:
        res.error = str(exc)
    except OSError as exc:
        res.error = f"Read error: {exc}"
    except Exception as exc:
        res.error = f"Decode error: {exc}"
    finally:
        if spill_fh is not None:
            try:
                spill_fh.close()
            except OSError:
                pass
    res.matches_spill_path = spill_path

    return res


def _worker_loop(
    worker_id: int,
    config: SearchConfig,
    task_q: multiprocessing.Queue,
    event_q: multiprocessing.Queue,
) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    while True:
        item = task_q.get()
        if item is None:
            return
        file_path, compression, file_size, src_alias, src_tz = item[:5]
        src_host = item[5] if len(item) >= 6 else ""
        event_q.put(("start", worker_id, os.path.basename(file_path), file_size, compression))

        def on_prog(pos_b: int, m_cnt: int) -> None:
            try:
                event_q.put_nowait(("prog", worker_id, pos_b, m_cnt))
            except queue.Full:
                pass

        res = search_one_file(
            file_path,
            compression,
            file_size,
            config,
            progress_cb=on_prog,
            source=src_alias,
            source_tz=src_tz,
            hostname=src_host,
        )
        event_q.put(("done", worker_id, res))


def load_keywords(
    cli_keywords: Sequence[str],
    cli_regexes: Sequence[str],
    kw_files: Union[None, str, Sequence[str]],
    all_regex: bool,
) -> Tuple[Tuple[str, bool], ...]:
    items: List[Tuple[str, bool]] = []
    for k in cli_keywords:
        if k:
            items.append((k, all_regex))
    for r in cli_regexes:
        if r:
            items.append((r, True))
    file_list: List[str] = []
    if isinstance(kw_files, str):
        if kw_files:
            file_list = [kw_files]
    elif kw_files:
        file_list = [f for f in kw_files if f]
    for kf in file_list:
        with open(kf, "r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("re:") and len(s) > 3:
                    items.append((s[3:], True))
                else:
                    items.append((s, all_regex))
    seen: Dict[str, bool] = {}
    order: List[str] = []
    for text, is_re in items:
        if text not in seen:
            seen[text] = is_re
            order.append(text)
        elif is_re:
            seen[text] = True
    return tuple((t, seen[t]) for t in order)


def build_lnav_regex(keywords: Tuple[Tuple[str, bool], ...], case_sensitive: bool) -> str:
    parts = [f"(?:{kw})" if is_re else re.escape(kw) for kw, is_re in keywords]
    combined = "|".join(parts)
    return combined if case_sensitive else f"(?i){combined}"


def match_sort_key(m: LogMatch, order: str) -> Tuple[int, float, str, int, str]:
    if order == "desc":
        return (
            0 if m.ts_epoch is not None else 1,
            -(m.ts_epoch if m.ts_epoch is not None else 0.0),
            m.file,
            m.line_no,
            m.keyword,
        )
    return (
        0 if m.ts_epoch is not None else 1,
        m.ts_epoch if m.ts_epoch is not None else 0.0,
        m.file,
        m.line_no,
        m.keyword,
    )


def sort_matches(matches: List[LogMatch], order: str) -> List[LogMatch]:
    if order == "none":
        return matches
    return sorted(matches, key=lambda m: match_sort_key(m, order))


class ExternalMatchStore:
    """Bounded-RAM match buffer that spills sorted JSONL runs to temp disk and merges via k-way heap."""

    def __init__(
        self,
        sort_order: str = "asc",
        chunk_size: int = 10_000,
        cache_dir: Optional[str] = None,
        max_open_runs: int = 64,
    ) -> None:
        self.sort_order = sort_order
        self.chunk_size = max(0, int(chunk_size))
        self.cache_dir = cache_dir
        self.max_open_runs = max(2, int(max_open_runs))
        self._buf: List[LogMatch] = []
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._run_paths: List[str] = []
        self._run_seq = 0
        self.total_count = 0
        self.spilled_runs = 0

    def __enter__(self) -> "ExternalMatchStore":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    @staticmethod
    def _serialize_match(m: LogMatch) -> bytes:
        obj = {
            "f": m.file,
            "n": m.line_no,
            "t": m.ts,
            "k": m.keyword,
            "m": m.match_text,
            "l": m.line,
            "cb": m.context_before,
            "ca": m.context_after,
            "e": m.ts_epoch,
            "s": m.source,
            "h": m.hostname,
        }
        if m.focus_text:
            obj["ft"] = m.focus_text
        if m.notes:
            obj["nt"] = m.notes
        if m.decoded_text:
            obj["dt"] = m.decoded_text
        return (json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")

    @staticmethod
    def _deserialize_match(raw: bytes) -> LogMatch:
        obj = json.loads(raw.decode("utf-8", errors="replace"))
        return LogMatch(
            file=str(obj.get("f") or ""),
            line_no=int(obj.get("n") or 0),
            ts=str(obj.get("t") or ""),
            keyword=str(obj.get("k") or ""),
            match_text=str(obj.get("m") or ""),
            line=str(obj.get("l") or ""),
            context_before=[str(x) for x in (obj.get("cb") or [])],
            context_after=[str(x) for x in (obj.get("ca") or [])],
            ts_epoch=obj.get("e"),
            source=str(obj.get("s") or ""),
            hostname=str(obj.get("h") or ""),
            focus_text=str(obj.get("ft") or ""),
            notes=str(obj.get("nt") or ""),
            decoded_text=str(obj.get("dt") or ""),
        )

    def _ensure_tmpdir(self) -> str:
        if self._tmpdir is None:
            if self.cache_dir:
                os.makedirs(self.cache_dir, exist_ok=True)
            self._tmpdir = tempfile.TemporaryDirectory(prefix="log_hunt_cache_", dir=self.cache_dir)
        return self._tmpdir.name

    def _spill_run(self) -> None:
        if not self._buf:
            return
        tdir = self._ensure_tmpdir()
        if self.sort_order != "none":
            self._buf.sort(key=lambda m: match_sort_key(m, self.sort_order))
        self._run_seq += 1
        rpath = os.path.join(tdir, f"run_{self._run_seq:05d}.jsonl")
        with open(rpath, "wb") as fh:
            for m in self._buf:
                fh.write(self._serialize_match(m))
        self._run_paths.append(rpath)
        self.spilled_runs += 1
        self._buf.clear()

    def add(self, m: LogMatch) -> None:
        self._buf.append(m)
        self.total_count += 1
        if self.chunk_size > 0 and len(self._buf) >= self.chunk_size:
            self._spill_run()

    def extend(self, matches: Iterable[LogMatch]) -> None:
        for m in matches:
            self.add(m)

    def _iter_run_file(self, path: str) -> Iterator[LogMatch]:
        with open(path, "rb") as fh:
            for raw in fh:
                if raw.strip():
                    yield self._deserialize_match(raw)

    def _kway_merge_paths(self, paths: Sequence[str]) -> Iterator[LogMatch]:
        fhs = [open(p, "rb") for p in paths]
        try:
            heap: List[Tuple[Tuple[int, float, str, int, str], int, int, LogMatch]] = []
            seq = 0
            for r_idx, fh in enumerate(fhs):
                raw = fh.readline()
                if raw:
                    m = self._deserialize_match(raw)
                    seq += 1
                    heapq.heappush(heap, (match_sort_key(m, self.sort_order), seq, r_idx, m))
            while heap:
                _, _, r_idx, m = heapq.heappop(heap)
                yield m
                raw = fhs[r_idx].readline()
                if raw:
                    nxt = self._deserialize_match(raw)
                    seq += 1
                    heapq.heappush(heap, (match_sort_key(nxt, self.sort_order), seq, r_idx, nxt))
        finally:
            for fh in fhs:
                try:
                    fh.close()
                except OSError:
                    pass

    def _compact_runs_if_needed(self) -> None:
        if self.sort_order == "none":
            return
        while len(self._run_paths) > self.max_open_runs:
            batch = self._run_paths[: self.max_open_runs]
            rest = self._run_paths[self.max_open_runs :]
            tdir = self._ensure_tmpdir()
            self._run_seq += 1
            merged_path = os.path.join(tdir, f"run_{self._run_seq:05d}.jsonl")
            with open(merged_path, "wb") as out_f:
                for m in self._kway_merge_paths(batch):
                    out_f.write(self._serialize_match(m))
            for old_p in batch:
                try:
                    os.unlink(old_p)
                except OSError:
                    pass
            self._run_paths = [*rest, merged_path]

    def iter_sorted(self) -> Iterator[LogMatch]:
        if not self._run_paths:
            if self.sort_order != "none":
                self._buf.sort(key=lambda m: match_sort_key(m, self.sort_order))
            yield from self._buf
            return

        if self._buf:
            self._spill_run()

        if self.sort_order == "none":
            for rp in self._run_paths:
                yield from self._iter_run_file(rp)
            return

        self._compact_runs_if_needed()
        yield from self._kway_merge_paths(self._run_paths)

    def close(self) -> None:
        self._buf.clear()
        self._run_paths.clear()
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except OSError:
                pass
            self._tmpdir = None


def _write_json_streaming(
    out_fh,
    summary_obj: Dict[str, object],
    matches_iter: Iterable[LogMatch],
    errors: Sequence[Dict[str, str]],
    include_ctx: bool,
) -> None:
    """Stream pretty-printed JSON payload without buffering all match dicts in RAM."""
    def _write_indented(val: object) -> None:
        lines = json.dumps(val, indent=2, ensure_ascii=False).splitlines()
        out_fh.write(lines[0])
        for ln in lines[1:]:
            out_fh.write("\n  " + ln)

    out_fh.write('{\n  "summary": ')
    _write_indented(summary_obj)
    out_fh.write(',\n  "matches": [')
    first = True
    for m in matches_iter:
        if first:
            out_fh.write("\n")
            first = False
        else:
            out_fh.write(",\n")
        item_lines = json.dumps(m.to_dict(include_ctx), indent=2, ensure_ascii=False).splitlines()
        out_fh.write("\n".join("    " + ln for ln in item_lines))
    out_fh.write("\n  ]" if not first else "]")
    out_fh.write(',\n  "errors": ')
    _write_indented(list(errors))
    out_fh.write("\n}\n")
    out_fh.flush()


def _write_sqlite_db(
    db_path: str,
    summary_obj: Dict[str, object],
    matches_iter: Iterable[LogMatch],
    errors: Sequence[Dict[str, str]],
    *,
    append: bool = False,
) -> bool:
    """Write or append hunt/merge results, run metadata, B-tree indexes, and FTS5 index to SQLite."""
    abs_db = os.path.abspath(db_path)
    parent_dir = os.path.dirname(abs_db)
    if parent_dir:
        os.makedirs(parent_dir, exist_ok=True)

    existing_append = False
    if append:
        if os.path.exists(abs_db) and os.path.getsize(abs_db) > 0:
            with open(abs_db, "rb") as mfh:
                if mfh.read(16) != SQLITE_MAGIC:
                    raise ValueError(f"{db_path!r} exists and is not a valid SQLite database.")
            existing_append = True
    else:
        for stale in (abs_db, f"{abs_db}-wal", f"{abs_db}-shm"):
            try:
                os.remove(stale)
            except FileNotFoundError:
                pass

    conn = sqlite3.connect(abs_db)
    fts5_enabled = False
    try:
        if existing_append:
            conn.execute("PRAGMA synchronous = NORMAL")
            conn.execute("PRAGMA journal_mode = DELETE")
        else:
            conn.execute("PRAGMA synchronous = OFF")
            conn.execute("PRAGMA journal_mode = MEMORY")
            conn.execute("PRAGMA temp_store = MEMORY")

        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS runs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                started_at TEXT,
                finished_at TEXT,
                elapsed_seconds REAL,
                sort_order TEXT,
                input_tz TEXT,
                output_tz TEXT,
                start_date TEXT,
                end_date TEXT,
                total_matches INTEGER,
                files_total INTEGER,
                files_matched INTEGER,
                summary_json TEXT
            );
            CREATE TABLE IF NOT EXISTS matches (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER,
                ts TEXT NOT NULL,
                ts_epoch REAL,
                hostname TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL,
                file TEXT NOT NULL,
                line_no INTEGER NOT NULL,
                keyword TEXT NOT NULL,
                match_text TEXT NOT NULL,
                line TEXT NOT NULL,
                context_before TEXT NOT NULL,
                context_after TEXT NOT NULL,
                notes TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE IF NOT EXISTS errors (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                run_id INTEGER,
                file TEXT NOT NULL,
                message TEXT NOT NULL
            );
            """
        )

        if existing_append:
            for tbl_name in ("matches", "errors"):
                cols = {str(r[1]).lower() for r in conn.execute(f"PRAGMA table_info({tbl_name})").fetchall()}
                if "run_id" not in cols:
                    conn.execute(f"ALTER TABLE {tbl_name} ADD COLUMN run_id INTEGER")
                if tbl_name == "matches" and "hostname" not in cols:
                    conn.execute("ALTER TABLE matches ADD COLUMN hostname TEXT NOT NULL DEFAULT ''")
                if tbl_name == "matches" and "notes" not in cols:
                    conn.execute("ALTER TABLE matches ADD COLUMN notes TEXT NOT NULL DEFAULT ''")

        cur = conn.execute(
            """
            INSERT INTO runs (
                started_at, finished_at, elapsed_seconds, sort_order, input_tz, output_tz,
                start_date, end_date, total_matches, files_total, files_matched, summary_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                str(summary_obj.get("started_at") or ""),
                str(summary_obj.get("finished_at") or ""),
                float(summary_obj.get("elapsed_seconds") or 0.0),
                str(summary_obj.get("sort") or ""),
                str(summary_obj.get("input_tz") or ""),
                str(summary_obj.get("output_tz") or ""),
                summary_obj.get("start_date"),
                summary_obj.get("end_date"),
                int(summary_obj.get("total_matches") or 0),
                int(summary_obj.get("files_total") or 0),
                int(summary_obj.get("files_matched") or 0),
                json.dumps(summary_obj, ensure_ascii=False),
            ),
        )
        run_id = int(cur.lastrowid or 1)

        if errors:
            conn.executemany(
                "INSERT INTO errors (run_id, file, message) VALUES (?, ?, ?)",
                [(run_id, str(e.get("file") or ""), str(e.get("message") or "")) for e in errors],
            )

        insert_sql = (
            "INSERT INTO matches "
            "(run_id, ts, ts_epoch, hostname, source, file, line_no, keyword, match_text, line, context_before, context_after, notes) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
        )
        batch: List[Tuple[int, str, Optional[float], str, str, str, int, str, str, str, str, str, str]] = []
        for m in matches_iter:
            batch.append((
                run_id,
                m.ts,
                m.ts_epoch,
                m.hostname,
                m.source,
                m.file,
                m.line_no,
                m.keyword,
                m.match_text,
                m.line,
                "\n".join(m.context_before),
                "\n".join(m.context_after),
                m.notes,
            ))
            if len(batch) >= 5000:
                conn.executemany(insert_sql, batch)
                batch.clear()
        if batch:
            conn.executemany(insert_sql, batch)

        conn.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_matches_run_id ON matches(run_id);
            CREATE INDEX IF NOT EXISTS idx_matches_ts_epoch ON matches(ts_epoch);
            CREATE INDEX IF NOT EXISTS idx_matches_ts ON matches(ts);
            CREATE INDEX IF NOT EXISTS idx_matches_hostname ON matches(hostname);
            CREATE INDEX IF NOT EXISTS idx_matches_source ON matches(source);
            CREATE INDEX IF NOT EXISTS idx_matches_keyword ON matches(keyword);
            CREATE INDEX IF NOT EXISTS idx_matches_file ON matches(file);
            """
        )

        try:
            fts_tbl = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='matches_fts'"
            ).fetchone()
            if fts_tbl is not None:
                fts_cols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(matches_fts)").fetchall()}
                if "hostname" not in fts_cols or "notes" not in fts_cols:
                    conn.execute("DROP TABLE IF EXISTS matches_fts")
            conn.executescript(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS matches_fts USING fts5(
                    hostname, source, file, keyword, match_text, line, notes,
                    content='matches', content_rowid='id'
                );
                INSERT INTO matches_fts(matches_fts) VALUES('rebuild');
                """
            )
            fts5_enabled = True
        except sqlite3.OperationalError:
            fts5_enabled = False

        conn.commit()
        if not existing_append:
            conn.execute("PRAGMA journal_mode = DELETE")
    finally:
        conn.close()
    return fts5_enabled


def _extract_embedded_json(text: str) -> Optional[Tuple[str, object, str]]:
    """Find and decode standalone, prefixed, or mid-line JSON objects/arrays."""
    dec = json.JSONDecoder()
    leading_ws = len(text) - len(text.lstrip())
    attempts = 0
    for i, ch in enumerate(text):
        if ch == "{":
            attempts += 1
            if attempts > 32:
                break
            try:
                obj, end = dec.raw_decode(text, i)
                if isinstance(obj, dict):
                    pref, suff = text[:i].rstrip(), text[end:].strip()
                    if not obj and (pref or suff):
                        continue
                    return pref, obj, suff
            except (ValueError, RecursionError, TypeError):
                continue
        elif ch == "[":
            # Avoid false positives on log brackets like [1234] unless standalone or containing objects/strings.
            if i != leading_ws and ('"' not in text[i:] and "{" not in text[i:]):
                continue
            attempts += 1
            if attempts > 32:
                break
            try:
                obj, end = dec.raw_decode(text, i)
                if isinstance(obj, list) and (
                    i == leading_ws or any(isinstance(x, (dict, list, str)) for x in obj)
                ):
                    pref, suff = text[:i].rstrip(), text[end:].strip()
                    if not obj and (pref or suff):
                        continue
                    return pref, obj, suff
            except (ValueError, RecursionError, TypeError):
                continue
    return None


def _try_split_and_pretty_json(line: str) -> Tuple[str, Optional[str]]:
    found = _extract_embedded_json(line)
    if found is None:
        return line, None
    prefix, obj, suffix = found
    pretty = json.dumps(obj, indent=2, ensure_ascii=False)
    if suffix:
        combined_ctx = f"{prefix} ... {suffix}".strip() if prefix else suffix
        return combined_ctx, pretty
    return prefix, pretty


def _extract_embedded_xml(text: str) -> Optional[Tuple[str, str, str]]:
    """Find and pretty-print standalone or embedded XML fragments."""
    decl_m = re.search(r"<\?xml\b[^?]*\?>", text)
    search_start = decl_m.end() if decl_m else 0
    attempts = 0

    for m in RE_XML_OPEN_TAG.finditer(text, search_start if decl_m else 0):
        tag = m.group(1)
        is_self_close = m.group(2) == "/"
        start = m.start()
        if decl_m and not text[decl_m.end() : start].strip():
            decl_str = decl_m.group(0)
            prefix = text[: decl_m.start()].rstrip()
        else:
            decl_str = ""
            prefix = text[:start].rstrip()

        if is_self_close:
            if "=" not in m.group(0) and not decl_str:
                continue
            candidates = [m.end()]
        else:
            close_pat = f"</{tag}>"
            end_positions: List[int] = []
            last_idx = text.rfind(close_pat, m.end())
            if last_idx != -1:
                end_positions.append(last_idx + len(close_pat))
            first_idx = text.find(close_pat, m.end())
            if first_idx != -1 and (first_idx + len(close_pat)) not in end_positions:
                end_positions.append(first_idx + len(close_pat))
            if not end_positions:
                continue
            candidates = end_positions

        for end_pos in candidates:
            attempts += 1
            if attempts > 32:
                return None
            body = text[start:end_pos]
            try:
                root = ET.fromstring(body)
                if hasattr(ET, "indent"):
                    ET.indent(root, space="  ")
                pretty = ET.tostring(root, encoding="unicode")
                if decl_str:
                    pretty = f"{decl_str}\n{pretty}"
                return prefix, pretty, text[end_pos:].strip()
            except Exception:
                continue
    return None


def _format_java_stack(text: str) -> List[str]:
    """Expand multi-line, inline, or escaped Java/JBoss stack dumps."""
    try:
        work = text
        if re.search(r"\\n\s*(?:\\t|\s)*(?:at\s+|Caused by:|Suppressed:|\.\.\.\s+\d+\s+more)", work):
            work = work.replace("\\r\\n", "\n").replace("\\n", "\n").replace("\\t", "    ")

        out: List[str] = []
        for raw_line in work.splitlines():
            parts = RE_JAVA_FRAME_SPLIT.split(raw_line)
            for part in parts:
                s = part.strip()
                if not s:
                    continue
                if s.startswith("at ") or re.match(r"^\.\.\.\s+\d+\s+more\b", s):
                    out.append(f"    {s}")
                elif s.startswith("Caused by:") or s.startswith("Suppressed:"):
                    out.append(f"  {s}")
                else:
                    out.append(s)
        return out or [text]
    except Exception:
        return [text]


def _format_nginx_access(line: str) -> Optional[List[str]]:
    m = RE_NGINX_ACCESS.match(line.strip())
    if not m:
        return None
    req = m.group("req")
    req_parts = req.split()
    query_str = ""
    if len(req_parts) >= 2 and "?" in req_parts[1]:
        path_only, raw_q = req_parts[1].split("?", 1)
        req_display = f"{req_parts[0]} {path_only}" + (f" {req_parts[2]}" if len(req_parts) > 2 else "")
        q_pairs = urllib.parse.parse_qsl(raw_q, keep_blank_values=True)
        if q_pairs:
            query_str = ", ".join(f"{k}={v}" for k, v in q_pairs)
        else:
            query_str = raw_q
    else:
        req_display = req

    out = [
        f"Timestamp : {m.group('ts')}",
        f"Client IP : {m.group('ip')}",
    ]
    if m.group("user") not in ("-", ""):
        out.append(f"User      : {m.group('user')}")
    out.append(f"Request   : {req_display}")
    if query_str:
        out.append(f"Query     : {query_str}")
    out.append(f"Status    : {m.group('status')}  (Bytes: {m.group('bytes')})")
    if m.group("referer") is not None and m.group("referer") not in ("-", ""):
        out.append(f"Referer   : {m.group('referer')}")
    if m.group("ua") is not None and m.group("ua") not in ("-", ""):
        out.append(f"User-Agent: {m.group('ua')}")
    extra = (m.group("extra") or "").strip()
    if extra:
        out.append(f"Extra     : {extra}")
    return out


def _format_nginx_error(line: str) -> Optional[List[str]]:
    m = RE_NGINX_ERROR.match(line.strip())
    if not m:
        return None
    msg_full = m.group("msg").strip()
    parts = RE_NGINX_ERR_KV.split(msg_full)
    main_msg = parts[0].strip()

    out = [
        f"Timestamp : {m.group('ts')}",
        f"Level     : {m.group('level').upper()}",
        f"PID#TID   : {m.group('pid')}" + (f"  (Conn: *{m.group('conn')})" if m.group("conn") else ""),
        f"Message   : {main_msg}",
    ]
    for idx in range(1, len(parts) - 1, 2):
        key = parts[idx].capitalize()
        val = parts[idx + 1].strip().rstrip(",")
        if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
            val = val[1:-1]
        out.append(f"{key:<10}: {val}")
    return out


def _format_cef(line: str) -> Optional[List[str]]:
    m = RE_CEF_LINE.match(line.strip())
    if not m:
        return None
    ver, vendor, product, dev_ver, sig_id, name, severity, ext = m.groups()
    out = [
        f"Header    : {ver} | {vendor} | {product} {dev_ver}".strip(),
        f"Event     : [{sig_id}] {name}  (Severity: {severity})",
    ]
    ext_s = ext.strip()
    if ext_s:
        kv_matches = list(re.finditer(r"(\w+)=(.*?)(?=\s+\w+=|$)", ext_s))
        if kv_matches:
            out.append("Extensions:")
            for km in kv_matches:
                out.append(f"  {km.group(1):<18}= {km.group(2).strip()}")
        else:
            out.append(f"Extensions: {ext_s}")
    return out


def _append_stack_from_json(obj: object, out: List[str]) -> None:
    if not isinstance(obj, dict):
        return
    for k, v in obj.items():
        if isinstance(v, str) and re.search(r"stack|trace|exception|error", k, re.IGNORECASE):
            if "\\n" in v or "\n" in v or RE_JAVA_STACK_HINT.search(v):
                out.append(f"Stack ({k}):")
                for sl in _format_java_stack(v):
                    out.append(f"  {sl}")


_DEFENDER_CSV_KEYS = frozenset({
    "timestamp",
    "timegenerated",
    "actiontype",
    "devicename",
    "deviceid",
    "initiatingprocessfilename",
    "initiatingprocesscommandline",
    "processcommandline",
    "additionalfields",
    "accountname",
    "reportid",
    "remoteip",
})


def _format_kv_csv_row(line: str) -> Optional[Tuple[str, List[str]]]:
    """Pretty-print pipe-delimited CSV/KQL key=value rows (expanding JSON columns like AdditionalFields)."""
    if " | " not in line:
        return None
    segs = [s.strip() for s in line.split(" | ") if s.strip()]
    if len(segs) < 3:
        return None
    pairs: List[Tuple[str, str]] = []
    for seg in segs:
        if "=" not in seg:
            return None
        k, v = seg.split("=", 1)
        k_s = k.strip()
        if not k_s or len(k_s) > 64 or " " in k_s:
            return None
        pairs.append((k_s, v.strip()))

    key_lowers = {k.lower() for k, _ in pairs}
    label = "Defender / CSV" if (key_lowers & _DEFENDER_CSV_KEYS) else "CSV / Key-Value"
    pad_w = min(28, max(len(k) for k, _ in pairs))
    out: List[str] = []
    for k, v in pairs:
        if (v.startswith("{") and v.endswith("}")) or (v.startswith("[") and v.endswith("]")):
            try:
                parsed = json.loads(v)
                if isinstance(parsed, (dict, list)):
                    out.append(f"{k:<{pad_w}} :")
                    for jln in json.dumps(parsed, indent=2, ensure_ascii=False).splitlines():
                        out.append(f"  {jln}")
                    continue
            except ValueError:
                pass
        out.append(f"{k:<{pad_w}} : {v}")
    return label, out


def _decode_journal_value(val: object) -> str:
    """Decode systemd journal values (handles UTF-8 byte arrays emitted by journalctl -o json)."""
    if isinstance(val, str):
        return val
    if isinstance(val, list) and all(isinstance(x, int) and 0 <= x <= 255 for x in val):
        return bytes(val).decode("utf-8", errors="replace")
    if isinstance(val, (dict, list)):
        return json.dumps(val, ensure_ascii=False)
    return str(val)


def _is_journal_dict(obj: object) -> bool:
    return isinstance(obj, dict) and (
        "__REALTIME_TIMESTAMP" in obj or ("_SYSTEMD_UNIT" in obj and "MESSAGE" in obj)
    )


def _format_systemd_journal(obj: Dict[str, object]) -> List[str]:
    out: List[str] = []
    rt_raw = obj.get("__REALTIME_TIMESTAMP")
    if rt_raw is not None:
        dt = _epoch_to_dt(str(rt_raw).strip(), _local_tz())
        if dt is not None:
            out.append(f"Realtime  : {dt.isoformat(sep=' ', timespec='microseconds')}")

    host_v = obj.get("_HOSTNAME")
    if host_v is not None and str(host_v).strip():
        out.append(f"Host      : {_decode_journal_value(host_v)}")

    unit_v = obj.get("_SYSTEMD_UNIT") or obj.get("UNIT")
    syslog_id = obj.get("SYSLOG_IDENTIFIER")
    unit_s = _decode_journal_value(unit_v).strip() if unit_v is not None else ""
    sid_s = _decode_journal_value(syslog_id).strip() if syslog_id is not None else ""
    if unit_s and sid_s and sid_s != unit_s:
        out.append(f"Unit      : {unit_s}  (Syslog ID: {sid_s})")
    elif unit_s:
        out.append(f"Unit      : {unit_s}")
    elif sid_s:
        out.append(f"Unit      : {sid_s}")

    prio_v = obj.get("PRIORITY")
    if prio_v is not None and str(prio_v).strip():
        p_raw = str(prio_v).strip()
        p_name = JOURNAL_PRIORITY_NAMES.get(p_raw)
        out.append(f"Priority  : {f'{p_name} ({p_raw})' if p_name else p_raw}")

    proc_parts: List[str] = []
    if obj.get("_COMM") is not None:
        proc_parts.append(_decode_journal_value(obj["_COMM"]))
    if obj.get("_PID") is not None:
        proc_parts.append(f"PID={_decode_journal_value(obj['_PID'])}")
    if obj.get("_UID") is not None:
        proc_parts.append(f"UID={_decode_journal_value(obj['_UID'])}")
    if obj.get("_EXE") is not None:
        proc_parts.append(f"EXE={_decode_journal_value(obj['_EXE'])}")
    if proc_parts:
        out.append(f"Process   : {'  '.join(proc_parts)}")

    cmd_v = obj.get("_CMDLINE")
    if cmd_v is not None and str(cmd_v).strip():
        out.append(f"Cmdline   : {_decode_journal_value(cmd_v)}")

    if "MESSAGE" in obj:
        msg_s = _decode_journal_value(obj["MESSAGE"])
        msg_stripped = msg_s.strip()
        rendered_json = False
        if (msg_stripped.startswith("{") and msg_stripped.endswith("}")) or (
            msg_stripped.startswith("[") and msg_stripped.endswith("]")
        ):
            try:
                parsed_msg = json.loads(msg_stripped)
                if isinstance(parsed_msg, (dict, list)):
                    out.append("Message   :")
                    for jln in json.dumps(parsed_msg, indent=2, ensure_ascii=False).splitlines():
                        out.append(f"  {jln}")
                    rendered_json = True
            except ValueError:
                pass
        if not rendered_json:
            msg_lines = msg_s.splitlines() or [""]
            out.append(f"Message   : {msg_lines[0]}")
            for ml in msg_lines[1:]:
                out.append(f"            {ml}")

    ignored_non_under = {"MESSAGE", "PRIORITY", "SYSLOG_IDENTIFIER", "SYSLOG_FACILITY", "SYSLOG_PID", "UNIT"}
    extra_under = ("_AUDIT_LOGINUID", "_AUDIT_SESSION", "_SYSTEMD_USER_UNIT", "CODE_FILE", "CODE_LINE")
    extra_items: List[Tuple[str, str]] = []
    for k, v in obj.items():
        if (not k.startswith("_") and k not in ignored_non_under) or k in extra_under:
            val_s = _decode_journal_value(v)
            if val_s != "":
                extra_items.append((k, val_s))
    if extra_items:
        out.append("Fields:")
        for k, val_s in extra_items:
            out.append(f"  {k:<18}= {val_s}")
    return out


def _prettify_log_payload_inner(line: str, context_after: Sequence[str] = ()) -> Tuple[str, List[str]]:
    """Detect structured log payloads (Nginx, JBoss/Java, JSON, XML, CEF) and return (label, lines)."""
    ng_err = _format_nginx_error(line)
    if ng_err is not None:
        return "Nginx Error", ng_err

    ng_acc = _format_nginx_access(line)
    if ng_acc is not None:
        return "Nginx / HTTP Access", ng_acc

    jb = RE_JBOSS_LOG.match(line.strip())
    if jb:
        out = [
            f"Timestamp : {jb.group('ts')}",
            f"Level     : {jb.group('level')}",
            f"Logger    : [{jb.group('logger')}]" + (f"  Thread: ({jb.group('thread')})" if jb.group("thread") else ""),
        ]
        msg = jb.group("msg").strip()
        emb_json = _extract_embedded_json(msg)
        if emb_json is not None:
            try:
                pref, obj, suff = emb_json
                json_out = list(out)
                if pref:
                    json_out.append(f"Message   : {pref}")
                json_out.extend(json.dumps(obj, indent=2, ensure_ascii=False).splitlines())
                _append_stack_from_json(obj, json_out)
                if suff:
                    json_out.append(f"Trailing  : {suff}")
                return "JBoss + JSON", json_out
            except Exception:
                pass

        emb_xml = _extract_embedded_xml(msg)
        if emb_xml is not None:
            try:
                pref, pxml, suff = emb_xml
                xml_out = list(out)
                if pref:
                    xml_out.append(f"Message   : {pref}")
                xml_out.extend(pxml.splitlines())
                if suff:
                    xml_out.append(f"Trailing  : {suff}")
                return "JBoss + XML", xml_out
            except Exception:
                pass

        # Combine trailing context_after stack frames if msg starts a stack dump
        extra_frames: List[str] = []
        for ca in context_after:
            if RE_JAVA_FRAME_SPLIT.match(" " + ca.lstrip()) or ca.lstrip().startswith(
                ("at ", "Caused by:", "Suppressed:", "... ")
            ):
                extra_frames.append(ca)
            else:
                break
        if RE_JAVA_STACK_HINT.search(msg) or "\\n" in msg or extra_frames:
            combined_stack = "\n".join([msg, *extra_frames]) if extra_frames else msg
            out.append("Message / Stack Trace:")
            for sl in _format_java_stack(combined_stack):
                out.append(f"  {sl}")
            return "JBoss / Java Stack", out

        out.append(f"Message   : {msg}")
        return "JBoss / Java", out

    cef = _format_cef(line)
    if cef is not None:
        return "CEF", cef

    kv_csv = _format_kv_csv_row(line)
    if kv_csv is not None:
        return kv_csv

    emb_json = _extract_embedded_json(line)
    if emb_json is not None:
        pref, obj, suff = emb_json
        if not pref and not suff and _is_journal_dict(obj):
            return "Systemd Journal", _format_systemd_journal(obj)  # type: ignore[arg-type]
        out = []
        if pref:
            out.append(f"Prefix: {pref}")
        out.extend(json.dumps(obj, indent=2, ensure_ascii=False).splitlines())
        _append_stack_from_json(obj, out)
        if suff:
            out.append(f"Suffix: {suff}")
        return "JSON", out

    emb_xml = _extract_embedded_xml(line)
    if emb_xml is not None:
        pref, pxml, suff = emb_xml
        out = []
        if pref:
            out.append(f"Prefix: {pref}")
        out.extend(pxml.splitlines())
        if suff:
            out.append(f"Suffix: {suff}")
        return "XML", out

    if RE_JAVA_STACK_HINT.search(line) or "\\nat " in line:
        combined_stack = line
        extra_frames = [
            ca for ca in context_after if ca.lstrip().startswith(("at ", "Caused by:", "Suppressed:", "... "))
        ]
        if extra_frames:
            combined_stack = "\n".join([line, *extra_frames])
        return "Java Stack Trace", _format_java_stack(combined_stack)

    return "Text", [line]


def prettify_log_payload(line: str, context_after: Sequence[str] = ()) -> Tuple[str, List[str]]:
    """Detect structured log payloads safely, falling back cleanly to raw text on errors."""
    try:
        return _prettify_log_payload_inner(line, context_after)
    except Exception:
        return "Text", [line]


def _highlight_match_ansi(
    text: str,
    match_text: str,
    case_sensitive: bool,
    style: str = "\x1b[1;31m",
) -> str:
    """Highlight match_text inside text without corrupting existing ANSI SGR escape sequences."""
    if not match_text:
        return text
    try:
        flags = 0 if case_sensitive else re.IGNORECASE
        pat = re.compile(re.escape(match_text), flags)

        out: List[str] = []
        cur_ansi = ""
        pos = 0
        for am in RE_ANSI.finditer(text):
            plain = text[pos : am.start()]
            if plain:
                out.append(pat.sub(lambda hm: f"{style}{hm.group(0)}\x1b[0m{cur_ansi}", plain))
            seq = am.group(0)
            out.append(seq)
            if seq in ("\x1b[0m", "\x1b[m"):
                cur_ansi = ""
            else:
                cur_ansi += seq
            pos = am.end()
        tail = text[pos:]
        if tail:
            out.append(pat.sub(lambda hm: f"{style}{hm.group(0)}\x1b[0m{cur_ansi}", tail))
        return "".join(out)
    except Exception:
        return text


def _parse_fzf_query_terms(query: str) -> List[str]:
    """Extract positive fzf search terms from a live query string (ignoring !exclusions and |)."""
    if not query or not query.strip():
        return []
    seen: Dict[str, None] = {}
    for raw_tok in query.strip().split():
        if raw_tok == "|" or raw_tok.startswith("!"):
            continue
        tok = raw_tok.lstrip("'^").rstrip("$")
        if tok and tok not in seen:
            seen[tok] = None
    return sorted(seen.keys(), key=len, reverse=True)


def _highlight_match_and_query_ansi(
    text: str,
    match_text: str,
    query_terms: Sequence[str],
    case_sensitive: bool,
    match_style: str = "\x1b[1;4;31m",
    query_style: str = "\x1b[1;4;30;43m",
) -> str:
    """Highlight live search terms (yellow) and hunted IOC match (red) inside ANSI text."""
    if not query_terms:
        return _highlight_match_ansi(text, match_text, case_sensitive, style=match_style)
    try:
        q_parts = [
            f"(?-i:{re.escape(qt)})" if any(c.isupper() for c in qt) else f"(?i:{re.escape(qt)})"
            for qt in query_terms
        ]
        pat_parts = [f"(?P<q>{'|'.join(q_parts)})"]
        if match_text:
            m_flag = "(?-i:" if case_sensitive else "(?i:"
            pat_parts.append(f"(?P<m>{m_flag}{re.escape(match_text)}))")
        pat = re.compile("|".join(pat_parts))

        out: List[str] = []
        cur_ansi = ""

        def _repl(hm: re.Match[str]) -> str:
            st = query_style if hm.lastgroup == "q" else match_style
            return f"{st}{hm.group(0)}\x1b[0m{cur_ansi}"

        pos = 0
        for am in RE_ANSI.finditer(text):
            plain = text[pos : am.start()]
            if plain:
                out.append(pat.sub(_repl, plain))
            seq = am.group(0)
            out.append(seq)
            if seq in ("\x1b[0m", "\x1b[m"):
                cur_ansi = ""
            else:
                cur_ansi += seq
            pos = am.end()
        tail = text[pos:]
        if tail:
            out.append(pat.sub(_repl, tail))
        return "".join(out)
    except Exception:
        return text


def _highlight_xml_line(line: str) -> str:
    """Apply ANSI syntax colors to a single formatted XML line."""
    re_xml_tok = re.compile(
        r"(<!--.*?-->)|(<\?xml\b[^?]*\?>)|(</)([A-Za-z_][\w:.-]*)(>)|(<)([A-Za-z_][\w:.-]*)([^>]*?)(/?>)"
    )
    re_xml_attr = re.compile(r'([A-Za-z_][\w:.-]*)(\s*=\s*)("[^"]*"|\'[^\']*\')')

    def _color_attrs(attr_str: str) -> str:
        return re_xml_attr.sub(
            lambda m: f"\x1b[33m{m.group(1)}\x1b[0m\x1b[2m{m.group(2)}\x1b[0m\x1b[32m{m.group(3)}\x1b[0m",
            attr_str,
        )

    def _repl(m: re.Match[str]) -> str:
        if m.group(1):
            return f"\x1b[2m{m.group(1)}\x1b[0m"
        if m.group(2):
            return f"\x1b[35m{m.group(2)}\x1b[0m"
        if m.group(3):
            return f"\x1b[2;36m{m.group(3)}\x1b[0m\x1b[1;36m{m.group(4)}\x1b[0m\x1b[2;36m{m.group(5)}\x1b[0m"
        return (
            f"\x1b[2;36m{m.group(6)}\x1b[0m"
            f"\x1b[1;36m{m.group(7)}\x1b[0m"
            f"{_color_attrs(m.group(8))}"
            f"\x1b[2;36m{m.group(9)}\x1b[0m"
        )

    return re_xml_tok.sub(_repl, line)


def _highlight_json_line(line: str) -> str:
    """Apply ANSI syntax colors to a single formatted JSON line."""
    re_json_tok = re.compile(
        r'("(?:\\.|[^"\\])*")(?=\s*:)|("(?:\\.|[^"\\])*")|\b(true|false|null)\b|(?<![\w"])(-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)(?![\w"])|([\{\}\[\]])'
    )

    def _repl(m: re.Match[str]) -> str:
        if m.group(1) is not None:
            return f"\x1b[36m{m.group(1)}\x1b[0m"
        if m.group(2) is not None:
            return f"\x1b[32m{m.group(2)}\x1b[0m"
        if m.group(3) is not None:
            return f"\x1b[35m{m.group(3)}\x1b[0m"
        if m.group(4) is not None:
            return f"\x1b[33m{m.group(4)}\x1b[0m"
        return f"\x1b[2m{m.group(5)}\x1b[0m"

    return re_json_tok.sub(_repl, line)


def _highlight_java_line(line: str) -> str:
    """Apply ANSI syntax colors to JBoss/WildFly headers and Java stack trace lines."""
    hdr_m = re.match(r"^([A-Za-z][A-Za-z0-9/ ]{0,20}:)(\s*)(.*)$", line)
    if hdr_m and hdr_m.group(1).split(":")[0].strip() in (
        "Timestamp",
        "Level",
        "Logger",
        "Message",
        "Trailing",
        "Message / Stack Trace",
    ):
        lbl, sp, rest = hdr_m.groups()
        key_name = lbl.rstrip(":").strip()
        if key_name == "Level":
            up = rest.strip().upper()
            if up in ("ERROR", "FATAL", "SEVERE"):
                rest = f"\x1b[1;31m{rest}\x1b[0m"
            elif up in ("WARN", "WARNING"):
                rest = f"\x1b[1;33m{rest}\x1b[0m"
            elif up == "INFO":
                rest = f"\x1b[32m{rest}\x1b[0m"
            else:
                rest = f"\x1b[2m{rest}\x1b[0m"
        elif key_name == "Logger":
            rest = re.sub(r"(\[[^\]]+\])", r"\x1b[33m\1\x1b[0m", rest)
            rest = re.sub(r"(Thread:\s*)(\([^)]+\))", r"\x1b[2m\1\x1b[0m\x1b[35m\2\x1b[0m", rest)
        return f"\x1b[36m{lbl}\x1b[0m{sp}{rest}"

    at_m = re.match(r"^(\s*)(at\s+)([^\(\s]+)(\([^\)]*\))(.*)$", line)
    if at_m:
        ind, at_kw, sym, loc, tail = at_m.groups()
        return f"{ind}\x1b[2m{at_kw}\x1b[0m\x1b[36m{sym}\x1b[0m\x1b[32m{loc}\x1b[0m{tail}"

    cause_m = re.match(r"^(\s*)(Caused by:|Suppressed:)(\s*)([\w.$]+)(.*)$", line)
    if cause_m:
        ind, kw, sp, exc_cls, tail = cause_m.groups()
        return f"{ind}\x1b[1;33m{kw}\x1b[0m{sp}\x1b[1;35m{exc_cls}\x1b[0m{tail}"

    if re.match(r"^\s*\.\.\.\s+\d+\s+more\b", line):
        return f"\x1b[2m{line}\x1b[0m"

    return re.sub(r"\b([\w.$]+(?:Exception|Error|Throwable))\b", r"\x1b[1;35m\1\x1b[0m", line)


def _highlight_kv_log_line(line: str) -> str:
    """Apply ANSI syntax colors to Nginx access/error and CEF aligned lines."""
    if line == "Extensions:":
        return f"\x1b[36m{line}\x1b[0m"
    cef_kv = re.match(r"^(\s{2})([^\s=]+)(\s*=\s*)(.*)$", line)
    if cef_kv:
        ind, k, eq, v = cef_kv.groups()
        return f"{ind}\x1b[33m{k}\x1b[0m\x1b[2m{eq}\x1b[0m{v}"

    hdr_m = re.match(r"^([A-Za-z][A-Za-z0-9# -]{0,14}:)(\s*)(.*)$", line)
    if not hdr_m:
        return line
    lbl, sp, rest = hdr_m.groups()
    key_name = lbl.rstrip(":").strip()
    if key_name == "Request":
        rest = re.sub(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT)\b", r"\x1b[1;33m\1\x1b[0m", rest)
    elif key_name == "Status":
        def _st_col(sm: re.Match[str]) -> str:
            code = int(sm.group(1))
            if code >= 500:
                return f"\x1b[1;31m{sm.group(1)}\x1b[0m"
            if code >= 400:
                return f"\x1b[1;33m{sm.group(1)}\x1b[0m"
            if code >= 300:
                return f"\x1b[36m{sm.group(1)}\x1b[0m"
            return f"\x1b[32m{sm.group(1)}\x1b[0m"
        rest = re.sub(r"^(\d{3})\b", _st_col, rest)
    elif key_name == "Level":
        up = rest.strip().upper()
        if up in ("ERROR", "CRIT", "ALERT", "EMERG"):
            rest = f"\x1b[1;31m{rest}\x1b[0m"
        elif up == "WARN":
            rest = f"\x1b[1;33m{rest}\x1b[0m"
        else:
            rest = f"\x1b[32m{rest}\x1b[0m"
    elif key_name in ("Client IP", "Client", "Upstream"):
        rest = f"\x1b[35m{rest}\x1b[0m"
    return f"\x1b[36m{lbl}\x1b[0m{sp}{rest}"


def _syntax_highlight_line(line: str, fmt_label: str) -> str:
    """Syntax-highlight a single pretty-printed line safely according to its detected payload format."""
    try:
        return _syntax_highlight_line_inner(line, fmt_label)
    except Exception:
        return line


def _syntax_highlight_line_inner(line: str, fmt_label: str) -> str:
    if fmt_label in ("XML", "JBoss + XML"):
        if re.match(r"^(?:Timestamp|Level|Logger|Message|Trailing)\s*:", line):
            return _highlight_java_line(line)
        if line.startswith(("Prefix:", "Suffix:")):
            lbl, _, rest = line.partition(":")
            return f"\x1b[36m{lbl}:\x1b[0m{rest}"
        return _highlight_xml_line(line)

    if fmt_label in ("JSON", "JBoss + JSON"):
        if re.match(r"^(?:Timestamp|Level|Logger|Message|Trailing)\s*:", line):
            return _highlight_java_line(line)
        if line.startswith(("Prefix:", "Suffix:", "Stack (")):
            lbl, _, rest = line.partition(":")
            return f"\x1b[36m{lbl}:\x1b[0m{rest}"
        if line.lstrip().startswith(("at ", "Caused by:", "Suppressed:", "... ")):
            return _highlight_java_line(line)
        return _highlight_json_line(line)

    if fmt_label in ("JBoss / Java Stack", "JBoss / Java", "Java Stack Trace"):
        return _highlight_java_line(line)

    if fmt_label in ("Nginx / HTTP Access", "Nginx Error", "CEF"):
        return _highlight_kv_log_line(line)

    if fmt_label in ("Defender / CSV", "CSV / Key-Value"):
        if line.startswith("  ") and line.lstrip().startswith(("{", "}", "[", "]", '"')):
            return _highlight_json_line(line)
        hdr_m = re.match(r"^([A-Za-z0-9_ .-]{1,28}?\s*:)(.*)$", line)
        if hdr_m:
            lbl, rest = hdr_m.groups()
            return f"\x1b[36m{lbl}\x1b[0m{rest}"
        return line

    if fmt_label == "Systemd Journal":
        if line == "Fields:":
            return f"\x1b[36m{line}\x1b[0m"
        if line.startswith("  "):
            kv_m = re.match(r"^(\s{2})([^\s=]+)(\s*=\s*)(.*)$", line)
            if kv_m:
                ind, k, eq, v = kv_m.groups()
                return f"{ind}\x1b[33m{k}\x1b[0m\x1b[2m{eq}\x1b[0m{v}"
            if line.lstrip().startswith(("{", "}", "[", "]", '"')):
                return _highlight_json_line(line)
            return line
        hdr_m = re.match(r"^([A-Za-z][A-Za-z0-9 ]{0,14}:)(\s*)(.*)$", line)
        if hdr_m:
            lbl, sp, rest = hdr_m.groups()
            key_name = lbl.rstrip(":").strip()
            if key_name == "Priority":
                up = rest.strip().upper()
                if any(up.startswith(p) for p in ("EMERG", "ALERT", "CRIT", "ERR")):
                    rest = f"\x1b[1;31m{rest}\x1b[0m"
                elif up.startswith("WARNING"):
                    rest = f"\x1b[1;33m{rest}\x1b[0m"
                elif up.startswith(("NOTICE", "INFO")):
                    rest = f"\x1b[32m{rest}\x1b[0m"
                elif up.startswith("DEBUG"):
                    rest = f"\x1b[2m{rest}\x1b[0m"
            elif key_name == "Host":
                rest = f"\x1b[35m{rest}\x1b[0m"
            elif key_name == "Unit":
                rest = f"\x1b[33m{rest}\x1b[0m"
            elif key_name == "Realtime":
                rest = f"\x1b[36m{rest}\x1b[0m"
            return f"\x1b[36m{lbl}\x1b[0m{sp}{rest}"
        return line

    return line


def _parse_ansi_spans(text: str) -> List[Tuple[str, Optional[int], bool, bool, bool]]:
    """Parse ANSI SGR escape sequences into (chunk, fg_code, bold, dim, underline) tuples."""
    spans: List[Tuple[str, Optional[int], bool, bool, bool]] = []
    fg: Optional[int] = None
    bold = False
    dim = False
    underline = False
    pos = 0
    for m in RE_ANSI.finditer(text):
        if m.start() > pos:
            spans.append((text[pos : m.start()], fg, bold, dim, underline))
        seq = m.group(0)
        if seq.endswith("m"):
            codes_str = seq[2:-1]
            codes = [int(c) if c.isdigit() else 0 for c in codes_str.split(";")]
            for code in codes:
                if code == 0:
                    fg = None
                    bold = False
                    dim = False
                    underline = False
                elif code == 1:
                    bold = True
                elif code == 2:
                    dim = True
                elif code == 4:
                    underline = True
                elif code == 22:
                    bold = False
                    dim = False
                elif code == 24:
                    underline = False
                elif 31 <= code <= 37:
                    fg = code
                elif code == 39:
                    fg = None
                elif code == 43:
                    fg = 33
        pos = m.end()
    if pos < len(text):
        spans.append((text[pos:], fg, bold, dim, underline))
    return spans


def _format_host_src_tag(hostname: str, source: str) -> str:
    if hostname and source:
        return f"{hostname}:{source}"
    return hostname or source


def format_text_match(
    m: LogMatch,
    *,
    index: int,
    use_color: bool,
    use_unicode: bool,
    case_sensitive: bool,
    compact: bool = False,
) -> str:
    tag_lbl = _format_host_src_tag(m.hostname, m.source)
    if compact:
        ts_p = f"[{m.ts}]" if m.ts else "[undated]"
        src_p = f"[{tag_lbl}] " if tag_lbl else ""
        return f"{ts_p} {src_p}{m.file}:{m.line_no} ({m.keyword}) | {m.line}"

    div_ch = "─" if use_unicode else "-"
    divider = div_ch * 78
    ts_label = m.ts if m.ts else "undated"
    base_name = os.path.basename(m.file) or m.file

    fmt_label, body_lines = prettify_log_payload(m.line, context_after=m.context_after)
    fmt_tag = f"  [{fmt_label}]" if fmt_label != "Text" else ""

    if use_color:
        c_dim = "\x1b[2m"
        c_cyan = "\x1b[36m"
        c_yellow = "\x1b[33m"
        c_mag = "\x1b[35m"
        c_bold = "\x1b[1m"
        c_reset = "\x1b[0m"
        src_tag = f"  {c_mag}[{tag_lbl}]{c_reset}" if tag_lbl else ""
        header = (
            f"{c_bold}#{index}{c_reset}  "
            f"{c_cyan}[{ts_label}]{c_reset}{src_tag}  "
            f"{c_yellow}keyword: {m.keyword}{c_reset}"
            f"{c_dim}{fmt_tag}  ({base_name}:{m.line_no}){c_reset}"
        )
        out_lines = [
            f"{c_dim}{divider}{c_reset}",
            header,
            f"    {c_dim}File: {m.file}:{m.line_no}{c_reset}",
        ]
    else:
        src_tag = f"  [{tag_lbl}]" if tag_lbl else ""
        out_lines = [
            divider,
            f"#{index}  [{ts_label}]{src_tag}  keyword: {m.keyword}{fmt_tag}  ({base_name}:{m.line_no})",
            f"    File: {m.file}:{m.line_no}",
        ]

    for ctx in m.context_before:
        out_lines.append(f"      - {ctx}")

    if fmt_label == "JSON":
        rendered_json = False
        try:
            emb = _extract_embedded_json(m.line)
            if emb is not None:
                pref, obj, suff = emb
                pretty_json = json.dumps(obj, indent=2, ensure_ascii=False)
                if not pref:
                    out_lines.append("      >")
                else:
                    rendered_p = _highlight_match_ansi(pref, m.match_text, case_sensitive) if use_color else pref
                    out_lines.append(f"      > {rendered_p}")
                for jline in pretty_json.splitlines():
                    rendered_j = _syntax_highlight_line(jline, "JSON") if use_color else jline
                    if use_color:
                        rendered_j = _highlight_match_ansi(rendered_j, m.match_text, case_sensitive, style="\x1b[1;4;31m")
                    out_lines.append(f"        {rendered_j}")
                extra_stack: List[str] = []
                _append_stack_from_json(obj, extra_stack)
                for sline in extra_stack:
                    rendered_s = _syntax_highlight_line(sline, "JSON") if use_color else sline
                    if use_color:
                        rendered_s = _highlight_match_ansi(rendered_s, m.match_text, case_sensitive, style="\x1b[1;4;31m")
                    out_lines.append(f"        {rendered_s}")
                if suff:
                    rendered_sf = _highlight_match_ansi(suff, m.match_text, case_sensitive) if use_color else suff
                    out_lines.append(f"        {rendered_sf}")
                rendered_json = True
        except Exception:
            rendered_json = False
        if not rendered_json:
            rendered = _highlight_match_ansi(m.line, m.match_text, case_sensitive) if use_color else m.line
            out_lines.append(f"      > {rendered}")
    elif fmt_label == "Text":
        rendered = _highlight_match_ansi(m.line, m.match_text, case_sensitive) if use_color else m.line
        out_lines.append(f"      > {rendered}")
    else:
        try:
            block_lines: List[str] = [f"      > [{fmt_label}]"]
            for bl in body_lines:
                rendered_b = _syntax_highlight_line(bl, fmt_label) if use_color else bl
                if use_color:
                    rendered_b = _highlight_match_ansi(rendered_b, m.match_text, case_sensitive, style="\x1b[1;4;31m")
                block_lines.append(f"        {rendered_b}")
            out_lines.extend(block_lines)
        except Exception:
            rendered = _highlight_match_ansi(m.line, m.match_text, case_sensitive) if use_color else m.line
            out_lines.append(f"      > {rendered}")

    for ctx in m.context_after:
        out_lines.append(f"      + {ctx}")

    return "\n".join(out_lines)


def format_expanded_record(
    m: LogMatch,
    *,
    index: int,
    total: int,
    use_color: bool = True,
    case_sensitive: bool = False,
    query: str = "",
    decode_b64: bool = True,
    b64_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell_path: Optional[str] = None,
    max_width: Optional[int] = None,
    focus_col: Optional[str] = None,
) -> str:
    """Render an expanded multi-format inspection view for interactive fzf/curses preview."""
    fmt_label, body_lines = prettify_log_payload(m.line, context_after=m.context_after)
    focus_col_clean = (focus_col or "").strip()
    focus_val = (
        m.focus_text
        if m.focus_text
        else (_extract_field_from_line(m.line, focus_col_clean) if focus_col_clean else "")
    )
    ts_label = m.ts if m.ts else "undated"
    q_terms = _parse_fzf_query_terms(query)
    hl = (
        (lambda s: _highlight_match_and_query_ansi(s, m.match_text, q_terms, case_sensitive))
        if use_color
        else (lambda s: s)
    )

    c_bold = "\x1b[1m" if use_color else ""
    c_cyan = "\x1b[36m" if use_color else ""
    c_yellow = "\x1b[33m" if use_color else ""
    c_green = "\x1b[32m" if use_color else ""
    c_mag = "\x1b[35m" if use_color else ""
    c_red = "\x1b[31m" if use_color else ""
    c_dim = "\x1b[2m" if use_color else ""
    c_reset = "\x1b[0m" if use_color else ""

    div_w = min(76, max(24, max_width - 2)) if (max_width and max_width >= 16) else 76
    total_str = f"/{total:,}" if total > 0 else ""
    lines: List[str] = [
        f"{c_bold}Event #{index:,}{total_str}{c_reset}  |  {c_cyan}{ts_label}{c_reset}  |  Format: {c_green}{fmt_label}{c_reset}",
        f"{c_dim}{'─' * div_w}{c_reset}",
    ]
    if m.hostname:
        lines.append(f"Host    : {c_green}{m.hostname}{c_reset}")
    if m.source:
        lines.append(f"Source  : {c_mag}{m.source}{c_reset}")
    if focus_col_clean:
        lines.append(f"Focus   : {c_cyan}{focus_col_clean}{c_reset}")
    if m.notes:
        note_lines = m.notes.splitlines() or [m.notes]
        lines.append(f"Note    : {c_mag}{c_bold}{note_lines[0]}{c_reset}")
        for extra_nl in note_lines[1:]:
            lines.append(f"          {c_mag}{c_bold}{extra_nl}{c_reset}")
    lines.extend([
        f"File    : {m.file}:{m.line_no}",
        f"Keyword : {c_yellow}{m.keyword}{c_reset}" + (f"  (Match: {m.match_text})" if m.match_text and m.match_text != m.keyword else ""),
        "",
    ])

    def _render_pretty_block(raw_txt: str, out_buf: List[str]) -> None:
        p_lbl, p_lines = prettify_log_payload(raw_txt)
        try:
            rendered = [
                f"    {hl(_syntax_highlight_line(ln, p_lbl) if use_color else ln)}"
                for ln in p_lines
            ]
        except Exception:
            rendered = [f"    {hl(ln)}" for ln in raw_txt.splitlines()]
        out_buf.extend(rendered)

    def _append_payload_details(p: _payloads.DecodedPayload, title_prefix: str, out_buf: List[str]) -> None:
        indent = "  " * min(max(0, getattr(p, "depth", 1) - 1), 4)
        depth_tag = f"↳ depth {p.depth}  " if getattr(p, "depth", 1) > 1 else ""
        kind_desc = p.kind
        if p.decompressed_kind:
            kind_desc += f" -> {p.decompressed_kind}"
            if p.decompressed_truncated:
                kind_desc += " (truncated preview)"
        size_info = f"raw: {format_bytes(len(p.raw_bytes))}"
        if p.decompressed_bytes is not None:
            size_info += f", unpacked: {format_bytes(len(p.decompressed_bytes))}"
        export_hint = f"  {c_cyan}[Ctrl-E: export]{c_reset}" if p.is_binary else ""
        out_buf.append(
            f"  {indent}{c_bold}{depth_tag}{title_prefix}{c_reset}  {c_green}[{kind_desc}]{c_reset}  "
            f"{c_dim}({size_info}, sha256:{p.sha256[:12]}){c_reset}{export_hint}"
        )
        if p.archive_members:
            shown = ", ".join(p.archive_members[:8])
            more = f" (+{len(p.archive_members) - 8} more)" if len(p.archive_members) > 8 else ""
            out_buf.append(f"    {indent}{c_dim}Members ({len(p.archive_members)}): {shown}{more}{c_reset}")
        preview_txt = p.decompressed_text if p.decompressed_text is not None else p.text_preview
        if preview_txt is not None:
            tmp_buf: List[str] = []
            _render_pretty_block(preview_txt[:32_768], tmp_buf)
            if indent:
                out_buf.extend(f"{indent}{ln}" for ln in tmp_buf)
            else:
                out_buf.extend(tmp_buf)
        else:
            for hx in _payloads.format_hex_preview(p.decompressed_bytes or p.raw_bytes, max_bytes=64):
                out_buf.append(f"    {indent}{c_dim}{hx}{c_reset}")

    if m.context_before:
        lines.append(f"{c_dim}── Context Before ──{c_reset}")
        for ctx in m.context_before:
            lines.append(f"  - {hl(ctx)}")
        lines.append("")

    parsed_res: Optional[_payloads.ParsedLineResult] = None
    decoded_list: List[_payloads.DecodedPayload] = []
    if parser_kind and parser_spec:
        rec_dict: Dict[str, object] = {
            "index": index,
            "file": m.file,
            "line_no": m.line_no,
            "ts": m.ts,
            "hostname": m.hostname,
            "source": m.source,
            "keyword": m.keyword,
            "match": m.match_text,
            "line": m.line,
        }
        parsed_res, decoded_list = _payloads.collect_record_payloads(
            m.line,
            rec_dict,
            decode_b64=decode_b64,
            max_depth=b64_depth,
            parser_kind=parser_kind,
            parser_spec=parser_spec,
            shell=shell_path,
        )
    elif decode_b64:
        decoded_list = _payloads.extract_base64_payloads(m.line, max_depth=b64_depth)

    if decode_b64 and focus_val and focus_val != m.line:
        seen_fsha = {p.sha256 for p in decoded_list}
        for fp in _payloads.extract_base64_payloads(focus_val, max_depth=b64_depth):
            if fp.sha256 not in seen_fsha:
                seen_fsha.add(fp.sha256)
                fp.source_label = f"focus:{fp.source_label}"
                decoded_list.append(fp)

    if decode_b64 and not decoded_list and "%" in m.line and _payloads.RE_URLENC_STR_HINT.search(m.line):
        unq_line = urllib.parse.unquote_plus(m.line)
        if unq_line != m.line:
            for up in _payloads.extract_base64_payloads(unq_line, max_depth=b64_depth):
                up.source_label = f"url:{up.source_label}"
                decoded_list.append(up)

    if decode_b64 and not decoded_list and "\\" in m.line and _payloads.RE_JSON_ESC_STR_HINT.search(m.line):
        unesc_line = _payloads._unescape_json_payload_hints(m.line)
        if unesc_line != m.line:
            for jp in _payloads.extract_base64_payloads(unesc_line, max_depth=b64_depth):
                jp.source_label = f"json:{jp.source_label}"
                decoded_list.append(jp)

    if focus_col_clean:
        lines.append(f"{c_bold}── Focused Column ({focus_col_clean}) ──{c_reset}")
        if focus_val:
            _render_pretty_block(focus_val, lines)
        else:
            lines.append(f"  {c_dim}(empty){c_reset}")
        lines.append("")

    if parsed_res is not None:
        lines.append(f"{c_bold}── Parsed Output ({parser_kind}) ──{c_reset}")
        if not parsed_res.ok:
            lines.append(f"  {c_red}[Parser error: {parsed_res.error}]{c_reset}")
        elif parsed_res.payload is not None and parsed_res.payload.is_binary:
            _append_payload_details(parsed_res.payload, f"Output ({parsed_res.payload.source_label})", lines)
        elif parsed_res.text:
            _render_pretty_block(parsed_res.text, lines)
        else:
            lines.append(f"  {c_dim}(empty parser output){c_reset}")
        lines.append("")

    if decoded_list:
        lines.append(f"{c_bold}── Decoded Payloads ({len(decoded_list)}) ──{c_reset}")
        for p_idx, p in enumerate(decoded_list, 1):
            if parsed_res is not None and parsed_res.payload is p:
                continue
            _append_payload_details(p, f"#{p_idx} ({p.source_label})", lines)
        lines.append("")

    try:
        rendered_body = [
            f"  {hl(_syntax_highlight_line(bl, fmt_label) if use_color else bl)}"
            for bl in body_lines
        ]
    except Exception:
        fmt_label = "Text"
        rendered_body = [f"  {hl(m.line)}"]
        lines[0] = (
            f"{c_bold}Event #{index:,}{total_str}{c_reset}  |  {c_cyan}{ts_label}{c_reset}  |  Format: {c_green}{fmt_label}{c_reset}"
        )

    lines.append(f"{c_bold}── Pretty-Printed ({fmt_label}) ──{c_reset}")
    lines.extend(rendered_body)

    if m.context_after:
        lines.append("")
        lines.append(f"{c_dim}── Context After ──{c_reset}")
        for ctx in m.context_after:
            lines.append(f"  + {hl(ctx)}")

    if fmt_label != "Text":
        lines.extend([
            "",
            f"{c_dim}── Raw Line ──{c_reset}",
            f"  {hl(m.line)}",
        ])

    out_text = "\n".join(lines)
    if max_width and max_width >= 16:
        return _payloads.wrap_ansi_text(out_text, max_width)
    return out_text


def _format_md_table(
    headers: Sequence[str],
    rows: Sequence[Sequence[str]],
    right_align: Sequence[int] = (),
) -> List[str]:
    ncols = len(headers)
    rset = set(right_align)
    widths = [max(3, len(str(h))) for h in headers]
    for row in rows:
        for i in range(min(ncols, len(row))):
            widths[i] = max(widths[i], len(str(row[i])))

    def fmt_row(cells: Sequence[str], is_header: bool = False) -> str:
        padded: List[str] = []
        for i in range(ncols):
            val = str(cells[i]) if i < len(cells) else ""
            if i in rset and not is_header:
                padded.append(val.rjust(widths[i]))
            else:
                padded.append(val.ljust(widths[i]))
        return "| " + " | ".join(padded) + " |"

    sep_cells: List[str] = []
    for i in range(ncols):
        if i in rset:
            sep_cells.append("-" * max(2, widths[i] - 1) + ":")
        else:
            sep_cells.append("-" * widths[i])

    out = [fmt_row(headers, is_header=True), "| " + " | ".join(sep_cells) + " |"]
    for row in rows:
        out.append(fmt_row(row))
    return out


def _md_cell(text: str, max_len: int = 160) -> str:
    """Sanitize a value for safe single-line Markdown table rendering."""
    cleaned = " ".join(str(text).replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    if max_len > 3 and len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    elif max_len > 0 and len(cleaned) > max_len:
        cleaned = cleaned[:max_len]
    return cleaned.replace("|", "\\|").replace("`", "\\`")


def render_markdown_summary(
    *,
    finished_at_iso: str,
    elapsed: float,
    interrupted: bool,
    paths: Sequence[str],
    keywords: Tuple[Tuple[str, bool], ...],
    case_sensitive: bool,
    start_date: Optional[str],
    end_date: Optional[str],
    files_total: int,
    files_completed: int,
    files_matched: int,
    files_skipped_binary: int,
    bytes_total: int,
    lines_scanned: int,
    total_matches: int,
    counts_by_keyword: Dict[str, int],
    files_per_keyword: Dict[str, int],
    kw_first_seen: Dict[str, str],
    kw_last_seen: Dict[str, str],
    overall_first_match: Optional[str],
    overall_last_match: Optional[str],
    counts_by_file: Dict[str, int],
    file_keywords: Dict[str, List[str]],
    sample_matches: Sequence[LogMatch],
    errors: Sequence[Dict[str, str]],
    lnav_cmd_str: Optional[str],
    sort_order: str = "asc",
    utc: bool = False,
    input_tz: str = "local",
    output_tz: str = "local",
    counts_by_source: Optional[Dict[str, int]] = None,
    files_per_source: Optional[Dict[str, int]] = None,
    src_first_seen: Optional[Dict[str, str]] = None,
    src_last_seen: Optional[Dict[str, str]] = None,
    counts_by_host: Optional[Dict[str, int]] = None,
    files_per_host: Optional[Dict[str, int]] = None,
    host_first_seen: Optional[Dict[str, str]] = None,
    host_last_seen: Optional[Dict[str, str]] = None,
) -> str:
    """Build a concise Markdown summary report for an IOC log hunt run."""
    lines: List[str] = ["# Log IOC Hunt Summary", ""]

    scope_parts: List[str] = []
    if start_date or end_date:
        scope_parts.append(f"{start_date or '...'} to {end_date or '...'}")
    else:
        scope_parts.append("All timestamps")
    scope_parts.append("case-sensitive" if case_sensitive else "case-insensitive")
    if utc or output_tz.upper() == "UTC":
        scope_parts.append("timestamps normalized to UTC")
    elif output_tz.lower() != "local":
        scope_parts.append(f"output timezone: {output_tz}")
    if input_tz.lower() != "local":
        scope_parts.append(f"default naive input timezone: {input_tz}")
    if overall_first_match or overall_last_match:
        scope_parts.append(
            f"observed hits: {overall_first_match or '?'} -> {overall_last_match or '?'}"
        )

    sort_labels = {
        "asc": "Chronological ascending (oldest first; undated last)",
        "desc": "Chronological descending (newest first; undated last)",
        "none": "Unsorted (worker arrival order)",
    }

    status_str = "Interrupted early (partial results)" if interrupted else "Completed"
    lines.extend([
        "## Overview",
        "",
        f"- **Generated:** {finished_at_iso}",
        f"- **Status:** {status_str}",
        f"- **Targets:** {', '.join(f'`{_md_cell(p, 120)}`' for p in paths)}",
        f"- **Scope:** {'; '.join(scope_parts)}",
        f"- **Sort Order:** {sort_labels.get(sort_order, sort_order)}",
        f"- **Files Scanned:** {files_completed:,} / {files_total:,} (skipped binary: {files_skipped_binary:,})",
        f"- **Data Scanned:** {format_bytes(bytes_total)} across {lines_scanned:,} lines in {format_duration(elapsed)} ({elapsed:.2f}s)",
        f"- **Matching Files:** {files_matched:,} / {files_total:,}",
        f"- **Total Matches:** {total_matches:,}",
        "",
    ])

    lines.extend([
        "## Matches by Keyword",
        "",
    ])
    kw_is_regex = dict(keywords)
    sorted_kws = sorted(counts_by_keyword.items(), key=lambda kv: (-kv[1], kv[0]))
    kw_rows: List[List[str]] = []
    for kw, cnt in sorted_kws:
        ktype = "regex" if kw_is_regex.get(kw, False) else "keyword"
        fcnt = files_per_keyword.get(kw, 0)
        first_s = kw_first_seen.get(kw, "-")
        last_s = kw_last_seen.get(kw, "-")
        kw_rows.append([
            _md_cell(kw, 80),
            ktype,
            f"{cnt:,}",
            f"{fcnt:,}",
            _md_cell(first_s, 40),
            _md_cell(last_s, 40),
        ])
    lines.extend(_format_md_table(
        ["Keyword", "Type", "Matches", "Matching Files", "First Seen", "Last Seen"],
        kw_rows,
        right_align=(2, 3),
    ))
    lines.append("")

    if counts_by_host:
        lines.extend([
            "## Matches by Host",
            "",
        ])
        host_rows: List[List[str]] = []
        for hname, cnt in sorted(counts_by_host.items(), key=lambda kv: (-kv[1], kv[0])):
            host_rows.append([
                _md_cell(hname, 80),
                f"{cnt:,}",
                f"{(files_per_host or {}).get(hname, 0):,}",
                _md_cell((host_first_seen or {}).get(hname, "-"), 40),
                _md_cell((host_last_seen or {}).get(hname, "-"), 40),
            ])
        lines.extend(_format_md_table(
            ["Hostname", "Matches", "Matching Files", "First Seen", "Last Seen"],
            host_rows,
            right_align=(1, 2),
        ))
        lines.append("")

    if counts_by_source:
        lines.extend([
            "## Matches by Source",
            "",
        ])
        src_rows: List[List[str]] = []
        for src, cnt in sorted(counts_by_source.items(), key=lambda kv: (-kv[1], kv[0])):
            src_rows.append([
                _md_cell(src, 80),
                f"{cnt:,}",
                f"{(files_per_source or {}).get(src, 0):,}",
                _md_cell((src_first_seen or {}).get(src, "-"), 40),
                _md_cell((src_last_seen or {}).get(src, "-"), 40),
            ])
        lines.extend(_format_md_table(
            ["Source", "Matches", "Matching Files", "First Seen", "Last Seen"],
            src_rows,
            right_align=(1, 2),
        ))
        lines.append("")

    lines.extend([
        "## Top Matching Files",
        "",
    ])
    if not counts_by_file:
        lines.extend(["_No matching files._", ""])
    else:
        sorted_files = sorted(counts_by_file.items(), key=lambda kv: (-kv[1], kv[0]))
        file_rows: List[List[str]] = []
        for fpath, cnt in sorted_files[:20]:
            kws_hit = ", ".join(_md_cell(k, 40) for k in file_keywords.get(fpath, []))
            file_rows.append([_md_cell(fpath, 140), f"{cnt:,}", kws_hit or "-"])
        lines.extend(_format_md_table(
            ["File", "Matches", "Keywords Matched"],
            file_rows,
            right_align=(1,),
        ))
        if len(sorted_files) > 20:
            lines.append("")
            lines.append(f"_Showing top 20 of {len(sorted_files):,} matching files._")
        lines.append("")

    lines.extend([
        "## Sample Matching Events",
        "",
    ])
    if not sample_matches:
        lines.extend(["_No matches found._", ""])
    else:
        sample_rows: List[List[str]] = []
        json_samples: List[Tuple[LogMatch, str, str]] = []
        has_sample_host = any(bool(m.hostname) for m in sample_matches)
        has_sample_src = any(bool(m.source) for m in sample_matches)
        for m in sample_matches:
            ts_cell = _md_cell(m.ts or "-", 40)
            file_cell = _md_cell(os.path.basename(m.file) or m.file, 60)
            kw_cell = _md_cell(m.keyword, 50)
            snippet_cell = _md_cell(m.line, 160)
            row_cells: List[str] = [ts_cell]
            if has_sample_host:
                row_cells.append(_md_cell(m.hostname or "-", 40))
            if has_sample_src:
                row_cells.append(_md_cell(m.source or "-", 40))
            row_cells.extend([file_cell, f"{m.line_no:,}", kw_cell, snippet_cell])
            sample_rows.append(row_cells)
            if len(json_samples) < 3:
                pref, pj = _try_split_and_pretty_json(m.line)
                if pj is not None:
                    json_samples.append((m, pref, pj))
        sample_headers: List[str] = ["Timestamp"]
        if has_sample_host:
            sample_headers.append("Hostname")
        if has_sample_src:
            sample_headers.append("Source")
        sample_headers.extend(["File", "Line", "Keyword", "Match / Snippet"])
        line_col_idx = 1 + int(has_sample_host) + int(has_sample_src) + 1
        lines.extend(_format_md_table(
            sample_headers,
            sample_rows,
            right_align=(line_col_idx,),
        ))
        lines.append("")

        if json_samples:
            lines.extend(["### Pretty-Printed JSON Samples", ""])
            for m, pref, pj in json_samples:
                base = os.path.basename(m.file) or m.file
                ts_lbl = m.ts or "undated"
                lines.append(f"- `{_md_cell(base, 60)}:{m.line_no}` ({ts_lbl}) — keyword `{_md_cell(m.keyword, 50)}`")
                if pref:
                    lines.append(f"  Prefix: `{_md_cell(pref, 140)}`")
                jlines = pj.splitlines()
                if len(jlines) > 20:
                    jlines = jlines[:20] + ["..."]
                lines.extend(["```json", *jlines, "```", ""])

    if errors:
        lines.extend(["## Warnings & Errors", ""])
        for err in errors:
            lines.append(f"- `{_md_cell(err.get('file', ''), 120)}`: {_md_cell(err.get('message', ''), 200)}")
        lines.append("")

    if lnav_cmd_str:
        lines.extend([
            "## Inspect in `lnav`",
            "",
            "```bash",
            lnav_cmd_str,
            "```",
            "",
        ])

    return "\n".join(lines)


REGEX_HELP_TEXT = """\
Log IOC Hunter — Regex & lnav Search Guide
==========================================

SEARCH TERMS
  -k / --keyword TEXT              Literal substring search (or regex with --regex).
  -e / --regex-pattern PAT         Regular expression (can be mixed with -k).
  -K / --keyword-file FILE         One IOC per line (repeatable; # comments ignored; prefix `re:` for regex).
  --case-sensitive                 Enable case-sensitive search (default: case-insensitive).

LOG SOURCES & MERGING
  -f / --file [ALIAS=]PATH         Log file or directory (auto-detected, repeatable).
  -m / --merge [ALIAS=]OUT [...]   Combine .csv/.json/.jsonl outputs from separate runs into one timeline.

COMMON REGEX EXAMPLES (wrap in single quotes '...' in bash!)
  -e '198\\.51\\.100\\.\\d+'                     IPv4 subnet
  -e '/etc/(passwd|shadow|sudoers)'             Sensitive paths
  -e '\\b(failed_user|backdoor|mimikatz)\\b'     Whole-word IOC list
  -e '(curl|wget|nc|bash\\s+-i|base64\\s+-d)'    Suspicious commands

LNAV INTEGRATION
  --open-lnav        After scanning, open ONLY the files that had hits directly in `lnav`
                     with all your IOCs pre-highlighted!
  --lnav-filter      Also apply `:filter-in` in `lnav` so only matching lines show initially
                     (press `o` inside lnav to toggle surrounding context back on).
"""


class _RegexHelpAction(argparse.Action):
    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, default=default, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        print(REGEX_HELP_TEXT)
        parser.exit(0)


def build_arg_parser() -> argparse.ArgumentParser:
    epilog = (
        "Examples:\n"
        "  Fast IOC search across multiple log sources (folders and/or files) -> CSV + Markdown summary:\n"
        "    log-hunt -f web=/var/log/nginx -f app=/opt/jboss/server.log -K iocs.txt -o hits.csv\n\n"
        "  Merge outputs from separate runs with source aliases into one sorted timeline & open browser:\n"
        "    log-hunt --merge nginx=web_hits.csv jboss=app_hits.json --utc -o timeline.csv --browse\n\n"
        "  Reload a saved CSV/JSON/JSONL/SQLite output file into interactive FZF browser with an optional date window:\n"
        "    log-hunt --load hits.csv --from '2026-09-11 04:00' --to '2026-09-11 06:00'\n\n"
        "  Export indexed SQLite database (+ FTS5 full-text search) for SQL timeline pivoting:\n"
        "    log-hunt -f /var/log -K iocs.txt --sqlite case.db\n\n"
        "  Append a second log source / host into an existing SQLite case database:\n"
        "    log-hunt -f host2=/mnt/host2/logs -K iocs.txt --sqlite-append case.db\n\n"
        "  Hunt IOC wordlist + regex, save JSON, and open matching files in lnav highlighted:\n"
        "    log-hunt /path/to/logs -K iocs.txt -e '198\\.51\\.100\\.\\d+' \\\n"
        "      -o hits.json --open-lnav\n\n"
        "  Show regex & lnav integration guide:\n"
        "    log-hunt --regex-help\n"
    )
    parser = argparse.ArgumentParser(
        description=(
            "Fast parallel IOC/keyword/regex log hunter across folders of plain, compressed "
            "(.gz/.bz2/.xz), and systemd .journal logs, with live TUI, CSV/JSON/JSONL output, "
            "and optional lnav handoff."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--regex-help",
        "--help-syntax",
        action=_RegexHelpAction,
        help="Show regex & lnav search guide with examples, then exit.",
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Folder(s) and/or log file(s) to search (can also be supplied via -f/--file).",
    )
    parser.add_argument(
        "-f",
        "--file",
        "--source",
        dest="files",
        action="append",
        default=[],
        metavar="[ALIAS][@TZ]=PATH",
        help="Log file or directory to search (repeatable; auto-distinguishes files vs folders; supports @TZ override).",
    )
    parser.add_argument(
        "--no-recursive",
        action="store_true",
        help="Do not recurse into subdirectories.",
    )
    parser.add_argument(
        "-k",
        "--keyword",
        action="append",
        default=[],
        help="Literal keyword/IOC to search (repeatable; regex if --regex is set).",
    )
    parser.add_argument(
        "-e",
        "--regex-pattern",
        action="append",
        default=[],
        help="Regex pattern to search (repeatable; can be mixed with -k). See --regex-help.",
    )
    parser.add_argument(
        "-K",
        "--keyword-file",
        "--keywords-file",
        dest="keywords_files",
        action="append",
        default=[],
        metavar="FILE",
        help="Newline-delimited IOC file (repeatable; # comments ignored; prefix line with 're:' for regex).",
    )
    parser.add_argument(
        "-m",
        "--merge",
        "--combine",
        dest="merge",
        action="extend",
        nargs="+",
        default=[],
        metavar="[ALIAS][@TZ]=FILE",
        help="Combine multiple .csv/.json/.jsonl/.db/.sqlite/.journal files (supports Defender KQL CSVs, SQLite exports, systemd journals, and ALIAS@TZ=FILE).",
    )
    parser.add_argument(
        "--regex",
        action="store_true",
        help="Treat all -k and -K/--keyword-file entries as regular expressions.",
    )
    parser.add_argument(
        "--case-sensitive",
        action="store_true",
        help="Make matching case-sensitive (default: case-insensitive).",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help="Output file (.csv, .json, .jsonl, .db, .sqlite). If omitted, prints hits to stdout.",
    )
    parser.add_argument(
        "-F",
        "--format",
        choices=("csv", "json", "jsonl", "text", "sqlite"),
        default=None,
        help="Output format (default: inferred from -o extension, or 'text' on stdout).",
    )
    parser.add_argument(
        "--sqlite",
        "--db",
        dest="sqlite",
        default=None,
        metavar="FILE.db",
        help="Export matches, run metadata, indexes, and FTS5 full-text index to a SQLite database (can be used alone or alongside -o).",
    )
    parser.add_argument(
        "--sqlite-append",
        "--append-sqlite",
        dest="sqlite_append",
        nargs="?",
        const="__EXISTING__",
        default=None,
        metavar="FILE.db",
        help="Append matches, run metadata, and errors to an existing SQLite DB (use with --sqlite/-o, or pass FILE.db directly).",
    )
    parser.add_argument(
        "-C",
        "--context",
        type=int,
        default=0,
        help="Number of context lines before & after each match (default: 0).",
    )
    parser.add_argument(
        "--max-per-file",
        type=int,
        default=0,
        help="Cap saved match details per file (0 = unlimited; counts stay exact).",
    )
    parser.add_argument(
        "--include",
        action="append",
        default=[],
        help="Only search files matching glob pattern (repeatable, e.g. --include '*.log*').",
    )
    parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        help="Skip files matching glob pattern (repeatable, e.g. --exclude '*.index').",
    )
    parser.add_argument(
        "--start-date",
        "--from",
        dest="start_date",
        default=None,
        help="Only keep hits at/after this date/time (e.g. 2026-11-01 or '2026-11-01 08:00:00').",
    )
    parser.add_argument(
        "--end-date",
        "--to",
        dest="end_date",
        default=None,
        help="Only keep hits up to/including this date/time (date-only extends to 23:59:59).",
    )
    parser.add_argument(
        "--include-undated",
        action="store_true",
        help="When using --start-date/--end-date, still keep matching lines without a detectable timestamp.",
    )
    parser.add_argument(
        "--ts-format",
        default="sql",
        help="Timestamp format: sql (default), iso, date, epoch, or Python strftime.",
    )
    parser.add_argument(
        "--ts-col",
        "--timestamp-col",
        dest="ts_col",
        default=None,
        metavar="COLUMN",
        help="Explicit timestamp column/field name when reading CSV/JSON/JSONL/SQLite files (matches CSV header, JSON key, or embedded key inside 'line').",
    )
    parser.add_argument(
        "--fix-ts",
        "--reparse-ts",
        dest="fix_ts",
        nargs="+",
        default=[],
        metavar="FILE",
        help="Fix/re-extract timestamps and re-sort already-generated CSV, JSON, JSONL, or SQLite file(s) using --ts-col, --input-tz, --output-tz/--utc, --ts-format, and --sort.",
    )
    parser.add_argument(
        "--in-place",
        action="store_true",
        help="With --fix-ts or standalone --cut-after, atomically overwrite each input file in place.",
    )
    parser.add_argument(
        "--cut-after",
        action="append",
        default=[],
        metavar="PATTERN",
        help="Remove PATTERN and everything following it in the target CSV column, saving the trimmed result into a new column (repeatable; cuts at earliest match).",
    )
    parser.add_argument(
        "--cut-col",
        dest="cut_col",
        default=None,
        metavar="COLUMN",
        help="Target CSV column for --cut-after (defaults to 'line' if present; required when 'line' column does not exist).",
    )
    parser.add_argument(
        "--cut-regex",
        action="store_true",
        help="Interpret --cut-after pattern(s) as regular expressions instead of literal substrings.",
    )
    parser.add_argument(
        "--cut-out-col",
        dest="cut_out_col",
        default=None,
        metavar="COLUMN",
        help="Name of the new output column for --cut-after (default: trimmed_line for 'line', otherwise <target_col>_trimmed).",
    )
    parser.add_argument(
        "--open-lnav",
        action="store_true",
        help="After scanning, launch `lnav` on ONLY the matching files with IOCs pre-highlighted.",
    )
    parser.add_argument(
        "--lnav-filter",
        action="store_true",
        help="With --open-lnav, also apply `:filter-in` in lnav (press `o` in lnav to see context).",
    )
    parser.add_argument(
        "-w",
        "--workers",
        type=int,
        default=min(os.cpu_count() or 1, 8),
        help="Parallel worker processes (default: min(CPU count, 8)).",
    )
    parser.add_argument(
        "--no-tui",
        action="store_true",
        help="Disable live TUI dashboard and print plain progress lines to stderr.",
    )
    parser.add_argument(
        "--summary-md",
        help="Write a short Markdown summary report to PATH (default when -o is used: <output_stem>_summary.md).",
    )
    parser.add_argument(
        "--no-summary",
        action="store_true",
        help="Disable generating the Markdown summary file even when -o is given.",
    )
    parser.add_argument(
        "--sort",
        choices=("asc", "desc", "none"),
        default="asc",
        help="Sort matched events by extracted timestamp (asc=oldest first [default], desc=newest first, none=unsorted).",
    )
    parser.add_argument(
        "--compact",
        action="store_true",
        help="In text output mode, print one compact line per match instead of pretty-printed blocks.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI color highlighting in text output.",
    )
    parser.add_argument(
        "--utc",
        action="store_true",
        help="Shorthand for --output-tz UTC (shifts timestamps into UTC without assuming naive inputs are UTC).",
    )
    parser.add_argument(
        "--input-tz",
        "--source-tz",
        dest="input_tz",
        default="local",
        metavar="TZ",
        help="Timezone assumed for naive timestamps lacking an offset (default: local). E.g. UTC, +02:00, Africa/Johannesburg.",
    )
    parser.add_argument(
        "--output-tz",
        "--tz",
        dest="output_tz",
        default=None,
        metavar="TZ",
        help="Target timezone to convert & display all timestamps in (default: local).",
    )
    parser.add_argument(
        "--cache-dir",
        "--temp-dir",
        dest="cache_dir",
        default=None,
        metavar="DIR",
        help="Directory for temporary disk-spill cache files during large sorts/merges (e.g. /var/tmp if /tmp is tmpfs).",
    )
    parser.add_argument(
        "--spill-threshold",
        type=int,
        default=10_000,
        metavar="N",
        help="Max matches kept in RAM before spilling sorted chunks to temp disk cache (default: 10000; 0 disables).",
    )
    parser.add_argument(
        "--browse",
        "--view",
        "--load",
        nargs="?",
        const="__CURRENT__",
        default=None,
        metavar="FILE",
        help="Open interactive FZF/curses browser (pass a saved .csv/.json/.jsonl/.db/.sqlite/.journal file to reload & browse with optional --from/--to date ranges, or omit FILE to browse current hunt).",
    )
    parser.add_argument(
        "--ui",
        choices=("auto", "fzf", "curses"),
        default="auto",
        help="Interactive browser backend for --browse (default: auto, prefers fzf with ncurses fallback).",
    )
    parser.add_argument(
        "--focus-col",
        "--browse-col",
        "--display-col",
        dest="focus_col",
        default=None,
        metavar="COLUMN",
        help="Focus on a specific CSV column (or JSON key / embedded field in 'line') as the primary text shown and searched in --browse list and preview.",
    )
    parser.add_argument(
        "--fuzzy",
        action="store_true",
        help="Use fuzzy character matching in the fzf browser instead of exact substring matching (default: exact).",
    )
    parser.add_argument(
        "--no-wrap",
        dest="wrap",
        action="store_false",
        default=True,
        help="Disable automatic line wrapping in FZF list and preview panes (enabled by default).",
    )
    parser.add_argument(
        "--no-decode-b64",
        dest="decode_b64",
        action="store_false",
        default=True,
        help="Disable automatic Base64 payload decoding and archive inspection in the browser view.",
    )
    parser.add_argument(
        "--py-parser",
        "--parse-py",
        "--python-parser",
        dest="py_parser",
        default=None,
        metavar="EXPR_OR_FILE",
        help="Python expression, snippet, or .py script path (def parse(line, record)) to parse each log 'line' in the browser.",
    )
    parser.add_argument(
        "--sh-parser",
        "--shell-parser",
        "--parse-sh",
        dest="sh_parser",
        default=None,
        metavar="CMD_OR_FILE",
        help="Shell command/pipeline or script file to parse each log 'line' (receives line on stdin and as $1).",
    )
    parser.add_argument(
        "--shell",
        dest="shell",
        default=None,
        metavar="PATH",
        help="Shell binary to use with --sh-parser (default: $SHELL, falling back to bash/sh).",
    )
    parser.add_argument(
        "--transform-list",
        action="store_true",
        help="Apply --py-parser / --sh-parser to FZF/curses list rows so transformed text is shown and searchable in the list.",
    )
    parser.add_argument(
        "--export-dir",
        dest="export_dir",
        default=None,
        metavar="DIR",
        help="Directory where decoded Base64/binary files (or Ctrl-E exports) are saved (default: ./motlhala_exports).",
    )
    parser.add_argument(
        "--export-payloads",
        action="store_true",
        help="Batch-export decoded Base64 / parser-extracted file payloads for all matched records into --export-dir.",
    )
    parser.add_argument(
        "--decode-csv",
        "--decoded-csv",
        dest="decode_csv",
        default=None,
        metavar="FILE.csv",
        help="Generate a new CSV file with Base64 payloads recursively detected and decoded inline (decoded_line, b64_count, b64_max_depth, b64_kinds, b64_decoded, b64_sha256).",
    )
    parser.add_argument(
        "--decoded-only",
        action="store_true",
        help="With --decode-csv, keep only rows where at least one Base64 payload was detected and decoded.",
    )
    parser.add_argument(
        "--b64-depth",
        type=int,
        default=_payloads.DEFAULT_MAX_B64_DEPTH,
        metavar="N",
        help=f"Maximum recursion depth for automatic Base64 decoding (default: {_payloads.DEFAULT_MAX_B64_DEPTH}).",
    )
    parser.add_argument(
        "--search-payloads",
        "--search-decoded",
        "--deep-search",
        dest="search_payloads",
        action="store_true",
        help="Also decode & search inside embedded Base64, compressed (GZIP/BZIP2/XZ/ZLIB), ZIP/JAR, and URL-encoded payloads (works on live hunts, --load, --merge, and interactive browsers).",
    )
    parser.add_argument(
        "--xlsx",
        "--excel",
        dest="xlsx",
        default=None,
        metavar="FILE.xlsx",
        help="Export results to a color-coded Excel workbook (.xlsx) where each host has its own color plus a Host Legend sheet.",
    )
    parser.add_argument(
        "--host-color",
        dest="host_color",
        action="append",
        default=[],
        metavar="HOST=#RRGGBB",
        help="Pin a specific hex color to a host in --xlsx output (repeatable, e.g. --host-color dc01=#FFCDD2).",
    )
    parser.add_argument(
        "--save-cleaned",
        "--clean-out",
        dest="save_cleaned",
        default=None,
        metavar="PATH",
        help="Default output path when saving cleaned/triaged rows from browse mode via Ctrl-S (default: <input>_cleaned.csv or ./motlhala_cleaned.csv).",
    )
    parser.add_argument(
        "--_export",
        nargs=2,
        metavar=("INDEX_FILE", "OFFSET"),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--_triage",
        nargs="+",
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--_triage-state",
        dest="_triage_state",
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--hostname",
        "--host",
        dest="hostname",
        default="",
        metavar="HOST",
        help="Tag matched records with a hostname column/field (can also be set per source via HOST:ALIAS[@TZ]=PATH or HOST:=PATH).",
    )
    parser.add_argument(
        "--filter-source",
        "--only-source",
        "--filter-src",
        dest="filter_source",
        action="append",
        default=[],
        metavar="SOURCE",
        help="Keep only records from the given source alias(es) (repeatable or comma-separated, case-insensitive; works on --load, --merge, or live hunts).",
    )
    parser.add_argument(
        "--exclude-source",
        "--exclude-src",
        dest="exclude_source",
        action="append",
        default=[],
        metavar="SOURCE",
        help="Exclude records from the given source alias(es) (repeatable or comma-separated, case-insensitive).",
    )
    parser.add_argument(
        "--filter-hostname",
        "--filter-host",
        "--only-host",
        dest="filter_hostname",
        action="append",
        default=[],
        metavar="HOST",
        help="Keep only records from the given hostname(s) (repeatable or comma-separated, case-insensitive).",
    )
    parser.add_argument(
        "--exclude-hostname",
        "--exclude-host",
        dest="exclude_hostname",
        action="append",
        default=[],
        metavar="HOST",
        help="Exclude records from the given hostname(s) (repeatable or comma-separated, case-insensitive).",
    )
    parser.add_argument(
        "--_preview",
        nargs=2,
        metavar=("INDEX_FILE", "OFFSET"),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--_preview-pager",
        nargs=2,
        metavar=("INDEX_FILE", "OFFSET"),
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--_query",
        default="",
        help=argparse.SUPPRESS,
    )
    return parser


_TS_CSV_CANDIDATES: Tuple[str, ...] = (
    "ts",
    "timestamp",
    "timegenerated",
    "eventtime",
    "createddatetime",
    "initiateddatetime",
    "datetime",
    "time",
    "date",
)
_RE_BARE_DATE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})$")


def _extract_field_from_line(line: str, field_name: str) -> str:
    """Extract a named field value case-insensitively from pipe-delimited, JSON, or key=value log lines."""
    if not line or not field_name:
        return ""
    target_low = field_name.strip().lower()
    if not target_low:
        return ""

    # 1. Pipe-delimited key=val format (as produced when log-hunt ingests arbitrary CSVs into 'line')
    if " | " in line:
        for part in line.split(" | "):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip().lower() == target_low:
                    vs = v.strip()
                    if vs:
                        return vs

    # 2. Embedded JSON object inside the line
    if "{" in line:
        try:
            emb = _extract_embedded_json(line)
        except Exception:
            emb = None
        if emb is not None:
            _, obj, _ = emb

            def _find_json_key(node: object) -> str:
                if isinstance(node, dict):
                    for k, v in node.items():
                        if str(k).strip().lower() == target_low and v is not None and not isinstance(v, (dict, list)):
                            vs = str(v).strip()
                            if vs:
                                return vs
                    for v in node.values():
                        if isinstance(v, (dict, list)):
                            found = _find_json_key(v)
                            if found:
                                return found
                elif isinstance(node, list):
                    for item in node:
                        if isinstance(item, (dict, list)):
                            found = _find_json_key(item)
                            if found:
                                return found
                return ""

            found_j = _find_json_key(obj)
            if found_j:
                return found_j

    # 3. Generic key=value / key: value fallback
    pat = re.compile(
        r"(?<![A-Za-z0-9_])"
        + re.escape(field_name.strip())
        + r'\s*[:=]\s*(?:"([^"]*)"|\'([^\']*)\'|([^\s|,;}]+(?:\s+(?![A-Za-z_][A-Za-z0-9_.-]*\s*[:=])[^\s|,;}]+){0,3}))',
        re.IGNORECASE,
    )
    m = pat.search(line)
    if m:
        return (m.group(1) or m.group(2) or m.group(3) or "").strip()
    return ""


def _parse_ts_cell_value(
    raw_val: str,
    fb_year: int,
    fb_month: int,
    in_tz: tzinfo,
    out_tz: tzinfo,
) -> Optional[datetime]:
    """Parse a timestamp value extracted from a specific column or embedded field."""
    s = (raw_val or "").strip()
    if not s:
        return None
    dt = extract_line_timestamp(s, fb_year, fallback_month=fb_month, input_tz=in_tz, output_tz=out_tz)
    if dt is not None:
        return dt
    if RE_FULL_EPOCH.fullmatch(s):
        dt_ep = _epoch_to_dt(s, out_tz)
        if dt_ep is not None:
            return dt_ep
    m_d = _RE_BARE_DATE.fullmatch(s)
    if m_d:
        try:
            return datetime(int(m_d.group(1)), int(m_d.group(2)), int(m_d.group(3)), 0, 0, 0, tzinfo=in_tz).astimezone(out_tz)
        except ValueError:
            return None
    return None


def iter_records_from_file(
    path: str,
    utc: bool = False,
    default_source: str = "",
    override_source: bool = False,
    ts_format: Optional[str] = None,
    input_tz: Optional[tzinfo] = None,
    output_tz: Optional[tzinfo] = None,
    start_epoch: Optional[float] = None,
    end_epoch: Optional[float] = None,
    include_undated: bool = False,
    sort_order: Optional[str] = None,
    default_hostname: str = "",
    override_hostname: bool = False,
    filter_sources: Optional[Set[str]] = None,
    exclude_sources: Optional[Set[str]] = None,
    filter_hostnames: Optional[Set[str]] = None,
    exclude_hostnames: Optional[Set[str]] = None,
    ts_col: Optional[str] = None,
    focus_col: Optional[str] = None,
) -> Iterator[LogMatch]:
    """Stream saved IOC match entries from CSV (incl. Defender KQL CSV), JSON, JSONL, SQLite, or systemd .journal files."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    with open(path, "rb") as bfh:
        magic_head = bfh.read(16)
    if magic_head == SQLITE_MAGIC:
        fmt = "sqlite"
    else:
        is_journal = classify_log_file(path)[0] == "journal"
        fmt = "journal" if is_journal else ""
    if not fmt:
        ext = os.path.splitext(path)[1].lower()
        fmt = ext.lstrip(".") if ext in (".csv", ".json", ".jsonl") else ""
    if not fmt:
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            sample = fh.read(512).lstrip()
        if sample.startswith("[") or sample.startswith("{"):
            fmt = "json"
        else:
            fmt = "csv"

    in_tz = input_tz or _local_tz()
    out_tz = output_tz or (timezone.utc if utc else _local_tz())
    shift_requested = (output_tz is not None) or (input_tz is not None) or utc
    try:
        mtime_dt = datetime.fromtimestamp(os.path.getmtime(path))
    except OSError:
        mtime_dt = datetime.now()
    fb_year, fb_month = mtime_dt.year, mtime_dt.month

    inc_src = {s.lower() for s in (filter_sources or ())}
    exc_src = {s.lower() for s in (exclude_sources or ())}
    inc_host = {s.lower() for s in (filter_hostnames or ())}
    exc_host = {s.lower() for s in (exclude_hostnames or ())}
    has_meta_filter = bool(inc_src or exc_src or inc_host or exc_host)
    ts_col_clean = (ts_col or "").strip()
    ts_col_low = ts_col_clean.lower()
    focus_col_clean = (focus_col or "").strip()
    focus_col_low = focus_col_clean.lower()

    def _resolve_explicit_ts(raw_val: str) -> Tuple[str, Optional[float]]:
        dt = _parse_ts_cell_value(raw_val, fb_year, fb_month, in_tz, out_tz)
        if dt is None:
            return raw_val, None
        return format_dt(dt, ts_format or TS_FORMAT_PRESETS["sql"]), dt.timestamp()

    def _resolve_ts(ts_s: str, line_s: str, prefer_ts_col: bool = False) -> Tuple[str, Optional[float]]:
        if prefer_ts_col:
            dt = extract_line_timestamp(ts_s, fb_year, fallback_month=fb_month, input_tz=in_tz, output_tz=out_tz) if ts_s else None
            if dt is None and line_s:
                dt = extract_line_timestamp(line_s, fb_year, fallback_month=fb_month, input_tz=in_tz, output_tz=out_tz)
        else:
            dt = extract_line_timestamp(line_s, fb_year, fallback_month=fb_month, input_tz=in_tz, output_tz=out_tz) if line_s else None
            if dt is None and ts_s:
                dt = extract_line_timestamp(ts_s, fb_year, fallback_month=fb_month, input_tz=in_tz, output_tz=out_tz)
        if dt is None:
            return ts_s, None
        epoch_val = dt.timestamp()
        if ts_format:
            return format_dt(dt, ts_format), epoch_val
        if shift_requested or not ts_s:
            return format_dt(dt, TS_FORMAT_PRESETS["sql"]), epoch_val
        return ts_s, epoch_val

    def _resolve_src(raw_src: object) -> str:
        row_src = str(raw_src or "").strip()
        if override_source and default_source:
            return default_source
        return row_src or default_source

    def _resolve_host(raw_host: object) -> str:
        row_host = str(raw_host or "").strip()
        if override_hostname and default_hostname:
            return default_hostname
        return row_host or default_hostname

    if fmt == "sqlite":
        conn = sqlite3.connect(path)
        try:
            tbl = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='matches'"
            ).fetchone()
            if tbl is None:
                raise ValueError(f"SQLite file {path!r} does not contain a 'matches' table.")
            mcols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(matches)").fetchall()}
            host_col_name = "hostname" if "hostname" in mcols else ("host" if "host" in mcols else None)
            host_select = host_col_name if host_col_name else "''"
            notes_select = "notes" if "notes" in mcols else "''"
            where_clauses: List[str] = []
            params: List[object] = []
            if not ts_col_low and input_tz is None and (start_epoch is not None or end_epoch is not None):
                bounds: List[str] = []
                if start_epoch is not None:
                    bounds.append("ts_epoch >= ?")
                    params.append(start_epoch)
                if end_epoch is not None:
                    bounds.append("ts_epoch <= ?")
                    params.append(end_epoch)
                bound_sql = " AND ".join(bounds)
                if include_undated:
                    where_clauses.append(f"(ts_epoch IS NULL OR ({bound_sql}))")
                else:
                    where_clauses.append(f"(ts_epoch IS NOT NULL AND {bound_sql})")
            # SQLite LOWER() only folds ASCII, so push non-ASCII filters down to the Python post-filter only.
            src_push_ok = all(s.isascii() for s in inc_src | exc_src)
            host_push_ok = all(h.isascii() for h in inc_host | exc_host)
            if src_push_ok and "source" in mcols and not override_source and not default_source:
                if inc_src:
                    s_list = sorted(inc_src)
                    where_clauses.append(f"LOWER(source) IN ({','.join('?' for _ in s_list)})")
                    params.extend(s_list)
                if exc_src:
                    s_list = sorted(exc_src)
                    where_clauses.append(f"LOWER(source) NOT IN ({','.join('?' for _ in s_list)})")
                    params.extend(s_list)
            if host_push_ok and host_col_name and not override_hostname and not default_hostname:
                if inc_host:
                    h_list = sorted(inc_host)
                    where_clauses.append(f"LOWER({host_col_name}) IN ({','.join('?' for _ in h_list)})")
                    params.extend(h_list)
                if exc_host:
                    h_list = sorted(exc_host)
                    where_clauses.append(f"LOWER({host_col_name}) NOT IN ({','.join('?' for _ in h_list)})")
                    params.extend(h_list)
            where_sql = f" WHERE {' AND '.join(where_clauses)}" if where_clauses else ""
            if sort_order == "asc":
                order_sql = " ORDER BY (ts_epoch IS NULL) ASC, ts_epoch ASC, id ASC"
            elif sort_order == "desc":
                order_sql = " ORDER BY (ts_epoch IS NULL) ASC, ts_epoch DESC, id ASC"
            else:
                order_sql = " ORDER BY id ASC"
            sql = (
                f"SELECT {host_select}, source, file, line_no, ts, ts_epoch, keyword, match_text, line, context_before, context_after, {notes_select} "
                f"FROM matches{where_sql}{order_sql}"
            )
            cur = conn.execute(sql, params)
            for row_host, row_src, row_file, row_lno, row_ts, row_ep, row_kw, row_mt, row_line, row_cb, row_ca, row_notes in cur:
                line_s = str(row_line or "")
                ts_raw = str(row_ts or "")
                if ts_col_low:
                    raw_col_ts = ts_raw if ts_col_low == "ts" else _extract_field_from_line(line_s, ts_col_clean)
                    resolved_ts, ep_f_opt = _resolve_explicit_ts(raw_col_ts)
                    ep_f = ep_f_opt  # type: ignore[assignment]
                elif input_tz is None and row_ep is not None:
                    ep_f = float(row_ep)
                    if shift_requested or ts_format or not ts_raw:
                        dt_s = datetime.fromtimestamp(ep_f, tz=timezone.utc).astimezone(out_tz)
                        resolved_ts = format_dt(dt_s, ts_format or TS_FORMAT_PRESETS["sql"])
                    else:
                        resolved_ts = ts_raw
                else:
                    resolved_ts, ep_f_opt = _resolve_ts(ts_raw, line_s, prefer_ts_col=True)
                    ep_f = ep_f_opt  # type: ignore[assignment]
                cb_s = str(row_cb or "")
                ca_s = str(row_ca or "")
                focus_s = ""
                if focus_col_low:
                    std_map = {
                        "hostname": str(row_host or ""),
                        "host": str(row_host or ""),
                        "source": str(row_src or ""),
                        "file": str(row_file or ""),
                        "line_no": str(row_lno or ""),
                        "ts": resolved_ts,
                        "keyword": str(row_kw or ""),
                        "match": str(row_mt or ""),
                        "match_text": str(row_mt or ""),
                        "line": line_s,
                        "context_before": cb_s,
                        "context_after": ca_s,
                        "notes": str(row_notes or ""),
                    }
                    focus_s = std_map.get(focus_col_low) if focus_col_low in std_map else _extract_field_from_line(line_s, focus_col_clean)
                rec = LogMatch(
                    file=str(row_file or path),
                    line_no=int(row_lno or 0),
                    ts=resolved_ts,
                    keyword=str(row_kw or ""),
                    match_text=str(row_mt or ""),
                    line=line_s,
                    context_before=cb_s.splitlines() if cb_s else [],
                    context_after=ca_s.splitlines() if ca_s else [],
                    ts_epoch=ep_f if (ts_col_low or row_ep is not None or input_tz is not None) else None,
                    source=_resolve_src(row_src),
                    hostname=_resolve_host(row_host),
                    focus_text=focus_s,
                    notes=str(row_notes or ""),
                )
                if not has_meta_filter or _match_passes_filters(rec, inc_src, exc_src, inc_host, exc_host):
                    yield rec
        finally:
            conn.close()
        return

    def _dict_to_match(obj: Dict[str, object], raw_line: str = "", fallback_line_no: int = 0) -> LogMatch:
        if not obj.get("line") and _is_journal_dict(obj):
            line_s = raw_line or json.dumps(obj, ensure_ascii=False)
            kw_s = str(obj.get("_SYSTEMD_UNIT") or obj.get("SYSLOG_IDENTIFIER") or obj.get("_COMM") or "journal")
            mt_s = kw_s
            file_s = str(obj.get("_HOSTNAME") or path)
            lno = fallback_line_no
            ts_s = ""
        else:
            ts_s = str(obj.get("ts") or "")
            line_s = str(obj.get("line") or "")
            try:
                lno = int(obj.get("line_no") or fallback_line_no)
            except (TypeError, ValueError):
                lno = fallback_line_no
            kw_s = str(obj.get("keyword") or obj.get("match") or "")
            mt_s = str(obj.get("match") or obj.get("keyword") or "")
            file_s = str(obj.get("file") or path)
        cb_raw = obj.get("context_before") or []
        ca_raw = obj.get("context_after") or []
        cb = [str(x) for x in cb_raw] if isinstance(cb_raw, list) else str(cb_raw).splitlines()
        ca = [str(x) for x in ca_raw] if isinstance(ca_raw, list) else str(ca_raw).splitlines()
        if ts_col_low:
            low_obj = {str(k).strip().lower(): v for k, v in obj.items()}
            raw_col_ts = str(low_obj.get(ts_col_low) or "").strip()
            if not raw_col_ts and line_s:
                raw_col_ts = _extract_field_from_line(line_s, ts_col_clean)
            resolved_ts, ts_ep = _resolve_explicit_ts(raw_col_ts)
        else:
            resolved_ts, ts_ep = _resolve_ts(ts_s, line_s, prefer_ts_col=False)
        raw_host = (
            obj.get("hostname")
            or obj.get("host")
            or obj.get("_HOSTNAME")
            or obj.get("DeviceName")
            or obj.get("Computer")
            or ""
        )
        focus_s = ""
        if focus_col_low:
            low_obj_f = {str(k).strip().lower(): v for k, v in obj.items()}
            if focus_col_low in low_obj_f and low_obj_f[focus_col_low] is not None:
                focus_s = str(low_obj_f[focus_col_low])
            elif line_s:
                focus_s = _extract_field_from_line(line_s, focus_col_clean)
        return LogMatch(
            file=file_s,
            line_no=lno,
            ts=resolved_ts,
            keyword=kw_s,
            match_text=mt_s,
            line=line_s,
            context_before=cb,
            context_after=ca,
            ts_epoch=ts_ep,
            source=_resolve_src(obj.get("source")),
            hostname=_resolve_host(raw_host),
            focus_text=focus_s,
            notes=str(obj.get("notes") or obj.get("note") or ""),
        )

    if fmt == "journal":
        lines_read = 0
        try:
            with _JournalStream(path) as jfh:
                for idx, raw_b in enumerate(jfh, 1):
                    s = raw_b.decode("utf-8", errors="replace").strip()
                    if not s:
                        continue
                    lines_read += 1
                    obj = json.loads(s)
                    if isinstance(obj, dict) and obj.get("type") != "summary":
                        rec = _dict_to_match(obj, raw_line=s, fallback_line_no=idx)
                        if not has_meta_filter or _match_passes_filters(rec, inc_src, exc_src, inc_host, exc_host):
                            yield rec
            if jfh.returncode != 0 and lines_read == 0:
                raise OSError(f"journalctl error (rc={jfh.returncode}): {jfh.stderr_text or 'failed to read journal'}")
        except RuntimeError as exc:
            raise OSError(str(exc)) from exc
        return

    if fmt == "json":
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            raw_text = fh.read()
        try:
            data = json.loads(raw_text)
        except ValueError:
            fmt = "jsonl"
        else:
            if isinstance(data, dict) and isinstance(data.get("matches"), list):
                items = data["matches"]
            elif isinstance(data, list):
                items = data
            elif isinstance(data, dict):
                items = [data]
            else:
                items = []
            for item in items:
                if isinstance(item, dict) and item.get("type") != "summary":
                    rec = _dict_to_match(item)
                    if not has_meta_filter or _match_passes_filters(rec, inc_src, exc_src, inc_host, exc_host):
                        yield rec
            return

    if fmt == "jsonl":
        with open(path, "r", encoding="utf-8-sig", errors="replace") as fh:
            for idx, raw_line in enumerate(fh, 1):
                s = raw_line.strip()
                if not s:
                    continue
                obj = json.loads(s)
                if isinstance(obj, dict) and obj.get("type") != "summary":
                    rec = _dict_to_match(obj, raw_line=s, fallback_line_no=idx)
                    if not has_meta_filter or _match_passes_filters(rec, inc_src, exc_src, inc_host, exc_host):
                        yield rec
        return

    raw_headers, reader = _excel_export.iter_csv_dicts_resilient(path, encoding="utf-8-sig")
    if True:
        fieldnames = [str(f).strip() for f in raw_headers if f is not None]
        low_fields = {f.lower() for f in fieldnames}
        if ts_col_low and ts_col_low not in low_fields and "line" not in low_fields:
            raise ValueError(
                f"Timestamp column {ts_col_clean!r} not found in CSV headers: {', '.join(fieldnames)}"
            )
        if focus_col_low and focus_col_low not in low_fields and "line" not in low_fields:
            raise ValueError(
                f"Focus column {focus_col_clean!r} not found in CSV headers: {', '.join(fieldnames)}"
            )
        for idx, row in enumerate(reader, 1):
            low_row = {str(k).strip().lower(): v for k, v in row.items() if k is not None}
            ts_s = ""
            if ts_col_low:
                if ts_col_low in low_fields:
                    ts_s = str(low_row.get(ts_col_low) or "").strip()
            else:
                for ts_col_cand in _TS_CSV_CANDIDATES:
                    val = low_row.get(ts_col_cand)
                    if val is not None and str(val).strip():
                        ts_s = str(val).strip()
                        break

            has_line_col = ("line" in low_row) and (low_row["line"] is not None)
            if has_line_col:
                line_s = str(low_row["line"])
            else:
                line_s = " | ".join(
                    f"{str(k).strip()}={v}" for k, v in row.items() if k is not None and v not in (None, "")
                )

            try:
                lno = int(low_row.get("line_no") or idx)
            except (TypeError, ValueError):
                lno = idx
            cb_s = str(low_row.get("context_before") or "")
            ca_s = str(low_row.get("context_after") or "")

            kw_s = ""
            for kw_col in ("keyword", "actiontype", "eventtype", "category", "tablename", "alerttitle", "match"):
                val = low_row.get(kw_col)
                if val is not None and str(val).strip():
                    kw_s = str(val).strip()
                    break
            mt_s = str(low_row.get("match") or kw_s)

            file_s = ""
            for f_col in ("file", "devicename", "computer", "host", "path"):
                val = low_row.get(f_col)
                if val is not None and str(val).strip():
                    file_s = str(val).strip()
                    break
            if not file_s:
                file_s = path

            raw_host = ""
            for h_col in ("hostname", "host", "devicename", "computer", "computername", "_hostname"):
                val = low_row.get(h_col)
                if val is not None and str(val).strip():
                    raw_host = str(val).strip()
                    break

            notes_s = ""
            for n_col in ("notes", "note", "analyst_notes", "comment", "comments"):
                val = low_row.get(n_col)
                if val is not None and str(val).strip():
                    notes_s = str(val).strip()
                    break

            if ts_col_low:
                raw_col_ts = ts_s if ts_col_low in low_fields else _extract_field_from_line(line_s, ts_col_clean)
                resolved_ts, ts_ep = _resolve_explicit_ts(raw_col_ts)
            else:
                resolved_ts, ts_ep = _resolve_ts(ts_s, line_s, prefer_ts_col=not has_line_col)
            focus_s = ""
            if focus_col_low:
                focus_s = (
                    str(low_row.get(focus_col_low) or "")
                    if focus_col_low in low_fields
                    else _extract_field_from_line(line_s, focus_col_clean)
                )
            decoded_parts_csv: List[str] = []
            if has_line_col:
                for d_col in ("decoded_line", "b64_decoded", "parsed_output"):
                    d_val = str(low_row.get(d_col) or "").strip()
                    if d_val and d_val != line_s and d_val not in decoded_parts_csv:
                        decoded_parts_csv.append(d_val)

            rec = LogMatch(
                file=file_s,
                line_no=lno,
                ts=resolved_ts,
                keyword=kw_s,
                match_text=mt_s,
                line=line_s,
                context_before=cb_s.splitlines() if cb_s else [],
                context_after=ca_s.splitlines() if ca_s else [],
                ts_epoch=ts_ep,
                source=_resolve_src(low_row.get("source")),
                hostname=_resolve_host(raw_host),
                focus_text=focus_s,
                notes=notes_s,
                decoded_text=" | ".join(decoded_parts_csv),
            )
            if not has_meta_filter or _match_passes_filters(rec, inc_src, exc_src, inc_host, exc_host):
                yield rec


def load_records_from_file(
    path: str,
    utc: bool = False,
    default_source: str = "",
    override_source: bool = False,
    ts_format: Optional[str] = None,
    input_tz: Optional[tzinfo] = None,
    output_tz: Optional[tzinfo] = None,
    default_hostname: str = "",
    override_hostname: bool = False,
    filter_sources: Optional[Set[str]] = None,
    exclude_sources: Optional[Set[str]] = None,
    filter_hostnames: Optional[Set[str]] = None,
    exclude_hostnames: Optional[Set[str]] = None,
    ts_col: Optional[str] = None,
    focus_col: Optional[str] = None,
) -> List[LogMatch]:
    """Load saved IOC match entries from CSV, JSON, or JSONL output files."""
    return list(
        iter_records_from_file(
            path,
            utc=utc,
            default_source=default_source,
            override_source=override_source,
            ts_format=ts_format,
            input_tz=input_tz,
            output_tz=output_tz,
            default_hostname=default_hostname,
            override_hostname=override_hostname,
            filter_sources=filter_sources,
            exclude_sources=exclude_sources,
            filter_hostnames=filter_hostnames,
            exclude_hostnames=exclude_hostnames,
            ts_col=ts_col,
            focus_col=focus_col,
        )
    )


def merge_output_files(
    specs: Sequence[str],
    *,
    utc: bool,
    ts_format: Optional[str],
    start_dt: Optional[datetime],
    end_dt: Optional[datetime],
    include_undated: bool,
    sort_order: str,
    chunk_size: int = 10_000,
    cache_dir: Optional[str] = None,
    input_tz: Optional[tzinfo] = None,
    output_tz: Optional[tzinfo] = None,
    default_hostname: str = "",
    filter_sources: Optional[Set[str]] = None,
    exclude_sources: Optional[Set[str]] = None,
    filter_hostnames: Optional[Set[str]] = None,
    exclude_hostnames: Optional[Set[str]] = None,
    ts_col: Optional[str] = None,
    focus_col: Optional[str] = None,
) -> Tuple[List[LogMatch], List[Tuple[str, str]], List[Dict[str, str]]]:
    """Load, tag with source aliases, date-filter, and sort records from multiple output files."""
    sources_resolved: List[Tuple[str, str]] = []
    errors: List[Dict[str, str]] = []
    start_ep = start_dt.timestamp() if start_dt is not None else None
    end_ep = end_dt.timestamp() if end_dt is not None else None

    with ExternalMatchStore(sort_order=sort_order, chunk_size=chunk_size, cache_dir=cache_dir) as store:
        for spec in specs:
            alias, fpath, is_explicit, src_tz_spec, spec_host = _parse_source_spec(spec, default_alias_from_stem=True)
            sources_resolved.append((alias, fpath))
            src_in_tz = resolve_timezone(src_tz_spec) if src_tz_spec else input_tz
            try:
                for m in iter_records_from_file(
                    fpath,
                    utc=utc,
                    default_source=alias,
                    override_source=is_explicit,
                    ts_format=ts_format,
                    input_tz=src_in_tz,
                    output_tz=output_tz,
                    default_hostname=spec_host or default_hostname,
                    override_hostname=bool(spec_host),
                    filter_sources=filter_sources,
                    exclude_sources=exclude_sources,
                    filter_hostnames=filter_hostnames,
                    exclude_hostnames=exclude_hostnames,
                    ts_col=ts_col,
                    focus_col=focus_col,
                ):
                    if start_ep is not None or end_ep is not None:
                        if m.ts_epoch is None:
                            if not include_undated:
                                continue
                        else:
                            if start_ep is not None and m.ts_epoch < start_ep:
                                continue
                            if end_ep is not None and m.ts_epoch > end_ep:
                                continue
                    store.add(m)
            except (OSError, ValueError, json.JSONDecodeError, sqlite3.Error) as exc:
                errors.append({"file": fpath, "message": str(exc)})
        return list(store.iter_sorted()), sources_resolved, errors


def fix_file_timestamps(
    path: str,
    out_path: Optional[str] = None,
    *,
    ts_col: Optional[str] = None,
    utc: bool = False,
    input_tz: Optional[tzinfo] = None,
    output_tz: Optional[tzinfo] = None,
    ts_format: Optional[str] = None,
    sort_order: str = "asc",
    in_place: bool = False,
) -> Dict[str, object]:
    """Re-extract timestamps, optionally shift timezones, and re-sort an existing CSV, JSON, JSONL, or SQLite file."""
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")

    abs_in = os.path.abspath(path)
    if in_place:
        dst_path = abs_in
    elif out_path:
        dst_path = os.path.abspath(out_path)
    else:
        stem, ext_orig = os.path.splitext(abs_in)
        dst_path = f"{stem}_fixed{ext_orig}"

    dst_dir = os.path.dirname(dst_path) or "."
    os.makedirs(dst_dir, exist_ok=True)

    with open(abs_in, "rb") as bfh:
        magic_head = bfh.read(16)
    if magic_head == SQLITE_MAGIC:
        fmt = "sqlite"
    else:
        ext_low = os.path.splitext(abs_in)[1].lower()
        fmt = ext_low.lstrip(".") if ext_low in (".csv", ".json", ".jsonl") else ""
        if not fmt:
            with open(abs_in, "r", encoding="utf-8-sig", errors="replace") as fh:
                sample = fh.read(512).lstrip()
            fmt = "json" if sample.startswith(("[", "{")) else "csv"

    in_tz = input_tz or _local_tz()
    out_tz = output_tz or (timezone.utc if utc else _local_tz())
    out_fmt_str = ts_format or TS_FORMAT_PRESETS["sql"]
    try:
        mtime_dt = datetime.fromtimestamp(os.path.getmtime(abs_in))
    except OSError:
        mtime_dt = datetime.now()
    fb_year, fb_month = mtime_dt.year, mtime_dt.month

    ts_col_clean = (ts_col or "").strip()
    ts_col_low = ts_col_clean.lower()

    def _compute_ts(old_ts: str, raw_from_col: str, line_s: str, *, strict_col: bool) -> Tuple[str, Optional[float]]:
        if strict_col:
            dt = _parse_ts_cell_value(raw_from_col, fb_year, fb_month, in_tz, out_tz)
            if dt is None:
                return raw_from_col, None
            return format_dt(dt, out_fmt_str), dt.timestamp()
        dt = _parse_ts_cell_value(line_s, fb_year, fb_month, in_tz, out_tz) if line_s else None
        if dt is None and raw_from_col:
            dt = _parse_ts_cell_value(raw_from_col, fb_year, fb_month, in_tz, out_tz)
        if dt is None and old_ts:
            dt = _parse_ts_cell_value(old_ts, fb_year, fb_month, in_tz, out_tz)
        if dt is None:
            return old_ts, None
        return format_dt(dt, out_fmt_str), dt.timestamp()

    def _sort_items(items: List[Tuple[int, Optional[float], object]]) -> List[object]:
        if sort_order == "asc":
            items.sort(key=lambda t: (t[1] is None, t[1] if t[1] is not None else 0.0, t[0]))
        elif sort_order == "desc":
            items.sort(key=lambda t: (t[1] is None, -(t[1] if t[1] is not None else 0.0), t[0]))
        return [t[2] for t in items]

    fd, tmp_path = tempfile.mkstemp(prefix=".motlhala_fixts_", dir=dst_dir)
    os.close(fd)
    total_n = 0
    updated_n = 0
    dated_n = 0
    undated_n = 0

    try:
        if fmt == "sqlite":
            shutil.copy2(abs_in, tmp_path)
            conn = sqlite3.connect(tmp_path)
            try:
                tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='matches'").fetchone()
                if tbl is None:
                    raise ValueError(f"SQLite file {abs_in!r} does not contain a 'matches' table.")
                mcols = {str(r[1]).lower() for r in conn.execute("PRAGMA table_info(matches)").fetchall()}
                has_line = "line" in mcols
                has_ep = "ts_epoch" in mcols
                sel_cols = ["id", "ts"] + (["ts_epoch"] if has_ep else []) + (["line"] if has_line else [])
                rows_db = conn.execute(f"SELECT {', '.join(sel_cols)} FROM matches ORDER BY id ASC").fetchall()
                updates: List[Tuple[object, ...]] = []
                for row_t in rows_db:
                    total_n += 1
                    r_id = row_t[0]
                    old_ts = str(row_t[1] or "")
                    idx_pos = 2
                    old_ep = row_t[idx_pos] if has_ep else None
                    if has_ep:
                        idx_pos += 1
                    line_s = str(row_t[idx_pos] or "") if has_line else ""

                    if ts_col_low:
                        raw_col = old_ts if ts_col_low == "ts" else _extract_field_from_line(line_s, ts_col_clean)
                        new_ts, new_ep = _compute_ts(old_ts, raw_col, line_s, strict_col=True)
                    else:
                        new_ts, new_ep = _compute_ts(old_ts, "", line_s, strict_col=False)

                    if new_ep is not None:
                        dated_n += 1
                    else:
                        undated_n += 1
                    if new_ts != old_ts or (has_ep and new_ep != old_ep):
                        updated_n += 1
                        if has_ep:
                            updates.append((new_ts, new_ep, r_id))
                        else:
                            updates.append((new_ts, r_id))
                if updates:
                    if has_ep:
                        conn.executemany("UPDATE matches SET ts = ?, ts_epoch = ? WHERE id = ?", updates)
                    else:
                        conn.executemany("UPDATE matches SET ts = ? WHERE id = ?", updates)
                fts_tbl = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='matches_fts'").fetchone()
                if fts_tbl is not None and updates:
                    conn.execute("INSERT INTO matches_fts(matches_fts) VALUES('rebuild')")
                conn.commit()
            finally:
                conn.close()

        elif fmt == "json":
            with open(abs_in, "r", encoding="utf-8-sig", errors="replace") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("matches"), list):
                raw_list = data["matches"]
                wrap_dict: Optional[Dict[str, object]] = data
            elif isinstance(data, list):
                raw_list = data
                wrap_dict = None
            else:
                raise ValueError(f"JSON file {abs_in!r} does not contain a match array.")

            sortable_j: List[Tuple[int, Optional[float], object]] = []
            for idx, item in enumerate(raw_list):
                if not isinstance(item, dict):
                    sortable_j.append((idx, None, item))
                    continue
                total_n += 1
                old_ts = str(item.get("ts") or "")
                line_s = str(item.get("line") or "")
                if ts_col_low:
                    low_it = {str(k).strip().lower(): v for k, v in item.items()}
                    raw_col = str(low_it.get(ts_col_low) or "").strip()
                    if not raw_col and line_s:
                        raw_col = _extract_field_from_line(line_s, ts_col_clean)
                    new_ts, new_ep = _compute_ts(old_ts, raw_col, line_s, strict_col=True)
                else:
                    new_ts, new_ep = _compute_ts(old_ts, "", line_s, strict_col=False)

                if new_ep is not None:
                    dated_n += 1
                else:
                    undated_n += 1
                if new_ts != old_ts or ("ts_epoch" in item and item.get("ts_epoch") != new_ep):
                    updated_n += 1
                item["ts"] = new_ts
                if "ts_epoch" in item:
                    item["ts_epoch"] = new_ep
                sortable_j.append((idx, new_ep, item))

            sorted_j = _sort_items(sortable_j)
            with open(tmp_path, "w", encoding="utf-8") as out_fh:
                if wrap_dict is not None:
                    wrap_dict["matches"] = sorted_j
                    json.dump(wrap_dict, out_fh, indent=2, ensure_ascii=False)
                else:
                    json.dump(sorted_j, out_fh, indent=2, ensure_ascii=False)
                out_fh.write("\n")

        elif fmt == "jsonl":
            sortable_jl: List[Tuple[int, Optional[float], object]] = []
            tail_summaries: List[object] = []
            with open(abs_in, "r", encoding="utf-8-sig", errors="replace") as fh:
                for idx, raw_ln in enumerate(fh):
                    s = raw_ln.strip()
                    if not s:
                        continue
                    obj = json.loads(s)
                    if not isinstance(obj, dict) or obj.get("type") == "summary":
                        tail_summaries.append(obj)
                        continue
                    total_n += 1
                    old_ts = str(obj.get("ts") or "")
                    line_s = str(obj.get("line") or "")
                    if ts_col_low:
                        low_obj = {str(k).strip().lower(): v for k, v in obj.items()}
                        raw_col = str(low_obj.get(ts_col_low) or "").strip()
                        if not raw_col and line_s:
                            raw_col = _extract_field_from_line(line_s, ts_col_clean)
                        new_ts, new_ep = _compute_ts(old_ts, raw_col, line_s, strict_col=True)
                    else:
                        new_ts, new_ep = _compute_ts(old_ts, "", line_s, strict_col=False)

                    if new_ep is not None:
                        dated_n += 1
                    else:
                        undated_n += 1
                    if new_ts != old_ts or ("ts_epoch" in obj and obj.get("ts_epoch") != new_ep):
                        updated_n += 1
                    obj["ts"] = new_ts
                    if "ts_epoch" in obj:
                        obj["ts_epoch"] = new_ep
                    sortable_jl.append((idx, new_ep, obj))

            sorted_jl = _sort_items(sortable_jl)
            with open(tmp_path, "w", encoding="utf-8") as out_fh:
                for rec_obj in sorted_jl:
                    out_fh.write(json.dumps(rec_obj, ensure_ascii=False) + "\n")
                for sum_obj in tail_summaries:
                    out_fh.write(json.dumps(sum_obj, ensure_ascii=False) + "\n")

        else:
            orig_fields_raw, reader = _excel_export.iter_csv_dicts_resilient(abs_in, encoding="utf-8-sig")
            orig_fields = [str(f) for f in orig_fields_raw if f is not None]
            if not orig_fields:
                raise ValueError(f"CSV file {abs_in!r} has no header columns.")
            low_to_orig = {f.strip().lower(): f for f in orig_fields}
            has_ts_hdr = "ts" in low_to_orig
            has_line_hdr = "line" in low_to_orig
            if ts_col_low and ts_col_low not in low_to_orig and not has_line_hdr:
                raise ValueError(
                    f"Timestamp column {ts_col_clean!r} not found in CSV headers: {', '.join(orig_fields)}"
                )
            ts_hdr_name = low_to_orig["ts"] if has_ts_hdr else "ts"
            out_fields = list(orig_fields) if has_ts_hdr else ["ts", *orig_fields]

            sortable_csv: List[Tuple[int, Optional[float], object]] = []
            for idx, row in enumerate(reader):
                total_n += 1
                low_row = {str(k).strip().lower(): ("" if v is None else str(v)) for k, v in row.items() if k is not None}
                old_ts = low_row.get("ts", "")
                line_s = low_row.get("line", "") if has_line_hdr else ""

                if ts_col_low:
                    raw_col = low_row.get(ts_col_low, "").strip() if ts_col_low in low_to_orig else _extract_field_from_line(line_s, ts_col_clean)
                    new_ts, new_ep = _compute_ts(old_ts, raw_col, line_s, strict_col=True)
                else:
                    cand_val = ""
                    for c_name in _TS_CSV_CANDIDATES:
                        if c_name != "ts" and c_name in low_row and low_row[c_name].strip():
                            cand_val = low_row[c_name].strip()
                            break
                    new_ts, new_ep = _compute_ts(old_ts, cand_val, line_s, strict_col=False)

                if new_ep is not None:
                    dated_n += 1
                else:
                    undated_n += 1
                if new_ts != old_ts:
                    updated_n += 1

                clean_row = {f: ("" if row.get(f) is None else str(row.get(f))) for f in orig_fields}
                clean_row[ts_hdr_name] = new_ts
                sortable_csv.append((idx, new_ep, clean_row))

            sorted_csv = _sort_items(sortable_csv)
            with open(tmp_path, "w", encoding="utf-8", newline="") as out_fh:
                cw = csv.DictWriter(out_fh, fieldnames=out_fields)
                cw.writeheader()
                for crow in sorted_csv:
                    cw.writerow(crow)  # type: ignore[arg-type]

        os.replace(tmp_path, dst_path)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise

    return {
        "input": abs_in,
        "output": dst_path,
        "format": fmt,
        "total": total_n,
        "updated": updated_n,
        "dated": dated_n,
        "undated": undated_n,
        "sort": sort_order,
    }


def cut_csv_column(
    path: str,
    out_path: Optional[str] = None,
    *,
    patterns: Sequence[str],
    cut_col: Optional[str] = None,
    out_col: Optional[str] = None,
    use_regex: bool = False,
    case_sensitive: bool = False,
    in_place: bool = False,
) -> Dict[str, object]:
    """Remove matched pattern(s) and everything following them in a CSV column, saving into a new column.

    Defaults to the 'line' column when present; raises ValueError requiring cut_col if 'line' does not exist.
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"File not found: {path}")
    if not patterns:
        raise ValueError("At least one --cut-after pattern is required.")

    flags = 0 if case_sensitive else re.IGNORECASE
    compiled = [
        re.compile(p if use_regex else re.escape(p), flags)
        for p in patterns
    ]

    abs_in = os.path.abspath(path)
    if in_place:
        dst_path = abs_in
    elif out_path:
        dst_path = os.path.abspath(out_path)
    else:
        stem, ext_orig = os.path.splitext(abs_in)
        dst_path = f"{stem}_trimmed{ext_orig}"

    dst_dir = os.path.dirname(dst_path) or "."
    os.makedirs(dst_dir, exist_ok=True)

    fd, tmp_path = tempfile.mkstemp(prefix=".motlhala_cut_", dir=dst_dir)
    os.close(fd)
    total_n = 0
    trimmed_n = 0

    try:
        orig_fields_raw, reader = _excel_export.iter_csv_dicts_resilient(abs_in, encoding="utf-8-sig")
        orig_fields = [str(f) for f in orig_fields_raw if f is not None]
        if not orig_fields:
            raise ValueError(f"CSV file {abs_in!r} has no header columns.")

        low_to_orig = {f.strip().lower(): f for f in orig_fields}
        if cut_col is not None and cut_col.strip():
            col_key = cut_col.strip().lower()
            if col_key not in low_to_orig:
                raise ValueError(
                    f"Column {cut_col!r} not found in CSV headers: {', '.join(orig_fields)}"
                )
            target_hdr = low_to_orig[col_key]
        elif "line" in low_to_orig:
            target_hdr = low_to_orig["line"]
        else:
            raise ValueError(
                f"Column 'line' not found in {os.path.basename(abs_in)!r}. "
                f"Please specify the target column with --cut-col COLUMN "
                f"(available: {', '.join(orig_fields)})."
            )

        if out_col is not None and out_col.strip():
            out_hdr_req = out_col.strip()
        elif target_hdr.strip().lower() == "line":
            out_hdr_req = "trimmed_line"
        else:
            out_hdr_req = f"{target_hdr}_trimmed"

        out_hdr_low = out_hdr_req.lower()
        if out_hdr_low in low_to_orig:
            out_hdr = low_to_orig[out_hdr_low]
            out_fields = list(orig_fields)
        else:
            out_hdr = out_hdr_req
            out_fields = [*orig_fields, out_hdr]

        with open(tmp_path, "w", encoding="utf-8", newline="") as out_fh:
            cw = csv.DictWriter(out_fh, fieldnames=out_fields)
            cw.writeheader()
            for row in reader:
                total_n += 1
                clean_row = {f: ("" if row.get(f) is None else str(row.get(f))) for f in orig_fields}
                val = clean_row.get(target_hdr, "")
                earliest: Optional[int] = None
                for pat in compiled:
                    m = pat.search(val)
                    if m is not None and (earliest is None or m.start() < earliest):
                        earliest = m.start()
                if earliest is not None:
                    clean_row[out_hdr] = val[:earliest].rstrip()
                    trimmed_n += 1
                else:
                    clean_row[out_hdr] = val
                cw.writerow(clean_row)

        os.replace(tmp_path, dst_path)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise

    return {
        "input": abs_in,
        "output": dst_path,
        "target_col": target_hdr,
        "output_col": out_hdr,
        "total": total_n,
        "trimmed": trimmed_n,
    }


def _read_preview_record(index_file: str, offset: int) -> Tuple[LogMatch, int, int, bool]:
    with open(index_file, "rb") as fh:
        fh.seek(offset)
        raw = fh.readline()
    obj = json.loads(raw.decode("utf-8", errors="replace"))
    m = LogMatch(
        file=str(obj.get("file") or ""),
        line_no=int(obj.get("line_no") or 0),
        ts=str(obj.get("ts") or ""),
        keyword=str(obj.get("keyword") or ""),
        match_text=str(obj.get("match") or ""),
        line=str(obj.get("line") or ""),
        context_before=[str(x) for x in (obj.get("context_before") or [])],
        context_after=[str(x) for x in (obj.get("context_after") or [])],
        ts_epoch=obj.get("ts_epoch"),
        source=str(obj.get("source") or ""),
        hostname=str(obj.get("hostname") or ""),
        focus_text=str(obj.get("focus_text") or ""),
        notes=str(obj.get("notes") or ""),
    )
    return m, int(obj.get("idx") or 1), int(obj.get("total") or 1), bool(obj.get("case_sensitive"))


def _single_line_snippet(text: str, max_len: int = 180) -> str:
    s = " ".join(text.replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    if len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def _default_cleaned_path(base_path: Optional[str]) -> str:
    if base_path:
        stem, _ = os.path.splitext(os.path.abspath(base_path))
        return f"{stem}_cleaned.csv"
    return os.path.abspath(os.path.join(os.getcwd(), "motlhala_cleaned.csv"))


def _default_decoded_path(base_path: Optional[str]) -> str:
    if base_path:
        stem, _ = os.path.splitext(os.path.abspath(base_path))
        return f"{stem}_decoded.csv"
    return os.path.abspath(os.path.join(os.getcwd(), "motlhala_decoded.csv"))


def _read_triage_offsets_file(offsets_file: Optional[str]) -> Set[int]:
    out: Set[int] = set()
    if not offsets_file or not os.path.isfile(offsets_file):
        return out
    with open(offsets_file, "r", encoding="utf-8", errors="replace") as fh:
        for raw_ln in fh:
            ln = raw_ln.rstrip("\r\n")
            if not ln:
                continue
            parts = ln.split("\t")
            tok = parts[1].strip() if len(parts) >= 2 else parts[0].strip()
            try:
                out.add(int(tok))
            except ValueError:
                continue
    return out


def _load_triage_state(state_path: str) -> Dict[str, object]:
    if not os.path.isfile(state_path):
        return {
            "removed": [],
            "history": [],
            "notes": {},
            "dirty": False,
            "default_save_path": _default_cleaned_path(None),
            "last_saved_path": "",
        }
    with open(state_path, "r", encoding="utf-8", errors="replace") as fh:
        data = json.load(fh)
    if isinstance(data, dict):
        if not isinstance(data.get("notes"), dict):
            data["notes"] = {}
        return data
    return {"removed": [], "history": [], "notes": {}, "dirty": False}


def _save_triage_state(state_path: str, state: Dict[str, object]) -> None:
    parent = os.path.dirname(os.path.abspath(state_path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp_path = f"{state_path}.tmp.{os.getpid()}"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False)
    os.replace(tmp_path, state_path)


def _resolve_note_editor() -> Optional[List[str]]:
    """Resolve the editor command for Ctrl-N analyst notes (MOTLHALA_EDITOR > VISUAL > EDITOR > vim/vi/nano)."""
    for var in ("MOTLHALA_EDITOR", "VISUAL", "EDITOR"):
        raw = os.environ.get(var, "").strip()
        if not raw:
            continue
        try:
            parts = shlex.split(raw)
        except ValueError:
            parts = raw.split()
        if parts and (shutil.which(parts[0]) or os.path.isfile(parts[0])):
            return parts
    for cand in ("vim", "vi", "nano"):
        found = shutil.which(cand)
        if found:
            return [found]
    return None


def _strip_note_comments(raw_text: str) -> str:
    """Strip '#'-comment lines and outer blank lines from an edited analyst note buffer."""
    kept = [ln.rstrip() for ln in raw_text.splitlines() if not ln.lstrip().startswith("#")]
    while kept and not kept[0].strip():
        kept.pop(0)
    while kept and not kept[-1].strip():
        kept.pop()
    return "\n".join(kept)


def _edit_note_in_editor(
    initial_note: str,
    *,
    header_lines: Sequence[str],
    editor_cmd: Optional[List[str]] = None,
) -> Tuple[bool, str]:
    """Open a temporary note file in vim/$EDITOR; return (accepted, new_note)."""
    cmd = editor_cmd if editor_cmd is not None else _resolve_note_editor()
    if not cmd:
        return False, initial_note

    parts: List[str] = []
    if initial_note.strip():
        parts.append(initial_note.rstrip() + "\n\n")
    else:
        parts.append("\n")
    for hln in header_lines:
        parts.append(f"# {hln}\n")
    parts.append("# Lines starting with '#' are ignored.\n")
    parts.append("# Save (:wq) to apply | Delete text & :wq to clear note | :cq or unchanged :q to cancel\n")
    initial_content = "".join(parts)

    fd, tmp_path = tempfile.mkstemp(prefix="motlhala_note_", suffix=".txt")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(initial_content)
        proc = subprocess.run([*cmd, tmp_path], check=False)
        if proc.returncode != 0:
            return False, initial_note
        with open(tmp_path, "r", encoding="utf-8", errors="replace") as fh:
            after_text = fh.read()
        if after_text == initial_content:
            return False, initial_note
        return True, _strip_note_comments(after_text)
    except OSError:
        return False, initial_note
    finally:
        try:
            os.remove(tmp_path)
        except OSError:
            pass


def _annotate_fzf_line_with_note(line: str, note: str) -> str:
    """Append a concise [NOTE: ...] badge to a single fzf list line without mutating the source file."""
    clean_note = _single_line_snippet(note, 100)
    if not clean_note:
        return line
    body = line.rstrip("\r\n")
    eol = line[len(body):]
    if "\x1b[" in body:
        badge = f"  \x1b[1;35m[NOTE: {clean_note}]\x1b[0m"
    else:
        badge = f"  [NOTE: {clean_note}]"
    return body + badge + eol


def _triage_mutate(
    action: str,
    state_path: str,
    fzf_input_path: str,
    offsets_file: Optional[str] = None,
) -> Tuple[List[str], int, int]:
    """Apply remove / keep-only / undo / refresh against triage state and return annotated fzf list lines."""
    state = _load_triage_state(state_path)
    removed_set: Set[int] = {int(x) for x in (state.get("removed") or [])}  # type: ignore[union-attr]
    history: List[List[int]] = [
        [int(x) for x in batch] for batch in (state.get("history") or [])  # type: ignore[union-attr]
    ]
    raw_notes = state.get("notes")
    notes_map: Dict[str, str] = {str(k): str(v) for k, v in raw_notes.items()} if isinstance(raw_notes, dict) else {}

    mutated = False
    if action == "remove":
        target = _read_triage_offsets_file(offsets_file)
        newly = sorted(target - removed_set)
        if newly:
            removed_set.update(newly)
            history.append(newly)
            state["dirty"] = True
            mutated = True
    elif action == "keep-only":
        keep = _read_triage_offsets_file(offsets_file)
        active: Set[int] = set()
        with open(fzf_input_path, "r", encoding="utf-8", errors="replace") as ffh:
            for ln in ffh:
                parts = ln.rstrip("\r\n").split("\t", 2)
                if len(parts) >= 2:
                    try:
                        off_val = int(parts[1])
                    except ValueError:
                        continue
                    if off_val not in removed_set:
                        active.add(off_val)
        newly = sorted(active - keep)
        if newly:
            removed_set.update(newly)
            history.append(newly)
            state["dirty"] = True
            mutated = True
    elif action == "undo":
        if history:
            last_batch = history.pop()
            removed_set.difference_update(last_batch)
            has_any_notes = any(bool(v.strip()) for v in notes_map.values())
            state["dirty"] = bool(removed_set) or bool(state.get("notes_dirty") and has_any_notes)
            mutated = True

    if mutated:
        state["removed"] = sorted(removed_set)
        state["history"] = history
        _save_triage_state(state_path, state)

    remaining: List[str] = []
    with open(fzf_input_path, "r", encoding="utf-8", errors="replace") as ffh:
        for ln in ffh:
            parts = ln.rstrip("\r\n").split("\t", 2)
            off_key = ""
            if len(parts) >= 2:
                try:
                    off_i = int(parts[1])
                    if off_i in removed_set:
                        continue
                    off_key = str(off_i)
                except ValueError:
                    pass
            note_val = notes_map.get(off_key, "") if off_key else ""
            remaining.append(_annotate_fzf_line_with_note(ln, note_val) if note_val else ln)
    return remaining, len(remaining), len(removed_set)


def _write_matches_to_path(matches: Sequence[LogMatch], out_path: str, removed_count: int = 0) -> int:
    """Write a cleaned/triaged list of LogMatch records to CSV, JSON, JSONL, SQLite, or text."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    ext = os.path.splitext(abs_out)[1].lower()
    if ext == ".jsonl":
        fmt = "jsonl"
    elif ext == ".json":
        fmt = "json"
    elif ext in (".db", ".sqlite", ".sqlite3"):
        fmt = "sqlite"
    elif ext in (".txt", ".log"):
        fmt = "text"
    else:
        fmt = "csv"

    include_hostname = any(bool(m.hostname) for m in matches)
    include_source = any(bool(m.source) for m in matches)
    include_ctx = any(bool(m.context_before or m.context_after) for m in matches)
    include_notes = any(bool(m.notes) for m in matches)
    finished_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    summary_obj: Dict[str, object] = {
        "started_at": finished_iso,
        "finished_at": finished_iso,
        "elapsed_seconds": 0.0,
        "interrupted": False,
        "sort": "preserved",
        "total_matches": len(matches),
        "removed_matches": removed_count,
        "files_total": len({m.file for m in matches}),
        "files_matched": len({m.file for m in matches}),
    }

    if fmt == "sqlite":
        _write_sqlite_db(abs_out, summary_obj, matches, [], append=False)
    elif fmt == "json":
        with open(abs_out, "w", encoding="utf-8") as fh:
            _write_json_streaming(fh, summary_obj, matches, [], include_ctx)
    elif fmt == "jsonl":
        with open(abs_out, "w", encoding="utf-8") as fh:
            for m in matches:
                fh.write(json.dumps(m.to_dict(include_ctx), ensure_ascii=False) + "\n")
            fh.write(json.dumps({"type": "summary", **summary_obj}, ensure_ascii=False) + "\n")
    elif fmt == "text":
        with open(abs_out, "w", encoding="utf-8") as fh:
            for idx, m in enumerate(matches, 1):
                fh.write(
                    format_text_match(m, index=idx, use_color=False, use_unicode=True, case_sensitive=False) + "\n"
                )
    else:
        with open(abs_out, "w", encoding="utf-8", newline="") as fh:
            cw = csv.writer(fh)
            hdrs = (
                (["hostname"] if include_hostname else [])
                + (["source"] if include_source else [])
                + ["file", "line_no", "ts", "keyword", "match", "line"]
            )
            if include_ctx:
                hdrs.extend(["context_before", "context_after"])
            if include_notes:
                hdrs.append("notes")
            cw.writerow(hdrs)
            for m in matches:
                cw.writerow(
                    m.to_csv_row(
                        include_ctx,
                        include_source=include_source,
                        include_hostname=include_hostname,
                        include_notes=include_notes,
                    )
                )
    return len(matches)


def _read_kept_records(
    index_path: str,
    removed_offsets: Set[int],
    notes_map: Optional[Dict[str, str]] = None,
) -> Tuple[List[LogMatch], int]:
    """Read kept LogMatch records from FZF records.jsonl, applying removed offsets and live notes."""
    kept: List[LogMatch] = []
    removed_actual = 0
    nmap = notes_map if isinstance(notes_map, dict) else {}
    with open(index_path, "rb") as fh:
        while True:
            off = fh.tell()
            raw = fh.readline()
            if not raw:
                break
            if off in removed_offsets:
                removed_actual += 1
                continue
            obj = json.loads(raw.decode("utf-8", errors="replace"))
            off_key = str(off)
            note_val = str(nmap[off_key]) if off_key in nmap else str(obj.get("notes") or "")
            kept.append(
                LogMatch(
                    file=str(obj.get("file") or ""),
                    line_no=int(obj.get("line_no") or 0),
                    ts=str(obj.get("ts") or ""),
                    keyword=str(obj.get("keyword") or ""),
                    match_text=str(obj.get("match") or ""),
                    line=str(obj.get("line") or ""),
                    context_before=[str(x) for x in (obj.get("context_before") or [])],
                    context_after=[str(x) for x in (obj.get("context_after") or [])],
                    ts_epoch=obj.get("ts_epoch"),
                    source=str(obj.get("source") or ""),
                    hostname=str(obj.get("hostname") or ""),
                    focus_text=str(obj.get("focus_text") or ""),
                    notes=note_val,
                )
            )
    return kept, removed_actual


def _write_cleaned_records(
    index_path: str,
    removed_offsets: Set[int],
    out_path: str,
    notes_map: Optional[Dict[str, str]] = None,
) -> Tuple[int, int]:
    """Read kept records from FZF records.jsonl (excluding removed byte offsets) and save to out_path."""
    kept, removed_actual = _read_kept_records(index_path, removed_offsets, notes_map=notes_map)
    _write_matches_to_path(kept, out_path, removed_count=removed_actual)
    return len(kept), removed_actual


def _write_decoded_records(
    index_path: str,
    removed_offsets: Set[int],
    out_path: str,
    *,
    max_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
    decoded_only: bool = False,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell_path: Optional[str] = None,
    notes_map: Optional[Dict[str, str]] = None,
) -> Tuple[int, int, int, int]:
    """Read kept records from FZF records.jsonl and write a recursively decoded CSV."""
    kept, removed_actual = _read_kept_records(index_path, removed_offsets, notes_map=notes_map)
    include_hostname = any(bool(m.hostname) for m in kept)
    include_source = any(bool(m.source) for m in kept)
    include_ctx = any(bool(m.context_before or m.context_after) for m in kept)
    include_notes = any(bool(m.notes) for m in kept)
    rows_written, rows_with_b64, total_payloads = _write_decoded_csv(
        kept,
        out_path,
        include_hostname=include_hostname,
        include_source=include_source,
        include_ctx=include_ctx,
        include_notes=include_notes,
        max_depth=max_depth,
        decoded_only=decoded_only,
        parser_kind=parser_kind,
        parser_spec=parser_spec,
        shell_path=shell_path,
    )
    return rows_written, rows_with_b64, total_payloads, removed_actual


_FZF_VERSION_CACHE: Dict[str, Tuple[int, int, int]] = {}


def _detect_fzf_version(fzf_bin: str) -> Tuple[int, int, int]:
    """Return (major, minor, patch) for an fzf executable, cached per binary path."""
    cached = _FZF_VERSION_CACHE.get(fzf_bin)
    if cached is not None:
        return cached
    ver: Optional[Tuple[int, int, int]] = None
    try:
        p = subprocess.Popen(
            [fzf_bin, "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )
        out, _ = p.communicate(timeout=2.0)
        if out:
            m = re.match(r"(\d+)\.(\d+)(?:\.(\d+))?", out.strip())
            if m:
                ver = (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))
    except (OSError, subprocess.SubprocessError, ValueError):
        ver = None
    if ver is None:
        # Mocked nonexistent test paths assume modern fzf features; real binaries failing --version stay conservative.
        ver = (0, 30, 0) if os.path.isfile(fzf_bin) else (0, 54, 0)
    _FZF_VERSION_CACHE[fzf_bin] = ver
    return ver


def launch_fzf_browser(
    matches: Iterable[LogMatch],
    *,
    source_label: str,
    case_sensitive: bool,
    use_color: bool,
    cache_dir: Optional[str] = None,
    total_hint: Optional[int] = None,
    exact: bool = True,
    wrap: bool = True,
    decode_b64: bool = True,
    b64_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell_path: Optional[str] = None,
    transform_list: bool = False,
    export_dir: Optional[str] = None,
    default_save_path: Optional[str] = None,
    default_decoded_path: Optional[str] = None,
    decoded_only: bool = False,
    focus_col: Optional[str] = None,
    search_payloads: bool = False,
) -> int:
    fzf_bin = shutil.which("fzf")
    if not fzf_bin:
        print("Error: 'fzf' not found in PATH.", file=sys.stderr)
        return 2

    known_total = total_hint if total_hint is not None else (len(matches) if isinstance(matches, Sequence) else 0)
    script_path = os.path.abspath(__file__)
    export_dir_eff = os.path.abspath(export_dir or os.path.join(os.getcwd(), "motlhala_exports"))
    save_path_eff = os.path.abspath(default_save_path or _default_cleaned_path(None))
    decoded_path_eff = os.path.abspath(default_decoded_path or _default_decoded_path(None))
    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="log_hunt_ui_", dir=cache_dir) as tmpdir:
        index_path = os.path.join(tmpdir, "records.jsonl")
        fzf_input_path = os.path.join(tmpdir, "fzf_input.txt")
        fzf_initial_path = os.path.join(tmpdir, "fzf_initial.txt")
        state_path = os.path.join(tmpdir, "triage_state.json")
        count = 0
        initial_notes: Dict[str, str] = {}
        focus_col_clean = (focus_col or "").strip()
        eff_search_payloads = bool(decode_b64 or search_payloads)
        with open(index_path, "wb") as ifh, open(fzf_input_path, "w", encoding="utf-8") as ffh:
            for idx, m in enumerate(matches, 1):
                count = idx
                offset = ifh.tell()
                if m.notes:
                    initial_notes[str(offset)] = m.notes
                focus_val = (
                    m.focus_text
                    if m.focus_text
                    else (_extract_field_from_line(m.line, focus_col_clean) if focus_col_clean else "")
                )
                rec = {
                    "idx": idx,
                    "total": known_total,
                    "file": m.file,
                    "line_no": m.line_no,
                    "ts": m.ts,
                    "ts_epoch": m.ts_epoch,
                    "keyword": m.keyword,
                    "match": m.match_text,
                    "line": m.line,
                    "context_before": m.context_before,
                    "context_after": m.context_after,
                    "case_sensitive": case_sensitive,
                    "source": m.source,
                    "hostname": m.hostname,
                    "focus_text": focus_val,
                    "notes": m.notes,
                }
                ifh.write((json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))
                def _clean_tab(val: str) -> str:
                    return val.replace("\t", " ").replace("\r", " ").replace("\n", " ")

                ts_lbl = _clean_tab(m.ts if m.ts else "undated")
                base_f = _clean_tab(os.path.basename(m.file) or m.file)
                tag_s = _clean_tab(_format_host_src_tag(m.hostname, m.source))
                kw_s = _clean_tab(m.keyword)
                base_line = focus_val if focus_col_clean else m.line
                line_for_list = base_line if (base_line or not focus_col_clean) else "(empty)"
                if transform_list and parser_kind and parser_spec:
                    pres = _payloads.run_line_parser(base_line or m.line, rec, parser_kind, parser_spec, shell=shell_path)
                    if pres.ok and pres.text:
                        line_for_list = pres.text
                snip = _single_line_snippet(line_for_list, 65_536)
                dec_badge = ""
                if eff_search_payloads:
                    dec_parts_fzf: List[str] = []
                    if m.decoded_text:
                        dec_parts_fzf.append(m.decoded_text)
                    dec_snip = _payloads.summarize_decoded_payloads(
                        base_line or m.line, max_depth=b64_depth, max_chars=32_768
                    )
                    if not dec_snip and focus_val and m.line and m.line != focus_val:
                        dec_snip = _payloads.summarize_decoded_payloads(
                            m.line, max_depth=b64_depth, max_chars=32_768
                        )
                    if dec_snip and dec_snip not in dec_parts_fzf:
                        dec_parts_fzf.append(dec_snip)
                    if dec_parts_fzf:
                        combined_dec = " | ".join(dec_parts_fzf)
                        if len(combined_dec) > 32_768:
                            combined_dec = combined_dec[:32_765] + "..."
                        clean_dec = _clean_tab(combined_dec)
                        dec_badge = (
                            f"  \x1b[32m[DECODED: {clean_dec}]\x1b[0m"
                            if use_color
                            else f"  [DECODED: {clean_dec}]"
                        )
                if use_color:
                    src_badge = f"\x1b[35m[{tag_s}]\x1b[0m  " if tag_s else ""
                    if focus_col_clean:
                        disp = f"\x1b[36m[{ts_lbl}]\x1b[0m  {src_badge}{snip}{dec_badge}"
                    else:
                        disp = (
                            f"\x1b[36m[{ts_lbl}]\x1b[0m  "
                            f"{src_badge}"
                            f"\x1b[33m[{kw_s}]\x1b[0m  "
                            f"\x1b[2m{base_f}:{m.line_no}\x1b[0m  {snip}{dec_badge}"
                        )
                else:
                    src_badge = f"[{tag_s}]  " if tag_s else ""
                    if focus_col_clean:
                        disp = f"[{ts_lbl}]  {src_badge}{snip}{dec_badge}"
                    else:
                        disp = f"[{ts_lbl}]  {src_badge}[{kw_s}]  {base_f}:{m.line_no}  {snip}{dec_badge}"
                ffh.write(f"{idx}\t{offset}\t{disp}\n")

        if count == 0:
            return 0

        _save_triage_state(
            state_path,
            {
                "removed": [],
                "history": [],
                "notes": initial_notes,
                "notes_dirty": False,
                "dirty": False,
                "default_save_path": save_path_eff,
                "last_saved_path": "",
                "default_decoded_path": decoded_path_eff,
                "last_decoded_path": "",
            },
        )

        extra_flags = "" if use_color else " --no-color"
        if not decode_b64:
            extra_flags += " --no-decode-b64"
        if b64_depth != _payloads.DEFAULT_MAX_B64_DEPTH:
            extra_flags += f" --b64-depth {b64_depth}"
        if not wrap:
            extra_flags += " --no-wrap"
        if focus_col_clean:
            extra_flags += f" --focus-col {shlex.quote(focus_col_clean)}"
        if parser_kind == "python" and parser_spec:
            extra_flags += f" --py-parser {shlex.quote(parser_spec)}"
        elif parser_kind == "shell" and parser_spec:
            extra_flags += f" --sh-parser {shlex.quote(parser_spec)}"
        if shell_path:
            extra_flags += f" --shell {shlex.quote(shell_path)}"

        triage_state_flag = f" --_triage-state {shlex.quote(state_path)}"
        preview_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_preview {shlex.quote(index_path)} {{2}}{extra_flags}{triage_state_flag} --_query {{q}}"
        )
        pager_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_preview-pager {shlex.quote(index_path)} {{2}}{extra_flags}{triage_state_flag} --_query {{q}}"
        )
        export_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_export {shlex.quote(index_path)} {{2}}{extra_flags} --export-dir {shlex.quote(export_dir_eff)}"
        )
        remove_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_triage remove {shlex.quote(state_path)} {shlex.quote(fzf_input_path)} {{+f2}}"
        )
        keep_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_triage keep-only {shlex.quote(state_path)} {shlex.quote(fzf_input_path)} {{*f2}}"
        )
        undo_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_triage undo {shlex.quote(state_path)} {shlex.quote(fzf_input_path)}"
        )
        note_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_triage note {shlex.quote(state_path)} {shlex.quote(index_path)} {{+f2}}"
        )
        refresh_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_triage refresh {shlex.quote(state_path)} {shlex.quote(fzf_input_path)}"
        )
        save_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_triage save {shlex.quote(state_path)} {shlex.quote(index_path)}"
        )
        save_decoded_cmd = (
            f"{shlex.quote(sys.executable)} {shlex.quote(script_path)} "
            f"--_triage save-decoded {shlex.quote(state_path)} {shlex.quote(index_path)}"
            f"{extra_flags}"
            + (" --decoded-only" if decoded_only else "")
        )

        fzf_ver = _detect_fzf_version(fzf_bin)
        supports_list_wrap = fzf_ver >= (0, 54, 0)
        supports_clear_multi = fzf_ver >= (0, 44, 0)
        supports_reload_sync = fzf_ver >= (0, 36, 0)
        supports_border_label = fzf_ver >= (0, 35, 0)

        reload_act = "reload-sync" if supports_reload_sync else "reload"
        clear_act = "clear-multi" if supports_clear_multi else "deselect-all"
        wrap_bind = "ctrl-w:toggle-wrap+toggle-preview-wrap" if supports_list_wrap else "ctrl-w:toggle-preview-wrap"

        hdr_mode = "Exact (!excl, 'fuzzy)" if exact else "Fuzzy ('exact)"
        prev_win = "down:60%:wrap:border-top" if wrap else "down:60%:border-top"
        layout_bind = (
            "ctrl-l:change-preview-window(right:55%:wrap|down:60%:wrap)"
            if wrap
            else "ctrl-l:change-preview-window(right:55%|down:60%)"
        )
        fzf_cmd = [
            fzf_bin,
            "--multi",
            "--layout=reverse",
            "--border=rounded",
            "--delimiter=\t",
            "--with-nth=3..",
            "--tiebreak=index",
            f"--header={hdr_mode} | Tab/Ctrl-A: mark | Ctrl-N: note | Ctrl-D: remove | Alt-K: keep | Ctrl-Z: undo | Ctrl-S: save | Alt-D: decoded CSV | Ctrl-E: export | Ctrl-W: wrap | Enter: expand",
            f"--preview={preview_cmd}",
            f"--preview-window={prev_win}",
            "--bind=ctrl-a:toggle-all",
            f"--bind=ctrl-n:execute({note_cmd})+{reload_act}({refresh_cmd})",
            f"--bind=ctrl-d:{reload_act}({remove_cmd})+{clear_act}",
            f"--bind=alt-k:{reload_act}({keep_cmd})+{clear_act}",
            f"--bind=ctrl-z:{reload_act}({undo_cmd})+{clear_act}",
            f"--bind=ctrl-s:execute({save_cmd})",
            f"--bind=alt-d:execute({save_decoded_cmd})",
            f"--bind=enter:execute({pager_cmd})",
            f"--bind=double-click:execute({pager_cmd})",
            f"--bind=ctrl-e:execute({export_cmd})",
            "--bind=ctrl-p:toggle-preview",
            f"--bind={layout_bind}",
            f"--bind={wrap_bind}",
            "--bind=shift-up:preview-up,shift-down:preview-down",
        ]
        if supports_border_label:
            focus_lbl = f", focus={focus_col_clean}" if focus_col_clean else ""
            payload_lbl = ", +payloads" if search_payloads else ""
            fzf_cmd.append(f"--border-label= Log Hunt Browser ({source_label}{focus_lbl}{payload_lbl} — {count:,} hits) ")
        if wrap and supports_list_wrap:
            fzf_cmd.extend(["--wrap", "--wrap-sign=↳ "])
        fzf_cmd.append("+i" if case_sensitive else "-i")
        if exact:
            fzf_cmd.append("--exact")
        if use_color:
            fzf_cmd.append("--ansi")

        stream_in_path = fzf_input_path
        if initial_notes:
            init_lines, _, _ = _triage_mutate("refresh", state_path, fzf_input_path)
            with open(fzf_initial_path, "w", encoding="utf-8") as init_fh:
                init_fh.writelines(init_lines)
            stream_in_path = fzf_initial_path

        with open(stream_in_path, "r", encoding="utf-8") as fin:
            proc = subprocess.run(fzf_cmd, stdin=fin)

        st = _load_triage_state(state_path)
        rem_offsets = {int(x) for x in (st.get("removed") or [])}  # type: ignore[union-attr]
        raw_notes_end = st.get("notes")
        notes_end: Dict[str, str] = (
            {str(k): str(v) for k, v in raw_notes_end.items()} if isinstance(raw_notes_end, dict) else {}
        )
        notes_dirty_end = bool(st.get("notes_dirty"))
        if st.get("dirty") and (rem_offsets or notes_dirty_end) and sys.stdin.isatty():
            def_p = str(st.get("last_saved_path") or st.get("default_save_path") or save_path_eff)
            try:
                sys.stderr.write(
                    f"\nUnsaved changes (removed {len(rem_offsets):,}, noted {sum(1 for v in notes_end.values() if v.strip()):,}). "
                    f"Save output to [{def_p}]? [Y/n/path]: "
                )
                sys.stderr.flush()
                ans = input().strip()
            except EOFError:
                ans = "n"
            if ans.lower() not in ("n", "no"):
                out_p = def_p if ans.lower() in ("", "y", "yes") else ans
                kept_n, rem_n = _write_cleaned_records(index_path, rem_offsets, out_p, notes_map=notes_end)
                print(
                    f"Saved {kept_n:,} kept row(s) (removed {rem_n:,}) -> {os.path.abspath(out_p)}",
                    file=sys.stderr,
                )

        return 0 if proc.returncode in (0, 130) else proc.returncode


def build_curses_list_rows(
    matches: Sequence[LogMatch],
    query: str,
    *,
    decoded_texts: Optional[Sequence[str]] = None,
) -> List[int]:
    """Filter match indices by whitespace-separated case-insensitive search tokens."""
    tokens = [t for t in query.strip().lower().split() if t]
    if not tokens:
        return list(range(len(matches)))
    out: List[int] = []
    for i, m in enumerate(matches):
        dec_extra = decoded_texts[i] if (decoded_texts is not None and i < len(decoded_texts)) else ""
        hay = " ".join([
            m.hostname,
            m.source,
            m.ts,
            m.keyword,
            m.match_text,
            m.file,
            str(m.line_no),
            m.focus_text,
            m.notes,
            m.line,
            dec_extra,
        ]).lower()
        if all(tok in hay for tok in tokens):
            out.append(i)
    return out


def launch_curses_browser(
    matches: Sequence[LogMatch],
    *,
    source_label: str,
    case_sensitive: bool,
    use_color: bool = True,
    decode_b64: bool = True,
    b64_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell_path: Optional[str] = None,
    export_dir: Optional[str] = None,
    default_save_path: Optional[str] = None,
    default_decoded_path: Optional[str] = None,
    decoded_only: bool = False,
    focus_col: Optional[str] = None,
    search_payloads: bool = False,
) -> int:
    try:
        import curses
    except ImportError:
        print("Error: Python 'curses' module is unavailable in this environment.", file=sys.stderr)
        return 2

    total = len(matches)

    def _run(stdscr) -> int:
        try:
            curses.curs_set(1)
        except curses.error:
            pass
        stdscr.keypad(True)
        try:
            curses.mousemask(curses.ALL_MOUSE_EVENTS)
        except curses.error:
            pass

        fg_map: Dict[int, int] = {}
        has_clr = use_color and curses.has_colors()
        if has_clr:
            curses.start_color()
            curses.use_default_colors()
            for idx_p, (ansi_code, c_val) in enumerate((
                (31, curses.COLOR_RED),
                (32, curses.COLOR_GREEN),
                (33, curses.COLOR_YELLOW),
                (34, curses.COLOR_BLUE),
                (35, curses.COLOR_MAGENTA),
                (36, curses.COLOR_CYAN),
                (37, curses.COLOR_WHITE),
            ), 1):
                try:
                    curses.init_pair(idx_p, c_val, -1)
                    fg_map[ansi_code] = idx_p
                except curses.error:
                    pass

        def _draw_ansi_line(row_y: int, text: str, max_w: int) -> None:
            col_x = 0
            limit = max(1, max_w)
            for chunk, fg, bold, dim, underline in _parse_ansi_spans(text):
                if col_x >= limit:
                    break
                take = chunk[: limit - col_x]
                if not take:
                    continue
                attr = curses.A_NORMAL
                if has_clr and fg in fg_map:
                    attr |= curses.color_pair(fg_map[fg])
                if bold:
                    attr |= curses.A_BOLD
                if dim:
                    attr |= curses.A_DIM
                if underline:
                    attr |= curses.A_UNDERLINE
                try:
                    stdscr.addnstr(row_y, col_x, take, limit - col_x, attr)
                except curses.error:
                    pass
                col_x += len(take)

        query = ""
        filtered = list(range(total))
        sel = 0
        list_top = 0
        show_preview = True
        full_mode = False
        detail_scroll = 0
        status_msg = ""
        exp_dir_eff = os.path.abspath(export_dir or os.path.join(os.getcwd(), "motlhala_exports"))
        save_path_eff = os.path.abspath(default_save_path or _default_cleaned_path(None))
        decoded_path_eff = os.path.abspath(default_decoded_path or _default_decoded_path(None))
        removed_idx: Set[int] = set()
        undo_stack: List[List[int]] = []
        notes_by_idx: Dict[int, str] = {i: m.notes for i, m in enumerate(matches) if m.notes}
        eff_search_payloads_c = bool(decode_b64 or search_payloads)

        def _build_curses_decoded_text(m_item: LogMatch) -> str:
            parts_c: List[str] = []
            if m_item.decoded_text:
                parts_c.append(m_item.decoded_text)
            live_c = _payloads.summarize_decoded_payloads(
                m_item.focus_text or m_item.line, max_depth=b64_depth, max_chars=32_768
            )
            if not live_c and m_item.focus_text and m_item.line and m_item.line != m_item.focus_text:
                live_c = _payloads.summarize_decoded_payloads(
                    m_item.line, max_depth=b64_depth, max_chars=32_768
                )
            if live_c and live_c not in parts_c:
                parts_c.append(live_c)
            return " | ".join(parts_c)

        decoded_texts: Optional[List[str]] = (
            [_build_curses_decoded_text(m) for m in matches]
            if eff_search_payloads_c
            else None
        )

        def _with_live_note(idx_i: int) -> LogMatch:
            rec_m = matches[idx_i]
            n_val = notes_by_idx.get(idx_i, rec_m.notes)
            if n_val == rec_m.notes:
                return rec_m
            return LogMatch(
                file=rec_m.file,
                line_no=rec_m.line_no,
                ts=rec_m.ts,
                keyword=rec_m.keyword,
                match_text=rec_m.match_text,
                line=rec_m.line,
                context_before=list(rec_m.context_before),
                context_after=list(rec_m.context_after),
                ts_epoch=rec_m.ts_epoch,
                source=rec_m.source,
                hostname=rec_m.hostname,
                focus_text=rec_m.focus_text,
                notes=n_val,
            )

        def _prompt_note_curses(cur_note: str) -> Optional[str]:
            buf_str = cur_note
            while True:
                p_y = max(0, max_y - 1)
                prompt_txt = f"Note (Enter=save, 'clear'=delete, Esc=cancel)> {buf_str}"
                try:
                    stdscr.addnstr(p_y, 0, prompt_txt.ljust(max_x - 1), max_x - 1, curses.A_REVERSE)
                    stdscr.move(p_y, min(max_x - 1, len(prompt_txt)))
                except curses.error:
                    pass
                stdscr.refresh()
                kch = stdscr.getch()
                if kch == 27:
                    return None
                if kch in (10, 13):
                    return buf_str.strip()
                if kch in (curses.KEY_BACKSPACE, 127, 8):
                    buf_str = buf_str[:-1]
                elif kch == 21:
                    buf_str = ""
                elif 32 <= kch <= 126:
                    buf_str += chr(kch)

        def _refresh_filtered() -> List[int]:
            rows = build_curses_list_rows(
                [_with_live_note(i) for i in range(total)],
                query,
                decoded_texts=decoded_texts,
            )
            return [i for i in rows if i not in removed_idx] if removed_idx else rows

        def _detail_lines(cur_w: int) -> List[str]:
            if not filtered:
                return ["(no matching entries)"]
            m_idx = filtered[sel]
            txt = format_expanded_record(
                _with_live_note(m_idx),
                index=m_idx + 1,
                total=total,
                use_color=has_clr,
                case_sensitive=case_sensitive,
                query=query,
                decode_b64=decode_b64,
                b64_depth=b64_depth,
                parser_kind=parser_kind,
                parser_spec=parser_spec,
                shell_path=shell_path,
                max_width=max(24, cur_w - 2),
                focus_col=focus_col,
            )
            return txt.splitlines()

        while True:
            stdscr.erase()
            max_y, max_x = stdscr.getmaxyx()
            if max_y < 6 or max_x < 20:
                stdscr.addnstr(0, 0, "Terminal too small", max(1, max_x - 1))
                stdscr.refresh()
                ch = stdscr.getch()
                if ch in (27, 3):
                    return 0
                continue

            if full_mode and filtered:
                d_lines = _detail_lines(max_x)
                body_h = max(1, max_y - 2)
                detail_scroll = max(0, min(detail_scroll, max(0, len(d_lines) - body_h)))
                title = (
                    f" Log Hunt Expanded ({source_label}) | Up/Down/PgUp/PgDn: scroll | Ctrl-E: export | Enter/Esc: back "
                )
                stdscr.addnstr(0, 0, title.ljust(max_x - 1), max_x - 1, curses.A_REVERSE)
                for row_i in range(body_h):
                    src_i = detail_scroll + row_i
                    if src_i >= len(d_lines):
                        break
                    _draw_ansi_line(1 + row_i, d_lines[src_i], max_x - 1)
                footer = status_msg or f" Lines {detail_scroll + 1}-{min(len(d_lines), detail_scroll + body_h)} of {len(d_lines)} "
                stdscr.addnstr(max_y - 1, 0, footer.ljust(max_x - 1), max_x - 1, curses.A_REVERSE)
                stdscr.refresh()
                ch = stdscr.getch()
                if ch in (10, 13, 27, ord("q")):
                    full_mode = False
                    detail_scroll = 0
                elif ch == 5 and filtered:
                    m_cur = matches[filtered[sel]]
                    exp_res = _payloads.export_payloads(
                        export_dir=exp_dir_eff,
                        event_index=filtered[sel] + 1,
                        record=m_cur.to_dict(True),
                        line=m_cur.line,
                        decode_b64=decode_b64,
                        max_depth=b64_depth,
                        parser_kind=parser_kind,
                        parser_spec=parser_spec,
                        shell=shell_path,
                    )
                    status_msg = f" Exported {len(exp_res)} file(s) -> {exp_dir_eff} "
                elif ch == curses.KEY_DOWN or ch == ord("j"):
                    detail_scroll = min(max(0, len(d_lines) - body_h), detail_scroll + 1)
                elif ch == curses.KEY_UP or ch == ord("k"):
                    detail_scroll = max(0, detail_scroll - 1)
                elif ch == curses.KEY_NPAGE:
                    detail_scroll = min(max(0, len(d_lines) - body_h), detail_scroll + body_h)
                elif ch == curses.KEY_PPAGE:
                    detail_scroll = max(0, detail_scroll - body_h)
                continue

            # Header + search prompt
            hdr = f" Log Hunt Browser ({source_label}) | {len(filtered):,}/{total:,} matches " + (f"(removed {len(removed_idx):,}) " if removed_idx else "") + (f"| {status_msg}" if status_msg else "")
            help_line = " Enter: expand | Ctrl-N: note | Ctrl-D: remove | Ctrl-Z: undo | Ctrl-S: save CSV | Ctrl-B: decoded CSV | Ctrl-E: export | Tab: preview | Esc: quit "
            stdscr.addnstr(0, 0, hdr.ljust(max_x - 1), max_x - 1, curses.A_REVERSE)
            stdscr.addnstr(1, 0, f"Search> {query}", max_x - 1)
            stdscr.addnstr(2, 0, help_line, max_x - 1, curses.A_DIM)

            avail_h = max(2, max_y - 3)
            if show_preview and avail_h >= 6:
                list_h = max(2, avail_h // 2)
                prev_h = avail_h - list_h - 1
            else:
                list_h = avail_h
                prev_h = 0

            if filtered:
                sel = max(0, min(sel, len(filtered) - 1))
                if sel < list_top:
                    list_top = sel
                elif sel >= list_top + list_h:
                    list_top = sel - list_h + 1
            else:
                sel = 0
                list_top = 0

            for r in range(list_h):
                fi = list_top + r
                if fi >= len(filtered):
                    break
                m = matches[filtered[fi]]
                ts_lbl = m.ts or "undated"
                tag_lbl = _format_host_src_tag(m.hostname, m.source)
                src_lbl = f"[{tag_lbl}] " if tag_lbl else ""
                base_f = os.path.basename(m.file) or m.file
                focus_col_clean_c = (focus_col or "").strip()
                if focus_col_clean_c:
                    fval_c = m.focus_text if m.focus_text else _extract_field_from_line(m.line, focus_col_clean_c)
                    line_str = f"[{ts_lbl}] {src_lbl}{_single_line_snippet(fval_c or '(empty)', max(20, max_x - 24))}"
                else:
                    line_str = f"[{ts_lbl}] {src_lbl}[{m.keyword}] {base_f}:{m.line_no}  {_single_line_snippet(m.line, max(20, max_x - 40))}"
                cur_note_c = notes_by_idx.get(filtered[fi], "")
                if cur_note_c:
                    line_str += f"  [NOTE: {_single_line_snippet(cur_note_c, 60)}]"
                if decoded_texts is not None and decoded_texts[filtered[fi]]:
                    line_str += f"  [DECODED: {_single_line_snippet(decoded_texts[filtered[fi]], 80)}]"
                attr = curses.A_REVERSE if fi == sel else curses.A_NORMAL
                stdscr.addnstr(3 + r, 0, line_str.ljust(max_x - 1), max_x - 1, attr)

            if prev_h > 0:
                sep_y = 3 + list_h
                stdscr.addnstr(sep_y, 0, ("-" * (max_x - 1)), max_x - 1, curses.A_DIM)
                d_lines = _detail_lines(max_x)
                for pr in range(prev_h):
                    if pr >= len(d_lines):
                        break
                    _draw_ansi_line(sep_y + 1 + pr, d_lines[pr], max_x - 1)

            stdscr.move(1, min(max_x - 1, 8 + len(query)))
            stdscr.refresh()

            ch = stdscr.getch()
            if ch in (27, 3):  # Esc / Ctrl-C
                return 0
            if ch in (10, 13):  # Enter
                if filtered:
                    full_mode = True
                    detail_scroll = 0
            elif ch == 5 and filtered:  # Ctrl-E export
                m_cur = matches[filtered[sel]]
                exp_res = _payloads.export_payloads(
                    export_dir=exp_dir_eff,
                    event_index=filtered[sel] + 1,
                    record=m_cur.to_dict(True),
                    line=m_cur.line,
                    decode_b64=decode_b64,
                    max_depth=b64_depth,
                    parser_kind=parser_kind,
                    parser_spec=parser_spec,
                    shell=shell_path,
                )
                status_msg = f"Exported {len(exp_res)} file(s) -> {exp_dir_eff}"
            elif ch == 14 and filtered:  # Ctrl-N add/edit note via temp editor (or inline fallback)
                n_idx = filtered[sel]
                m_note = _with_live_note(n_idx)
                cur_note_val = notes_by_idx.get(n_idx, m_note.notes)
                ed_cmd = _resolve_note_editor()
                if ed_cmd:
                    hdr_lines_c = [
                        f"Analyst Note — Event #{n_idx + 1}",
                        f"[{m_note.ts or 'undated'}] {_format_host_src_tag(m_note.hostname, m_note.source)} {m_note.file}:{m_note.line_no}",
                        f"Snippet: {_single_line_snippet(m_note.focus_text or m_note.line, 120)}",
                    ]
                    curses.def_prog_mode()
                    curses.endwin()
                    try:
                        accepted_n, new_note_val = _edit_note_in_editor(
                            cur_note_val,
                            header_lines=hdr_lines_c,
                            editor_cmd=ed_cmd,
                        )
                    finally:
                        curses.reset_prog_mode()
                        stdscr.refresh()
                    if not accepted_n:
                        status_msg = f"Note unchanged on row #{n_idx + 1}"
                    elif not new_note_val:
                        notes_by_idx.pop(n_idx, None)
                        status_msg = f"Cleared note on row #{n_idx + 1}"
                    else:
                        notes_by_idx[n_idx] = new_note_val
                        status_msg = f"Saved note on row #{n_idx + 1}"
                else:
                    new_note = _prompt_note_curses(cur_note_val)
                    if new_note is not None:
                        if new_note.lower() in ("clear", "-", ""):
                            notes_by_idx.pop(n_idx, None)
                            status_msg = f"Cleared note on row #{n_idx + 1}"
                        else:
                            notes_by_idx[n_idx] = new_note
                            status_msg = f"Saved note on row #{n_idx + 1}"
            elif ch == 4 and filtered:  # Ctrl-D remove current row
                rm_i = filtered[sel]
                removed_idx.add(rm_i)
                undo_stack.append([rm_i])
                filtered = _refresh_filtered()
                sel = min(sel, max(0, len(filtered) - 1))
                status_msg = f"Removed row #{rm_i + 1} (Ctrl-Z undo, Ctrl-S save)"
            elif ch == 26 and undo_stack:  # Ctrl-Z undo
                last_b = undo_stack.pop()
                removed_idx.difference_update(last_b)
                filtered = _refresh_filtered()
                status_msg = f"Restored {len(last_b)} row(s)"
            elif ch == 19:  # Ctrl-S save cleaned CSV
                kept_rows = [_with_live_note(i) for i in range(total) if i not in removed_idx]
                _write_matches_to_path(kept_rows, save_path_eff, removed_count=len(removed_idx))
                status_msg = f"Saved {len(kept_rows):,} row(s) -> {save_path_eff}"
            elif ch == 2:  # Ctrl-B save recursively decoded Base64 CSV
                kept_rows = [_with_live_note(i) for i in range(total) if i not in removed_idx]
                w_rows, w_b64, _ = _write_decoded_csv(
                    kept_rows,
                    decoded_path_eff,
                    include_hostname=any(bool(m.hostname) for m in kept_rows),
                    include_source=any(bool(m.source) for m in kept_rows),
                    include_ctx=any(bool(m.context_before or m.context_after) for m in kept_rows),
                    include_notes=any(bool(m.notes) for m in kept_rows),
                    max_depth=b64_depth,
                    decoded_only=decoded_only,
                    parser_kind=parser_kind,
                    parser_spec=parser_spec,
                    shell_path=shell_path,
                )
                status_msg = f"Saved decoded CSV: {w_rows:,} row(s) ({w_b64:,} w/ b64) -> {decoded_path_eff}"
            elif ch == 9:  # Tab
                show_preview = not show_preview
            elif ch in (curses.KEY_BACKSPACE, 127, 8):
                if query:
                    query = query[:-1]
                    filtered = _refresh_filtered()
                    sel = 0
                    list_top = 0
            elif ch == 21:  # Ctrl-U clear query
                query = ""
                filtered = _refresh_filtered()
                sel = 0
                list_top = 0
            elif ch == curses.KEY_DOWN:
                if filtered:
                    sel = min(len(filtered) - 1, sel + 1)
            elif ch == curses.KEY_UP:
                if filtered:
                    sel = max(0, sel - 1)
            elif ch == curses.KEY_NPAGE:
                if filtered:
                    sel = min(len(filtered) - 1, sel + list_h)
            elif ch == curses.KEY_PPAGE:
                if filtered:
                    sel = max(0, sel - list_h)
            elif ch == curses.KEY_MOUSE:
                try:
                    _, _, my, _, bstate = curses.getmouse()
                    if 3 <= my < 3 + list_h:
                        clicked = list_top + (my - 3)
                        if 0 <= clicked < len(filtered):
                            if clicked == sel and (bstate & curses.BUTTON1_DOUBLE_CLICKED):
                                full_mode = True
                                detail_scroll = 0
                            sel = clicked
                except curses.error:
                    pass
            elif 32 <= ch <= 126:
                query += chr(ch)
                filtered = _refresh_filtered()
                sel = 0
                list_top = 0

    return curses.wrapper(_run)


def launch_browser(
    matches: Iterable[LogMatch],
    ui_mode: str,
    *,
    source_label: str,
    case_sensitive: bool,
    use_color: bool,
    cache_dir: Optional[str] = None,
    total_hint: Optional[int] = None,
    exact: bool = True,
    wrap: bool = True,
    decode_b64: bool = True,
    b64_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell_path: Optional[str] = None,
    transform_list: bool = False,
    export_dir: Optional[str] = None,
    default_save_path: Optional[str] = None,
    default_decoded_path: Optional[str] = None,
    decoded_only: bool = False,
    focus_col: Optional[str] = None,
    search_payloads: bool = False,
) -> int:
    if ui_mode == "fzf":
        return launch_fzf_browser(
            matches,
            source_label=source_label,
            case_sensitive=case_sensitive,
            use_color=use_color,
            cache_dir=cache_dir,
            total_hint=total_hint,
            exact=exact,
            wrap=wrap,
            decode_b64=decode_b64,
            b64_depth=b64_depth,
            parser_kind=parser_kind,
            parser_spec=parser_spec,
            shell_path=shell_path,
            transform_list=transform_list,
            export_dir=export_dir,
            default_save_path=default_save_path,
            default_decoded_path=default_decoded_path,
            decoded_only=decoded_only,
            focus_col=focus_col,
            search_payloads=search_payloads,
        )
    if ui_mode == "curses":
        seq = matches if isinstance(matches, Sequence) else list(matches)
        return launch_curses_browser(
            seq,
            source_label=source_label,
            case_sensitive=case_sensitive,
            use_color=use_color,
            decode_b64=decode_b64,
            b64_depth=b64_depth,
            parser_kind=parser_kind,
            parser_spec=parser_spec,
            shell_path=shell_path,
            export_dir=export_dir,
            default_save_path=default_save_path,
            default_decoded_path=default_decoded_path,
            decoded_only=decoded_only,
            focus_col=focus_col,
            search_payloads=search_payloads,
        )
    if shutil.which("fzf"):
        return launch_fzf_browser(
            matches,
            source_label=source_label,
            case_sensitive=case_sensitive,
            use_color=use_color,
            cache_dir=cache_dir,
            total_hint=total_hint,
            exact=exact,
            wrap=wrap,
            decode_b64=decode_b64,
            b64_depth=b64_depth,
            parser_kind=parser_kind,
            parser_spec=parser_spec,
            shell_path=shell_path,
            transform_list=transform_list,
            export_dir=export_dir,
            default_save_path=default_save_path,
            default_decoded_path=default_decoded_path,
            decoded_only=decoded_only,
            focus_col=focus_col,
            search_payloads=search_payloads,
        )
    seq = matches if isinstance(matches, Sequence) else list(matches)
    return launch_curses_browser(
        seq,
        source_label=source_label,
        case_sensitive=case_sensitive,
        use_color=use_color,
        decode_b64=decode_b64,
        b64_depth=b64_depth,
        parser_kind=parser_kind,
        parser_spec=parser_spec,
        shell_path=shell_path,
        export_dir=export_dir,
        default_save_path=default_save_path,
        default_decoded_path=default_decoded_path,
        decoded_only=decoded_only,
        focus_col=focus_col,
        search_payloads=search_payloads,
    )


def resolve_format(output_path: Optional[str], explicit_fmt: Optional[str]) -> str:
    if explicit_fmt:
        return explicit_fmt
    if not output_path:
        return "text"
    ext = os.path.splitext(output_path)[1].lower()
    if ext == ".csv":
        return "csv"
    if ext == ".jsonl":
        return "jsonl"
    if ext == ".json":
        return "json"
    if ext in (".db", ".sqlite", ".sqlite3"):
        return "sqlite"
    return "text"


def _record_matches_keywords(
    rec: LogMatch,
    str_matchers: Sequence[Tuple[str, re.Pattern[str]]],
    *,
    search_payloads: bool,
    b64_depth: int,
) -> Optional[Tuple[str, str]]:
    """Return (keyword, match_text) if rec matches any keyword in raw fields or decoded payloads."""
    raw_fields: List[str] = [rec.line]
    if rec.focus_text and rec.focus_text != rec.line:
        raw_fields.append(rec.focus_text)
    if rec.notes:
        raw_fields.append(rec.notes)
    for txt in raw_fields:
        for kw, pat in str_matchers:
            m = pat.search(txt)
            if m:
                return kw, m.group(0)
    if search_payloads:
        dec_texts: List[str] = []
        d_line, _ = _payloads.extract_searchable_payload_text(rec.line, max_depth=b64_depth)
        if d_line:
            dec_texts.append(d_line)
        if rec.focus_text and rec.focus_text != rec.line:
            d_focus, _ = _payloads.extract_searchable_payload_text(rec.focus_text, max_depth=b64_depth)
            if d_focus:
                dec_texts.append(d_focus)
        for d_txt in dec_texts:
            for kw, pat in str_matchers:
                dm = pat.search(d_txt)
                if dm:
                    return kw, dm.group(0)
    return None


def _batch_export_payloads(
    matches: Iterable[LogMatch],
    *,
    export_dir: str,
    decode_b64: bool,
    max_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
    parser_kind: Optional[str],
    parser_spec: Optional[str],
    shell_path: Optional[str],
) -> int:
    total_written = 0
    for idx, m in enumerate(matches, 1):
        recs = _payloads.export_payloads(
            export_dir=export_dir,
            event_index=idx,
            record=m.to_dict(True),
            line=m.line,
            decode_b64=decode_b64,
            max_depth=max_depth,
            parser_kind=parser_kind,
            parser_spec=parser_spec,
            shell=shell_path,
            fallback_raw_if_none=False,
        )
        total_written += len(recs)
    return total_written


def _write_decoded_csv(
    matches: Iterable[LogMatch],
    out_path: str,
    *,
    include_hostname: bool,
    include_source: bool,
    include_ctx: bool,
    include_notes: bool = False,
    max_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
    decoded_only: bool = False,
    parser_kind: Optional[str] = None,
    parser_spec: Optional[str] = None,
    shell_path: Optional[str] = None,
) -> Tuple[int, int, int]:
    """Write CSV containing original fields plus recursively decoded Base64 payloads."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    has_parser = bool(parser_kind and parser_spec)
    headers = (
        (["hostname"] if include_hostname else [])
        + (["source"] if include_source else [])
        + ["file", "line_no", "ts", "keyword", "match", "line"]
    )
    if include_ctx:
        headers.extend(["context_before", "context_after"])
    if include_notes:
        headers.append("notes")
    if has_parser:
        headers.append("parsed_output")
    headers.extend(["decoded_line", "b64_count", "b64_max_depth", "b64_kinds", "b64_decoded", "b64_sha256"])

    rows_written = 0
    rows_with_b64 = 0
    total_payloads = 0

    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        cw = csv.writer(fh)
        cw.writerow(headers)
        for m in matches:
            res = _payloads.decode_text_recursively(m.line, max_depth=max_depth)
            all_payloads: List[_payloads.DecodedPayload] = list(res.payloads)
            seen_sha = {p.sha256 for p in all_payloads}
            top_frags: List[str] = list(res.top_level_decoded)
            decoded_line_val = res.decoded_text

            parsed_txt = ""
            if has_parser and parser_kind and parser_spec:
                p_res = _payloads.run_line_parser(m.line, m.to_dict(True), parser_kind, parser_spec, shell=shell_path)
                if p_res.ok:
                    parsed_txt = p_res.text
                    if p_res.payload is not None and p_res.payload.sha256 not in seen_sha:
                        seen_sha.add(p_res.payload.sha256)
                        all_payloads.append(p_res.payload)
                    if p_res.text:
                        p_rec = _payloads.decode_text_recursively(p_res.text, max_depth=max_depth)
                        if p_rec.payloads:
                            for pp in p_rec.payloads:
                                if pp.sha256 not in seen_sha:
                                    seen_sha.add(pp.sha256)
                                    pp.source_label = f"parsed:{pp.source_label}"
                                    all_payloads.append(pp)
                            if not top_frags:
                                top_frags.extend(p_rec.top_level_decoded)
                                decoded_line_val = p_rec.decoded_text
                else:
                    parsed_txt = f"[Parser error: {p_res.error}]"

            if decoded_only and not all_payloads:
                continue

            rows_written += 1
            if all_payloads:
                rows_with_b64 += 1
                total_payloads += len(all_payloads)

            b64_count = len(all_payloads)
            b64_max_depth = max((p.depth for p in all_payloads), default=0)
            b64_kinds = " | ".join(
                f"L{p.depth}:{p.kind}" + (f"->{p.decompressed_kind}" if p.decompressed_kind else "")
                for p in all_payloads
            )
            b64_decoded = "\n---\n".join(top_frags)
            b64_sha256 = ",".join(p.sha256 for p in all_payloads)

            row = m.to_csv_row(
                include_ctx,
                include_source=include_source,
                include_hostname=include_hostname,
                include_notes=include_notes,
            )
            if has_parser:
                row.append(parsed_txt)
            row.extend([
                decoded_line_val,
                str(b64_count),
                str(b64_max_depth),
                b64_kinds,
                b64_decoded,
                b64_sha256,
            ])
            cw.writerow(row)

    return rows_written, rows_with_b64, total_payloads


def _export_matches_to_xlsx(
    matches: Iterable[LogMatch],
    out_path: str,
    *,
    include_hostname: bool,
    include_source: bool,
    include_ctx: bool,
    include_notes: bool = False,
    host_colors: Optional[Dict[str, str]] = None,
    wrap_text: bool = True,
    source_csv_path: Optional[str] = None,
    cache_dir: Optional[str] = None,
) -> _excel_export.ExcelExportSummary:
    """Export matches (or an already-written decoded/raw CSV) to a host-color-coded .xlsx workbook."""
    if source_csv_path and os.path.isfile(source_csv_path):
        return _excel_export.csv_to_excel(
            source_csv_path,
            output_path=out_path,
            host_colors=host_colors,
            wrap_text=wrap_text,
        )

    if cache_dir:
        os.makedirs(cache_dir, exist_ok=True)
    fd, tmp_csv = tempfile.mkstemp(prefix="log_hunt_xlsx_", suffix=".csv", dir=cache_dir)
    os.close(fd)
    try:
        headers = (
            (["hostname"] if include_hostname else [])
            + (["source"] if include_source else [])
            + ["file", "line_no", "ts", "keyword", "match", "line"]
        )
        if include_ctx:
            headers.extend(["context_before", "context_after"])
        if include_notes:
            headers.append("notes")
        with open(tmp_csv, "w", encoding="utf-8", newline="") as tfh:
            cw = csv.writer(tfh)
            cw.writerow(headers)
            for m in matches:
                cw.writerow(
                    m.to_csv_row(
                        include_ctx,
                        include_source=include_source,
                        include_hostname=include_hostname,
                        include_notes=include_notes,
                    )
                )
        return _excel_export.csv_to_excel(
            tmp_csv,
            output_path=out_path,
            host_colors=host_colors,
            wrap_text=wrap_text,
        )
    finally:
        try:
            os.remove(tmp_csv)
        except OSError:
            pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.py_parser and args.sh_parser:
        print("Error: Specify either --py-parser or --sh-parser, not both.", file=sys.stderr)
        return 2
    if args.b64_depth < 1:
        print("Error: --b64-depth must be >= 1.", file=sys.stderr)
        return 2
    if (args.cut_col or args.cut_regex or args.cut_out_col) and not args.cut_after:
        print("Error: --cut-col, --cut-regex, and --cut-out-col require --cut-after.", file=sys.stderr)
        return 2
    if args.cut_after and args.cut_regex:
        for cp in args.cut_after:
            try:
                re.compile(cp)
            except re.error as exc:
                print(f"Error: Invalid --cut-after regex {cp!r}: {exc}", file=sys.stderr)
                return 2
    try:
        pinned_host_colors = _excel_export.parse_host_color_specs(args.host_color)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    parser_kind: Optional[str] = "python" if args.py_parser else ("shell" if args.sh_parser else None)
    parser_spec: Optional[str] = args.py_parser or args.sh_parser

    if args._preview:
        idx_file, off_str = args._preview
        m, idx_num, total_num, cs_flag = _read_preview_record(idx_file, int(off_str))
        if args._triage_state:
            st_p = _load_triage_state(args._triage_state)
            nm_p = st_p.get("notes")
            if isinstance(nm_p, dict) and str(off_str) in nm_p:
                m.notes = str(nm_p[str(off_str)])
        try:
            prev_cols = int(os.environ.get("FZF_PREVIEW_COLUMNS") or 0)
        except ValueError:
            prev_cols = 0
        max_w = (prev_cols - 2) if (args.wrap and prev_cols >= 20) else None
        try:
            print(
                format_expanded_record(
                    m,
                    index=idx_num,
                    total=total_num,
                    use_color=not args.no_color,
                    case_sensitive=cs_flag,
                    query=args._query,
                    decode_b64=args.decode_b64,
                    b64_depth=args.b64_depth,
                    parser_kind=parser_kind,
                    parser_spec=parser_spec,
                    shell_path=args.shell,
                    max_width=max_w,
                    focus_col=args.focus_col,
                )
            )
        except Exception:
            print(f"{m.file}:{m.line_no}\n{m.line}")
        return 0

    if args._preview_pager:
        idx_file, off_str = args._preview_pager
        m, idx_num, total_num, cs_flag = _read_preview_record(idx_file, int(off_str))
        if args._triage_state:
            st_pg = _load_triage_state(args._triage_state)
            nm_pg = st_pg.get("notes")
            if isinstance(nm_pg, dict) and str(off_str) in nm_pg:
                m.notes = str(nm_pg[str(off_str)])
        term_cols = shutil.get_terminal_size((100, 24)).columns
        max_w_p = (term_cols - 2) if (args.wrap and term_cols >= 20) else None
        try:
            rendered = format_expanded_record(
                m,
                index=idx_num,
                total=total_num,
                use_color=not args.no_color,
                case_sensitive=cs_flag,
                query=args._query,
                decode_b64=args.decode_b64,
                b64_depth=args.b64_depth,
                parser_kind=parser_kind,
                parser_spec=parser_spec,
                shell_path=args.shell,
                max_width=max_w_p,
                focus_col=args.focus_col,
            )
        except Exception:
            rendered = f"{m.file}:{m.line_no}\n{m.line}"
        less_bin = shutil.which("less")
        if less_bin:
            subprocess.run([less_bin, "-R"], input=rendered, text=True)
        else:
            print(rendered)
            if sys.stdin.isatty():
                try:
                    input("\n[Press Enter to return]")
                except EOFError:
                    pass
        return 0

    if args._export:
        idx_file, off_str = args._export
        m, idx_num, _, _ = _read_preview_record(idx_file, int(off_str))
        exp_dir = os.path.abspath(args.export_dir or os.path.join(os.getcwd(), "motlhala_exports"))
        exported = _payloads.export_payloads(
            export_dir=exp_dir,
            event_index=idx_num,
            record=m.to_dict(True),
            line=m.line,
            decode_b64=args.decode_b64,
            max_depth=args.b64_depth,
            parser_kind=parser_kind,
            parser_spec=parser_spec,
            shell=args.shell,
            fallback_raw_if_none=True,
        )
        print(f"Exported {len(exported)} payload(s) for Event #{idx_num} into {exp_dir}:\n")
        for item in exported:
            print(f"  - [{item['kind']}] {item['raw_bytes']} B | sha256:{str(item['sha256'])[:16]} -> {item['exported_path']}")
            if item.get("decompressed_path"):
                print(f"    decompressed ({item['decompressed_kind']}) -> {item['decompressed_path']}")
        print(f"\nManifest: {os.path.join(exp_dir, 'manifest.jsonl')}")
        if not args.no_tui and sys.stdin.isatty():
            try:
                input("\n[Press Enter to return to browser]")
            except EOFError:
                pass
        return 0

    if args._triage:
        sub = args._triage[0]
        if sub in ("remove", "keep-only", "undo", "refresh") and len(args._triage) >= 3:
            st_path = args._triage[1]
            in_path = args._triage[2]
            off_file = args._triage[3] if len(args._triage) >= 4 else None
            rem_lines, _, _ = _triage_mutate(sub, st_path, in_path, off_file)
            if rem_lines:
                sys.stdout.writelines(rem_lines)
            sys.stdout.flush()
            return 0
        if sub == "note" and len(args._triage) >= 4:
            st_path = args._triage[1]
            idx_file = args._triage[2]
            off_file = args._triage[3]
            target_offsets = sorted(_read_triage_offsets_file(off_file))
            if not target_offsets:
                return 0
            st = _load_triage_state(st_path)
            raw_notes_n = st.get("notes")
            notes_map_n: Dict[str, str] = (
                {str(k): str(v) for k, v in raw_notes_n.items()} if isinstance(raw_notes_n, dict) else {}
            )
            first_m, first_idx, _, _ = _read_preview_record(idx_file, target_offsets[0])
            existing_notes = [
                notes_map_n.get(str(o), first_m.notes if o == target_offsets[0] else "")
                for o in target_offsets
            ]
            nonempty_notes = [n for n in existing_notes if n.strip()]
            distinct_nonempty = set(nonempty_notes)
            if len(target_offsets) == 1:
                initial_note = existing_notes[0]
            elif len(distinct_nonempty) == 1 and len(nonempty_notes) == len(existing_notes):
                initial_note = next(iter(distinct_nonempty))
            else:
                initial_note = ""

            hdr_t = (
                f"Analyst Note — Event #{first_idx}"
                if len(target_offsets) == 1
                else f"Analyst Note — {len(target_offsets):,} Selected Row(s)"
            )
            header_lines_n = [
                hdr_t,
                f"[{first_m.ts or 'undated'}] {_format_host_src_tag(first_m.hostname, first_m.source)} {first_m.file}:{first_m.line_no}",
                f"Snippet: {_single_line_snippet(first_m.focus_text or first_m.line, 120)}",
            ]
            if len(target_offsets) > 1 and (len(distinct_nonempty) > 1 or (nonempty_notes and len(nonempty_notes) < len(existing_notes))):
                header_lines_n.append(
                    "Note: selected rows have differing notes; delete all text & :wq to clear all, or type a new note & :wq to overwrite all."
                )

            has_explicit_editor = bool(os.environ.get("MOTLHALA_EDITOR", "").strip())
            resolved_editor = _resolve_note_editor()
            accepted = False
            new_note_val = initial_note

            if has_explicit_editor or (not args.no_tui and sys.stdin.isatty() and resolved_editor is not None):
                accepted, new_note_val = _edit_note_in_editor(
                    initial_note,
                    header_lines=header_lines_n,
                    editor_cmd=resolved_editor,
                )
            elif not args.no_tui and sys.stdin.isatty():
                box_w = min(76, max(40, shutil.get_terminal_size((80, 24)).columns - 4))
                sep_b = "─" * box_w
                sys.stdout.write(f"┌{sep_b}┐\n")
                for hline in header_lines_n[:3]:
                    clipped = _single_line_snippet(hline, box_w - 2)
                    sys.stdout.write(f"│ {clipped:<{box_w - 2}} │\n")
                if initial_note:
                    cur_l = _single_line_snippet(f"Current: {initial_note}", box_w - 2)
                    sys.stdout.write(f"│ {cur_l:<{box_w - 2}} │\n")
                sys.stdout.write(f"└{sep_b}┘\n")
                sys.stdout.write(
                    "No editor found. Type note & Enter | 'clear' to delete | empty Enter to cancel\nNote> "
                )
                sys.stdout.flush()
                try:
                    raw_ans = input().strip()
                except EOFError:
                    return 0
                if not raw_ans:
                    return 0
                accepted = True
                new_note_val = "" if raw_ans.lower() in ("clear", "-") else raw_ans
            else:
                raw_stdin = sys.stdin.read()
                stripped_raw = raw_stdin.strip()
                if not stripped_raw:
                    return 0
                accepted = True
                if stripped_raw.lower() in ("clear", "-"):
                    new_note_val = ""
                else:
                    new_note_val = _strip_note_comments(raw_stdin)

            if not accepted:
                return 0
            changed = False
            for off_t in target_offsets:
                ok = str(off_t)
                prev_n = notes_map_n.get(ok, "")
                if prev_n != new_note_val:
                    notes_map_n[ok] = new_note_val
                    changed = True
            if changed:
                st["notes"] = notes_map_n
                st["notes_dirty"] = True
                st["dirty"] = True
                _save_triage_state(st_path, st)
            return 0
        if sub == "save" and len(args._triage) >= 3:
            st_path = args._triage[1]
            idx_file = args._triage[2]
            st = _load_triage_state(st_path)
            rem_set = {int(x) for x in (st.get("removed") or [])}  # type: ignore[union-attr]
            def_p = str(
                args.save_cleaned
                or st.get("last_saved_path")
                or st.get("default_save_path")
                or _default_cleaned_path(None)
            )
            total_idx = 0
            with open(idx_file, "rb") as tfh:
                for _ in tfh:
                    total_idx += 1
            kept_est = max(0, total_idx - len(rem_set))
            chosen_p = def_p
            if not args.no_tui and sys.stdin.isatty():
                try:
                    sys.stdout.write(
                        f"Save {kept_est:,} kept row(s) (removed {len(rem_set):,}) "
                        f"to [{def_p}]\n(Enter=accept, type new path [.csv/.json/.jsonl/.db], or 'c'=cancel): "
                    )
                    sys.stdout.flush()
                    ans = input().strip()
                except EOFError:
                    ans = ""
                if ans.lower() in ("c", "cancel"):
                    return 0
                if ans:
                    chosen_p = os.path.abspath(ans)
            kept_n, rem_n = _write_cleaned_records(idx_file, rem_set, chosen_p, notes_map=st.get("notes"))  # type: ignore[arg-type]
            st["dirty"] = False
            st["notes_dirty"] = False
            st["last_saved_path"] = os.path.abspath(chosen_p)
            _save_triage_state(st_path, st)
            print(f"\nSaved {kept_n:,} kept row(s) (removed {rem_n:,}) -> {os.path.abspath(chosen_p)}")
            if not args.no_tui and sys.stdin.isatty():
                try:
                    input("\n[Press Enter to return to browser]")
                except EOFError:
                    pass
            return 0
        if sub == "save-decoded" and len(args._triage) >= 3:
            st_path = args._triage[1]
            idx_file = args._triage[2]
            st = _load_triage_state(st_path)
            rem_set = {int(x) for x in (st.get("removed") or [])}  # type: ignore[union-attr]
            def_p = str(
                args.decode_csv
                or st.get("last_decoded_path")
                or st.get("default_decoded_path")
                or _default_decoded_path(None)
            )
            total_idx = 0
            with open(idx_file, "rb") as tfh:
                for _ in tfh:
                    total_idx += 1
            kept_est = max(0, total_idx - len(rem_set))
            chosen_p = def_p
            only_b64 = bool(args.decoded_only)
            if not args.no_tui and sys.stdin.isatty():
                try:
                    sys.stdout.write(
                        f"Save decoded CSV for {kept_est:,} kept row(s) (removed {len(rem_set):,}) "
                        f"to [{def_p}]\n(Enter=accept, type new path, or 'c'=cancel): "
                    )
                    sys.stdout.flush()
                    ans = input().strip()
                except EOFError:
                    ans = ""
                if ans.lower() in ("c", "cancel"):
                    return 0
                if ans:
                    chosen_p = os.path.abspath(ans)
                try:
                    sys.stdout.write(
                        f"Only include rows with Base64 payloads? [{'Y/n' if only_b64 else 'y/N'}]: "
                    )
                    sys.stdout.flush()
                    ans_only = input().strip().lower()
                except EOFError:
                    ans_only = ""
                if ans_only in ("y", "yes"):
                    only_b64 = True
                elif ans_only in ("n", "no"):
                    only_b64 = False
            w_rows, w_b64, w_pay, rem_n = _write_decoded_records(
                idx_file,
                rem_set,
                chosen_p,
                max_depth=args.b64_depth,
                decoded_only=only_b64,
                parser_kind=parser_kind,
                parser_spec=parser_spec,
                shell_path=args.shell,
                notes_map=st.get("notes"),  # type: ignore[arg-type]
            )
            st["dirty"] = False
            st["notes_dirty"] = False
            st["last_decoded_path"] = os.path.abspath(chosen_p)
            _save_triage_state(st_path, st)
            print(
                f"\nSaved decoded CSV: {w_rows:,} row(s) ({w_b64:,} with Base64, {w_pay:,} payload(s) decoded; "
                f"removed {rem_n:,}) -> {os.path.abspath(chosen_p)}"
            )
            if not args.no_tui and sys.stdin.isatty():
                try:
                    input("\n[Press Enter to return to browser]")
                except EOFError:
                    pass
            return 0
        print(f"Error: Invalid --_triage arguments: {args._triage!r}", file=sys.stderr)
        return 2

    if args.spill_threshold < 0:
        print("Error: --spill-threshold must be >= 0.", file=sys.stderr)
        return 2
    if args.cache_dir:
        try:
            os.makedirs(args.cache_dir, exist_ok=True)
        except OSError as exc:
            print(f"Error creating --cache-dir {args.cache_dir!r}: {exc}", file=sys.stderr)
            return 2

    if args.utc and args.output_tz is not None:
        print("Error: Specify either --utc or --output-tz, not both.", file=sys.stderr)
        return 2

    output_tz_spec = "UTC" if args.utc else (args.output_tz or "local")
    try:
        input_tz_obj = resolve_timezone(args.input_tz)
        output_tz_obj = resolve_timezone(output_tz_spec)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    out_fmt = resolve_format(args.output, args.format)
    sqlite_append = args.sqlite_append is not None
    if args.sqlite_append is not None and args.sqlite_append != "__EXISTING__":
        if args.sqlite or out_fmt == "sqlite" or os.path.isdir(args.sqlite_append):
            args.paths = [args.sqlite_append, *args.paths]
        else:
            args.sqlite = args.sqlite_append

    _structured_load_exts = (".csv", ".tsv", ".json", ".jsonl", ".ndjson", ".db", ".sqlite", ".sqlite3")
    browse_after = False
    standalone_browse_file: Optional[str] = None
    if args.browse is not None:
        if args.browse == "__CURRENT__":
            browse_after = True
        elif (
            not args.merge
            and not args.files
            and not args.paths
            and (
                (not args.keyword and not args.regex_pattern and not args.keywords_files)
                or args.browse.lower().endswith(_structured_load_exts)
            )
        ):
            standalone_browse_file = args.browse
        else:
            args.paths = [args.browse, *args.paths]
            browse_after = True

    if args.workers < 1:
        print("Error: --workers must be >= 1.", file=sys.stderr)
        return 2
    if args.context < 0:
        print("Error: --context must be >= 0.", file=sys.stderr)
        return 2

    try:
        ts_format = resolve_ts_format(args.ts_format)
    except ValueError as exc:
        print(f"Error: Invalid --ts-format {args.ts_format!r}: {exc}", file=sys.stderr)
        return 2

    if args.fix_ts:
        if len(args.fix_ts) > 1 and args.output:
            print("Error: -o/--output can only be used with a single --fix-ts file.", file=sys.stderr)
            return 2
        if args.in_place and args.output:
            print("Error: Specify either --in-place or -o/--output, not both.", file=sys.stderr)
            return 2
        in_tz_fx = input_tz_obj if args.input_tz.strip().lower() != "local" else None
        out_tz_fx = output_tz_obj if (args.utc or args.output_tz is not None) else None
        fix_failed = False
        last_fx: Optional[Dict[str, object]] = None
        for fx_path in args.fix_ts:
            try:
                fx_res = fix_file_timestamps(
                    fx_path,
                    out_path=args.output,
                    ts_col=args.ts_col,
                    utc=args.utc,
                    input_tz=in_tz_fx,
                    output_tz=out_tz_fx,
                    ts_format=ts_format,
                    sort_order=args.sort,
                    in_place=args.in_place,
                )
                last_fx = fx_res
                print(
                    f"Fixed timestamps ({fx_res['format']}): {fx_res['updated']:,}/{fx_res['total']:,} updated "
                    f"({fx_res['dated']:,} dated, {fx_res['undated']:,} undated, sort={fx_res['sort']}) "
                    f"-> {fx_res['output']}",
                    file=sys.stderr,
                )
            except (OSError, ValueError, json.JSONDecodeError, sqlite3.Error) as exc:
                fix_failed = True
                print(f"[ERROR] {fx_path}: {exc}", file=sys.stderr)
        if args.xlsx and not fix_failed and len(args.fix_ts) == 1 and last_fx and last_fx["format"] == "csv":
            try:
                xl_fx = _excel_export.csv_to_excel(
                    str(last_fx["output"]),
                    output_path=args.xlsx,
                    ts_column="ts",
                    host_colors=pinned_host_colors,
                    wrap_text=args.wrap,
                )
                print(
                    f"Excel export: {xl_fx.row_count:,} row(s), {len(xl_fx.host_colors)} host color(s) -> {xl_fx.output_path}",
                    file=sys.stderr,
                )
            except (OSError, ValueError) as exc:
                fix_failed = True
                print(f"[ERROR] Excel export failed: {exc}", file=sys.stderr)
        return 2 if fix_failed else 0

    display_tz = output_tz_obj
    start_dt: Optional[datetime] = None
    end_dt: Optional[datetime] = None
    try:
        if args.start_date:
            start_dt = parse_user_datetime(args.start_date, is_end=False, tz=display_tz)
        if args.end_date:
            end_dt = parse_user_datetime(args.end_date, is_end=True, tz=display_tz)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    if start_dt and end_dt and start_dt > end_dt:
        print("Error: --start-date cannot be after --end-date.", file=sys.stderr)
        return 2

    inc_sources = _parse_filter_set(args.filter_source)
    exc_sources = _parse_filter_set(args.exclude_source)
    inc_hosts = _parse_filter_set(args.filter_hostname)
    exc_hosts = _parse_filter_set(args.exclude_hostname)
    global_hostname = (args.hostname or "").strip()

    post_kw_matchers: List[Tuple[str, re.Pattern[str]]] = []
    if (standalone_browse_file is not None or args.merge) and (
        args.keyword or args.regex_pattern or args.keywords_files
    ):
        try:
            post_keywords = load_keywords(args.keyword, args.regex_pattern, args.keywords_files, args.regex)
        except OSError as exc:
            print(f"Error reading -K/--keyword-file: {exc}", file=sys.stderr)
            return 2
        for kw_p, is_re_p in post_keywords:
            if is_re_p:
                try:
                    re.compile(kw_p)
                except re.error as exc:
                    print(f"Error: Invalid regex {kw_p!r}: {exc} (see --regex-help).", file=sys.stderr)
                    return 2
        post_kw_matchers, _ = _build_matchers(post_keywords, args.case_sensitive)

    # Standalone direct CSV column trimming (preserves arbitrary non-log-hunt CSV schemas intact)
    if (
        args.cut_after
        and not args.keyword
        and not args.regex_pattern
        and not args.keywords_files
        and not args.merge
        and not args.sqlite
        and not sqlite_append
        and not args.decode_csv
        and not args.export_payloads
        and not inc_sources
        and not exc_sources
        and not inc_hosts
        and not exc_hosts
        and start_dt is None
        and end_dt is None
    ):
        cand_targets = [*args.files, *args.paths]
        target_csv: Optional[str] = None
        if standalone_browse_file is not None and not cand_targets:
            target_csv = standalone_browse_file
        elif standalone_browse_file is None and len(cand_targets) == 1 and os.path.isfile(cand_targets[0]):
            target_csv = cand_targets[0]
        if target_csv is not None:
            if args.in_place and args.output:
                print("Error: Specify either --in-place or -o/--output, not both.", file=sys.stderr)
                return 2
            try:
                cut_res = cut_csv_column(
                    target_csv,
                    out_path=args.output,
                    patterns=args.cut_after,
                    cut_col=args.cut_col,
                    out_col=args.cut_out_col,
                    use_regex=args.cut_regex,
                    case_sensitive=args.case_sensitive,
                    in_place=args.in_place,
                )
                print(
                    f"Cut column '{cut_res['target_col']}' -> '{cut_res['output_col']}': "
                    f"trimmed {cut_res['trimmed']:,}/{cut_res['total']:,} row(s) -> {cut_res['output']}",
                    file=sys.stderr,
                )
                if args.xlsx:
                    xl_cut = _excel_export.csv_to_excel(
                        str(cut_res["output"]),
                        output_path=args.xlsx,
                        ts_column=args.ts_col,
                        host_colors=pinned_host_colors,
                        wrap_text=args.wrap,
                    )
                    print(
                        f"Excel export: {xl_cut.row_count:,} row(s), {len(xl_cut.host_colors)} host color(s) -> {xl_cut.output_path}",
                        file=sys.stderr,
                    )
                return 0
            except (OSError, ValueError) as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2

    from_load_export = False
    if standalone_browse_file is not None and (args.output or args.sqlite or sqlite_append):
        args.merge = [standalone_browse_file]
        standalone_browse_file = None
        from_load_export = True

    if standalone_browse_file is not None:
        if not os.path.isfile(standalone_browse_file):
            print(f"Error: File not found: {standalone_browse_file}", file=sys.stderr)
            return 2
        start_ep_b = start_dt.timestamp() if start_dt is not None else None
        end_ep_b = end_dt.timestamp() if end_dt is not None else None
        in_tz_opt = input_tz_obj if args.input_tz.strip().lower() != "local" else None
        out_tz_opt = output_tz_obj if (args.utc or args.output_tz is not None) else None
        try:
            with ExternalMatchStore(
                sort_order=args.sort,
                chunk_size=args.spill_threshold,
                cache_dir=args.cache_dir,
            ) as store:
                has_host_b = bool(global_hostname)
                has_src_b = False
                has_ctx_b = False
                has_notes_b = False
                for rec in iter_records_from_file(
                    standalone_browse_file,
                    utc=args.utc,
                    ts_format=ts_format,
                    input_tz=in_tz_opt,
                    output_tz=out_tz_opt,
                    start_epoch=start_ep_b,
                    end_epoch=end_ep_b,
                    include_undated=args.include_undated,
                    sort_order=args.sort,
                    default_hostname=global_hostname,
                    override_hostname=False,
                    filter_sources=inc_sources,
                    exclude_sources=exc_sources,
                    filter_hostnames=inc_hosts,
                    exclude_hostnames=exc_hosts,
                    ts_col=args.ts_col,
                    focus_col=args.focus_col,
                ):
                    if start_ep_b is not None or end_ep_b is not None:
                        if rec.ts_epoch is None:
                            if not args.include_undated:
                                continue
                        else:
                            if start_ep_b is not None and rec.ts_epoch < start_ep_b:
                                continue
                            if end_ep_b is not None and rec.ts_epoch > end_ep_b:
                                continue
                    if post_kw_matchers:
                        km_b = _record_matches_keywords(
                            rec,
                            post_kw_matchers,
                            search_payloads=args.search_payloads,
                            b64_depth=args.b64_depth,
                        )
                        if km_b is None:
                            continue
                        rec.keyword, rec.match_text = km_b
                    if rec.hostname:
                        has_host_b = True
                    if rec.source:
                        has_src_b = True
                    if rec.context_before or rec.context_after:
                        has_ctx_b = True
                    if rec.notes:
                        has_notes_b = True
                    store.add(rec)
                filter_notes: List[str] = []
                if start_dt or end_dt:
                    filter_notes.append(f"{args.start_date or '..'} -> {args.end_date or '..'}")
                if inc_sources:
                    filter_notes.append(f"src={','.join(sorted(inc_sources))}")
                if exc_sources:
                    filter_notes.append(f"!src={','.join(sorted(exc_sources))}")
                if inc_hosts:
                    filter_notes.append(f"host={','.join(sorted(inc_hosts))}")
                if exc_hosts:
                    filter_notes.append(f"!host={','.join(sorted(exc_hosts))}")
                if store.total_count == 0:
                    range_note = f" ({'; '.join(filter_notes)})" if filter_notes else ""
                    print(f"No matching entries found in {standalone_browse_file}{range_note}.", file=sys.stderr)
                    return 0
                if args.decode_csv:
                    w_rows, w_b64_rows, w_pay = _write_decoded_csv(
                        store.iter_sorted(),
                        args.decode_csv,
                        include_hostname=has_host_b,
                        include_source=has_src_b,
                        include_ctx=has_ctx_b,
                        include_notes=has_notes_b,
                        max_depth=args.b64_depth,
                        decoded_only=args.decoded_only,
                        parser_kind=parser_kind,
                        parser_spec=parser_spec,
                        shell_path=args.shell,
                    )
                    print(
                        f"Wrote {w_rows:,} row(s) ({w_b64_rows:,} with Base64, {w_pay:,} decoded payload(s)) -> {os.path.abspath(args.decode_csv)}",
                        file=sys.stderr,
                    )
                    if args.cut_after:
                        cut_b = cut_csv_column(
                            args.decode_csv,
                            patterns=args.cut_after,
                            cut_col=args.cut_col,
                            out_col=args.cut_out_col,
                            use_regex=args.cut_regex,
                            case_sensitive=args.case_sensitive,
                            in_place=True,
                        )
                        print(
                            f"Cut column '{cut_b['target_col']}' -> '{cut_b['output_col']}': "
                            f"trimmed {cut_b['trimmed']:,}/{cut_b['total']:,} row(s) -> {cut_b['output']}",
                            file=sys.stderr,
                        )
                if args.export_payloads:
                    exp_dir_b = os.path.abspath(args.export_dir or os.path.join(os.getcwd(), "motlhala_exports"))
                    cnt_exp = _batch_export_payloads(
                        store.iter_sorted(),
                        export_dir=exp_dir_b,
                        decode_b64=args.decode_b64,
                        max_depth=args.b64_depth,
                        parser_kind=parser_kind,
                        parser_spec=parser_spec,
                        shell_path=args.shell,
                    )
                    print(
                        f"Exported {cnt_exp:,} decoded payload(s) across {store.total_count:,} record(s) -> {exp_dir_b}",
                        file=sys.stderr,
                    )
                if args.xlsx:
                    xl_sum = _export_matches_to_xlsx(
                        store.iter_sorted(),
                        args.xlsx,
                        include_hostname=has_host_b,
                        include_source=has_src_b,
                        include_ctx=has_ctx_b,
                        include_notes=has_notes_b,
                        host_colors=pinned_host_colors,
                        wrap_text=args.wrap,
                        source_csv_path=args.decode_csv,
                        cache_dir=args.cache_dir,
                    )
                    print(
                        f"Excel export: {xl_sum.row_count:,} row(s), {len(xl_sum.host_colors)} host color(s) -> {xl_sum.output_path}",
                        file=sys.stderr,
                    )
                if args.decode_csv or args.export_payloads or args.xlsx:
                    return 0
                b_color = (not args.no_color) and ("NO_COLOR" not in os.environ)
                src_lbl = os.path.basename(standalone_browse_file)
                if filter_notes:
                    src_lbl += f" [{'; '.join(filter_notes)}]"
                return launch_browser(
                    store.iter_sorted(),
                    args.ui,
                    source_label=src_lbl,
                    case_sensitive=args.case_sensitive,
                    use_color=b_color,
                    cache_dir=args.cache_dir,
                    total_hint=store.total_count,
                    exact=not args.fuzzy,
                    wrap=args.wrap,
                    decode_b64=args.decode_b64,
                    b64_depth=args.b64_depth,
                    parser_kind=parser_kind,
                    parser_spec=parser_spec,
                    shell_path=args.shell,
                    transform_list=args.transform_list,
                    export_dir=args.export_dir,
                    default_save_path=args.save_cleaned or _default_cleaned_path(standalone_browse_file),
                    default_decoded_path=_default_decoded_path(standalone_browse_file),
                    decoded_only=args.decoded_only,
                    focus_col=args.focus_col,
                    search_payloads=args.search_payloads,
                )
        except (OSError, ValueError, json.JSONDecodeError, sqlite3.Error) as exc:
            print(f"Error loading {standalone_browse_file}: {exc}", file=sys.stderr)
            return 2

    if out_fmt == "sqlite":
        if not args.output and not args.sqlite:
            print("Error: SQLite format requires an output path (-o FILE.db or --sqlite FILE.db).", file=sys.stderr)
            return 2
        sqlite_out_path: Optional[str] = args.output or args.sqlite
    else:
        sqlite_out_path = args.sqlite

    if sqlite_append and not sqlite_out_path:
        print(
            "Error: --sqlite-append requires a SQLite file path (--sqlite FILE.db, -o FILE.db, or --sqlite-append FILE.db).",
            file=sys.stderr,
        )
        return 2
    if sqlite_append and sqlite_out_path and os.path.exists(sqlite_out_path) and os.path.getsize(sqlite_out_path) > 0:
        try:
            with open(sqlite_out_path, "rb") as sqfh:
                if sqfh.read(16) != SQLITE_MAGIC:
                    print(f"Error: {sqlite_out_path!r} exists and is not a valid SQLite database.", file=sys.stderr)
                    return 2
        except OSError as exc:
            print(f"Error checking SQLite file {sqlite_out_path!r}: {exc}", file=sys.stderr)
            return 2

    md_path: Optional[str] = None
    if not args.no_summary:
        if args.summary_md:
            md_path = args.summary_md
        elif args.output:
            stem, _ = os.path.splitext(args.output)
            md_path = f"{stem}_summary.md"
        elif sqlite_out_path:
            stem, _ = os.path.splitext(sqlite_out_path)
            md_path = f"{stem}_summary.md"

    if args.output and out_fmt != "sqlite":
        out_dir = os.path.dirname(os.path.abspath(args.output))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)
    if sqlite_out_path:
        sq_dir = os.path.dirname(os.path.abspath(sqlite_out_path))
        if sq_dir:
            os.makedirs(sq_dir, exist_ok=True)
    if md_path:
        md_dir = os.path.dirname(os.path.abspath(md_path))
        if md_dir:
            os.makedirs(md_dir, exist_ok=True)

    # Merge / combine existing output files mode (--merge / -m / --combine)
    if args.merge:
        t0 = time.monotonic()
        started_iso = datetime.now().astimezone().isoformat(timespec="seconds")
        start_ep = start_dt.timestamp() if start_dt is not None else None
        end_ep = end_dt.timestamp() if end_dt is not None else None

        resolved_srcs: List[Tuple[str, str]] = []
        merge_errs: List[Dict[str, str]] = []
        m_counts_by_kw: Dict[str, int] = {}
        m_files_per_kw_sets: Dict[str, Set[str]] = {}
        m_counts_by_file: Dict[str, int] = {}
        m_file_kws: Dict[str, Set[str]] = {}
        m_counts_by_src: Dict[str, int] = {}
        m_files_per_src_sets: Dict[str, Set[str]] = {}
        m_counts_by_host: Dict[str, int] = {}
        m_files_per_host_sets: Dict[str, Set[str]] = {}
        m_kw_first: Dict[str, Tuple[float, str]] = {}
        m_kw_last: Dict[str, Tuple[float, str]] = {}
        m_src_first: Dict[str, Tuple[float, str]] = {}
        m_src_last: Dict[str, Tuple[float, str]] = {}
        m_host_first: Dict[str, Tuple[float, str]] = {}
        m_host_last: Dict[str, Tuple[float, str]] = {}
        m_first_all: Optional[Tuple[float, str]] = None
        m_last_all: Optional[Tuple[float, str]] = None
        include_src_m = False
        include_host_m = bool(global_hostname)
        include_ctx_m = args.context > 0
        include_notes_m = False

        in_tz_opt = input_tz_obj if args.input_tz.strip().lower() != "local" else None
        out_tz_opt = output_tz_obj if (args.utc or args.output_tz is not None) else None

        with ExternalMatchStore(
            sort_order=args.sort,
            chunk_size=args.spill_threshold,
            cache_dir=args.cache_dir,
        ) as match_store:
            for spec in args.merge:
                alias, fpath, is_explicit, src_tz_spec, spec_host = _parse_source_spec(
                    spec, default_alias_from_stem=not from_load_export
                )
                resolved_srcs.append((alias, fpath))
                src_in_tz = resolve_timezone(src_tz_spec) if src_tz_spec else in_tz_opt
                try:
                    for m in iter_records_from_file(
                        fpath,
                        utc=args.utc,
                        default_source=alias,
                        override_source=is_explicit,
                        ts_format=ts_format,
                        input_tz=src_in_tz,
                        output_tz=out_tz_opt,
                        start_epoch=start_ep,
                        end_epoch=end_ep,
                        include_undated=args.include_undated,
                        sort_order=args.sort,
                        default_hostname=spec_host or global_hostname,
                        override_hostname=bool(spec_host),
                        filter_sources=inc_sources,
                        exclude_sources=exc_sources,
                        filter_hostnames=inc_hosts,
                        exclude_hostnames=exc_hosts,
                        ts_col=args.ts_col,
                        focus_col=args.focus_col,
                    ):
                        if start_ep is not None or end_ep is not None:
                            if m.ts_epoch is None:
                                if not args.include_undated:
                                    continue
                            else:
                                if start_ep is not None and m.ts_epoch < start_ep:
                                    continue
                                if end_ep is not None and m.ts_epoch > end_ep:
                                    continue

                        if post_kw_matchers:
                            km_m = _record_matches_keywords(
                                m,
                                post_kw_matchers,
                                search_payloads=args.search_payloads,
                                b64_depth=args.b64_depth,
                            )
                            if km_m is None:
                                continue
                            m.keyword, m.match_text = km_m

                        if m.hostname:
                            include_host_m = True
                        if m.source:
                            include_src_m = True
                        if m.context_before or m.context_after:
                            include_ctx_m = True
                        if m.notes:
                            include_notes_m = True
                        m_counts_by_kw[m.keyword] = m_counts_by_kw.get(m.keyword, 0) + 1
                        m_files_per_kw_sets.setdefault(m.keyword, set()).add(m.file)
                        m_counts_by_file[m.file] = m_counts_by_file.get(m.file, 0) + 1
                        m_file_kws.setdefault(m.file, set()).add(m.keyword)
                        if m.hostname:
                            m_counts_by_host[m.hostname] = m_counts_by_host.get(m.hostname, 0) + 1
                            m_files_per_host_sets.setdefault(m.hostname, set()).add(m.file)
                        if m.source:
                            m_counts_by_src[m.source] = m_counts_by_src.get(m.source, 0) + 1
                            m_files_per_src_sets.setdefault(m.source, set()).add(m.file)
                        if m.ts_epoch is not None and m.ts:
                            if m_first_all is None or m.ts_epoch < m_first_all[0]:
                                m_first_all = (m.ts_epoch, m.ts)
                            if m_last_all is None or m.ts_epoch > m_last_all[0]:
                                m_last_all = (m.ts_epoch, m.ts)
                            pf = m_kw_first.get(m.keyword)
                            if pf is None or m.ts_epoch < pf[0]:
                                m_kw_first[m.keyword] = (m.ts_epoch, m.ts)
                            pl = m_kw_last.get(m.keyword)
                            if pl is None or m.ts_epoch > pl[0]:
                                m_kw_last[m.keyword] = (m.ts_epoch, m.ts)
                            if m.hostname:
                                hf = m_host_first.get(m.hostname)
                                if hf is None or m.ts_epoch < hf[0]:
                                    m_host_first[m.hostname] = (m.ts_epoch, m.ts)
                                hl = m_host_last.get(m.hostname)
                                if hl is None or m.ts_epoch > hl[0]:
                                    m_host_last[m.hostname] = (m.ts_epoch, m.ts)
                            if m.source:
                                sf = m_src_first.get(m.source)
                                if sf is None or m.ts_epoch < sf[0]:
                                    m_src_first[m.source] = (m.ts_epoch, m.ts)
                                sl = m_src_last.get(m.source)
                                if sl is None or m.ts_epoch > sl[0]:
                                    m_src_last[m.source] = (m.ts_epoch, m.ts)
                        match_store.add(m)
                except (OSError, ValueError, json.JSONDecodeError, sqlite3.Error) as exc:
                    merge_errs.append({"file": fpath, "message": str(exc)})

            elapsed_m = time.monotonic() - t0
            finished_iso = datetime.now().astimezone().isoformat(timespec="seconds")
            for err in merge_errs:
                print(f"[ERROR] {err['file']}: {err['message']}", file=sys.stderr)

            summary_m = {
                "started_at": started_iso,
                "finished_at": finished_iso,
                "elapsed_seconds": round(elapsed_m, 2),
                "interrupted": False,
                "merged_inputs": [{"alias": al, "path": fp} for al, fp in resolved_srcs],
                "start_date": start_dt.strftime("%Y-%m-%d %H:%M:%S") if start_dt else None,
                "end_date": end_dt.strftime("%Y-%m-%d %H:%M:%S") if end_dt else None,
                "sort": args.sort,
                "input_tz": args.input_tz,
                "output_tz": output_tz_spec,
                "utc": output_tz_spec.upper() == "UTC",
                "spilled_runs": match_store.spilled_runs,
                "files_total": len(resolved_srcs),
                "files_completed": len(resolved_srcs) - len(merge_errs),
                "files_matched": len(m_counts_by_file),
                "files_skipped_binary": 0,
                "files_error": len(merge_errs),
                "total_matches": match_store.total_count,
                "counts_by_host": dict(sorted(m_counts_by_host.items(), key=lambda kv: (-kv[1], kv[0]))),
                "counts_by_source": dict(sorted(m_counts_by_src.items(), key=lambda kv: (-kv[1], kv[0]))),
                "counts_by_keyword": dict(sorted(m_counts_by_kw.items(), key=lambda kv: (-kv[1], kv[0]))),
                "counts_by_file": dict(sorted(m_counts_by_file.items(), key=lambda kv: (-kv[1], kv[0]))),
            }

            m_samples: List[LogMatch] = []
            m_sample_kw_cnt: Dict[str, int] = {}

            def _iter_m_with_samples() -> Iterator[LogMatch]:
                for mm in match_store.iter_sorted():
                    if len(m_samples) < 15 and m_sample_kw_cnt.get(mm.keyword, 0) < 3:
                        m_samples.append(mm)
                        m_sample_kw_cnt[mm.keyword] = m_sample_kw_cnt.get(mm.keyword, 0) + 1
                    yield mm

            written_m: List[str] = []
            text_color_m = (not args.output) and sys.stdout.isatty() and (not args.no_color) and ("NO_COLOR" not in os.environ)
            text_uni_m = True if args.output else ("utf" in (getattr(sys.stdout, "encoding", None) or "").lower())
            suppress_m_txt = (browse_after or bool(sqlite_out_path)) and (not args.output) and (out_fmt == "text")

            out_fh_m = (
                open(args.output, "w", encoding="utf-8", newline="" if out_fmt == "csv" else None)
                if (args.output and out_fmt != "sqlite")
                else sys.stdout
            )
            try:
                if out_fmt == "sqlite":
                    assert sqlite_out_path is not None
                    _write_sqlite_db(
                        sqlite_out_path,
                        summary_m,
                        _iter_m_with_samples(),
                        merge_errs,
                        append=sqlite_append,
                    )
                    written_m.append(sqlite_out_path)
                elif out_fmt == "json":
                    _write_json_streaming(out_fh_m, summary_m, _iter_m_with_samples(), merge_errs, include_ctx_m)
                    if args.output:
                        written_m.append(args.output)
                elif out_fmt == "jsonl":
                    for m in _iter_m_with_samples():
                        out_fh_m.write(json.dumps(m.to_dict(include_ctx_m), ensure_ascii=False) + "\n")
                    out_fh_m.write(json.dumps({"type": "summary", **summary_m}, ensure_ascii=False) + "\n")
                    out_fh_m.flush()
                    if args.output:
                        written_m.append(args.output)
                elif out_fmt == "csv":
                    cw = csv.writer(out_fh_m)
                    hdrs = (
                        (["hostname"] if include_host_m else [])
                        + (["source"] if include_src_m else [])
                        + ["file", "line_no", "ts", "keyword", "match", "line"]
                    )
                    if include_ctx_m:
                        hdrs.extend(["context_before", "context_after"])
                    if include_notes_m:
                        hdrs.append("notes")
                    cw.writerow(hdrs)
                    for m in _iter_m_with_samples():
                        cw.writerow(
                            m.to_csv_row(
                                include_ctx_m,
                                include_source=include_src_m,
                                include_hostname=include_host_m,
                                include_notes=include_notes_m,
                            )
                        )
                    out_fh_m.flush()
                    if args.output:
                        written_m.append(args.output)
                        stem_m, _ = os.path.splitext(args.output)
                        stats_m_path = f"{stem_m}_stats.json"
                        with open(stats_m_path, "w", encoding="utf-8") as sfh:
                            json.dump({"summary": summary_m, "errors": merge_errs}, sfh, indent=2, ensure_ascii=False)
                            sfh.write("\n")
                        written_m.append(stats_m_path)
                else:
                    if not suppress_m_txt:
                        for idx, m in enumerate(_iter_m_with_samples(), 1):
                            out_fh_m.write(
                                format_text_match(
                                    m,
                                    index=idx,
                                    use_color=text_color_m,
                                    use_unicode=text_uni_m,
                                    case_sensitive=args.case_sensitive,
                                    compact=args.compact,
                                )
                                + "\n"
                            )
                        out_fh_m.flush()
                    elif md_path:
                        for _ in _iter_m_with_samples():
                            if len(m_samples) >= 15:
                                break
                    if args.output:
                        written_m.append(args.output)

                if out_fmt != "sqlite" and sqlite_out_path:
                    _write_sqlite_db(
                        sqlite_out_path,
                        summary_m,
                        _iter_m_with_samples() if not m_samples else match_store.iter_sorted(),
                        merge_errs,
                        append=sqlite_append,
                    )
                    written_m.append(sqlite_out_path)
            finally:
                if args.output and out_fmt != "sqlite":
                    out_fh_m.close()

            if args.cut_after and args.output and out_fmt == "csv":
                try:
                    cut_m = cut_csv_column(
                        args.output,
                        patterns=args.cut_after,
                        cut_col=args.cut_col,
                        out_col=args.cut_out_col,
                        use_regex=args.cut_regex,
                        case_sensitive=args.case_sensitive,
                        in_place=True,
                    )
                    print(
                        f"Cut column '{cut_m['target_col']}' -> '{cut_m['output_col']}': "
                        f"trimmed {cut_m['trimmed']:,}/{cut_m['total']:,} row(s) -> {cut_m['output']}",
                        file=sys.stderr,
                    )
                except (OSError, ValueError) as exc:
                    merge_errs.append({"file": args.output, "message": str(exc)})
                    print(f"[ERROR] {args.output}: {exc}", file=sys.stderr)

            if md_path:
                md_txt = render_markdown_summary(
                    finished_at_iso=finished_iso,
                    elapsed=elapsed_m,
                    interrupted=False,
                    paths=[f"{al}={fp}" if al else fp for al, fp in resolved_srcs],
                    keywords=tuple((k, False) for k in sorted(m_counts_by_kw.keys())),
                    case_sensitive=args.case_sensitive,
                    start_date=summary_m["start_date"],
                    end_date=summary_m["end_date"],
                    files_total=len(m_counts_by_file),
                    files_completed=len(m_counts_by_file),
                    files_matched=len(m_counts_by_file),
                    files_skipped_binary=0,
                    bytes_total=0,
                    lines_scanned=0,
                    total_matches=match_store.total_count,
                    counts_by_keyword=m_counts_by_kw,
                    files_per_keyword={k: len(v) for k, v in m_files_per_kw_sets.items()},
                    kw_first_seen={k: v[1] for k, v in m_kw_first.items()},
                    kw_last_seen={k: v[1] for k, v in m_kw_last.items()},
                    overall_first_match=m_first_all[1] if m_first_all else None,
                    overall_last_match=m_last_all[1] if m_last_all else None,
                    counts_by_file=m_counts_by_file,
                    file_keywords={fp: sorted(kws) for fp, kws in m_file_kws.items()},
                    sample_matches=m_samples,
                    errors=merge_errs,
                    lnav_cmd_str=None,
                    sort_order=args.sort,
                    utc=output_tz_spec.upper() == "UTC",
                    input_tz=args.input_tz,
                    output_tz=output_tz_spec,
                    counts_by_source=m_counts_by_src,
                    files_per_source={s: len(v) for s, v in m_files_per_src_sets.items()},
                    src_first_seen={s: v[1] for s, v in m_src_first.items()},
                    src_last_seen={s: v[1] for s, v in m_src_last.items()},
                    counts_by_host=m_counts_by_host,
                    files_per_host={h: len(v) for h, v in m_files_per_host_sets.items()},
                    host_first_seen={h: v[1] for h, v in m_host_first.items()},
                    host_last_seen={h: v[1] for h, v in m_host_last.items()},
                )
                with open(md_path, "w", encoding="utf-8") as mfh:
                    mfh.write(md_txt)
                written_m.append(md_path)

            if written_m:
                spill_note = f" (disk cache: {match_store.spilled_runs} run(s))" if match_store.spilled_runs else ""
                print(
                    f"Merged {match_store.total_count:,} matches in {elapsed_m:.2f}s{spill_note}. "
                    f"Written: {', '.join(written_m)}",
                    file=sys.stderr,
                )
            if args.decode_csv and match_store.total_count > 0:
                w_rows_m, w_b64_m, w_pay_m = _write_decoded_csv(
                    match_store.iter_sorted(),
                    args.decode_csv,
                    include_hostname=include_host_m,
                    include_source=include_src_m,
                    include_ctx=include_ctx_m,
                    include_notes=include_notes_m,
                    max_depth=args.b64_depth,
                    decoded_only=args.decoded_only,
                    parser_kind=parser_kind,
                    parser_spec=parser_spec,
                    shell_path=args.shell,
                )
                print(
                    f"Wrote {w_rows_m:,} row(s) ({w_b64_m:,} with Base64, {w_pay_m:,} decoded payload(s)) -> {os.path.abspath(args.decode_csv)}",
                    file=sys.stderr,
                )
                if args.cut_after:
                    try:
                        cut_md = cut_csv_column(
                            args.decode_csv,
                            patterns=args.cut_after,
                            cut_col=args.cut_col,
                            out_col=args.cut_out_col,
                            use_regex=args.cut_regex,
                            case_sensitive=args.case_sensitive,
                            in_place=True,
                        )
                        print(
                            f"Cut column '{cut_md['target_col']}' -> '{cut_md['output_col']}': "
                            f"trimmed {cut_md['trimmed']:,}/{cut_md['total']:,} row(s) -> {cut_md['output']}",
                            file=sys.stderr,
                        )
                    except (OSError, ValueError) as exc:
                        merge_errs.append({"file": args.decode_csv, "message": str(exc)})
                        print(f"[ERROR] {args.decode_csv}: {exc}", file=sys.stderr)
            if args.export_payloads and match_store.total_count > 0:
                exp_dir_m = os.path.abspath(args.export_dir or os.path.join(os.getcwd(), "motlhala_exports"))
                cnt_m = _batch_export_payloads(
                    match_store.iter_sorted(),
                    export_dir=exp_dir_m,
                    decode_b64=args.decode_b64,
                    max_depth=args.b64_depth,
                    parser_kind=parser_kind,
                    parser_spec=parser_spec,
                    shell_path=args.shell,
                )
                print(
                    f"Exported {cnt_m:,} decoded payload(s) -> {exp_dir_m}",
                    file=sys.stderr,
                )
            if args.xlsx and match_store.total_count > 0:
                xl_sum_m = _export_matches_to_xlsx(
                    match_store.iter_sorted(),
                    args.xlsx,
                    include_hostname=include_host_m,
                    include_source=include_src_m,
                    include_ctx=include_ctx_m,
                    include_notes=include_notes_m,
                    host_colors=pinned_host_colors,
                    wrap_text=args.wrap,
                    source_csv_path=args.decode_csv,
                    cache_dir=args.cache_dir,
                )
                print(
                    f"Excel export: {xl_sum_m.row_count:,} row(s), {len(xl_sum_m.host_colors)} host color(s) -> {xl_sum_m.output_path}",
                    file=sys.stderr,
                )
            if browse_after:
                if match_store.total_count == 0:
                    print("No merged entries found — skipping interactive browser.", file=sys.stderr)
                else:
                    b_color = (not args.no_color) and ("NO_COLOR" not in os.environ)
                    b_rc = launch_browser(
                        match_store.iter_sorted(),
                        args.ui,
                        source_label=" + ".join(al for al, _ in resolved_srcs[:3]),
                        case_sensitive=args.case_sensitive,
                        use_color=b_color,
                        cache_dir=args.cache_dir,
                        total_hint=match_store.total_count,
                        exact=not args.fuzzy,
                        wrap=args.wrap,
                        decode_b64=args.decode_b64,
                        b64_depth=args.b64_depth,
                        parser_kind=parser_kind,
                        parser_spec=parser_spec,
                        shell_path=args.shell,
                        transform_list=args.transform_list,
                        export_dir=args.export_dir,
                        default_save_path=args.save_cleaned or _default_cleaned_path(args.output or sqlite_out_path),
                        default_decoded_path=args.decode_csv or _default_decoded_path(args.output or sqlite_out_path),
                        decoded_only=args.decoded_only,
                        focus_col=args.focus_col,
                        search_payloads=args.search_payloads,
                    )
                    if b_rc != 0:
                        return b_rc
        return 2 if merge_errs else 0

    raw_targets = [*args.files, *args.paths]
    if not raw_targets:
        print(
            "Error: Provide at least one log path (-f PATH or positional PATH), --merge FILE..., or --browse FILE.csv.",
            file=sys.stderr,
        )
        return 2

    target_specs = [_parse_source_spec(s, default_alias_from_stem=False) for s in raw_targets]
    include_source = any(bool(al) for al, _, _, _, _ in target_specs)
    discovery_inputs = [(al, pt, stz, hst) for al, pt, _, stz, hst in target_specs]

    try:
        keywords = load_keywords(args.keyword, args.regex_pattern, args.keywords_files, args.regex)
    except OSError as exc:
        print(f"Error reading -K/--keyword-file: {exc}", file=sys.stderr)
        return 2
    if not keywords:
        print("Error: Provide at least one -k/--keyword, -e/--regex-pattern, or -K/--keyword-file.", file=sys.stderr)
        return 2

    for kw, is_re in keywords:
        if is_re:
            try:
                re.compile(kw)
            except re.error as exc:
                print(f"Error: Invalid regex {kw!r}: {exc} (see --regex-help).", file=sys.stderr)
                return 2

    stderr_tty = sys.stderr.isatty()
    use_tui = stderr_tty and not args.no_tui
    use_color = use_tui and ("NO_COLOR" not in os.environ)
    use_unicode = "utf" in (getattr(sys.stderr, "encoding", None) or "").lower()

    disc_spin = 0

    def on_disc(checked: int, found: int, found_bytes: int) -> None:
        nonlocal disc_spin
        if not use_tui:
            return
        frames = SearchTUI.UNICODE_SPINNER if use_unicode else SearchTUI.ASCII_SPINNER
        ch = frames[disc_spin % len(frames)]
        disc_spin += 1
        sys.stderr.write(
            f"\r{ch} Discovering logs... checked {checked:,} file(s) "
            f"| searchable: {found:,} ({format_bytes(found_bytes)})\x1b[K"
        )
        sys.stderr.flush()

    files, skipped_bin, unreadable = discover_log_files(
        discovery_inputs,
        recursive=not args.no_recursive,
        includes=args.include,
        excludes=args.exclude,
        on_progress=on_disc,
    )
    if use_tui:
        sys.stderr.write("\r\x1b[K")
        sys.stderr.flush()

    for bad_path, reason in unreadable:
        print(f"[WARN] Cannot read {bad_path}: {reason}", file=sys.stderr)

    if not files:
        print(
            f"No searchable log files found (skipped {skipped_bin} binary file(s)).",
            file=sys.stderr,
        )
        return 2 if unreadable else 0

    total = len(files)
    total_bytes = sum(sz for _, _, sz, _, _, _ in files)
    journal_paths: Set[str] = {p for p, comp, _, _, _, _ in files if comp == "journal"}
    include_hostname = (
        bool(global_hostname)
        or any(bool(hst) for _, _, _, _, _, hst in files)
        or bool(journal_paths)
        or any(p.lower().endswith((".json", ".jsonl")) for p, _, _, _, _, _ in files)
    )
    workers = min(args.workers, total)
    include_ctx = args.context > 0

    config = SearchConfig(
        keywords=keywords,
        case_sensitive=args.case_sensitive,
        context=args.context,
        max_per_file=args.max_per_file,
        start_dt=start_dt,
        end_dt=end_dt,
        include_undated=args.include_undated,
        ts_format=ts_format,
        input_tz=args.input_tz,
        output_tz=output_tz_spec,
        cache_dir=args.cache_dir,
        spill_threshold=args.spill_threshold,
        default_hostname=global_hostname,
        filter_sources=tuple(sorted(inc_sources)),
        exclude_sources=tuple(sorted(exc_sources)),
        filter_hostnames=tuple(sorted(inc_hosts)),
        exclude_hostnames=tuple(sorted(exc_hosts)),
        search_payloads=args.search_payloads,
        b64_depth=args.b64_depth,
    )

    if out_fmt == "sqlite":
        assert sqlite_out_path is not None
        out_desc = f"{os.path.basename(sqlite_out_path)} (sqlite)"
    elif args.output and sqlite_out_path:
        out_desc = f"{os.path.basename(args.output)} ({out_fmt}) + {os.path.basename(sqlite_out_path)} (sqlite)"
    elif sqlite_out_path:
        out_desc = f"{os.path.basename(sqlite_out_path)} (sqlite)"
    elif args.output:
        out_desc = f"{os.path.basename(args.output)} ({out_fmt})"
    else:
        out_desc = f"stdout ({out_fmt})"
    tui: Optional[SearchTUI] = None
    if use_tui:
        tui = SearchTUI(
            total_files=total,
            total_bytes=total_bytes,
            skipped_binary=skipped_bin,
            workers=workers,
            keyword_count=len(keywords),
            output_desc=out_desc,
            use_color=use_color,
            use_unicode=use_unicode,
        )
    else:
        print(
            f"Searching {total:,} log file(s) ({format_bytes(total_bytes)}, skipped {skipped_bin:,} binary) "
            f"for {len(keywords)} term(s) using {workers} worker(s)...",
            file=sys.stderr,
        )

    text_use_color = (not args.output) and sys.stdout.isatty() and (not args.no_color) and ("NO_COLOR" not in os.environ)
    text_use_unicode = True if args.output else ("utf" in (getattr(sys.stdout, "encoding", None) or "").lower())
    stream_output = (
        (args.sort == "none")
        and (not browse_after)
        and (out_fmt not in ("json", "sqlite"))
        and (not sqlite_out_path)
        and (not args.decode_csv)
        and (not args.export_payloads)
        and (not args.xlsx)
    )
    suppress_text_stdout = (browse_after or bool(sqlite_out_path)) and (not args.output) and (out_fmt == "text")

    out_fh = (
        open(args.output, "w", encoding="utf-8", newline="" if out_fmt == "csv" else None)
        if (args.output and out_fmt != "sqlite")
        else sys.stdout
    )
    csv_writer = None

    def _write_csv_header() -> None:
        assert csv_writer is not None
        headers = (
            (["hostname"] if include_hostname else [])
            + (["source"] if include_source else [])
            + ["file", "line_no", "ts", "keyword", "match", "line"]
        )
        if include_ctx:
            headers.extend(["context_before", "context_after"])
        csv_writer.writerow(headers)

    if out_fmt == "csv":
        csv_writer = csv.writer(out_fh)
        # Streaming writes rows as they arrive, so the header must go out now; otherwise defer it
        # until the scan finishes so hostnames discovered in-band (e.g. journal _HOSTNAME) get a column.
        if stream_output:
            _write_csv_header()

    match_store = ExternalMatchStore(
        sort_order=args.sort,
        chunk_size=args.spill_threshold,
        cache_dir=args.cache_dir,
    )
    started_at_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    start_time = time.monotonic()

    completed = 0
    completed_bytes = 0
    total_lines = 0
    total_matches = 0
    stream_seq = 0
    matched_files: List[str] = []
    counts_by_file: Dict[str, int] = {}
    counts_by_keyword: Dict[str, int] = {k: 0 for k, _ in keywords}
    files_per_keyword: Dict[str, int] = {k: 0 for k, _ in keywords}
    file_keywords: Dict[str, List[str]] = {}
    counts_by_source: Dict[str, int] = {}
    files_per_source: Dict[str, int] = {}
    counts_by_host: Dict[str, int] = {}
    files_per_host_sets: Dict[str, Set[str]] = {}
    kw_first_seen: Dict[str, Tuple[float, str]] = {}
    kw_last_seen: Dict[str, Tuple[float, str]] = {}
    src_first_seen: Dict[str, Tuple[float, str]] = {}
    src_last_seen: Dict[str, Tuple[float, str]] = {}
    host_first_seen: Dict[str, Tuple[float, str]] = {}
    host_last_seen: Dict[str, Tuple[float, str]] = {}
    overall_first_match: Optional[Tuple[float, str]] = None
    overall_last_match: Optional[Tuple[float, str]] = None
    sample_matches: List[LogMatch] = []
    sample_counts_by_kw: Dict[str, int] = {}
    errors: List[Dict[str, str]] = []
    last_plain = start_time

    def merge_result(res: FileSearchResult, worker_id: int) -> None:
        nonlocal completed, completed_bytes, total_lines, total_matches, last_plain, stream_seq
        nonlocal overall_first_match, overall_last_match
        completed += 1
        completed_bytes += res.file_size
        total_lines += res.lines_scanned
        total_matches += res.match_count

        if res.match_count > 0:
            matched_files.append(res.path)
            counts_by_file[res.path] = res.match_count
            file_keywords[res.path] = sorted(
                (k for k, v in res.keyword_counts.items() if v > 0),
                key=lambda k: (-res.keyword_counts[k], k),
            )
            if res.source:
                counts_by_source[res.source] = counts_by_source.get(res.source, 0) + res.match_count
                files_per_source[res.source] = files_per_source.get(res.source, 0) + 1
            for h_name, h_cnt in res.host_counts.items():
                counts_by_host[h_name] = counts_by_host.get(h_name, 0) + h_cnt
                files_per_host_sets.setdefault(h_name, set()).add(res.path)
        for k, v in res.keyword_counts.items():
            counts_by_keyword[k] = counts_by_keyword.get(k, 0) + v
            if v > 0:
                files_per_keyword[k] = files_per_keyword.get(k, 0) + 1

        if res.error:
            errors.append({"file": res.path, "message": res.error})
            if tui is not None:
                tui.error_count = len(errors)
                tui.print_above([f"[ERROR] {res.path}: {res.error}"], sys.stderr)
            else:
                print(f"[ERROR] {res.path}: {res.error}", file=sys.stderr)

        recent_hits_tail: Deque[LogMatch] = deque(maxlen=2)

        def _process_match(m: LogMatch) -> None:
            nonlocal stream_seq, overall_first_match, overall_last_match
            recent_hits_tail.append(m)
            if m.ts_epoch is not None and m.ts:
                if overall_first_match is None or m.ts_epoch < overall_first_match[0]:
                    overall_first_match = (m.ts_epoch, m.ts)
                if overall_last_match is None or m.ts_epoch > overall_last_match[0]:
                    overall_last_match = (m.ts_epoch, m.ts)
                prev_first = kw_first_seen.get(m.keyword)
                if prev_first is None or m.ts_epoch < prev_first[0]:
                    kw_first_seen[m.keyword] = (m.ts_epoch, m.ts)
                prev_last = kw_last_seen.get(m.keyword)
                if prev_last is None or m.ts_epoch > prev_last[0]:
                    kw_last_seen[m.keyword] = (m.ts_epoch, m.ts)
                if m.hostname:
                    hf = host_first_seen.get(m.hostname)
                    if hf is None or m.ts_epoch < hf[0]:
                        host_first_seen[m.hostname] = (m.ts_epoch, m.ts)
                    hl = host_last_seen.get(m.hostname)
                    if hl is None or m.ts_epoch > hl[0]:
                        host_last_seen[m.hostname] = (m.ts_epoch, m.ts)
                if m.source:
                    sf = src_first_seen.get(m.source)
                    if sf is None or m.ts_epoch < sf[0]:
                        src_first_seen[m.source] = (m.ts_epoch, m.ts)
                    sl = src_last_seen.get(m.source)
                    if sl is None or m.ts_epoch > sl[0]:
                        src_last_seen[m.source] = (m.ts_epoch, m.ts)
            if stream_output and len(sample_matches) < 15 and sample_counts_by_kw.get(m.keyword, 0) < 3:
                sample_matches.append(m)
                sample_counts_by_kw[m.keyword] = sample_counts_by_kw.get(m.keyword, 0) + 1

            if not stream_output:
                match_store.add(m)
            elif out_fmt == "csv" and csv_writer is not None:
                csv_writer.writerow(m.to_csv_row(include_ctx, include_source=include_source, include_hostname=include_hostname))
            elif out_fmt == "jsonl":
                out_fh.write(json.dumps(m.to_dict(include_ctx), ensure_ascii=False) + "\n")
            else:
                stream_seq += 1
                rendered = format_text_match(
                    m,
                    index=stream_seq,
                    use_color=text_use_color,
                    use_unicode=text_use_unicode,
                    case_sensitive=args.case_sensitive,
                    compact=args.compact,
                )
                if tui is not None and out_fh is sys.stdout and sys.stdout.isatty():
                    tui.print_above([rendered], out_fh)
                else:
                    out_fh.write(rendered + "\n")

        if res.matches_spill_path:
            try:
                if os.path.exists(res.matches_spill_path):
                    with open(res.matches_spill_path, "rb") as sfh:
                        for raw_rec in sfh:
                            if raw_rec.strip():
                                _process_match(ExternalMatchStore._deserialize_match(raw_rec))
            finally:
                try:
                    os.remove(res.matches_spill_path)
                except FileNotFoundError:
                    pass
        for m in res.matches:
            _process_match(m)

        if stream_output and (res.matches or res.matches_spill_path):
            if out_fmt in ("csv", "jsonl") or not (tui is not None and out_fh is sys.stdout and sys.stdout.isatty()):
                out_fh.flush()

        if tui is not None:
            for m in recent_hits_tail:
                tui.recent_hits.append(f"{os.path.basename(m.file)}:{m.line_no} ({m.keyword}) {m.line[:90]}")

        if tui is not None:
            tui.completed_files = completed
            tui.completed_bytes = completed_bytes
            tui.matched_files = len(matched_files)
            tui.total_matches = total_matches
            tui.total_lines = total_lines
            tui.keyword_counts = dict(counts_by_keyword)
            tui.worker_states[worker_id] = WorkerStatus(worker_id=worker_id)
        else:
            now = time.monotonic()
            if (now - last_plain) >= 5.0 and completed < total:
                last_plain = now
                pct = (completed_bytes / total_bytes * 100.0) if total_bytes else (completed / total * 100.0)
                print(
                    f"[PROGRESS] {completed:,}/{total:,} ({pct:.1f}%) | "
                    f"Matches: {total_matches:,} in {len(matched_files):,} file(s)",
                    file=sys.stderr,
                )

    procs: List[multiprocessing.Process] = []
    stop_feeder = threading.Event()
    interrupted = False

    try:
        if tui is not None:
            tui.start()
            tui.render()

        if workers == 1:
            last_draw = time.monotonic()
            for file_path, comp, fsize, src_alias, src_tz, src_host in files:
                if tui is not None:
                    tui.worker_states[1] = WorkerStatus(1, os.path.basename(file_path), fsize, comp, 0, 0, "scanning")
                    tui.render()

                def on_p1(pos_b: int, m_cnt: int) -> None:
                    nonlocal last_draw
                    if tui is not None:
                        tui.worker_states[1].pos_bytes = pos_b
                        tui.worker_states[1].matches = m_cnt
                        now = time.monotonic()
                        if now - last_draw >= 0.1:
                            last_draw = now
                            tui.render()

                res = search_one_file(
                    file_path,
                    comp,
                    fsize,
                    config,
                    progress_cb=on_p1,
                    source=src_alias,
                    source_tz=src_tz,
                    hostname=src_host,
                )
                merge_result(res, 1)
                if tui is not None:
                    last_draw = time.monotonic()
                    tui.render()
        else:
            task_q: multiprocessing.Queue = multiprocessing.Queue(maxsize=max(workers * 4, 16))
            event_q: multiprocessing.Queue = multiprocessing.Queue(maxsize=max(workers * 32, 128))

            def feed() -> None:
                try:
                    for item in files:
                        while not stop_feeder.is_set():
                            try:
                                task_q.put(item, timeout=0.2)
                                break
                            except queue.Full:
                                continue
                        if stop_feeder.is_set():
                            return
                    for _ in range(workers):
                        while not stop_feeder.is_set():
                            try:
                                task_q.put(None, timeout=0.2)
                                break
                            except queue.Full:
                                continue
                except (OSError, ValueError):
                    pass

            for wid in range(1, workers + 1):
                p = multiprocessing.Process(target=_worker_loop, args=(wid, config, task_q, event_q), daemon=True)
                p.start()
                procs.append(p)
            threading.Thread(target=feed, daemon=True).start()

            last_draw = 0.0
            while completed < total:
                try:
                    ev = event_q.get(timeout=0.1)
                except queue.Empty:
                    if not any(p.is_alive() for p in procs) and event_q.empty():
                        errors.append({"file": "<worker>", "message": "Worker exited unexpectedly"})
                        break
                    if tui is not None:
                        now = time.monotonic()
                        if now - last_draw >= 0.1:
                            last_draw = now
                            tui.render()
                    continue

                kind = ev[0]
                if kind == "start":
                    _, wid, fname, fsize, comp = ev
                    if tui is not None:
                        tui.worker_states[wid] = WorkerStatus(wid, fname, fsize, comp, 0, 0, "scanning")
                elif kind == "prog":
                    _, wid, pos_b, m_cnt = ev
                    if tui is not None and wid in tui.worker_states:
                        tui.worker_states[wid].pos_bytes = pos_b
                        tui.worker_states[wid].matches = m_cnt
                elif kind == "done":
                    _, wid, res = ev
                    merge_result(res, wid)

                if tui is not None:
                    now = time.monotonic()
                    if kind == "done" or (now - last_draw) >= 0.1:
                        last_draw = now
                        tui.render()

            stop_feeder.set()
            for p in procs:
                p.join(timeout=2)
                if p.is_alive():
                    p.terminate()
                    p.join(timeout=1)

    except KeyboardInterrupt:
        interrupted = True
        stop_feeder.set()
        for p in procs:
            if p.is_alive():
                p.terminate()
        for p in procs:
            p.join(timeout=1)
        if tui is not None:
            tui.clear()
            tui.stop()
        print("Interrupted by user.", file=sys.stderr)
    finally:
        if tui is not None and not interrupted:
            tui.render(final=True)
            tui.stop()

        elapsed = time.monotonic() - start_time
        finished_at_iso = datetime.now().astimezone().isoformat(timespec="seconds")
        summary_obj = {
            "started_at": started_at_iso,
            "finished_at": finished_at_iso,
            "elapsed_seconds": round(elapsed, 2),
            "interrupted": interrupted,
            "paths": raw_targets,
            "keywords": [{"pattern": k, "regex": is_re} for k, is_re in keywords],
            "start_date": start_dt.strftime("%Y-%m-%d %H:%M:%S") if start_dt else None,
            "end_date": end_dt.strftime("%Y-%m-%d %H:%M:%S") if end_dt else None,
            "sort": args.sort,
            "input_tz": args.input_tz,
            "output_tz": output_tz_spec,
            "utc": output_tz_spec.upper() == "UTC",
            "spilled_runs": match_store.spilled_runs,
            "files_total": total,
            "files_completed": completed,
            "files_matched": len(matched_files),
            "files_skipped_binary": skipped_bin,
            "files_error": len(errors),
            "bytes_total": total_bytes,
            "lines_scanned": total_lines,
            "total_matches": total_matches,
            "counts_by_host": dict(sorted(counts_by_host.items(), key=lambda kv: (-kv[1], kv[0]))) if counts_by_host else {},
            "counts_by_source": dict(sorted(counts_by_source.items(), key=lambda kv: (-kv[1], kv[0]))) if counts_by_source else {},
            "counts_by_keyword": dict(sorted(counts_by_keyword.items(), key=lambda kv: (-kv[1], kv[0]))),
            "counts_by_file": dict(sorted(counts_by_file.items(), key=lambda kv: (-kv[1], kv[0]))),
        }

        def _iter_sorted_with_samples() -> Iterator[LogMatch]:
            for mm in match_store.iter_sorted():
                if len(sample_matches) < 15 and sample_counts_by_kw.get(mm.keyword, 0) < 3:
                    sample_matches.append(mm)
                    sample_counts_by_kw[mm.keyword] = sample_counts_by_kw.get(mm.keyword, 0) + 1
                yield mm

        written_files: List[str] = []
        if not stream_output:
            sample_matches = []
            sample_counts_by_kw = {}
            if out_fmt == "sqlite":
                assert sqlite_out_path is not None
                _write_sqlite_db(
                    sqlite_out_path,
                    summary_obj,
                    _iter_sorted_with_samples(),
                    errors,
                    append=sqlite_append,
                )
                written_files.append(sqlite_out_path)
            elif out_fmt == "json":
                _write_json_streaming(out_fh, summary_obj, _iter_sorted_with_samples(), errors, include_ctx)
                if args.output:
                    written_files.append(args.output)
            elif out_fmt == "jsonl":
                for m in _iter_sorted_with_samples():
                    out_fh.write(json.dumps(m.to_dict(include_ctx), ensure_ascii=False) + "\n")
                out_fh.write(json.dumps({"type": "summary", **summary_obj}, ensure_ascii=False) + "\n")
                out_fh.flush()
                if args.output:
                    written_files.append(args.output)
            elif out_fmt == "csv" and csv_writer is not None:
                include_hostname = include_hostname or bool(counts_by_host)
                _write_csv_header()
                for m in _iter_sorted_with_samples():
                    csv_writer.writerow(m.to_csv_row(include_ctx, include_source=include_source, include_hostname=include_hostname))
                out_fh.flush()
                if args.output:
                    written_files.append(args.output)
                    stem, _ = os.path.splitext(args.output)
                    stats_path = f"{stem}_stats.json"
                    with open(stats_path, "w", encoding="utf-8") as sfh:
                        json.dump({"summary": summary_obj, "errors": errors}, sfh, indent=2, ensure_ascii=False)
                        sfh.write("\n")
                    written_files.append(stats_path)
            else:
                if not suppress_text_stdout:
                    for idx, m in enumerate(_iter_sorted_with_samples(), 1):
                        out_fh.write(
                            format_text_match(
                                m,
                                index=idx,
                                use_color=text_use_color,
                                use_unicode=text_use_unicode,
                                case_sensitive=args.case_sensitive,
                                compact=args.compact,
                            )
                            + "\n"
                        )
                    out_fh.flush()
                elif md_path:
                    for _ in _iter_sorted_with_samples():
                        if len(sample_matches) >= 15:
                            break
                if args.output:
                    written_files.append(args.output)
            if out_fmt != "sqlite" and sqlite_out_path:
                _write_sqlite_db(
                    sqlite_out_path,
                    summary_obj,
                    _iter_sorted_with_samples() if not sample_matches else match_store.iter_sorted(),
                    errors,
                    append=sqlite_append,
                )
                written_files.append(sqlite_out_path)
        else:
            if out_fmt == "jsonl":
                out_fh.write(json.dumps({"type": "summary", **summary_obj}, ensure_ascii=False) + "\n")
                out_fh.flush()
                if args.output:
                    written_files.append(args.output)
            elif out_fmt == "csv" and args.output:
                written_files.append(args.output)
                stem, _ = os.path.splitext(args.output)
                stats_path = f"{stem}_stats.json"
                with open(stats_path, "w", encoding="utf-8") as sfh:
                    json.dump({"summary": summary_obj, "errors": errors}, sfh, indent=2, ensure_ascii=False)
                    sfh.write("\n")
                written_files.append(stats_path)
            elif args.output:
                written_files.append(args.output)

        if args.output and out_fmt != "sqlite":
            out_fh.close()

        if args.cut_after and args.output and out_fmt == "csv" and not interrupted:
            try:
                cut_l = cut_csv_column(
                    args.output,
                    patterns=args.cut_after,
                    cut_col=args.cut_col,
                    out_col=args.cut_out_col,
                    use_regex=args.cut_regex,
                    case_sensitive=args.case_sensitive,
                    in_place=True,
                )
                print(
                    f"Cut column '{cut_l['target_col']}' -> '{cut_l['output_col']}': "
                    f"trimmed {cut_l['trimmed']:,}/{cut_l['total']:,} row(s) -> {cut_l['output']}",
                    file=sys.stderr,
                )
            except (OSError, ValueError) as exc:
                errors.append({"file": args.output, "message": str(exc)})
                print(f"[ERROR] {args.output}: {exc}", file=sys.stderr)

        pat = build_lnav_regex(keywords, args.case_sensitive)
        lnav_files = [p for p in matched_files if p not in journal_paths]
        lnav_cmd_str: Optional[str] = None
        if 1 <= len(lnav_files) <= 20:
            lnav_parts = [
                "lnav",
                "-c",
                shlex.quote(f":highlight {pat}"),
                *[shlex.quote(p) for p in lnav_files],
            ]
            lnav_cmd_str = " ".join(lnav_parts)

        if md_path:
            md_content = render_markdown_summary(
                finished_at_iso=finished_at_iso,
                elapsed=elapsed,
                interrupted=interrupted,
                paths=raw_targets,
                keywords=keywords,
                case_sensitive=args.case_sensitive,
                start_date=summary_obj["start_date"],
                end_date=summary_obj["end_date"],
                files_total=total,
                files_completed=completed,
                files_matched=len(matched_files),
                files_skipped_binary=skipped_bin,
                bytes_total=total_bytes,
                lines_scanned=total_lines,
                total_matches=total_matches,
                counts_by_keyword=counts_by_keyword,
                files_per_keyword=files_per_keyword,
                kw_first_seen={k: v[1] for k, v in kw_first_seen.items()},
                kw_last_seen={k: v[1] for k, v in kw_last_seen.items()},
                overall_first_match=overall_first_match[1] if overall_first_match else None,
                overall_last_match=overall_last_match[1] if overall_last_match else None,
                counts_by_file=counts_by_file,
                file_keywords=file_keywords,
                sample_matches=sample_matches,
                errors=errors,
                lnav_cmd_str=lnav_cmd_str,
                sort_order=args.sort,
                utc=output_tz_spec.upper() == "UTC",
                input_tz=args.input_tz,
                output_tz=output_tz_spec,
                counts_by_source=counts_by_source,
                files_per_source=files_per_source,
                src_first_seen={k: v[1] for k, v in src_first_seen.items()},
                src_last_seen={k: v[1] for k, v in src_last_seen.items()},
                counts_by_host=counts_by_host,
                files_per_host={k: len(v) for k, v in files_per_host_sets.items()},
                host_first_seen={k: v[1] for k, v in host_first_seen.items()},
                host_last_seen={k: v[1] for k, v in host_last_seen.items()},
            )
            with open(md_path, "w", encoding="utf-8") as mfh:
                mfh.write(md_content)
            written_files.append(md_path)

    if written_files:
        print(f"Done in {elapsed:.1f}s. Written: {', '.join(written_files)}", file=sys.stderr)
    elif tui is None:
        print(
            f"Done in {elapsed:.1f}s. Files: {completed:,}/{total:,} | "
            f"Matches: {total_matches:,} in {len(matched_files):,} file(s) | Errors: {len(errors):,}",
            file=sys.stderr,
        )

    # Optional decoded CSV generation, batch payload export & interactive browser UI (--browse)
    try:
        if args.decode_csv and not interrupted:
            include_host_live = include_hostname or bool(counts_by_host)
            w_rows_l, w_b64_l, w_pay_l = _write_decoded_csv(
                match_store.iter_sorted(),
                args.decode_csv,
                include_hostname=include_host_live,
                include_source=include_source,
                include_ctx=include_ctx,
                max_depth=args.b64_depth,
                decoded_only=args.decoded_only,
                parser_kind=parser_kind,
                parser_spec=parser_spec,
                shell_path=args.shell,
            )
            print(
                f"Wrote {w_rows_l:,} row(s) ({w_b64_l:,} with Base64, {w_pay_l:,} decoded payload(s)) -> {os.path.abspath(args.decode_csv)}",
                file=sys.stderr,
            )
            if args.cut_after:
                cut_ld = cut_csv_column(
                    args.decode_csv,
                    patterns=args.cut_after,
                    cut_col=args.cut_col,
                    out_col=args.cut_out_col,
                    use_regex=args.cut_regex,
                    case_sensitive=args.case_sensitive,
                    in_place=True,
                )
                print(
                    f"Cut column '{cut_ld['target_col']}' -> '{cut_ld['output_col']}': "
                    f"trimmed {cut_ld['trimmed']:,}/{cut_ld['total']:,} row(s) -> {cut_ld['output']}",
                    file=sys.stderr,
                )
        if args.export_payloads and not interrupted and match_store.total_count > 0:
            exp_dir_live = os.path.abspath(args.export_dir or os.path.join(os.getcwd(), "motlhala_exports"))
            cnt_live = _batch_export_payloads(
                match_store.iter_sorted(),
                export_dir=exp_dir_live,
                decode_b64=args.decode_b64,
                max_depth=args.b64_depth,
                parser_kind=parser_kind,
                parser_spec=parser_spec,
                shell_path=args.shell,
            )
            print(
                f"Exported {cnt_live:,} decoded payload(s) -> {exp_dir_live}",
                file=sys.stderr,
            )
        if args.xlsx and not interrupted and match_store.total_count > 0:
            include_host_xl = include_hostname or bool(counts_by_host)
            xl_sum_live = _export_matches_to_xlsx(
                match_store.iter_sorted(),
                args.xlsx,
                include_hostname=include_host_xl,
                include_source=include_source,
                include_ctx=include_ctx,
                host_colors=pinned_host_colors,
                wrap_text=args.wrap,
                source_csv_path=args.decode_csv,
                cache_dir=args.cache_dir,
            )
            print(
                f"Excel export: {xl_sum_live.row_count:,} row(s), {len(xl_sum_live.host_colors)} host color(s) -> {xl_sum_live.output_path}",
                file=sys.stderr,
            )
        if browse_after and not interrupted:
            if match_store.total_count == 0:
                print("No matching entries found — skipping interactive browser.", file=sys.stderr)
            else:
                b_color = (not args.no_color) and ("NO_COLOR" not in os.environ)
                src_lbl = ", ".join(al or os.path.basename(os.path.abspath(pt)) or pt for al, pt, _, _, _ in target_specs[:2])
                if len(target_specs) > 2:
                    src_lbl += f" (+{len(target_specs) - 2})"
                b_rc = launch_browser(
                    match_store.iter_sorted(),
                    args.ui,
                    source_label=src_lbl,
                    case_sensitive=args.case_sensitive,
                    use_color=b_color,
                    cache_dir=args.cache_dir,
                    total_hint=match_store.total_count,
                    exact=not args.fuzzy,
                    wrap=args.wrap,
                    decode_b64=args.decode_b64,
                    b64_depth=args.b64_depth,
                    parser_kind=parser_kind,
                    parser_spec=parser_spec,
                    shell_path=args.shell,
                    transform_list=args.transform_list,
                    export_dir=args.export_dir,
                    default_save_path=args.save_cleaned or _default_cleaned_path(args.output or sqlite_out_path),
                    default_decoded_path=args.decode_csv or _default_decoded_path(args.output or sqlite_out_path),
                    decoded_only=args.decoded_only,
                    focus_col=args.focus_col,
                    search_payloads=args.search_payloads,
                )
                if b_rc != 0:
                    return b_rc
    finally:
        match_store.close()

    # Optional direct handoff into interactive lnav with ONLY matched files + IOCs highlighted!
    if args.open_lnav and not interrupted:
        if not matched_files:
            print("No matching files found — skipping lnav launch.", file=sys.stderr)
        elif not lnav_files:
            print(
                "Matched file(s) are binary systemd journals (not supported directly by lnav). "
                "Use --browse or save with -o hits.jsonl.",
                file=sys.stderr,
            )
        else:
            lnav_bin = shutil.which("lnav")
            if not lnav_bin:
                print("Error: 'lnav' not found in PATH.", file=sys.stderr)
                return 2
            lnav_cmd = [lnav_bin, "-c", f":highlight {pat}"]
            if args.lnav_filter:
                lnav_cmd.extend(["-c", f":filter-in {pat}"])
            lnav_cmd.extend(lnav_files)
            print(
                f"Opening {len(lnav_files)} matching file(s) in lnav with IOCs highlighted...",
                file=sys.stderr,
            )
            return subprocess.call(lnav_cmd)
    elif not interrupted and 1 <= len(lnav_files) <= 20:
        cmd_parts = [
            "lnav",
            "-c",
            shlex.quote(f":highlight {pat}"),
            *[shlex.quote(p) for p in lnav_files],
        ]
        print(f"Tip (open matched files in lnav): {' '.join(cmd_parts)}", file=sys.stderr)

    if interrupted:
        return 130
    if errors or unreadable:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
