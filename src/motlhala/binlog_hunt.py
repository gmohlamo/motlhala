#!/usr/bin/env python3
"""Threat-hunting analyzer for MySQL/MariaDB binary logs.

Iterates through a folder of MySQL binary logs in parallel (with a live TUI) and
produces structured JSON, JSONL, or CSV reports covering:
  1. New user creation events (MySQL CREATE USER/GRANT, mysql.user, application user tables, audit_log CEF)
  2. Credential & privilege changes (ALTER USER, SET PASSWORD, GRANT/REVOKE, user/credential/key_pair/cypher/role tables, audit_log CEF)
  3. File read/write attempts (INTO OUTFILE/DUMPFILE, LOAD_FILE, LOAD DATA INFILE, INSTALL PLUGIN, log_file changes, file/script tables & CEF)
  4. Authenticated IP addresses and associated users (both event stream and deduplicated IP <-> user stats)
  5. Custom keyword / regex search reporting the exact SQL/row operation (SELECT, INSERT, UPDATE, MODIFY, DELETE, etc.)
"""

from __future__ import annotations

import argparse
import base64
from collections import deque
import csv
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import gzip
import ipaddress
import json
import multiprocessing
import os
import queue
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from typing import (
    BinaryIO,
    Callable,
    Deque,
    Dict,
    Iterable,
    List,
    Optional,
    Sequence,
    Set,
    Tuple,
)

if __package__:
    from . import payloads as _payloads
else:
    _pkg_dir = os.path.dirname(os.path.abspath(__file__))
    if _pkg_dir not in sys.path:
        sys.path.insert(0, _pkg_dir)
    import payloads as _payloads  # type: ignore[no-redef]

BINLOG_MAGIC = b"\xfe\x62\x69\x6e"
ENCRYPTED_BINLOG_MAGIC = b"\xfd\x62\x69\x6e"
GZIP_MAGIC = b"\x1f\x8b"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
MAX_STORED_COL_BYTES = 65_536
MAX_QUERY_B64_RAW_BYTES = 65_536
LARGE_COL_CHUNK_BYTES = 262_144
LARGE_COL_OVERLAP = 4096
BYTE_PREFILTER_BATCH_SIZE = 64

COMMON_MYSQLBINLOG_PATHS = (
    "/usr/bin/mysqlbinlog",
    "/usr/local/bin/mysqlbinlog",
    "/usr/local/mysql/bin/mysqlbinlog",
    "/opt/mysql/bin/mysqlbinlog",
)

TS_FORMAT_PRESETS = {
    "default": "%Y-%m-%d %H:%M:%S",
    "sql": "%Y-%m-%d %H:%M:%S",
    "iso": "%Y-%m-%dT%H:%M:%S",
    "date": "%Y-%m-%d",
    "epoch": "epoch",
    "raw": "raw",
}


def resolve_ts_format(spec: str) -> str:
    low = spec.strip().lower()
    if low in TS_FORMAT_PRESETS:
        return TS_FORMAT_PRESETS[low]
    datetime(2026, 1, 2, 3, 4, 5).strftime(spec)
    return spec


def parse_user_datetime(text: str, is_end: bool = False) -> datetime:
    s = text.strip().replace("T", " ").replace("/", "-")
    for fmt, end_pad in (
        ("%Y-%m-%d", (23, 59, 59)),
        ("%Y-%m-%d %H:%M", (None, None, 59)),
        ("%Y-%m-%d %H:%M:%S", None),
    ):
        try:
            dt = datetime.strptime(s, fmt)
            if is_end and end_pad is not None:
                h, m, sec = end_pad
                dt = dt.replace(
                    hour=dt.hour if h is None else h,
                    minute=dt.minute if m is None else m,
                    second=dt.second if sec is None else sec,
                )
            return dt
        except ValueError:
            continue
    raise ValueError(
        f"Invalid date/time {text!r}. Use YYYY-MM-DD, 'YYYY-MM-DD HH:MM', or 'YYYY-MM-DD HH:MM:SS'."
    )


def parse_binlog_header_dt(raw_ts: str) -> Optional[datetime]:
    if not raw_ts:
        return None
    try:
        return datetime.strptime(" ".join(raw_ts.split()), "%y%m%d %H:%M:%S")
    except ValueError:
        return None


def format_binlog_ts(raw_ts: str, dt: Optional[datetime], ts_format: str) -> str:
    if not raw_ts and dt is None:
        return ""
    if ts_format == "raw":
        return raw_ts
    if dt is None:
        dt = parse_binlog_header_dt(raw_ts)
    if dt is None:
        return raw_ts
    if ts_format == "epoch":
        return str(int(dt.timestamp()))
    return dt.strftime(ts_format)

# Byte-level hot-loop regexes
RE_TS = re.compile(rb"^#(\d{6}\s+\d{1,2}:\d{2}:\d{2})\b")
RE_POS = re.compile(rb"^# at (\d+)\b")
RE_THREAD_ID = re.compile(rb"\bthread_id=(\d+)\b")
RE_PSEUDO_THREAD_ID = re.compile(rb"^\s*SET\s+@@(?:SESSION\.)?PSEUDO_THREAD_ID\s*=\s*(\d+)", re.IGNORECASE)
RE_ROW_HEADER = re.compile(
    rb"^### (INSERT INTO|UPDATE|DELETE FROM)\s+(?:`([^`]+)`\.)?`([^`]+)`\s*$"
)
RE_COL_ASSIGN = re.compile(rb"^###\s+@(\d+)=(.*)$")
RE_VV_COMMENT = re.compile(
    rb"\s+/\*\s+[^*]*\bmeta=\d+\s+nullable=[01][^*]*\*/$"
)
RE_USE_DB = re.compile(rb"^\s*use\s+`?([^`;\s/]+)`?", re.IGNORECASE)
RE_NATURAL_SPLIT = re.compile(r"(\d+)")
RE_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
RE_MYSQL_ESCAPE = re.compile(rb"\\(x[0-9a-fA-F]{2}|[\\'\"nrt0bZ])")
MYSQL_SIMPLE_ESCAPES = {
    b"\\": b"\\",
    b"'": b"'",
    b'"': b'"',
    b"n": b"\n",
    b"r": b"\r",
    b"t": b"\t",
    b"0": b"\x00",
    b"b": b"\x08",
    b"Z": b"\x1a",
}

STMT_BOILERPLATE_PREFIXES = (
    b"SET TIMESTAMP=",
    b"SET @@",
    b"SET INSERT_ID=",
    b"SET PSEUDO_THREAD_ID=",
    b"BEGIN",
    b"COMMIT",
    b"ROLLBACK",
    b"DELIMITER",
    b"/*!",
)

# Watched application & MySQL tables
AUDIT_TABLES = {"audit_log"}
USER_TABLES = {"user"}
CREDENTIAL_TABLES = {
    "account_credential",
    "key_pair",
    "cypher",
    "cypher_item",
    "oauth_access_token",
    "user_api_token",
    "access_token",
    "user_role",
    "role_permission",
    "account_integration",
    "identity_source",
    "global_priv",
}
FILE_TABLES = {
    "file_content",
    "file_template",
    "script_template",
    "storage_bucket_file",
}
ALL_WATCHED_TABLES = AUDIT_TABLES | USER_TABLES | CREDENTIAL_TABLES | FILE_TABLES

# SQL statement detectors
RE_SQL_CREATE_USER = re.compile(r"^\s*CREATE\s+USER\b", re.IGNORECASE)
RE_SQL_GRANT_IDENTIFIED = re.compile(r"^\s*GRANT\b[\s\S]*?\bIDENTIFIED\s+BY\b", re.IGNORECASE)
RE_SQL_CRED_STMT = re.compile(
    r"^\s*(?:ALTER\s+USER|SET\s+PASSWORD|GRANT|REVOKE|RENAME\s+USER)\b",
    re.IGNORECASE,
)
RE_SQL_FILE_WRITE = re.compile(
    r"\bINTO\s+(?:OUTFILE|DUMPFILE)\b|"
    r"\bSET\s+(?:GLOBAL|PERSIST)\s+(?:general_log_file|slow_query_log_file|log_error)\b",
    re.IGNORECASE,
)
RE_SQL_FILE_READ = re.compile(
    r"\bLOAD_FILE\s*\(|\bLOAD\s+DATA\s+(?:LOCAL\s+)?INFILE\b|"
    r"\bINSTALL\s+(?:PLUGIN|COMPONENT)\b|\bCREATE\s+(?:AGGREGATE\s+)?FUNCTION\b[\s\S]*?\bSONAME\b",
    re.IGNORECASE,
)

# CEF parsing helpers
RE_CEF_SRC = re.compile(
    r"(?:^|\s)(?:src|shost|dvc|clientIp)=([^\r\n]+?)(?=\s+(?:[A-Za-z0-9_]+(?:=|:\s))|$)"
)
RE_CEF_SUSER = re.compile(
    r"(?:^|\s)(?:suser|username|user)=([^\r\n]+?)(?=\s+[A-Za-z0-9_]+(?:=|:\s)|$)"
)
RE_CEF_FULLNAME = re.compile(
    r"(?:^|\s)fullName:\s*([^\r\n]+?)(?=\s+[A-Za-z0-9_]+(?:=|:\s)|$)"
)
RE_CEF_SUID = re.compile(r"(?:^|\s)suid=(\S+)")
RE_CEF_CN1_USER = re.compile(r"(?:^|\s)cn1=(\S+)\s+cn1Label=User\s+Id\b", re.IGNORECASE)
RE_CEF_REQ_METHOD = re.compile(r"(?:^|\s)requestMethod=([A-Z]+)")
RE_CEF_REQUEST = re.compile(r"(?:^|\s)(?:request|requestUri|uri|url)=(\S+)")
RE_CEF_CS2 = re.compile(
    r"(?:^|\s)cs2=([^\r\n]+?)(?=\s+[A-Za-z0-9_]+(?:=|:\s)|$)"
)
RE_CEF_MSG_USER = re.compile(
    r"(?:unknown\s+user|user\s+not\s+found|invalid\s+user|no\s+such\s+user|account\s+not\s+found)"
    r"[:\s'\"]+([A-Za-z0-9._@\\-]{1,80})|"
    r"\buser\s+['\"]([A-Za-z0-9._@\\-]{1,80})['\"]\s+(?:not\s+found|does\s+not\s+exist|unknown|invalid)",
    re.IGNORECASE,
)

RE_CEF_USER_CREATE = re.compile(
    r"\b(?:user\s+created|users#(?:save|create)|createuser|user_created|account\s+created)\b",
    re.IGNORECASE,
)
RE_CEF_CRED_CHANGE = re.compile(
    r"\b(?:password|credential|key[_\s-]?pair|keypair|cypher|secret|api[_\s-]?key|"
    r"access[_\s-]?token|oauth|mfa|2fa|two[_\s-]?factor|role[_\s-]?(?:updated|assigned|created|deleted)|"
    r"permission|users#update|profile#password|reset\s+password|change\s+password)\b",
    re.IGNORECASE,
)
RE_CEF_FILE_ACTIVITY = re.compile(
    r"\b(?:file[_\s-]?(?:upload|download|read|write|create|delete|template|content)|"
    r"file-templates|script[_\s-]?(?:upload|download|template|created|updated)|"
    r"export|import|backup\s+download|cypher#(?:get|read|write|save)|"
    r"/etc/(?:passwd|shadow|sudoers)|\.ssh/|authorized_keys)\b",
    re.IGNORECASE,
)
RE_CEF_AUTH_EVENT = re.compile(
    r"\b(?:successful\s+login|failed\s+login|unsuccessful\s+login|"
    r"login\s+(?:success|failed|failure|attempt|error)|"
    r"user\s+log(?:in|ged\s+in|out)|authentication|authenticate|auth\s+fail(?:ed|ure)?|"
    r"oauth\s+token|sso\s+login|saml\s+login|ldap\s+login|"
    r"invalid\s+(?:login|credentials|password|user|account)|"
    r"bad\s+(?:credentials|password|login)|"
    r"unknown\s+(?:user|account)|user\s+not\s+found|account\s+not\s+found|"
    r"no\s+such\s+user|non-?existent\s+user|account\s+locked)\b",
    re.IGNORECASE,
)
RE_CEF_AUTH_FAIL = re.compile(
    r"\b(?:failed|failure|unsuccessful|invalid|bad|denied|locked|unauthorized|"
    r"rejected|unknown|not\s+found|no\s+such|non-?existent|does\s+not\s+exist|error)\b",
    re.IGNORECASE,
)
RE_CEF_AUTH_SUCCESS = re.compile(
    r"\b(?:successful|success|logged\s+in|authenticated)\b",
    re.IGNORECASE,
)
RE_CEF_UNKNOWN_USER = re.compile(
    r"\b(?:unknown\s+(?:user|account)|user\s+not\s+found|account\s+not\s+found|"
    r"invalid\s+(?:user|account)|no\s+such\s+user|non-?existent\s+user|"
    r"does\s+not\s+exist|unrecognized\s+user)\b",
    re.IGNORECASE,
)
RE_EMAIL_OR_USER = re.compile(r"^[A-Za-z0-9._%+-]+(?:@[A-Za-z0-9.-]+\.[A-Za-z]{2,})?$")

ColVal = Tuple[bool, Optional[bytes]]
# (pos_bytes, users_c, creds_c, files_c, auth_c, kw_c, ts_now)
ProgressCallback = Callable[[int, int, int, int, int, int, str], None]


_DC_SLOTS_KW: Dict[str, bool] = {"slots": True} if sys.version_info >= (3, 10) else {}


@dataclass(**_DC_SLOTS_KW)
class HuntEvent:
    category: str  # user_created, credential_change, file_activity, auth_event, keyword_match
    subcategory: str
    operation: str  # INSERT, UPDATE, DELETE, SELECT, MODIFY, CREATE USER, ALTER USER, etc.
    source: str  # sql_stmt, db_row, audit_log_cef, rows_query
    file: str
    ts: str
    pos: str
    table: str = ""
    row_id: str = ""
    user: str = ""
    user_id: str = ""
    ips: List[str] = field(default_factory=list)
    keyword: str = ""
    detail: str = ""
    thread_id: str = ""
    query_b64: str = ""

    def to_dict(self) -> Dict[str, object]:
        return {
            "type": "event",
            "category": self.category,
            "subcategory": self.subcategory,
            "operation": self.operation,
            "source": self.source,
            "file": self.file,
            "ts": self.ts,
            "pos": self.pos,
            "table": self.table,
            "row_id": self.row_id,
            "user": self.user,
            "user_id": self.user_id,
            "ips": self.ips,
            "keyword": self.keyword,
            "detail": self.detail,
            "thread_id": self.thread_id,
            "query_b64": self.query_b64,
        }

    def to_csv_row(self) -> List[str]:
        return [
            self.category,
            self.subcategory,
            self.operation,
            self.source,
            self.file,
            self.ts,
            self.pos,
            self.table,
            self.row_id,
            self.user,
            self.user_id,
            ";".join(self.ips),
            self.keyword,
            self.detail,
            self.thread_id,
            self.query_b64,
        ]


CSV_EVENT_HEADERS = [
    "category",
    "subcategory",
    "operation",
    "source",
    "file",
    "ts",
    "pos",
    "table",
    "row_id",
    "user",
    "user_id",
    "ips",
    "keyword",
    "detail",
    "thread_id",
    "query_b64",
]

CSV_AUTH_HEADERS = [
    "ip",
    "user",
    "user_id",
    "success_count",
    "failure_count",
    "other_count",
    "first_seen",
    "last_seen",
]

CSV_ALERT_HEADERS = [
    "severity",
    "alert_type",
    "pattern",
    "did_spray",
    "did_brute_force",
    "ip",
    "user",
    "user_id",
    "failure_count",
    "burst_failures",
    "unknown_user_failures",
    "success_count",
    "distinct_attempted_users",
    "max_failures_single_user",
    "distinct_ips",
    "attempted_users",
    "unknown_attempted_users",
    "compromised_users",
    "ips",
    "urls",
    "first_seen",
    "last_seen",
    "detail",
]


@dataclass(**_DC_SLOTS_KW)
class AuthRecord:
    """Compact per-auth-event record used for chronological brute-force, spray & multi-IP correlation."""

    epoch: float
    ts: str
    outcome: str  # "success", "failure", "other"
    client_ip: str  # Originating client IP (leftmost IP in X-Forwarded-For / src=)
    all_ips: Tuple[str, ...]
    user: str
    user_id: str
    url: str
    req_method: str
    event_name: str
    file: str
    pos: str
    unknown_user_explicit: bool = False


@dataclass(**_DC_SLOTS_KW)
class AuthAggregate:
    ip: str
    user: str
    user_id: str
    success_count: int = 0
    failure_count: int = 0
    other_count: int = 0
    first_seen: str = ""
    last_seen: str = ""
    first_epoch: float = 0.0
    last_epoch: float = 0.0

    def merge(self, other: "AuthAggregate") -> None:
        self.success_count += other.success_count
        self.failure_count += other.failure_count
        self.other_count += other.other_count
        if other.first_seen:
            if not self.first_seen or (
                other.first_epoch and (not self.first_epoch or other.first_epoch < self.first_epoch)
            ) or (not other.first_epoch and other.first_seen < self.first_seen):
                self.first_seen = other.first_seen
                self.first_epoch = other.first_epoch
        if other.last_seen:
            if not self.last_seen or (
                other.last_epoch and (not self.last_epoch or other.last_epoch > self.last_epoch)
            ) or (not other.last_epoch and other.last_seen > self.last_seen):
                self.last_seen = other.last_seen
                self.last_epoch = other.last_epoch

    def to_dict(self) -> Dict[str, object]:
        return {
            "ip": self.ip,
            "user": self.user,
            "user_id": self.user_id,
            "success_count": self.success_count,
            "failure_count": self.failure_count,
            "other_count": self.other_count,
            "first_seen": self.first_seen,
            "last_seen": self.last_seen,
        }

    def to_csv_row(self) -> List[object]:
        return [
            self.ip,
            self.user,
            self.user_id,
            self.success_count,
            self.failure_count,
            self.other_count,
            self.first_seen,
            self.last_seen,
        ]


@dataclass
class FileHuntResult:
    path: str
    file_size: int = 0
    user_created_count: int = 0
    credential_change_count: int = 0
    file_activity_count: int = 0
    auth_event_count: int = 0
    auth_success_count: int = 0
    auth_failure_count: int = 0
    keyword_match_count: int = 0
    prefilter_skipped: bool = False
    op_counts: Dict[str, int] = field(default_factory=dict)
    keyword_counts: Dict[str, int] = field(default_factory=dict)
    auth_agg: Dict[Tuple[str, str, str], AuthAggregate] = field(default_factory=dict)
    auth_records: List[AuthRecord] = field(default_factory=list)
    events: List[HuntEvent] = field(default_factory=list)
    events_spill_path: Optional[str] = None
    error: Optional[str] = None


@dataclass
class HuntConfig:
    mysqlbinlog: str
    database: Optional[str]
    keywords: Tuple[Tuple[str, bool], ...]  # ((pattern_text, is_regex), ...)
    case_sensitive: bool
    use_vv: bool
    auth_summary_only: bool
    categories: Tuple[str, ...]
    prefilter: bool = True
    start_dt: Optional[datetime] = None
    end_dt: Optional[datetime] = None
    ts_format: str = "%Y-%m-%d %H:%M:%S"
    bf_threshold: int = 5
    bf_window_mins: int = 60
    spray_users: int = 3
    multi_ip_threshold: int = 2
    cache_dir: Optional[str] = None
    spill_threshold: int = 10_000
    search_payloads: bool = False
    b64_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH


@dataclass
class WorkerStatus:
    worker_id: int
    file_name: str = ""
    file_size: int = 0
    is_gzip: bool = False
    pos_bytes: int = 0
    user_created: int = 0
    cred_changes: int = 0
    file_activity: int = 0
    auth_events: int = 0
    keyword_matches: int = 0
    current_ts: str = ""
    phase: str = "idle"


def format_bytes(num_bytes: float) -> str:
    value = float(max(0.0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(value)} B"
            return f"{value:.1f} {unit}"
        value /= 1024.0
    return f"{value:.1f} TB"


def format_duration(seconds: float) -> str:
    sec = max(0, int(seconds))
    hours, rem = divmod(sec, 3600)
    minutes, secs = divmod(rem, 60)
    if hours > 0:
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"
    return f"{minutes:02d}:{secs:02d}"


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


class HuntTUI:
    UNICODE_SPINNER = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
    ASCII_SPINNER = ("|", "/", "-", "\\")

    def __init__(
        self,
        total_files: int,
        total_bytes: int,
        skipped_other: int,
        workers: int,
        output_desc: str,
        use_color: bool = True,
        use_unicode: bool = True,
        stream=None,
    ) -> None:
        self.total_files = total_files
        self.total_bytes = total_bytes
        self.skipped_other = skipped_other
        self.workers = workers
        self.output_desc = output_desc
        self.use_color = use_color
        self.use_unicode = use_unicode
        self.stream = stream if stream is not None else sys.stderr

        self.start_time = time.monotonic()
        self.completed_files = 0
        self.completed_bytes = 0
        self.user_created = 0
        self.cred_changes = 0
        self.file_activity = 0
        self.auth_events = 0
        self.auth_success = 0
        self.auth_failure = 0
        self.unique_ips = 0
        self.unique_users = 0
        self.keyword_matches = 0
        self.prefilter_skipped = 0
        self.error_count = 0
        self.alert_succ_bf = 0
        self.alert_spray_and_bf = 0
        self.alert_fail_bf = 0
        self.alert_multi_ip = 0

        self.worker_states: Dict[int, WorkerStatus] = {
            wid: WorkerStatus(worker_id=wid) for wid in range(1, workers + 1)
        }
        self.recent_highlights: Deque[Tuple[str, str]] = deque(maxlen=4)

        self._rendered_lines = 0
        self._spin_idx = 0
        self._cursor_hidden = False

    def _c(self, code: str, text: str) -> str:
        if not self.use_color:
            return text
        return f"\x1b[{code}m{text}\x1b[0m"

    def _bar(self, ratio: float, width: int) -> str:
        clamped = max(0.0, min(1.0, ratio))
        filled = int(round(clamped * width))
        f_ch, e_ch = ("█", "░") if self.use_unicode else ("#", "-")
        fill_str = self._c("36", f_ch * filled) if filled else ""
        empty_str = self._c("2", e_ch * (width - filled)) if filled < width else ""
        return f"[{fill_str}{empty_str}]"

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
            t_vis = visible_len(t_str)
            r_vis = visible_len(r_str)
            if r_str and (t_vis + r_vis + 5 > box_w):
                r_str = ""
                r_vis = 0
            if t_str and (t_vis + r_vis + (5 if r_str else 4) > box_w):
                max_t = max(4, box_w - r_vis - (5 if r_str else 4))
                t_str = f" {clip_ansi(title, max_t - 2)} "
                t_vis = visible_len(t_str)
            if t_str and r_str:
                mid = max(1, box_w - 4 - t_vis - r_vis)
                return (
                    self._c("2", left + hz)
                    + t_str
                    + self._c("2", hz * mid)
                    + r_str
                    + self._c("2", hz + right)
                )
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
        active_list = [
            w for w in self.worker_states.values() if w.phase != "idle" and w.file_name
        ]
        live_users = self.user_created + sum(w.user_created for w in active_list)
        live_creds = self.cred_changes + sum(w.cred_changes for w in active_list)
        live_files = self.file_activity + sum(w.file_activity for w in active_list)
        live_auth = self.auth_events + sum(w.auth_events for w in active_list)
        live_kw = self.keyword_matches + sum(w.keyword_matches for w in active_list)
        live_bytes = self.completed_bytes + sum(
            min(w.pos_bytes, w.file_size) if w.file_size > 0 else 0 for w in active_list
        )
        if final:
            live_bytes = self.total_bytes

        pct = (live_bytes / self.total_bytes) if self.total_bytes > 0 else (
            self.completed_files / self.total_files if self.total_files > 0 else 1.0
        )
        pct = max(0.0, min(1.0, pct))
        mb_per_s = live_bytes / elapsed

        if final:
            eta_str = "DONE"
        elif elapsed >= 0.5 and live_bytes > 0 and pct < 1.0:
            eta_sec = max(0, self.total_bytes - live_bytes) / max(1.0, mb_per_s)
            eta_str = f"ETA {format_duration(eta_sec)}"
        else:
            eta_str = "ETA --:--"

        frames = self.UNICODE_SPINNER if self.use_unicode else self.ASCII_SPINNER
        if final:
            icon = self._c("1;32", "✓" if self.use_unicode else "*")
        else:
            icon = self._c("36", frames[self._spin_idx % len(frames)])
            self._spin_idx += 1

        title = f"{icon} {self._c('1;36', 'MySQL/MariaDB Binlog Threat Hunter')}"
        right_tag = self._c("2", f"{format_duration(elapsed)} {sep} {eta_str}")

        bar_w = max(14, min(32, inner_w - 50))
        prog_line = (
            f"{self._c('1', 'Progress')} {self._bar(pct, bar_w)} "
            f"{self._c('1', f'{pct * 100:5.1f}%')} "
            f"{format_bytes(live_bytes)}/{format_bytes(self.total_bytes)} "
            f"{self._c('2', f'({format_bytes(mb_per_s)}/s)')}"
        )
        err_s = self._c("1;31", str(self.error_count)) if self.error_count else self._c("2", "0")
        skip_part = f"skipped: {self.prefilter_skipped:,} {sep} " if self.prefilter_skipped else ""
        files_line = (
            f"{self._c('1', 'Files')}    {self.completed_files:,}/{self.total_files:,} "
            f"{self._c('2', f'({skip_part}other: {self.skipped_other:,} {sep}')} err: {err_s}{self._c('2', ')')} "
            f"{self._c('2', sep)} {self._c('2', 'Out:')} {self.output_desc}"
        )
        events_line = (
            f"{self._c('1', 'Events')}   "
            f"Users+: {self._c('33' if live_users else '2', f'{live_users:,}')} "
            f"{self._c('2', sep)} Creds: {self._c('33' if live_creds else '2', f'{live_creds:,}')} "
            f"{self._c('2', sep)} Files: {self._c('1;31' if live_files else '2', f'{live_files:,}')} "
            f"{self._c('2', sep)} Keywords: {self._c('36' if live_kw else '2', f'{live_kw:,}')}"
        )
        auth_line = (
            f"{self._c('1', 'Auth')}     "
            f"Events: {self._c('36' if live_auth else '2', f'{live_auth:,}')} "
            f"{self._c('2', sep)} Unique IPs: {self._c('32' if self.unique_ips else '2', f'{self.unique_ips:,}')} "
            f"{self._c('2', sep)} Users: {self._c('32' if self.unique_users else '2', f'{self.unique_users:,}')} "
            f"{self._c('2', sep)} Fail: {self._c('33' if self.auth_failure else '2', f'{self.auth_failure:,}')}"
        )

        lines: List[str] = [
            border(tl, tr, title=title, right_tag=right_tag),
            row(prog_line),
            row(files_line),
            row(events_line),
            row(auth_line),
        ]

        if final and (self.alert_succ_bf or self.alert_spray_and_bf or self.alert_fail_bf or self.alert_multi_ip):
            sbf_s = self._c("1;31" if self.alert_succ_bf else "32", f"{self.alert_succ_bf:,}")
            both_s = self._c("1;31" if self.alert_spray_and_bf else "2", f"{self.alert_spray_and_bf:,}")
            fbf_s = self._c("33" if self.alert_fail_bf else "2", f"{self.alert_fail_bf:,}")
            mip_s = self._c("33" if self.alert_multi_ip else "2", f"{self.alert_multi_ip:,}")
            lines.append(
                row(
                    f"{self._c('1', 'Alerts')}   "
                    f"Succ-BF: {sbf_s} {self._c('2', sep)} "
                    f"Spray+BF: {both_s} {self._c('2', sep)} "
                    f"Fail-BF/Spray: {fbf_s} {self._c('2', sep)} "
                    f"Multi-IP: {mip_s}"
                )
            )

        if not final and active_list:
            max_w_rows = max(1, min(len(active_list), rows - 11))
            vis_workers = sorted(active_list, key=lambda x: x.worker_id)[:max_w_rows]
            name_w = min(max(len(w.file_name) for w in vis_workers), max(16, min(28, inner_w - 52)))
            lines.append(border(ml, mr, title=self._c("2", f"Active Workers ({len(active_list)}/{self.workers})")))
            for w in vis_workers:
                fname = w.file_name
                if len(fname) > name_w:
                    fname = ("…" if self.use_unicode else "~") + fname[-(name_w - 1) :]
                if w.is_gzip:
                    ts_p = f" @ {w.current_ts}" if w.current_ts else ""
                    detail = f"{self._c('36', 'gz')} {format_bytes(w.pos_bytes)} dec {self._c('2', f'({format_bytes(w.file_size)} gz){ts_p}')}"
                else:
                    wp = max(0.0, min(1.0, (w.pos_bytes / w.file_size) if w.file_size else 0.0))
                    ts_p = f" {self._c('2', '@ ' + w.current_ts)}" if w.current_ts else ""
                    detail = f"{self._bar(wp, 10)} {wp * 100:3.0f}% {format_bytes(w.pos_bytes)}/{format_bytes(w.file_size)}{ts_p}"
                lines.append(row(f" {self._c('36', f'W{w.worker_id:<2d}')} {fname:<{name_w}} {detail}"))
            hidden = len(active_list) - max_w_rows
            if hidden > 0:
                lines.append(row(self._c("2", f" ... +{hidden} more active worker(s)")))

        if self.recent_highlights:
            lines.append(border(ml, mr, title=self._c("2", "Recent Highlights")))
            for cat, summary in self.recent_highlights:
                col = "1;31" if cat == "file_activity" else ("33" if cat in ("user_created", "credential_change") else "36")
                lines.append(row(" " + self._c(col, summary)))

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


def find_mysqlbinlog(override: Optional[str]) -> Optional[str]:
    if override:
        if os.path.isfile(override) and os.access(override, os.X_OK):
            return override
        return shutil.which(override)
    found = shutil.which("mysqlbinlog")
    if found:
        return found
    for cand in COMMON_MYSQLBINLOG_PATHS:
        if os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


def classify_file(path: str) -> Tuple[str, Optional[str]]:
    try:
        with open(path, "rb") as fh:
            magic = fh.read(4)
    except OSError as exc:
        return "unreadable", str(exc)
    if magic == BINLOG_MAGIC:
        return "binlog", None
    if magic == ENCRYPTED_BINLOG_MAGIC:
        return "encrypted_binlog", None
    if magic[:2] == GZIP_MAGIC:
        try:
            with gzip.open(path, "rb") as gz:
                inner = gz.read(4)
            if inner == BINLOG_MAGIC:
                return "gzip_binlog", None
            if inner == ENCRYPTED_BINLOG_MAGIC:
                return "encrypted_binlog", None
        except (OSError, EOFError, gzip.BadGzipFile):
            return "other", None
    return "other", None


def discover_binlogs(
    paths: Iterable[str],
    recursive: bool,
    on_progress: Optional[Callable[[int, int, int], None]] = None,
) -> Tuple[List[Tuple[str, bool, int]], int, List[str], List[Tuple[str, str]]]:
    candidates: List[str] = []
    unreadable: List[Tuple[str, str]] = []
    for raw_path in paths:
        if not os.path.exists(raw_path):
            unreadable.append((raw_path, "Path does not exist"))
            continue
        if os.path.isfile(raw_path):
            candidates.append(raw_path)
        elif os.path.isdir(raw_path):
            if recursive:
                for root, dirs, filenames in os.walk(raw_path):
                    dirs.sort(key=natural_sort_key)
                    for fname in filenames:
                        candidates.append(os.path.join(root, fname))
            else:
                try:
                    with os.scandir(raw_path) as it:
                        for entry in it:
                            if entry.is_file():
                                candidates.append(entry.path)
                except OSError as exc:
                    unreadable.append((raw_path, str(exc)))
        else:
            unreadable.append((raw_path, "Unsupported path type"))

    seen: Set[str] = set()
    binlogs: List[Tuple[str, bool, int]] = []
    encrypted: List[str] = []
    skipped = 0
    total_bytes = 0
    last_cb = 0.0

    for idx, path in enumerate(sorted(candidates, key=natural_sort_key), 1):
        real = os.path.abspath(path)
        if real in seen:
            continue
        seen.add(real)
        kind, err = classify_file(path)
        if kind in ("binlog", "gzip_binlog"):
            try:
                sz = os.path.getsize(path)
            except OSError:
                sz = 0
            binlogs.append((path, kind == "gzip_binlog", sz))
            total_bytes += sz
        elif kind == "encrypted_binlog":
            encrypted.append(path)
        elif kind == "unreadable":
            unreadable.append((path, err or "Unreadable"))
        else:
            skipped += 1
        if on_progress is not None and (idx & 31) == 0:
            now = time.monotonic()
            if now - last_cb >= 0.1:
                last_cb = now
                on_progress(idx, len(binlogs), total_bytes)

    if on_progress is not None:
        on_progress(len(candidates), len(binlogs), total_bytes)
    return binlogs, skipped, encrypted, unreadable


def _replace_mysql_escape(m: re.Match[bytes]) -> bytes:
    tok = m.group(1)
    if tok.startswith(b"x"):
        return bytes([int(tok[1:], 16)])
    return MYSQL_SIMPLE_ESCAPES[tok]


def unescape_mysql_bytes(raw: bytes) -> str:
    return RE_MYSQL_ESCAPE.sub(_replace_mysql_escape, raw).decode("utf-8", errors="replace")


def _encode_query_b64(text: str) -> str:
    """Base64-encode a SQL statement or decoded row image, capped for bounded memory."""
    if not text:
        return ""
    raw = text.encode("utf-8", errors="replace")
    if len(raw) > MAX_QUERY_B64_RAW_BYTES:
        raw = raw[:MAX_QUERY_B64_RAW_BYTES]
    return base64.b64encode(raw).decode("ascii")


def extract_ips(text: str) -> List[str]:
    """Extract valid IPv4/IPv6 addresses from a CEF src= value or comma-separated list."""
    ips: List[str] = []
    seen: Set[str] = set()
    # Split on commas, whitespace, semicolons
    for token in re.split(r"[\s,;]+", text):
        tok = token.strip().strip("\"'()<>")
        if not tok:
            continue
        # Strip bracketed IPv6 with port: [2001:db8::1]:443
        if tok.startswith("["):
            end = tok.find("]")
            if end != -1:
                tok = tok[1:end]
        # Strip IPv4:port
        elif tok.count(":") == 1 and "." in tok:
            tok = tok.split(":", 1)[0]
        try:
            ip_obj = ipaddress.ip_address(tok)
            ip_s = str(ip_obj)
            if ip_s not in seen:
                seen.add(ip_s)
                ips.append(ip_s)
        except ValueError:
            continue
    return ips


def parse_cef_fields(cef: str, row_cols: Dict[int, ColVal]) -> Dict[str, object]:
    """Parse CEF header and key security/identity fields from an audit_log CEF string."""
    parts = cef.split("|", 7)
    sig_id = parts[4] if len(parts) > 4 else ""
    event_name = parts[5] if len(parts) > 5 else ""
    ext = parts[7] if len(parts) > 7 else ""

    ips: List[str] = []
    m_src = RE_CEF_SRC.search(ext)
    if m_src:
        ips = extract_ips(m_src.group(1))

    user = ""
    m_suser = RE_CEF_SUSER.search(ext)
    if m_suser:
        user = m_suser.group(1).strip().strip("\"'")
    if not user:
        m_fn = RE_CEF_FULLNAME.search(ext)
        if m_fn:
            user = m_fn.group(1).strip().strip("\"'")
    if not user:
        m_mu = RE_CEF_MSG_USER.search(f"{event_name} {ext}")
        if m_mu:
            user = (m_mu.group(1) or m_mu.group(2) or "").strip()

    user_id = ""
    m_suid = RE_CEF_SUID.search(ext)
    if m_suid:
        user_id = m_suid.group(1).strip()
    if not user_id:
        m_cn1 = RE_CEF_CN1_USER.search(ext)
        if m_cn1:
            user_id = m_cn1.group(1).strip()
    if not user_id:
        # audit_log rows often store user_id in @8 (numeric)
        v8 = row_cols.get(8)
        if v8 and not v8[0] and v8[1] and v8[1].isdigit():
            user_id = v8[1].decode("ascii")

    req_method = ""
    m_rm = RE_CEF_REQ_METHOD.search(ext)
    if m_rm:
        req_method = m_rm.group(1)

    req_url = ""
    m_req = RE_CEF_REQUEST.search(ext)
    if m_req:
        req_url = m_req.group(1)

    target_name = ""
    m_cs2 = RE_CEF_CS2.search(ext)
    if m_cs2:
        target_name = m_cs2.group(1).strip().strip("\"'")

    return {
        "sig_id": sig_id,
        "event_name": event_name,
        "ext": ext,
        "ips": ips,
        "user": user,
        "user_id": user_id,
        "req_method": req_method,
        "req_url": req_url,
        "target_name": target_name,
    }


def detect_sql_operation(sql_text: str) -> str:
    """Classify the primary SQL operation (SELECT, INSERT, UPDATE, MODIFY, DELETE, etc.)."""
    s = sql_text.lstrip()
    # Strip leading SQL comments /* ... */
    while s.startswith("/*"):
        end = s.find("*/")
        if end == -1:
            break
        s = s[end + 2 :].lstrip()
    up = s[:120].upper()

    if up.startswith("SELECT"):
        return "SELECT"
    if up.startswith("WITH"):
        if "DELETE" in up:
            return "DELETE"
        if "UPDATE" in up:
            return "UPDATE"
        if "INSERT" in up:
            return "INSERT"
        return "SELECT"
    if up.startswith("INSERT"):
        return "INSERT"
    if up.startswith("REPLACE"):
        return "REPLACE"
    if up.startswith("UPDATE"):
        return "UPDATE"
    if up.startswith("DELETE"):
        return "DELETE"
    if up.startswith("ALTER"):
        if re.match(r"^ALTER\s+USER\b", up):
            return "ALTER USER"
        if re.search(r"\bMODIFY\b", sql_text, re.IGNORECASE):
            return "MODIFY"
        return "ALTER"
    if up.startswith("CREATE"):
        if re.match(r"^CREATE\s+USER\b", up):
            return "CREATE USER"
        return "CREATE"
    if up.startswith("DROP"):
        return "DROP"
    if up.startswith("TRUNCATE"):
        return "TRUNCATE"
    if up.startswith("RENAME"):
        return "RENAME"
    if up.startswith("GRANT"):
        return "GRANT"
    if up.startswith("REVOKE"):
        return "REVOKE"
    if up.startswith("SET"):
        if re.match(r"^SET\s+PASSWORD\b", up):
            return "SET PASSWORD"
        return "SET"
    if up.startswith("LOAD DATA"):
        return "LOAD DATA"
    if up.startswith("INSTALL"):
        return "INSTALL"
    if up.startswith("CALL"):
        return "CALL"
    m = re.match(r"^([A-Z_]+)", up)
    return m.group(1) if m else "SQL"


def _col_display(val: Optional[ColVal], max_len: int = 120) -> str:
    if val is None:
        return "<omitted>"
    is_q, raw = val
    if raw is None:
        return "NULL"
    text = unescape_mysql_bytes(raw) if is_q else raw.decode("utf-8", errors="replace")
    if len(text) > max_len:
        text = text[: max_len - 3] + "..."
    return f"'{text}'" if is_q else text


def _extract_row_id(cols: Dict[int, ColVal]) -> str:
    v = cols.get(1)
    if v is None or v[1] is None:
        return ""
    return v[1].decode("utf-8", errors="replace")


def _extract_user_hint_from_row(db: str, cols: Dict[int, ColVal]) -> Tuple[str, str]:
    """Best-effort username & ID extraction from mysql.user or application user rows."""
    row_id = _extract_row_id(cols)
    if db.lower() == "mysql":
        # mysql.user: @1=Host, @2=User
        host = _col_display(cols.get(1), 64).strip("'")
        usr = _col_display(cols.get(2), 64).strip("'")
        return (f"{usr}@{host}" if usr and host else usr), ""
    # Application user table: scan early quoted string columns for username/email
    candidates: List[str] = []
    for idx in sorted(cols.keys()):
        if idx == 1:
            continue
        is_q, raw = cols[idx]
        if not is_q or not raw:
            continue
        s = unescape_mysql_bytes(raw).strip()
        if not s or len(s) > 80:
            continue
        # Skip password hashes (bcrypt/pbkdf2/sha256) and dates
        if s.startswith(("$2a$", "$2b$", "$2y$", "{bcrypt}", "20")) and len(s) >= 19:
            continue
        if re.fullmatch(r"[0-9a-fA-F]{32,128}", s):
            continue
        if RE_EMAIL_OR_USER.match(s):
            candidates.append(s)
            if len(candidates) >= 2:
                break
    return (candidates[0] if candidates else ""), row_id


def _compile_keyword_matchers(
    keywords: Tuple[Tuple[str, bool], ...], case_sensitive: bool
) -> List[Tuple[str, re.Pattern[str]]]:
    flags = 0 if case_sensitive else re.IGNORECASE
    out: List[Tuple[str, re.Pattern[str]]] = []
    for kw, is_regex in keywords:
        pat = kw if is_regex else re.escape(kw)
        out.append((kw, re.compile(pat, flags)))
    return out


def _regex_safe_for_byte_prefilter(pattern: str) -> bool:
    """Return False if a regex uses anchors/inline-flags/non-ASCII where raw-byte prefiltering could miss."""
    try:
        pattern.encode("ascii")
    except UnicodeEncodeError:
        return False
    # Anchors (^, $), inline global flags ((?i), etc.), or backreferences (\1) shouldn't use raw-line/file prefilter.
    if re.search(r"(?<!\\)[\^$]|\(\?[aiLmsux-]+[:)]|(?<!\\)\\[1-9]", pattern):
        return False
    return True


def _compile_keyword_bytes_prefilter(
    keywords: Tuple[Tuple[str, bool], ...], case_sensitive: bool
) -> Optional[List[re.Pattern[bytes]]]:
    if not keywords:
        return None
    flags = 0 if case_sensitive else re.IGNORECASE
    parts: List[bytes] = []
    for kw, is_regex in keywords:
        if is_regex:
            if not _regex_safe_for_byte_prefilter(kw):
                return None
            parts.append(b"(?:" + kw.encode("ascii") + b")")
        else:
            parts.append(re.escape(kw.encode("utf-8")))
    compiled: List[re.Pattern[bytes]] = []
    try:
        for i in range(0, len(parts), BYTE_PREFILTER_BATCH_SIZE):
            compiled.append(re.compile(b"|".join(parts[i : i + BYTE_PREFILTER_BATCH_SIZE]), flags))
        return compiled
    except re.error:
        return None


def _any_bytes_re_match(
    patterns: Optional[Sequence[re.Pattern[bytes]]], data: bytes
) -> bool:
    if patterns is None:
        return True
    return any(p.search(data) for p in patterns)


def _scan_bytes_for_keywords(
    raw_val: bytes,
    is_quoted: bool,
    kw_matchers: Sequence[Tuple[str, re.Pattern[str]]],
    kw_bytes_res: Optional[Sequence[re.Pattern[bytes]]],
    *,
    search_payloads: bool = False,
    b64_depth: int = _payloads.DEFAULT_MAX_B64_DEPTH,
) -> List[Tuple[str, str]]:
    """Scan small or multi-MB column payloads for keywords without decoding whole giant BLOBs."""
    if not kw_matchers:
        return []
    hits: List[Tuple[str, str]] = []
    seen_kws: Set[str] = set()

    def _check_decoded_text(text_val: str) -> None:
        if not search_payloads or len(seen_kws) >= len(kw_matchers):
            return
        if not _payloads.has_encoded_payload_hint(text_val):
            return
        dec_txt, _ = _payloads.extract_searchable_payload_text(text_val, max_depth=b64_depth)
        if not dec_txt:
            return
        for kw, pat in kw_matchers:
            if kw in seen_kws:
                continue
            dm = pat.search(dec_txt)
            if dm:
                seen_kws.add(kw)
                s0 = max(0, dm.start() - 60)
                e0 = min(len(dec_txt), dm.end() + 100)
                hits.append((kw, f"[decoded] {dec_txt[s0:e0]}"))

    if len(raw_val) <= LARGE_COL_CHUNK_BYTES:
        may_have_payload = search_payloads and _payloads.has_encoded_payload_hint_bytes(raw_val)
        raw_matched = _any_bytes_re_match(kw_bytes_res, raw_val)
        if not raw_matched and not may_have_payload:
            return hits
        text = unescape_mysql_bytes(raw_val) if is_quoted else raw_val.decode("utf-8", errors="replace")
        if raw_matched:
            for kw, pat in kw_matchers:
                m = pat.search(text)
                if m:
                    seen_kws.add(kw)
                    s0 = max(0, m.start() - 60)
                    e0 = min(len(text), m.end() + 100)
                    hits.append((kw, text[s0:e0]))
        if may_have_payload:
            _check_decoded_text(text)
        return hits

    step = max(1, LARGE_COL_CHUNK_BYTES - LARGE_COL_OVERLAP)
    n = len(raw_val)
    for pos in range(0, n, step):
        window = raw_val[pos : pos + LARGE_COL_CHUNK_BYTES]
        may_have_payload = search_payloads and _payloads.has_encoded_payload_hint_bytes(window)
        raw_matched = _any_bytes_re_match(kw_bytes_res, window)
        if not raw_matched and not may_have_payload:
            if pos + LARGE_COL_CHUNK_BYTES >= n:
                break
            continue
        text = unescape_mysql_bytes(window) if is_quoted else window.decode("utf-8", errors="replace")
        if raw_matched:
            for kw, pat in kw_matchers:
                if kw in seen_kws:
                    continue
                m = pat.search(text)
                if m:
                    seen_kws.add(kw)
                    s0 = max(0, m.start() - 60)
                    e0 = min(len(text), m.end() + 100)
                    hits.append((kw, text[s0:e0]))
        if may_have_payload:
            _check_decoded_text(text)
        if len(seen_kws) >= len(kw_matchers) or (pos + LARGE_COL_CHUNK_BYTES >= n):
            break
    return hits


def parse_hunt_stream(
    stream: BinaryIO,
    file_path: str,
    config: HuntConfig,
    file_size: int = 0,
    progress_cb: Optional[ProgressCallback] = None,
) -> FileHuntResult:
    """Single-pass streaming parser extracting threat-hunting telemetry from mysqlbinlog output."""
    result = FileHuntResult(path=file_path, file_size=file_size)
    file_name = os.path.basename(file_path)

    enabled_cats = set(config.categories)
    want_users = "user_created" in enabled_cats
    want_creds = "credential_change" in enabled_cats
    want_files = "file_activity" in enabled_cats
    want_auth = "auth_event" in enabled_cats
    want_kw = bool(config.keywords) and ("keyword_match" in enabled_cats)
    want_any_non_kw = want_users or want_creds or want_files or want_auth

    watched_tables_active: Set[str] = set()
    if want_auth or want_users or want_creds or want_files:
        watched_tables_active |= AUDIT_TABLES
    if want_users or want_creds:
        watched_tables_active |= USER_TABLES
    if want_creds:
        watched_tables_active |= CREDENTIAL_TABLES
    if want_files:
        watched_tables_active |= FILE_TABLES

    db_filter_lower = config.database.lower() if config.database else None
    kw_matchers = (
        _compile_keyword_matchers(config.keywords, config.case_sensitive)
        if want_kw
        else []
    )
    kw_bytes_res = (
        _compile_keyword_bytes_prefilter(config.keywords, config.case_sensitive)
        if want_kw
        else None
    )

    spill_fh: Optional[BinaryIO] = None
    spill_path: Optional[str] = None
    spill_threshold = max(0, int(config.spill_threshold))

    def _flush_events_to_disk() -> None:
        nonlocal spill_fh, spill_path
        if not result.events:
            return
        if spill_fh is None:
            tmpf = tempfile.NamedTemporaryFile(
                mode="wb",
                prefix="mh_binlog_w_",
                suffix=".jsonl",
                dir=config.cache_dir,
                delete=False,
            )
            spill_fh = tmpf
            spill_path = tmpf.name
        for ev_item in result.events:
            spill_fh.write(
                (json.dumps(ev_item.to_dict(), ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
            )
        result.events.clear()

    last_ts_line = b""
    last_pos_line = b""
    current_db = ""
    current_thread_id = ""
    last_rows_query = ""
    line_count = 0
    last_hb = time.monotonic()

    def current_ts_pos() -> Tuple[Optional[datetime], str, str]:
        raw_ts = ""
        dt: Optional[datetime] = None
        pos = ""
        if last_ts_line:
            m = RE_TS.match(last_ts_line)
            if m:
                raw_ts = m.group(1).decode("ascii", errors="replace")
                dt = parse_binlog_header_dt(raw_ts)
        if last_pos_line:
            m = RE_POS.match(last_pos_line)
            if m:
                pos = m.group(1).decode("ascii", errors="replace")
        return dt, format_binlog_ts(raw_ts, dt, config.ts_format), pos

    def in_date_range(dt: Optional[datetime]) -> bool:
        if config.start_dt is None and config.end_dt is None:
            return True
        if dt is None:
            return False
        if config.start_dt is not None and dt < config.start_dt:
            return False
        if config.end_dt is not None and dt > config.end_dt:
            return False
        return True

    def record_event(ev: HuntEvent, store_event: bool = True) -> None:
        result.op_counts[ev.operation] = result.op_counts.get(ev.operation, 0) + 1
        if ev.category == "user_created":
            result.user_created_count += 1
        elif ev.category == "credential_change":
            result.credential_change_count += 1
        elif ev.category == "file_activity":
            result.file_activity_count += 1
        elif ev.category == "auth_event":
            result.auth_event_count += 1
        elif ev.category == "keyword_match":
            result.keyword_match_count += 1
            result.keyword_counts[ev.keyword] = result.keyword_counts.get(ev.keyword, 0) + 1
        if store_event:
            result.events.append(ev)
            if spill_threshold > 0 and len(result.events) >= spill_threshold:
                _flush_events_to_disk()

    def record_auth_agg(
        ip: str, user: str, user_id: str, outcome: str, ts: str, dt: Optional[datetime]
    ) -> None:
        ep = dt.timestamp() if dt is not None else 0.0
        key = (ip, user, user_id)
        agg = result.auth_agg.get(key)
        if agg is None:
            agg = AuthAggregate(
                ip=ip,
                user=user,
                user_id=user_id,
                first_seen=ts,
                last_seen=ts,
                first_epoch=ep,
                last_epoch=ep,
            )
            result.auth_agg[key] = agg
        if outcome == "success":
            agg.success_count += 1
        elif outcome == "failure":
            agg.failure_count += 1
        else:
            agg.other_count += 1
        if ts:
            if not agg.first_seen or (ep and (not agg.first_epoch or ep < agg.first_epoch)):
                agg.first_seen = ts
                agg.first_epoch = ep
            if not agg.last_seen or (ep and (not agg.last_epoch or ep > agg.last_epoch)):
                agg.last_seen = ts
                agg.last_epoch = ep

    # Row-block state
    in_row = False
    collect_full_row = False  # True for watched tables; False for other tables (keyword-only fast path)
    row_op = ""
    row_db = ""
    row_tbl = ""
    row_full_tbl = ""
    row_dt: Optional[datetime] = None
    row_ts = ""
    row_pos = ""
    row_section = ""
    where_cols: Dict[int, ColVal] = {}
    set_cols: Dict[int, ColVal] = {}
    row_id_fast = ""
    row_kw_hits: List[Tuple[str, int, str, str]] = []  # (kw, col_idx, section, snippet)
    row_thread_id = ""
    row_orig_query = ""
    row_query_lines: List[bytes] = []
    row_query_bytes = 0
    row_query_truncated = False

    # Statement accumulator
    in_binlog_b64 = False
    stmt_chunks: List[bytes] = []
    stmt_len = 0
    stmt_dt: Optional[datetime] = None
    stmt_ts = ""
    stmt_pos = ""
    stmt_thread_id = ""

    def _append_row_query_line(raw_line_b: bytes) -> None:
        nonlocal row_query_bytes, row_query_truncated
        clean_b = RE_VV_COMMENT.sub(b"", raw_line_b[4:].rstrip(b"\r\n"))
        if row_query_bytes < MAX_QUERY_B64_RAW_BYTES:
            rem = MAX_QUERY_B64_RAW_BYTES - row_query_bytes
            if len(clean_b) > rem:
                row_query_lines.append(clean_b[:rem])
                row_query_bytes = MAX_QUERY_B64_RAW_BYTES
                row_query_truncated = True
            else:
                row_query_lines.append(clean_b)
                row_query_bytes += len(clean_b) + 1
        else:
            row_query_truncated = True

    def run_keyword_check_on_text(
        text: str,
        operation: str,
        source: str,
        ts: str,
        pos: str,
        table: str = "",
        row_id: str = "",
        thread_id: str = "",
        query_b64: str = "",
    ) -> None:
        if not kw_matchers:
            return
        matched_kws: Set[str] = set()
        for kw, pat in kw_matchers:
            m = pat.search(text)
            if m:
                matched_kws.add(kw)
                start = max(0, m.start() - 80)
                end = min(len(text), m.end() + 120)
                snippet = re.sub(r"\s+", " ", text[start:end]).strip()
                record_event(
                    HuntEvent(
                        category="keyword_match",
                        subcategory="text_match",
                        operation=operation,
                        source=source,
                        file=file_name,
                        ts=ts,
                        pos=pos,
                        table=table,
                        row_id=row_id,
                        keyword=kw,
                        detail=snippet,
                        thread_id=thread_id,
                        query_b64=query_b64,
                    )
                )
        if config.search_payloads and len(matched_kws) < len(kw_matchers):
            dec_txt, _ = _payloads.extract_searchable_payload_text(text, max_depth=config.b64_depth)
            if dec_txt:
                for kw, pat in kw_matchers:
                    if kw in matched_kws:
                        continue
                    dm = pat.search(dec_txt)
                    if dm:
                        matched_kws.add(kw)
                        start = max(0, dm.start() - 80)
                        end = min(len(dec_txt), dm.end() + 120)
                        snippet = re.sub(r"\s+", " ", dec_txt[start:end]).strip()
                        record_event(
                            HuntEvent(
                                category="keyword_match",
                                subcategory="decoded_payload_match",
                                operation=operation,
                                source=source,
                                file=file_name,
                                ts=ts,
                                pos=pos,
                                table=table,
                                row_id=row_id,
                                keyword=kw,
                                detail=f"[decoded] {snippet}",
                                thread_id=thread_id,
                                query_b64=query_b64,
                            )
                        )

    def analyze_audit_cef_row(
        cols: Dict[int, ColVal],
        op: str,
        ts: str,
        dt: Optional[datetime],
        pos: str,
        full_tbl: str,
        thread_id: str = "",
        query_b64: str = "",
    ) -> None:
        cef_str: Optional[str] = None
        for _, (is_q, raw) in cols.items():
            if is_q and raw and raw.startswith(b"CEF:0|"):
                cef_str = unescape_mysql_bytes(raw)
                break
        if not cef_str:
            return

        info = parse_cef_fields(cef_str, cols)
        sig_id = str(info["sig_id"])
        event_name = str(info["event_name"])
        ext = str(info["ext"])
        ips = list(info["ips"])  # type: ignore[arg-type]
        user = str(info["user"])
        user_id = str(info["user_id"])
        req_method = str(info["req_method"])
        req_url = str(info["req_url"])
        row_id = _extract_row_id(cols)
        header_and_url = f"{sig_id} {event_name} {req_url}"

        # 1. Authentication events + IP <-> User extraction (including unknown-user attempts!)
        auth_scan_text = f"{header_and_url} {ext}"
        if want_auth and RE_CEF_AUTH_EVENT.search(auth_scan_text):
            explicit_unknown = bool(RE_CEF_UNKNOWN_USER.search(auth_scan_text))
            if explicit_unknown or RE_CEF_AUTH_FAIL.search(header_and_url) or (
                not RE_CEF_AUTH_SUCCESS.search(header_and_url) and RE_CEF_AUTH_FAIL.search(ext)
            ):
                outcome = "failure"
                result.auth_failure_count += 1
            elif RE_CEF_AUTH_SUCCESS.search(header_and_url):
                outcome = "success"
                result.auth_success_count += 1
            else:
                outcome = "other"

            if ips:
                for ip in ips:
                    record_auth_agg(ip, user, user_id, outcome, ts, dt)
            else:
                record_auth_agg("<no-ip>", user, user_id, outcome, ts, dt)

            # Record compact timeline entry using leftmost IP as originating client IP (X-Forwarded-For safe).
            result.auth_records.append(
                AuthRecord(
                    epoch=dt.timestamp() if dt is not None else 0.0,
                    ts=ts,
                    outcome=outcome,
                    client_ip=ips[0] if ips else "<no-ip>",
                    all_ips=tuple(ips),
                    user=user,
                    user_id=user_id,
                    url=req_url,
                    req_method=req_method,
                    event_name=event_name,
                    file=file_name,
                    pos=pos,
                    unknown_user_explicit=explicit_unknown,
                )
            )

            sub_auth = f"auth_{outcome}_unknown_user" if (outcome == "failure" and (explicit_unknown or not user_id)) else f"auth_{outcome}"
            record_event(
                HuntEvent(
                    category="auth_event",
                    subcategory=sub_auth,
                    operation=op,
                    source="audit_log_cef",
                    file=file_name,
                    ts=ts,
                    pos=pos,
                    table=full_tbl,
                    row_id=row_id,
                    user=user,
                    user_id=user_id,
                    ips=ips,
                    detail=cef_str[:500],
                    thread_id=thread_id,
                    query_b64=query_b64,
                ),
                store_event=not config.auth_summary_only,
            )

        # 2. User creation in audit_log CEF
        if want_users and RE_CEF_USER_CREATE.search(header_and_url):
            record_event(
                HuntEvent(
                    category="user_created",
                    subcategory="audit_cef_user_create",
                    operation=op,
                    source="audit_log_cef",
                    file=file_name,
                    ts=ts,
                    pos=pos,
                    table=full_tbl,
                    row_id=row_id,
                    user=user,
                    user_id=user_id,
                    ips=ips,
                    detail=cef_str[:500],
                    thread_id=thread_id,
                    query_b64=query_b64,
                )
            )

        # 3. Credential / privilege changes in audit_log CEF
        if want_creds and RE_CEF_CRED_CHANGE.search(header_and_url):
            # Avoid duplicating pure login success/fail as a credential change unless password/token/role changed.
            if not RE_CEF_AUTH_EVENT.search(header_and_url) or re.search(
                r"\b(?:password|token|key|cypher|secret|mfa|2fa|role|permission|credential)\b",
                header_and_url,
                re.IGNORECASE,
            ):
                record_event(
                    HuntEvent(
                        category="credential_change",
                        subcategory="audit_cef_cred_change",
                        operation=op,
                        source="audit_log_cef",
                        file=file_name,
                        ts=ts,
                        pos=pos,
                        table=full_tbl,
                        row_id=row_id,
                        user=user,
                        user_id=user_id,
                        ips=ips,
                        detail=cef_str[:500],
                        thread_id=thread_id,
                        query_b64=query_b64,
                    )
                )

        # 4. File read/write/template/export activity in audit_log CEF
        if want_files and RE_CEF_FILE_ACTIVITY.search(f"{header_and_url} {ext}"):
            sub = f"cef_http_{req_method.lower()}" if req_method else "cef_file_event"
            record_event(
                HuntEvent(
                    category="file_activity",
                    subcategory=sub,
                    operation=op,
                    source="audit_log_cef",
                    file=file_name,
                    ts=ts,
                    pos=pos,
                    table=full_tbl,
                    row_id=row_id,
                    user=user,
                    user_id=user_id,
                    ips=ips,
                    detail=cef_str[:500],
                    thread_id=thread_id,
                    query_b64=query_b64,
                )
            )

    def flush_row() -> None:
        nonlocal in_row, collect_full_row, row_op, row_db, row_tbl, row_full_tbl
        nonlocal row_dt, row_section, where_cols, set_cols, row_id_fast, row_kw_hits
        nonlocal row_thread_id, row_orig_query, row_query_lines, row_query_bytes, row_query_truncated
        if not in_row:
            return
        if not in_date_range(row_dt):
            in_row = False
            collect_full_row = False
            row_op = ""
            row_db = ""
            row_tbl = ""
            row_full_tbl = ""
            row_dt = None
            row_section = ""
            where_cols = {}
            set_cols = {}
            row_id_fast = ""
            row_kw_hits = []
            row_thread_id = ""
            row_orig_query = ""
            row_query_lines = []
            row_query_bytes = 0
            row_query_truncated = False
            return

        tbl_l = row_tbl.lower()
        primary_cols = set_cols if set_cols else where_cols
        row_id = _extract_row_id(primary_cols) or _extract_row_id(where_cols) or row_id_fast
        cached_row_q_b64: Optional[str] = None

        def _get_row_query_b64() -> str:
            nonlocal cached_row_q_b64
            if cached_row_q_b64 is not None:
                return cached_row_q_b64
            if row_orig_query:
                cached_row_q_b64 = _encode_query_b64(row_orig_query)
            elif row_query_lines:
                txt = b"\n".join(row_query_lines).decode("utf-8", errors="replace")
                if row_query_truncated:
                    txt = txt[: max(0, MAX_QUERY_B64_RAW_BYTES - 16)] + "\n... [truncated]"
                cached_row_q_b64 = _encode_query_b64(txt)
            else:
                cached_row_q_b64 = ""
            return cached_row_q_b64

        # Emit any keyword hits captured on this row (works across ALL tables!).
        if row_kw_hits:
            seen_kw: Set[str] = set()
            for kw, cidx, sect, snippet in row_kw_hits:
                if kw in seen_kw:
                    continue
                seen_kw.add(kw)
                record_event(
                    HuntEvent(
                        category="keyword_match",
                        subcategory=f"row_{sect.lower()}_col@{cidx}",
                        operation=row_op,
                        source="db_row",
                        file=file_name,
                        ts=row_ts,
                        pos=row_pos,
                        table=row_full_tbl,
                        row_id=row_id,
                        keyword=kw,
                        detail=f"@{cidx}={snippet}",
                        thread_id=row_thread_id,
                        query_b64=_get_row_query_b64(),
                    )
                )

        if collect_full_row:
            if tbl_l in AUDIT_TABLES and row_op == "INSERT":
                analyze_audit_cef_row(
                    set_cols,
                    row_op,
                    row_ts,
                    row_dt,
                    row_pos,
                    row_full_tbl,
                    thread_id=row_thread_id,
                    query_b64=_get_row_query_b64(),
                )

            elif tbl_l in USER_TABLES:
                user_hint, uid_hint = _extract_user_hint_from_row(row_db, primary_cols)
                if row_op == "INSERT" and want_users:
                    sub = "mysql_user_insert" if row_db.lower() == "mysql" else "app_user_insert"
                    record_event(
                        HuntEvent(
                            category="user_created",
                            subcategory=sub,
                            operation=row_op,
                            source="db_row",
                            file=file_name,
                            ts=row_ts,
                            pos=row_pos,
                            table=row_full_tbl,
                            row_id=row_id,
                            user=user_hint,
                            user_id=uid_hint,
                            detail=f"new_user={user_hint or '<unknown>'} id={row_id}",
                            thread_id=row_thread_id,
                            query_b64=_get_row_query_b64(),
                        )
                    )
                elif row_op == "UPDATE" and want_creds:
                    changed = [
                        c
                        for c in sorted(set(where_cols) | set(set_cols))
                        if c in set_cols and where_cols.get(c) != set_cols.get(c)
                    ]
                    diff = "; ".join(
                        f"@{c}: {_col_display(where_cols.get(c), 60)} -> {_col_display(set_cols.get(c), 60)}"
                        for c in changed[:5]
                    )
                    sub = "mysql_user_update" if row_db.lower() == "mysql" else "app_user_update"
                    record_event(
                        HuntEvent(
                            category="credential_change",
                            subcategory=sub,
                            operation=row_op,
                            source="db_row",
                            file=file_name,
                            ts=row_ts,
                            pos=row_pos,
                            table=row_full_tbl,
                            row_id=row_id,
                            user=user_hint,
                            user_id=uid_hint,
                            detail=f"changed_cols=[{diff}]",
                            thread_id=row_thread_id,
                            query_b64=_get_row_query_b64(),
                        )
                    )

            elif tbl_l in CREDENTIAL_TABLES and want_creds:
                sample = "; ".join(
                    f"@{c}={_col_display(primary_cols.get(c), 50)}"
                    for c in sorted(primary_cols.keys())[:5]
                )
                record_event(
                    HuntEvent(
                        category="credential_change",
                        subcategory=f"table_{tbl_l}_{row_op.lower()}",
                        operation=row_op,
                        source="db_row",
                        file=file_name,
                        ts=row_ts,
                        pos=row_pos,
                        table=row_full_tbl,
                        row_id=row_id,
                        detail=sample,
                        thread_id=row_thread_id,
                        query_b64=_get_row_query_b64(),
                    )
                )

            elif tbl_l in FILE_TABLES and want_files:
                sample = "; ".join(
                    f"@{c}={_col_display(primary_cols.get(c), 60)}"
                    for c in sorted(primary_cols.keys())[:5]
                )
                record_event(
                    HuntEvent(
                        category="file_activity",
                        subcategory=f"table_{tbl_l}_{row_op.lower()}",
                        operation=row_op,
                        source="db_row",
                        file=file_name,
                        ts=row_ts,
                        pos=row_pos,
                        table=row_full_tbl,
                        row_id=row_id,
                        detail=sample,
                        thread_id=row_thread_id,
                        query_b64=_get_row_query_b64(),
                    )
                )

        in_row = False
        collect_full_row = False
        row_op = ""
        row_db = ""
        row_tbl = ""
        row_full_tbl = ""
        row_section = ""
        where_cols = {}
        set_cols = {}
        row_id_fast = ""
        row_kw_hits = []
        row_thread_id = ""
        row_orig_query = ""
        row_query_lines = []
        row_query_bytes = 0
        row_query_truncated = False

    def analyze_sql_text(sql_text: str, source: str, ts: str, pos: str, thread_id: str = "") -> None:
        cleaned = re.sub(r"/\*!\*/;\s*$", "", sql_text).rstrip(";").strip()
        if not cleaned:
            return
        op = detect_sql_operation(cleaned)
        snippet = re.sub(r"\s+", " ", cleaned)
        if len(snippet) > 400:
            snippet = snippet[:397] + "..."
        q_b64 = _encode_query_b64(cleaned)

        # 1. MySQL user creation statements
        if want_users and (RE_SQL_CREATE_USER.match(cleaned) or RE_SQL_GRANT_IDENTIFIED.match(cleaned)):
            m_usr = re.search(r"(?:USER|TO)\s+(['`\"]?[^'`\"\s@]+['`\"]?(?:@['`\"]?[^'`\"\s;]+['`\"]?)?)", cleaned, re.IGNORECASE)
            usr_s = m_usr.group(1).strip("'\"`") if m_usr else ""
            record_event(
                HuntEvent(
                    category="user_created",
                    subcategory="mysql_sql_create_user",
                    operation=op,
                    source=source,
                    file=file_name,
                    ts=ts,
                    pos=pos,
                    table=current_db,
                    user=usr_s,
                    detail=snippet,
                    thread_id=thread_id,
                    query_b64=q_b64,
                )
            )

        # 2. MySQL credential/privilege statements
        if want_creds and RE_SQL_CRED_STMT.match(cleaned):
            m_usr = re.search(r"(?:USER|FOR|TO|FROM)\s+(['`\"]?[^'`\"\s@]+['`\"]?(?:@['`\"]?[^'`\"\s;]+['`\"]?)?)", cleaned, re.IGNORECASE)
            usr_s = m_usr.group(1).strip("'\"`") if m_usr else ""
            record_event(
                HuntEvent(
                    category="credential_change",
                    subcategory=f"mysql_sql_{op.lower().replace(' ', '_')}",
                    operation=op,
                    source=source,
                    file=file_name,
                    ts=ts,
                    pos=pos,
                    table=current_db,
                    user=usr_s,
                    detail=snippet,
                    thread_id=thread_id,
                    query_b64=q_b64,
                )
            )

        # 3. SQL file read / write attempts
        if want_files:
            if RE_SQL_FILE_WRITE.search(cleaned):
                record_event(
                    HuntEvent(
                        category="file_activity",
                        subcategory="mysql_sql_file_write",
                        operation=op,
                        source=source,
                        file=file_name,
                        ts=ts,
                        pos=pos,
                        table=current_db,
                        detail=snippet,
                        thread_id=thread_id,
                        query_b64=q_b64,
                    )
                )
            if RE_SQL_FILE_READ.search(cleaned):
                record_event(
                    HuntEvent(
                        category="file_activity",
                        subcategory="mysql_sql_file_read",
                        operation=op,
                        source=source,
                        file=file_name,
                        ts=ts,
                        pos=pos,
                        table=current_db,
                        detail=snippet,
                        thread_id=thread_id,
                        query_b64=q_b64,
                    )
                )

        # 4. User-specified keyword search across SQL statements
        if want_kw:
            run_keyword_check_on_text(
                cleaned,
                operation=op,
                source=source,
                ts=ts,
                pos=pos,
                table=current_db,
                thread_id=thread_id,
                query_b64=q_b64,
            )

    def flush_statement() -> None:
        nonlocal stmt_chunks, stmt_len, stmt_thread_id
        if not stmt_chunks:
            return
        raw_stmt = b" ".join(stmt_chunks)
        stmt_chunks = []
        stmt_len = 0
        tid_snap = stmt_thread_id
        stmt_thread_id = ""
        if not in_date_range(stmt_dt):
            return
        if (
            not want_any_non_kw
            and kw_bytes_res is not None
            and not _any_bytes_re_match(kw_bytes_res, raw_stmt)
            and not (config.search_payloads and _payloads.has_encoded_payload_hint_bytes(raw_stmt))
        ):
            return
        stmt_text = raw_stmt.decode("utf-8", errors="replace").strip()
        analyze_sql_text(stmt_text, source="sql_stmt", ts=stmt_ts, pos=stmt_pos, thread_id=tid_snap)

    try:
        for raw_line in stream:
            line_count += 1
            if progress_cb is not None and (line_count & 4095) == 0:
                now = time.monotonic()
                if now - last_hb >= 0.2:
                    last_hb = now
                    _, ts_now, pos_str = current_ts_pos()
                    pos_int = int(pos_str) if pos_str.isdigit() else 0
                    progress_cb(
                        pos_int,
                        result.user_created_count,
                        result.credential_change_count,
                        result.file_activity_count,
                        result.auth_event_count,
                        result.keyword_match_count,
                        ts_now,
                    )

            if raw_line.startswith(b"### "):
                if stmt_chunks:
                    flush_statement()

                ch4 = raw_line[4:5]
                if ch4 in (b"I", b"U", b"D"):
                    m_hdr = RE_ROW_HEADER.match(raw_line)
                    if m_hdr:
                        if in_row:
                            flush_row()
                        op_b, db_b, tbl_b = m_hdr.groups()
                        db_s = db_b.decode("utf-8", errors="replace") if db_b else ""
                        tbl_s = tbl_b.decode("utf-8", errors="replace")
                        if db_filter_lower and db_s and db_s.lower() != db_filter_lower:
                            in_row = False
                            continue
                        is_watched = tbl_s.lower() in watched_tables_active
                        if not is_watched and not want_kw:
                            in_row = False
                            continue
                        in_row = True
                        collect_full_row = is_watched
                        row_op = "INSERT" if op_b.startswith(b"INSERT") else ("UPDATE" if op_b.startswith(b"UPDATE") else "DELETE")
                        row_db = db_s
                        row_tbl = tbl_s
                        row_full_tbl = f"{db_s}.{tbl_s}" if db_s else tbl_s
                        row_dt, row_ts, row_pos = current_ts_pos()
                        if not in_date_range(row_dt):
                            in_row = False
                            continue
                        row_section = ""
                        where_cols = {}
                        set_cols = {}
                        row_id_fast = ""
                        row_kw_hits = []
                        row_thread_id = current_thread_id
                        row_orig_query = last_rows_query
                        row_query_lines = []
                        row_query_bytes = 0
                        row_query_truncated = False
                        _append_row_query_line(raw_line)
                        continue

                if not in_row:
                    continue

                stripped = raw_line.rstrip(b"\r\n")
                _append_row_query_line(raw_line)
                if stripped == b"### WHERE":
                    row_section = "WHERE"
                    continue
                if stripped == b"### SET":
                    row_section = "SET"
                    continue

                # Fast path for non-watched tables (and all tables in --keywords-only mode):
                if not collect_full_row:
                    if not row_id_fast and stripped.startswith(b"###   @1="):
                        val1 = RE_VV_COMMENT.sub(b"", stripped[9:])
                        if val1 != b"NULL":
                            row_id_fast = val1.strip(b"'").decode("utf-8", errors="replace")[:128]
                    if kw_matchers and (
                        kw_bytes_res is None
                        or len(stripped) > LARGE_COL_CHUNK_BYTES
                        or _any_bytes_re_match(kw_bytes_res, stripped)
                        or (config.search_payloads and _payloads.has_encoded_payload_hint_bytes(stripped))
                    ):
                        m_col = RE_COL_ASSIGN.match(stripped)
                        if m_col:
                            cidx = int(m_col.group(1))
                            val_raw = RE_VV_COMMENT.sub(b"", m_col.group(2))
                            if val_raw.startswith(b"'") and len(val_raw) >= 2 and val_raw.endswith(b"'"):
                                payload_b, is_q = val_raw[1:-1], True
                            else:
                                payload_b, is_q = val_raw, False
                            for kw, snippet in _scan_bytes_for_keywords(
                                payload_b,
                                is_q,
                                kw_matchers,
                                kw_bytes_res,
                                search_payloads=config.search_payloads,
                                b64_depth=config.b64_depth,
                            ):
                                row_kw_hits.append((kw, cidx, row_section or "SET", snippet))
                    continue

                m_col = RE_COL_ASSIGN.match(stripped)
                if m_col:
                    cidx = int(m_col.group(1))
                    val_raw = RE_VV_COMMENT.sub(b"", m_col.group(2))
                    target_dict = where_cols if row_section == "WHERE" else set_cols
                    if val_raw.startswith(b"'") and len(val_raw) >= 2 and val_raw.endswith(b"'"):
                        inner = val_raw[1:-1]
                        target_dict[cidx] = (True, inner[:MAX_STORED_COL_BYTES])
                        if kw_matchers:
                            for kw, snippet in _scan_bytes_for_keywords(
                                inner,
                                True,
                                kw_matchers,
                                kw_bytes_res,
                                search_payloads=config.search_payloads,
                                b64_depth=config.b64_depth,
                            ):
                                row_kw_hits.append((kw, cidx, row_section or "SET", snippet))
                    elif val_raw == b"NULL":
                        target_dict[cidx] = (False, None)
                    else:
                        target_dict[cidx] = (False, val_raw[:MAX_STORED_COL_BYTES])
                        if kw_matchers:
                            for kw, snippet in _scan_bytes_for_keywords(
                                val_raw,
                                False,
                                kw_matchers,
                                kw_bytes_res,
                                search_payloads=config.search_payloads,
                                b64_depth=config.b64_depth,
                            ):
                                row_kw_hits.append((kw, cidx, row_section or "SET", snippet))
                continue

            if raw_line.startswith(b"#"):
                if in_row:
                    flush_row()
                if stmt_chunks:
                    flush_statement()
                if raw_line.startswith(b"# at "):
                    last_pos_line = raw_line
                elif len(raw_line) > 1 and 48 <= raw_line[1] <= 57:
                    last_ts_line = raw_line
                    m_tid = RE_THREAD_ID.search(raw_line)
                    if m_tid:
                        current_thread_id = m_tid.group(1).decode("ascii")
                    if b"\tQuery\t" in raw_line or b" Query\t" in raw_line:
                        last_rows_query = ""
                    elif b"\tXid " in raw_line or b"\tXid\t" in raw_line:
                        last_rows_query = ""
                        current_thread_id = ""
                elif config.use_vv and raw_line.startswith(b"# "):
                    # Under -vv, Rows_query_log_event emits "# <original SQL query>"!
                    body = raw_line[2:].strip()
                    if body and not body.startswith((b"End of log file", b"has_generated_", b"original_commit", b"immediate_commit", b"Q> ")):
                        # Check if this looks like an actual SQL statement (Rows_query).
                        up_head = body[:16].upper()
                        if up_head.startswith(
                            (
                                b"SELECT ",
                                b"INSERT ",
                                b"UPDATE ",
                                b"DELETE ",
                                b"REPLACE ",
                                b"ALTER ",
                                b"CREATE ",
                                b"DROP ",
                                b"TRUNCATE ",
                                b"GRANT ",
                                b"REVOKE ",
                                b"LOAD ",
                                b"SET ",
                                b"WITH ",
                            )
                        ):
                            rq_str = body.decode("utf-8", errors="replace")
                            last_rows_query = rq_str
                            dt_rq, ts_rq, pos_rq = current_ts_pos()
                            if in_date_range(dt_rq):
                                analyze_sql_text(
                                    rq_str,
                                    source="rows_query",
                                    ts=ts_rq,
                                    pos=pos_rq,
                                    thread_id=current_thread_id,
                                )
                continue

            if in_row:
                flush_row()

            if in_binlog_b64:
                if b"/*!*/;" in raw_line or raw_line.rstrip(b"\r\n").endswith(b"'"):
                    in_binlog_b64 = False
                continue

            stripped = raw_line.strip()
            if not stripped:
                continue

            if stripped.startswith(b"BINLOG '"):
                if not (stripped.endswith(b"'/*!*/;") or stripped.endswith(b"';")):
                    in_binlog_b64 = True
                continue

            if stripped == b"/*!*/;":
                if stmt_chunks:
                    flush_statement()
                continue

            if not stmt_chunks:
                m_ptid = RE_PSEUDO_THREAD_ID.match(stripped)
                if m_ptid:
                    current_thread_id = m_ptid.group(1).decode("ascii")
                    continue
                if stripped.startswith((b"COMMIT", b"ROLLBACK")):
                    last_rows_query = ""
                    current_thread_id = ""
                elif stripped.startswith(b"BEGIN"):
                    last_rows_query = ""
                if stripped.startswith(STMT_BOILERPLATE_PREFIXES):
                    continue
                if stripped[:4].lower() == b"use ":
                    m_use = RE_USE_DB.match(stripped)
                    if m_use:
                        current_db = m_use.group(1).decode("utf-8", errors="replace")
                    continue
                stmt_dt, stmt_ts, stmt_pos = current_ts_pos()
                stmt_thread_id = current_thread_id

            if stmt_len < 65536:
                stmt_chunks.append(stripped)
                stmt_len += len(stripped)

            if stripped.endswith(b"/*!*/;"):
                flush_statement()

        if in_row:
            flush_row()
        if stmt_chunks:
            flush_statement()
        if spill_fh is not None and result.events:
            _flush_events_to_disk()
    finally:
        if spill_fh is not None:
            try:
                spill_fh.close()
            except OSError:
                pass
    result.events_spill_path = spill_path
    return result


def _drain_stderr(pipe: Optional[BinaryIO], out_chunks: List[bytes], limit: int = 4096) -> None:
    if pipe is None:
        return
    total = 0
    try:
        while True:
            chunk = pipe.read(4096)
            if not chunk:
                break
            if total < limit:
                take = chunk[: limit - total]
                out_chunks.append(take)
                total += len(take)
    except OSError:
        pass
    finally:
        try:
            pipe.close()
        except OSError:
            pass


def _feed_gzip_stdin(gz_path: str, stdin_pipe: Optional[BinaryIO], err_holder: List[str]) -> None:
    if stdin_pipe is None:
        return
    try:
        with gzip.open(gz_path, "rb") as gz:
            while True:
                chunk = gz.read(262144)
                if not chunk:
                    break
                stdin_pipe.write(chunk)
    except BrokenPipeError:
        pass
    except OSError as exc:
        err_holder.append(str(exc))
    finally:
        try:
            stdin_pipe.close()
        except OSError:
            pass


def file_may_match_keywords(path: str, config: HuntConfig) -> bool:
    """Fast raw-byte prefilter for keyword-only scans on uncompressed binlogs."""
    flags = 0 if config.case_sensitive else re.IGNORECASE
    parts: List[bytes] = []
    max_len = 4
    any_regex = False
    for kw, is_regex in config.keywords:
        if is_regex:
            any_regex = True
            if not _regex_safe_for_byte_prefilter(kw):
                return True
            parts.append(b"(?:" + kw.encode("ascii") + b")")
        else:
            b = kw.encode("utf-8")
            max_len = max(max_len, len(b))
            parts.append(re.escape(b))
    # Never skip binlogs containing Zstd compressed transaction payloads.
    parts.append(re.escape(ZSTD_MAGIC))
    pf_batches: List[re.Pattern[bytes]] = []
    try:
        for i in range(0, len(parts), BYTE_PREFILTER_BATCH_SIZE):
            pf_batches.append(re.compile(b"|".join(parts[i : i + BYTE_PREFILTER_BATCH_SIZE]), flags))
    except re.error:
        return True

    overlap = 4096 if any_regex else min(max_len + 16, 4096)
    chunk_size = 262_144
    tail = b""
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                return False
            buf = tail + chunk
            if any(p.search(buf) for p in pf_batches):
                return True
            tail = buf[-overlap:]


def process_one_file(
    file_path: str,
    is_gzip: bool,
    file_size: int,
    config: HuntConfig,
    progress_cb: Optional[ProgressCallback] = None,
) -> FileHuntResult:
    if (
        config.prefilter
        and not config.search_payloads
        and not is_gzip
        and config.categories == ("keyword_match",)
        and config.keywords
    ):
        try:
            if not file_may_match_keywords(file_path, config):
                return FileHuntResult(path=file_path, file_size=file_size, prefilter_skipped=True)
        except OSError as exc:
            return FileHuntResult(path=file_path, file_size=file_size, error=f"Read error: {exc}")

    cmd = [
        config.mysqlbinlog,
        "--no-defaults",
        "--base64-output=DECODE-ROWS",
        "-vv" if config.use_vv else "-v",
    ]
    if config.start_dt is not None:
        cmd.append(f"--start-datetime={config.start_dt.strftime('%Y-%m-%d %H:%M:%S')}")
    if config.end_dt is not None:
        # mysqlbinlog --stop-datetime is exclusive (< stop), so add 1s to include end_dt.
        stop_dt = config.end_dt + timedelta(seconds=1)
        cmd.append(f"--stop-datetime={stop_dt.strftime('%Y-%m-%d %H:%M:%S')}")
    if config.database:
        cmd.extend(["--database", config.database])
    cmd.append("-" if is_gzip else file_path)

    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if is_gzip else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=262144,
        )
    except OSError as exc:
        return FileHuntResult(
            path=file_path, file_size=file_size, error=f"Failed to launch mysqlbinlog: {exc}"
        )

    stderr_chunks: List[bytes] = []
    stderr_thread = threading.Thread(
        target=_drain_stderr, args=(proc.stderr, stderr_chunks), daemon=True
    )
    stderr_thread.start()

    feeder_errors: List[str] = []
    feeder_thread: Optional[threading.Thread] = None
    if is_gzip:
        feeder_thread = threading.Thread(
            target=_feed_gzip_stdin,
            args=(file_path, proc.stdin, feeder_errors),
            daemon=True,
        )
        feeder_thread.start()

    try:
        assert proc.stdout is not None
        res = parse_hunt_stream(
            proc.stdout,
            file_path=file_path,
            config=config,
            file_size=file_size,
            progress_cb=progress_cb,
        )
    except BaseException:
        proc.terminate()
        raise
    finally:
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        rc = proc.wait()
        stderr_thread.join(timeout=5)
        if feeder_thread is not None:
            feeder_thread.join(timeout=5)

    if feeder_errors:
        res.error = f"Gzip read error: {feeder_errors[0]}"
    elif rc != 0:
        err_text = b"".join(stderr_chunks).decode("utf-8", errors="replace").strip()
        first_line = err_text.splitlines()[0] if err_text else f"exit code {rc}"
        res.error = f"mysqlbinlog failed ({rc}): {first_line}"

    return res


def _worker_loop(
    worker_id: int,
    config: HuntConfig,
    task_q: multiprocessing.Queue,
    event_q: multiprocessing.Queue,
) -> None:
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    while True:
        item = task_q.get()
        if item is None:
            return
        file_path, is_gzip, file_size = item
        event_q.put(("start", worker_id, os.path.basename(file_path), file_size, is_gzip))

        def on_prog(
            pos_b: int, uc: int, cc: int, fc: int, ac: int, kc: int, ts_now: str
        ) -> None:
            try:
                event_q.put_nowait(("prog", worker_id, pos_b, uc, cc, fc, ac, kc, ts_now))
            except queue.Full:
                pass

        res = process_one_file(
            file_path=file_path,
            is_gzip=is_gzip,
            file_size=file_size,
            config=config,
            progress_cb=on_prog,
        )
        event_q.put(("done", worker_id, res))


REGEX_HELP_TEXT = """\
Regex & Keyword Search Syntax Guide (Python `re` flavor, case-insensitive by default)
=====================================================================================

HOW TO PASS SEARCH TERMS
------------------------
  -k / --keyword TEXT        Literal substring search (or regex when combined with --regex).
  -e / --regex-pattern PAT   Always treated as a regular expression (can be mixed with -k!).
  --regex                    Treat ALL -k and --keywords-file entries as regular expressions.
  --keywords-file FILE       One term per line (# comments ignored). Prefix a line with `re:`
                             to make just that line a regex (even without --regex).
  --case-sensitive           Enable case-sensitive matching (default: case-insensitive).
  --keywords-only            Search ONLY for your keywords/regexes (fast prefilter enabled).

SHELL QUOTING TIP
-----------------
  Always wrap regex patterns in SINGLE QUOTES ('...') in bash/zsh so the shell does not
  expand $, \\, *, |, or ? before passing them to Python:
    ./binlog_hunt.py /var/lib/mysql -o hits.csv --keywords-only -e '198\\.51\\.100\\.\\d+'

COMMON REGEX SYNTAX
-------------------
  .          Any single character (except newline)     e.g. a.c matches abc, a1c
  \\. \\/ \\\\   Escape literal dot, slash, backslash      e.g. 10\\.0\\.0\\.1
  *  +  ?    0 or more / 1 or more / 0 or 1 times      e.g. colou?r, user\\d+
  {m,n}      Between m and n repetitions               e.g. [0-9a-f]{64}
  [abc]      Character class (any one of a, b, c)      e.g. [a-z0-9_-]+
  [^abc]     Negated class (anything except a, b, c)
  (a|b)      Alternation (match a OR b)                e.g. (passwd|shadow|sudoers)
  \\d  \\w  \\s Digit [0-9] / word char / whitespace      (uppercase \\D \\W \\S = negated)
  \\b         Word boundary (avoids partial matches)    e.g. \\broot\\b won't match uproot
  ^  $       Start / end of the column value or SQL statement

THREAT-HUNTING REGEX RECIPES
----------------------------
  Subnet / IP range:
    -e '198\\.51\\.100\\.\\d{1,3}'

  Sensitive Linux file paths:
    -e '/etc/(passwd|shadow|sudoers)|\\.ssh/authorized_keys'

  Suspicious shell / download / reverse-shell commands:
    -e '(curl|wget|nc|ncat|bash\\s+-i|python3?\\s+-c|base64\\s+-d|/dev/tcp/)'

  Multiple target usernames or accounts (whole words only):
    -e '\\b(admin|root|svc_backup|backdoor)\\b'

  SQL file export / read attempts:
    -e 'INTO\\s+(OUT|DUMP)FILE|LOAD_FILE\\s*\\('

  Mix literal keywords and regexes in one scan:
    ./binlog_hunt.py /var/lib/mysql -o hits.json --keywords-only \\
      -k 'SRE USER' -e '/etc/(passwd|shadow)' --from 2026-11-01 --to 2026-11-30

  Mix literal and regex entries in a keywords file (iocs.txt):
    # Literal IOCs
    198.51.100.42
    evil_user
    # Regex IOCs (prefix with re:)
    re:/etc/(passwd|shadow)
    re:\\b(curl|wget)\\s+https?://
"""


class _RegexHelpAction(argparse.Action):
    def __init__(self, option_strings, dest=argparse.SUPPRESS, default=argparse.SUPPRESS, help=None):
        super().__init__(option_strings=option_strings, dest=dest, nargs=0, default=default, help=help)

    def __call__(self, parser, namespace, values, option_string=None):
        print(REGEX_HELP_TEXT)
        parser.exit(0)


def load_keywords(
    cli_keywords: Sequence[str],
    cli_regexes: Sequence[str],
    kw_file: Optional[str],
    all_regex: bool,
) -> Tuple[Tuple[str, bool], ...]:
    items: List[Tuple[str, bool]] = []
    for k in cli_keywords:
        if k:
            items.append((k, all_regex))
    for r in cli_regexes:
        if r:
            items.append((r, True))
    if kw_file:
        with open(kw_file, "r", encoding="utf-8") as fh:
            for line in fh:
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                if s.startswith("re:") and len(s) > 3:
                    items.append((s[3:], True))
                else:
                    items.append((s, all_regex))
    # Deduplicate preserving order (if same text appears as both literal and regex, prefer regex)
    seen: Dict[str, bool] = {}
    order: List[str] = []
    for text, is_re in items:
        if text not in seen:
            seen[text] = is_re
            order.append(text)
        elif is_re:
            seen[text] = True
    return tuple((t, seen[t]) for t in order)


def analyze_auth_correlations(
    auth_records: List[AuthRecord],
    bf_threshold: int = 5,
    bf_window_mins: int = 60,
    spray_users: int = 3,
    multi_ip_threshold: int = 2,
) -> Tuple[List[Dict[str, object]], List[Dict[str, object]], List[Dict[str, object]], int]:
    """Correlate chronological auth events to detect brute force, password spray,
    combined spray+brute-force origins, unknown-account enumeration, and multi-IP users.

    Returns (successful_bf_alerts, failed_bf_alerts, multi_ip_user_alerts, unknown_user_failures_total).
    """
    if not auth_records:
        return [], [], [], 0

    # Sort globally in chronological order across all parallel worker files.
    ordered = sorted(
        auth_records,
        key=lambda r: (r.epoch, r.file, int(r.pos) if r.pos.isdigit() else 0),
    )

    # Identify known accounts seen anywhere in the scan (resolved user_id or successful login).
    known_usernames: Set[str] = set()
    for rec in ordered:
        if rec.user and (rec.user_id or rec.outcome == "success") and not rec.unknown_user_explicit:
            known_usernames.add(rec.user.lower())

    def is_unknown_account(rec: AuthRecord) -> bool:
        if rec.outcome != "failure":
            return False
        if rec.unknown_user_explicit:
            return True
        if rec.user_id:
            return False
        if not rec.user:
            return True
        return rec.user.lower() not in known_usernames

    unknown_user_failures_total = sum(1 for r in ordered if is_unknown_account(r))

    window_sec = float(bf_window_mins * 60) if bf_window_mins > 0 else 0.0
    single_user_bf_min = max(3, min(bf_threshold, 4))
    by_ip: Dict[str, List[AuthRecord]] = {}
    for rec in ordered:
        if rec.client_ip and rec.client_ip != "<no-ip>":
            by_ip.setdefault(rec.client_ip, []).append(rec)

    succ_bf: List[Dict[str, object]] = []
    fail_bf: List[Dict[str, object]] = []
    bf_flagged_ips: Set[str] = set()

    for ip, recs in by_ip.items():
        fail_recs = [r for r in recs if r.outcome == "failure"]
        if len(fail_recs) < bf_threshold:
            continue

        # Sliding-window peak failure burst
        fail_epochs = [r.epoch for r in fail_recs]
        if window_sec <= 0:
            max_burst = len(fail_epochs)
        else:
            max_burst = 0
            left = 0
            for right, ep in enumerate(fail_epochs):
                while ep - fail_epochs[left] > window_sec:
                    left += 1
                burst = right - left + 1
                if burst > max_burst:
                    max_burst = burst

        if max_burst < bf_threshold:
            continue

        bf_flagged_ips.add(ip)

        # Track per-user failures (including unknown/non-existent accounts!)
        user_fail_counts: Dict[str, int] = {}
        unknown_users_set: Set[str] = set()
        unknown_fail_count = 0
        attempted_users_set: Set[str] = set()
        urls_set: Set[str] = set()
        methods_set: Set[str] = set()
        events_set: Set[str] = set()
        files_set: Set[str] = set()

        for r in recs:
            u = r.user or (f"uid:{r.user_id}" if r.user_id else "")
            if u:
                attempted_users_set.add(u)
            if r.outcome == "failure":
                unk = is_unknown_account(r)
                if unk:
                    unknown_fail_count += 1
                    if u:
                        unknown_users_set.add(u)
                if u:
                    user_fail_counts[u] = user_fail_counts.get(u, 0) + 1
            if r.url:
                urls_set.add(r.url)
            if r.req_method:
                methods_set.add(r.req_method)
            if r.event_name:
                events_set.add(r.event_name)
            if r.file:
                files_set.add(r.file)

        attempted_users = sorted(attempted_users_set)
        unknown_attempted_users = sorted(unknown_users_set)
        urls = sorted(urls_set)

        distinct_failed_users = len(user_fail_counts)
        max_fails_single_user = max(user_fail_counts.values()) if user_fail_counts else len(fail_recs)

        did_spray = distinct_failed_users >= spray_users
        did_brute_force = (not did_spray) or (max_fails_single_user >= single_user_bf_min)
        if did_spray and did_brute_force:
            pattern = "spray_and_brute_force"
        elif did_spray:
            pattern = "password_spray"
        else:
            pattern = "brute_force"

        top_targeted = [
            {"user": u, "failures": cnt, "unknown": u in unknown_users_set}
            for u, cnt in sorted(user_fail_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
        ]

        # Check for any SUCCESS preceded by failures (or sandwiched inside a failure burst).
        compromised_hits: List[Tuple[int, AuthRecord, int, int]] = []
        for idx, r in enumerate(recs):
            if r.outcome != "success":
                continue
            if window_sec <= 0:
                fails_before = sum(1 for x in recs[:idx] if x.outcome == "failure")
                fails_around = len(fail_recs)
            else:
                fails_before = sum(
                    1
                    for x in recs[:idx]
                    if x.outcome == "failure" and (r.epoch - x.epoch) <= window_sec
                )
                fails_around = sum(
                    1
                    for x in fail_recs
                    if abs(x.epoch - r.epoch) <= window_sec
                )
            if fails_before >= 1 and (fails_before >= bf_threshold or fails_around >= bf_threshold):
                compromised_hits.append((idx, r, fails_before, fails_around))

        succ_count = sum(1 for r in recs if r.outcome == "success")
        first_ts = recs[0].ts
        last_ts = recs[-1].ts

        unk_note = (
            f"; {unknown_fail_count} targeting unknown account(s)"
            + (f" ({', '.join(unknown_attempted_users[:5])})" if unknown_attempted_users else "")
            if unknown_fail_count > 0
            else ""
        )
        both_note = (
            f" [BOTH spray ({distinct_failed_users} users) + brute-force (max {max_fails_single_user} on one user)]"
            if pattern == "spray_and_brute_force"
            else ""
        )

        if compromised_hits:
            comp_users_set: Set[str] = set()
            for _, hr, _, _ in compromised_hits:
                u = hr.user or (f"uid:{hr.user_id}" if hr.user_id else "<unknown>")
                comp_users_set.add(u)
            comp_users = sorted(comp_users_set)

            hit_idx, first_hit, fb0, _ = compromised_hits[0]
            win_start = max(0, hit_idx - 5)
            win_end = min(len(recs), hit_idx + 4)
            seq_lines = [
                (
                    f"{x.ts} {x.outcome.upper()}"
                    + ("(UNKNOWN_USER)" if is_unknown_account(x) else "")
                    + f" user={x.user or x.user_id or '?'}"
                    + (f" url={x.url}" if x.url else "")
                )
                for x in recs[win_start:win_end]
            ]
            fails_after_first = sum(1 for x in recs[hit_idx + 1 :] if x.outcome == "failure")
            mid_note = (
                f" ({fails_after_first} more failure(s) continued after success)"
                if fails_after_first > 0
                else ""
            )
            detail = (
                f"{len(fail_recs)} failures (peak burst {max_burst}/{bf_window_mins}m) with "
                f"{len(compromised_hits)} successful login(s) by {', '.join(comp_users)} "
                f"after {fb0} prior failure(s){mid_note}{both_note}{unk_note}"
            )
            succ_bf.append(
                {
                    "severity": "HIGH",
                    "alert_type": "successful_brute_force",
                    "pattern": pattern,
                    "did_spray": did_spray,
                    "did_brute_force": did_brute_force,
                    "ip": ip,
                    "failure_count": len(fail_recs),
                    "burst_failures": max_burst,
                    "unknown_user_failures": unknown_fail_count,
                    "success_count": succ_count,
                    "compromise_success_count": len(compromised_hits),
                    "distinct_attempted_users": len(attempted_users),
                    "max_failures_single_user": max_fails_single_user,
                    "attempted_users": attempted_users,
                    "unknown_attempted_users": unknown_attempted_users,
                    "top_targeted_users": top_targeted,
                    "compromised_users": comp_users,
                    "urls": urls,
                    "request_methods": sorted(methods_set),
                    "event_names": sorted(events_set),
                    "files": sorted(files_set),
                    "first_seen": first_ts,
                    "last_seen": last_ts,
                    "first_success_ts": first_hit.ts,
                    "first_success_pos": first_hit.pos,
                    "first_success_file": first_hit.file,
                    "sample_sequence": seq_lines,
                    "detail": detail,
                }
            )
        else:
            severity = "HIGH" if pattern == "spray_and_brute_force" else "MEDIUM"
            detail = (
                f"{len(fail_recs)} failed attempts (peak burst {max_burst}/{bf_window_mins}m) "
                f"against {len(attempted_users)} user(s); 0 successes{both_note}{unk_note}"
            )
            fail_bf.append(
                {
                    "severity": severity,
                    "alert_type": "failed_brute_force",
                    "pattern": pattern,
                    "did_spray": did_spray,
                    "did_brute_force": did_brute_force,
                    "ip": ip,
                    "failure_count": len(fail_recs),
                    "burst_failures": max_burst,
                    "unknown_user_failures": unknown_fail_count,
                    "success_count": succ_count,
                    "distinct_attempted_users": len(attempted_users),
                    "max_failures_single_user": max_fails_single_user,
                    "attempted_users": attempted_users,
                    "unknown_attempted_users": unknown_attempted_users,
                    "top_targeted_users": top_targeted,
                    "compromised_users": [],
                    "urls": urls,
                    "request_methods": sorted(methods_set),
                    "event_names": sorted(events_set),
                    "files": sorted(files_set),
                    "first_seen": first_ts,
                    "last_seen": last_ts,
                    "detail": detail,
                }
            )

    succ_bf.sort(
        key=lambda a: (
            0 if a["pattern"] == "spray_and_brute_force" else 1,
            -int(a["burst_failures"]),
            -int(a["failure_count"]),
            str(a["ip"]),
        )
    )
    fail_bf.sort(
        key=lambda a: (
            0 if a["pattern"] == "spray_and_brute_force" else 1,
            -int(a["burst_failures"]),
            -int(a["failure_count"]),
            str(a["ip"]),
        )
    )

    # 2. Users authenticating successfully from multiple distinct source IPs.
    by_user: Dict[str, List[AuthRecord]] = {}
    for rec in ordered:
        if not rec.client_ip or rec.client_ip == "<no-ip>":
            continue
        ukey = rec.user or (f"uid:{rec.user_id}" if rec.user_id else "")
        if not ukey:
            continue
        by_user.setdefault(ukey, []).append(rec)

    multi_ip_users: List[Dict[str, object]] = []
    for ukey, recs in by_user.items():
        ip_stats: Dict[str, Dict[str, object]] = {}
        uid_val = ""
        for r in recs:
            if not uid_val and r.user_id:
                uid_val = r.user_id
            st = ip_stats.get(r.client_ip)
            if st is None:
                st = {
                    "ip": r.client_ip,
                    "success_count": 0,
                    "failure_count": 0,
                    "first_seen": r.ts,
                    "last_seen": r.ts,
                    "urls": set(),
                }
                ip_stats[r.client_ip] = st
            if r.outcome == "success":
                st["success_count"] = int(st["success_count"]) + 1
            elif r.outcome == "failure":
                st["failure_count"] = int(st["failure_count"]) + 1
            st["last_seen"] = r.ts
            if r.url:
                st_urls = st["urls"]
                if isinstance(st_urls, set):
                    st_urls.add(r.url)

        succ_ips = [ip for ip, st in ip_stats.items() if int(st["success_count"]) > 0]
        if len(succ_ips) < multi_ip_threshold:
            continue

        cross_bf = sorted(ip for ip in succ_ips if ip in bf_flagged_ips)
        severity = "HIGH" if (cross_bf or len(succ_ips) >= 5) else "MEDIUM"
        ip_details = []
        all_urls: Set[str] = set()
        for ip in sorted(succ_ips, key=lambda x: (-int(ip_stats[x]["success_count"]), x)):
            st = ip_stats[ip]
            u_list = sorted(st["urls"]) if isinstance(st["urls"], set) else []
            all_urls.update(u_list)
            ip_details.append(
                {
                    "ip": ip,
                    "success_count": int(st["success_count"]),
                    "failure_count": int(st["failure_count"]),
                    "first_seen": str(st["first_seen"]),
                    "last_seen": str(st["last_seen"]),
                    "urls": u_list,
                }
            )

        total_s = sum(int(d["success_count"]) for d in ip_details)
        total_f = sum(int(st["failure_count"]) for st in ip_stats.values())
        bf_note = f"; overlap with brute-force IP(s): {', '.join(cross_bf)}" if cross_bf else ""
        multi_ip_users.append(
            {
                "severity": severity,
                "alert_type": "multi_ip_user",
                "pattern": "multiple_source_ips",
                "user": ukey,
                "user_id": uid_val,
                "distinct_ip_count": len(succ_ips),
                "ips": sorted(succ_ips),
                "ip_breakdown": ip_details,
                "cross_flagged_bf_ips": cross_bf,
                "success_count": total_s,
                "failure_count": total_f,
                "urls": sorted(all_urls),
                "first_seen": recs[0].ts,
                "last_seen": recs[-1].ts,
                "detail": (
                    f"User '{ukey}' authenticated from {len(succ_ips)} distinct source IP(s): "
                    f"{', '.join(sorted(succ_ips))}{bf_note}"
                ),
            }
        )

    multi_ip_users.sort(
        key=lambda a: (0 if a["severity"] == "HIGH" else 1, -int(a["distinct_ip_count"]), str(a["user"]))
    )
    return succ_bf, fail_bf, multi_ip_users, unknown_user_failures_total


def alert_to_csv_row(alert: Dict[str, object]) -> List[object]:
    return [
        alert.get("severity", ""),
        alert.get("alert_type", ""),
        alert.get("pattern", ""),
        alert.get("did_spray", ""),
        alert.get("did_brute_force", ""),
        alert.get("ip", ""),
        alert.get("user", ""),
        alert.get("user_id", ""),
        alert.get("failure_count", 0),
        alert.get("burst_failures", 0),
        alert.get("unknown_user_failures", 0),
        alert.get("success_count", 0),
        alert.get("distinct_attempted_users", ""),
        alert.get("max_failures_single_user", ""),
        alert.get("distinct_ip_count", ""),
        ";".join(alert.get("attempted_users", [])),  # type: ignore[arg-type]
        ";".join(alert.get("unknown_attempted_users", [])),  # type: ignore[arg-type]
        ";".join(alert.get("compromised_users", [])),  # type: ignore[arg-type]
        ";".join(alert.get("ips", [])),  # type: ignore[arg-type]
        ";".join(alert.get("urls", [])),  # type: ignore[arg-type]
        alert.get("first_seen", ""),
        alert.get("last_seen", ""),
        alert.get("detail", ""),
    ]


def build_arg_parser() -> argparse.ArgumentParser:
    epilog = (
        "Examples:\n"
        "  Full hunt to JSON (November 2026):\n"
        "    binlog-hunt /var/lib/mysql -o nov_hunt.json --from 2026-11-01 --to 2026-11-30\n\n"
        "  Keyword + regex-only search to CSV:\n"
        "    binlog-hunt /var/lib/mysql -o hits.csv --keywords-only \\\n"
        "      -k admin -e '/etc/(passwd|shadow)' -e '198\\.51\\.100\\.\\d+'\n\n"
        "  Show detailed regex syntax & threat-hunting recipes:\n"
        "    binlog-hunt --regex-help\n\n"
        "  Discover which tables/columns are in the binlogs (no -o: print to terminal):\n"
        "    binlog-hunt /var/lib/mysql --list-tables\n"
        "    binlog-hunt /var/lib/mysql --list-tables --schema schema.sql --table 'app.*script*' -o schema.md\n"
    )
    parser = argparse.ArgumentParser(
        description=(
            "Threat-hunting telemetry & keyword/regex search across MySQL/MariaDB binary logs "
            "(outputs structured JSON, JSONL, or CSV)."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--regex-help",
        "--help-syntax",
        action=_RegexHelpAction,
        help="Show a detailed guide to regex & keyword search syntax with examples, then exit.",
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Folder(s) containing MySQL binary logs and/or individual binary log file(s).",
    )
    parser.add_argument(
        "-r", "--recursive", action="store_true", help="Recursively scan subdirectories."
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        help=(
            "Output path (required for hunts). Format auto-detects from extension (.json, .jsonl, .csv) "
            "unless --format is explicitly specified. For .csv, companion "
            "<stem>_auth_ips.csv (when auth is enabled) and <stem>_stats.json files are also created. "
            "With --list-tables: optional; .json, .csv, .md or text (default: print to terminal)."
        ),
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=("json", "jsonl", "csv"),
        default=None,
        help="Output format: json (single report), jsonl (streaming), or csv (default: inferred from -o).",
    )
    parser.add_argument(
        "-k",
        "--keyword",
        action="append",
        default=[],
        help="Literal keyword to search across all SQL statements and row events (repeatable; regex if --regex is set).",
    )
    parser.add_argument(
        "-e",
        "--regex-pattern",
        action="append",
        default=[],
        help="Regular expression pattern to search (repeatable; can be mixed with literal -k keywords). See --regex-help.",
    )
    parser.add_argument(
        "--search-payloads",
        "--search-decoded",
        "--deep-search",
        dest="search_payloads",
        action="store_true",
        help="Also decode & search inside embedded Base64, compressed (GZIP/BZIP2/XZ/ZLIB), ZIP/JAR, and URL-encoded payloads.",
    )
    parser.add_argument(
        "--b64-depth",
        type=int,
        default=_payloads.DEFAULT_MAX_B64_DEPTH,
        metavar="N",
        help=f"Maximum recursion depth for --search-payloads Base64 decoding (default: {_payloads.DEFAULT_MAX_B64_DEPTH}).",
    )
    parser.add_argument(
        "--keywords-file",
        default=None,
        help="Path to a newline-delimited file of keywords (# comments ignored; prefix a line with 're:' for regex).",
    )
    parser.add_argument(
        "--keywords-only",
        action="store_true",
        help=(
            "Limit the scan strictly to -k / -e / --keywords-file matches "
            "(skips user/cred/file/auth extraction and enables fast raw-byte prefiltering)."
        ),
    )
    parser.add_argument(
        "--only",
        default=None,
        help=(
            "Comma-separated subset of categories to run: "
            "users,creds,files,auth,keywords (default: all)."
        ),
    )
    parser.add_argument(
        "--no-prefilter",
        action="store_true",
        help="Disable fast raw-byte prefiltering in --keywords-only mode.",
    )
    parser.add_argument(
        "--regex",
        action="store_true",
        help="Interpret ALL -k/--keyword and --keywords-file entries as regular expressions (see --regex-help).",
    )
    parser.add_argument(
        "--case-sensitive",
        action="store_true",
        help="Make keyword matching case-sensitive (default: case-insensitive).",
    )
    parser.add_argument(
        "--rows-query",
        action="store_true",
        help=(
            "Pass -vv to mysqlbinlog to also inspect Rows_query original SQL comments "
            "(useful if binlog_rows_query_log_events=ON on MySQL)."
        ),
    )
    parser.add_argument(
        "--auth-summary-only",
        action="store_true",
        help=(
            "Keep deduplicated IP <-> user auth stats and brute-force/multi-IP alerts without "
            "emitting every individual login event row (keeps output compact on busy appliances)."
        ),
    )
    parser.add_argument(
        "--bf-threshold",
        type=int,
        default=5,
        help="Minimum failed logins from a single IP within --bf-window-mins to flag brute force (default: 5).",
    )
    parser.add_argument(
        "--bf-window-mins",
        type=int,
        default=60,
        help="Sliding time window in minutes for brute-force/spray burst detection; 0 = entire scan (default: 60).",
    )
    parser.add_argument(
        "--spray-users",
        type=int,
        default=3,
        help="Minimum distinct attempted usernames (including unknown accounts) from one IP to classify as password spray (default: 3).",
    )
    parser.add_argument(
        "--multi-ip-threshold",
        type=int,
        default=2,
        help="Minimum distinct originating source IPs per user to flag multi-IP authentication (default: 2).",
    )
    parser.add_argument(
        "--start-date",
        "--from",
        dest="start_date",
        default=None,
        help="Include events at or after this date/time (e.g. 2026-11-01 or '2026-11-01 08:30:00').",
    )
    parser.add_argument(
        "--end-date",
        "--to",
        dest="end_date",
        default=None,
        help=(
            "Include events up to and including this date/time "
            "(e.g. 2026-11-30 -> 2026-11-30 23:59:59, or '2026-11-30 18:00:00')."
        ),
    )
    parser.add_argument(
        "--ts-format",
        default="sql",
        help=(
            "Output timestamp format: preset (sql='%%Y-%%m-%%d %%H:%%M:%%S' [default], "
            "iso='%%Y-%%m-%%dT%%H:%%M:%%S', date='%%Y-%%m-%%d', epoch, raw) "
            "or any Python strftime pattern."
        ),
    )
    parser.add_argument(
        "-d",
        "--database",
        default=None,
        help="Optional database/schema filter (default: all schemas).",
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
        help="Disable the live TUI dashboard and print plain progress lines to stderr.",
    )
    parser.add_argument(
        "--mysqlbinlog",
        default=None,
        help="Explicit path to the mysqlbinlog executable.",
    )
    parser.add_argument(
        "--cache-dir",
        "--temp-dir",
        dest="cache_dir",
        default=None,
        metavar="DIR",
        help="Directory for temporary disk-spill cache files during large binlog hunts (e.g. /var/tmp if /tmp is tmpfs).",
    )
    parser.add_argument(
        "--spill-threshold",
        type=int,
        default=10_000,
        metavar="N",
        help="Max events buffered in RAM per worker/report before spilling to temp disk cache (default: 10000; 0 disables).",
    )
    schema_grp = parser.add_argument_group(
        "schema discovery",
        "List the tables and columns present in the binlogs so you know what can be queried.",
    )
    schema_grp.add_argument(
        "--list-tables",
        "--schema-report",
        dest="list_tables",
        action="store_true",
        help=(
            "Instead of hunting, list every table with row changes/DDL in the binlogs: INSERT/UPDATE/DELETE "
            "counts, first/last seen, and per column (@1, @2, ...) its name/type when recoverable, value counts, "
            "max length, content hints and sample values."
        ),
    )
    schema_grp.add_argument(
        "--schema",
        dest="schema_files",
        action="append",
        default=[],
        metavar="FILE",
        help=(
            "SQL file with CREATE TABLE statements (e.g. `mysqldump --no-data` or SHOW CREATE TABLE output) "
            "used to name columns when the binlogs don't carry names (repeatable)."
        ),
    )
    schema_grp.add_argument(
        "--table",
        dest="table_globs",
        action="append",
        default=[],
        metavar="GLOB",
        help="Only include matching tables, e.g. 'appdb.*script*' or 'user*' (repeatable, case-insensitive).",
    )
    schema_grp.add_argument(
        "--samples",
        type=int,
        default=3,
        metavar="N",
        help="Sample values shown per column (default: 3; 0 hides samples, e.g. when sharing reports).",
    )
    return parser


def _event_dict_to_csv_row(d: Dict[str, object]) -> List[object]:
    ips_v = d.get("ips") or []
    ips_s = ";".join(str(x) for x in ips_v) if isinstance(ips_v, (list, tuple)) else str(ips_v)
    return [
        d.get("category", ""),
        d.get("subcategory", ""),
        d.get("operation", ""),
        d.get("source", ""),
        d.get("file", ""),
        d.get("ts", ""),
        d.get("pos", ""),
        d.get("table", ""),
        d.get("row_id", ""),
        d.get("user", ""),
        d.get("user_id", ""),
        ips_s,
        d.get("keyword", ""),
        d.get("detail", ""),
        d.get("thread_id", ""),
        d.get("query_b64", ""),
    ]


def _write_binlog_json_streaming(
    out_path: str,
    summary_obj: Dict[str, object],
    alerts_obj: Dict[str, object],
    auth_ip_users: Sequence[Dict[str, object]],
    buffered_events: Sequence[Dict[str, object]],
    spill_path: Optional[str],
    warnings_list: Sequence[Dict[str, str]],
    errors_list: Sequence[Dict[str, str]],
) -> None:
    """Stream full JSON binlog report without holding all events in RAM simultaneously."""
    try:
        with open(out_path, "w", encoding="utf-8") as jfh:
            def _write_indented(val: object) -> None:
                lines = json.dumps(val, indent=2, ensure_ascii=False).splitlines()
                jfh.write(lines[0])
                for ln in lines[1:]:
                    jfh.write("\n  " + ln)

            jfh.write('{\n  "summary": ')
            _write_indented(summary_obj)
            jfh.write(',\n  "alerts": ')
            _write_indented(alerts_obj)
            jfh.write(',\n  "auth_ip_users": ')
            _write_indented(list(auth_ip_users))
            jfh.write(',\n  "events": [')
            first = True

            def _emit_ev(ev_dict: Dict[str, object]) -> None:
                nonlocal first
                if first:
                    jfh.write("\n")
                    first = False
                else:
                    jfh.write(",\n")
                el = json.dumps(ev_dict, indent=2, ensure_ascii=False).splitlines()
                jfh.write("\n".join("    " + ln for ln in el))

            if spill_path and os.path.exists(spill_path):
                with open(spill_path, "rb") as sfh:
                    for raw in sfh:
                        s = raw.strip()
                        if s:
                            _emit_ev(json.loads(s.decode("utf-8", errors="replace")))
            for ev_d in buffered_events:
                _emit_ev(ev_d)

            jfh.write("\n  ]" if not first else "]")
            jfh.write(',\n  "warnings": ')
            _write_indented(list(warnings_list))
            jfh.write(',\n  "errors": ')
            _write_indented(list(errors_list))
            jfh.write("\n}\n")
    finally:
        if spill_path:
            try:
                os.remove(spill_path)
            except FileNotFoundError:
                pass


def resolve_format(output_path: str, explicit_fmt: Optional[str]) -> str:
    if explicit_fmt:
        return explicit_fmt
    ext = os.path.splitext(output_path)[1].lower()
    if ext == ".csv":
        return "csv"
    if ext == ".jsonl":
        return "jsonl"
    return "json"


def _run_list_tables(args: argparse.Namespace, start_dt: Optional[datetime], end_dt: Optional[datetime]) -> int:
    """--list-tables: schema discovery instead of a hunt."""
    from .binlog_schema import SchemaConfig, run_schema_discovery

    if args.samples < 0:
        print("Error: --samples must be >= 0.", file=sys.stderr)
        return 2
    mysqlbinlog_path = find_mysqlbinlog(args.mysqlbinlog)
    if not mysqlbinlog_path:
        print(
            "Error: 'mysqlbinlog' not found in PATH or standard locations. "
            "Pass --mysqlbinlog /path/to/mysqlbinlog.",
            file=sys.stderr,
        )
        return 2
    binlogs, skipped_other, encrypted_files, unreadable = discover_binlogs(args.paths, recursive=args.recursive)
    warnings_list: List[str] = []
    for bad_path, reason in unreadable:
        warnings_list.append(f"Cannot read {bad_path}: {reason}")
    for enc_path in encrypted_files:
        warnings_list.append(f"Encrypted binlog cannot be decoded offline: {enc_path}")
    if not binlogs:
        for w in warnings_list:
            print(f"[WARN] {w}", file=sys.stderr)
        print(f"No MySQL binary log files found (skipped {skipped_other} non-binlog file(s)).", file=sys.stderr)
        return 2 if warnings_list else 0
    config = SchemaConfig(
        mysqlbinlog=mysqlbinlog_path,
        database=args.database,
        start_dt=start_dt,
        end_dt=end_dt,
        table_globs=tuple(args.table_globs),
        max_samples=args.samples,
    )
    return run_schema_discovery(
        binlogs,
        config,
        workers=args.workers,
        schema_files=args.schema_files,
        output=args.output,
        warnings=warnings_list,
        show_progress=sys.stderr.isatty() and not args.no_tui,
    )


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.workers < 1:
        print("Error: --workers must be >= 1.", file=sys.stderr)
        return 2
    if args.b64_depth < 1:
        print("Error: --b64-depth must be >= 1.", file=sys.stderr)
        return 2
    if args.bf_threshold < 1:
        print("Error: --bf-threshold must be >= 1.", file=sys.stderr)
        return 2
    if args.bf_window_mins < 0:
        print("Error: --bf-window-mins must be >= 0.", file=sys.stderr)
        return 2
    if args.spray_users < 2:
        print("Error: --spray-users must be >= 2.", file=sys.stderr)
        return 2
    if args.multi_ip_threshold < 2:
        print("Error: --multi-ip-threshold must be >= 2.", file=sys.stderr)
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

    try:
        ts_format = resolve_ts_format(args.ts_format)
    except ValueError as exc:
        print(f"Error: Invalid --ts-format {args.ts_format!r}: {exc}", file=sys.stderr)
        return 2

    start_dt: Optional[datetime] = None
    end_dt: Optional[datetime] = None
    try:
        if args.start_date:
            start_dt = parse_user_datetime(args.start_date, is_end=False)
        if args.end_date:
            end_dt = parse_user_datetime(args.end_date, is_end=True)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if start_dt is not None and end_dt is not None and start_dt > end_dt:
        print("Error: --start-date cannot be after --end-date.", file=sys.stderr)
        return 2

    if args.list_tables:
        return _run_list_tables(args, start_dt, end_dt)
    if not args.output:
        parser.error("the following arguments are required: -o/--output (or use --list-tables)")

    try:
        keywords = load_keywords(args.keyword, args.regex_pattern, args.keywords_file, args.regex)
    except OSError as exc:
        print(f"Error reading --keywords-file: {exc}", file=sys.stderr)
        return 2

    for kw, is_re in keywords:
        if is_re:
            try:
                re.compile(kw)
            except re.error as exc:
                print(
                    f"Error: Invalid regex pattern {kw!r}: {exc}\n"
                    f"Run with --regex-help for syntax details and examples.",
                    file=sys.stderr,
                )
                return 2

    category_aliases = {
        "users": "user_created",
        "user": "user_created",
        "user_created": "user_created",
        "creds": "credential_change",
        "cred": "credential_change",
        "credentials": "credential_change",
        "credential_change": "credential_change",
        "files": "file_activity",
        "file": "file_activity",
        "file_activity": "file_activity",
        "auth": "auth_event",
        "auth_event": "auth_event",
        "keywords": "keyword_match",
        "keyword": "keyword_match",
        "keyword_match": "keyword_match",
    }
    if args.keywords_only and args.only:
        print("Error: Use either --keywords-only or --only, not both.", file=sys.stderr)
        return 2

    if args.keywords_only:
        if not keywords:
            print(
                "Error: --keywords-only requires at least one -k/--keyword or --keywords-file.",
                file=sys.stderr,
            )
            return 2
        categories: Tuple[str, ...] = ("keyword_match",)
    elif args.only:
        chosen_cats: List[str] = []
        for raw_tok in args.only.split(","):
            tok = raw_tok.strip().lower()
            if not tok:
                continue
            mapped = category_aliases.get(tok)
            if not mapped:
                print(
                    f"Error: Unknown category {raw_tok!r} in --only "
                    "(valid: users, creds, files, auth, keywords).",
                    file=sys.stderr,
                )
                return 2
            if mapped not in chosen_cats:
                chosen_cats.append(mapped)
        if not chosen_cats:
            print("Error: --only must specify at least one category.", file=sys.stderr)
            return 2
        if chosen_cats == ["keyword_match"] and not keywords:
            print(
                "Error: --only keywords requires at least one -k/--keyword or --keywords-file.",
                file=sys.stderr,
            )
            return 2
        categories = tuple(chosen_cats)
    else:
        categories = ("user_created", "credential_change", "file_activity", "auth_event", "keyword_match")

    mysqlbinlog_path = find_mysqlbinlog(args.mysqlbinlog)
    if not mysqlbinlog_path:
        print(
            "Error: 'mysqlbinlog' not found in PATH or standard locations. "
            "Pass --mysqlbinlog /path/to/mysqlbinlog.",
            file=sys.stderr,
        )
        return 2

    out_fmt = resolve_format(args.output, args.format)
    out_dir = os.path.dirname(os.path.abspath(args.output))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)

    stderr_tty = sys.stderr.isatty()
    use_tui = stderr_tty and not args.no_tui
    use_color = use_tui and ("NO_COLOR" not in os.environ)
    use_unicode = "utf" in (getattr(sys.stderr, "encoding", None) or "").lower()

    disc_spin = 0

    def on_disc(checked: int, found: int, found_bytes: int) -> None:
        nonlocal disc_spin
        if not use_tui:
            return
        frames = HuntTUI.UNICODE_SPINNER if use_unicode else HuntTUI.ASCII_SPINNER
        ch = frames[disc_spin % len(frames)]
        disc_spin += 1
        sys.stderr.write(
            f"\r{ch} Discovering binary logs... checked {checked:,} file(s) "
            f"| found {found:,} binlog(s) ({format_bytes(found_bytes)})\x1b[K"
        )
        sys.stderr.flush()

    binlogs, skipped_other, encrypted_files, unreadable = discover_binlogs(
        args.paths, recursive=args.recursive, on_progress=on_disc
    )
    if use_tui:
        sys.stderr.write("\r\x1b[K")
        sys.stderr.flush()

    warnings_list: List[Dict[str, str]] = []
    for bad_path, reason in unreadable:
        warnings_list.append({"kind": "unreadable", "file": bad_path, "message": reason})
        print(f"[WARN] Cannot read {bad_path}: {reason}", file=sys.stderr)
    for enc_path in encrypted_files:
        warnings_list.append(
            {"kind": "encrypted_binlog", "file": enc_path, "message": "Encrypted binlog cannot be decoded offline"}
        )
        print(f"[WARN] Encrypted binlog cannot be decoded offline: {enc_path}", file=sys.stderr)

    if not binlogs:
        print(
            f"No MySQL binary log files found (skipped {skipped_other} non-binlog file(s)).",
            file=sys.stderr,
        )
        return 2 if warnings_list else 0

    total = len(binlogs)
    total_bytes = sum(sz for _, _, sz in binlogs)
    workers = min(args.workers, total)

    config = HuntConfig(
        mysqlbinlog=mysqlbinlog_path,
        database=args.database,
        keywords=keywords,
        case_sensitive=args.case_sensitive,
        use_vv=args.rows_query,
        auth_summary_only=args.auth_summary_only,
        categories=categories,
        prefilter=not args.no_prefilter,
        start_dt=start_dt,
        end_dt=end_dt,
        ts_format=ts_format,
        bf_threshold=args.bf_threshold,
        bf_window_mins=args.bf_window_mins,
        spray_users=args.spray_users,
        multi_ip_threshold=args.multi_ip_threshold,
        cache_dir=args.cache_dir,
        spill_threshold=args.spill_threshold,
        search_payloads=args.search_payloads,
        b64_depth=args.b64_depth,
    )

    started_at_iso = datetime.now().astimezone().isoformat(timespec="seconds")
    tui: Optional[HuntTUI] = None
    if use_tui:
        tui = HuntTUI(
            total_files=total,
            total_bytes=total_bytes,
            skipped_other=skipped_other,
            workers=workers,
            output_desc=f"{os.path.basename(args.output)} ({out_fmt})",
            use_color=use_color,
            use_unicode=use_unicode,
        )
    else:
        print(
            f"Hunting across {total:,} binlog file(s) ({format_bytes(total_bytes)}) "
            f"using {workers} worker(s) -> {args.output} ({out_fmt})...",
            file=sys.stderr,
        )

    # Streaming writers for CSV and JSONL; disk-backed buffer for single-file JSON.
    stream_fh = None
    csv_writer = None
    buffered_events: List[Dict[str, object]] = []
    json_events_spill_fh: Optional[BinaryIO] = None
    json_events_spill_path: Optional[str] = None
    if out_fmt == "csv":
        stream_fh = open(args.output, "w", encoding="utf-8", newline="")
        csv_writer = csv.writer(stream_fh)
        csv_writer.writerow(CSV_EVENT_HEADERS)
    elif out_fmt == "jsonl":
        stream_fh = open(args.output, "w", encoding="utf-8")

    # Aggregated global stats
    completed = 0
    completed_bytes = 0
    user_created_total = 0
    cred_change_total = 0
    file_activity_total = 0
    auth_event_total = 0
    auth_success_total = 0
    auth_failure_total = 0
    keyword_match_total = 0
    prefilter_skipped = 0
    op_counts: Dict[str, int] = {}
    keyword_counts: Dict[str, int] = {k: 0 for k, _ in keywords}
    global_auth_agg: Dict[Tuple[str, str, str], AuthAggregate] = {}
    global_auth_records: List[AuthRecord] = []
    errors_list: List[Dict[str, str]] = []
    start_time = time.monotonic()
    last_plain_log = start_time

    def merge_result(res: FileHuntResult, worker_id: int) -> None:
        nonlocal completed, completed_bytes, user_created_total, cred_change_total
        nonlocal file_activity_total, auth_event_total, auth_success_total, auth_failure_total
        nonlocal keyword_match_total, prefilter_skipped, last_plain_log

        completed += 1
        completed_bytes += res.file_size
        user_created_total += res.user_created_count
        cred_change_total += res.credential_change_count
        file_activity_total += res.file_activity_count
        auth_event_total += res.auth_event_count
        auth_success_total += res.auth_success_count
        auth_failure_total += res.auth_failure_count
        keyword_match_total += res.keyword_match_count
        if res.prefilter_skipped:
            prefilter_skipped += 1

        for op_k, cnt in res.op_counts.items():
            op_counts[op_k] = op_counts.get(op_k, 0) + cnt
        for kw_k, cnt in res.keyword_counts.items():
            keyword_counts[kw_k] = keyword_counts.get(kw_k, 0) + cnt
        for akey, agg in res.auth_agg.items():
            existing = global_auth_agg.get(akey)
            if existing is None:
                global_auth_agg[akey] = agg
            else:
                existing.merge(agg)
        if res.auth_records:
            global_auth_records.extend(res.auth_records)

        if res.error:
            errors_list.append({"file": res.path, "message": res.error})
            if tui is not None:
                tui.error_count = len(errors_list)
                tui.print_above([f"[ERROR] {res.path}: {res.error}"], sys.stderr)
            else:
                print(f"[ERROR] {res.path}: {res.error}", file=sys.stderr)

        def _flush_json_events_to_disk() -> None:
            nonlocal json_events_spill_fh, json_events_spill_path
            if not buffered_events:
                return
            if json_events_spill_fh is None:
                jtmp = tempfile.NamedTemporaryFile(
                    mode="wb",
                    prefix="mh_binlog_json_",
                    suffix=".jsonl",
                    dir=args.cache_dir,
                    delete=False,
                )
                json_events_spill_fh = jtmp
                json_events_spill_path = jtmp.name
            for ev_d in buffered_events:
                json_events_spill_fh.write(
                    (json.dumps(ev_d, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")
                )
            buffered_events.clear()

        any_ev = False

        def _handle_event_dict(ev_d: Dict[str, object]) -> None:
            nonlocal any_ev
            any_ev = True
            if out_fmt == "csv" and csv_writer is not None:
                csv_writer.writerow(_event_dict_to_csv_row(ev_d))
            elif out_fmt == "jsonl" and stream_fh is not None:
                stream_fh.write(json.dumps(ev_d, ensure_ascii=False) + "\n")
            else:
                buffered_events.append(ev_d)
                if args.spill_threshold > 0 and len(buffered_events) >= args.spill_threshold:
                    _flush_json_events_to_disk()

            cat_s = str(ev_d.get("category") or "")
            if tui is not None and cat_s != "auth_event":
                tag = f"[{cat_s}:{ev_d.get('operation', '')}]"
                kw_v = ev_d.get("keyword")
                kw_s = f" kw={kw_v!r}" if kw_v else ""
                u_v = ev_d.get("user")
                who = f" user={u_v}" if u_v else ""
                tui.recent_highlights.append(
                    (cat_s, f"{tag} {ev_d.get('file', '')} @ {ev_d.get('ts') or '?'} {ev_d.get('table', '')}{who}{kw_s}")
                )

        if res.events_spill_path:
            try:
                if os.path.exists(res.events_spill_path):
                    with open(res.events_spill_path, "rb") as sfh:
                        for raw_ev in sfh:
                            s_ev = raw_ev.strip()
                            if s_ev:
                                _handle_event_dict(json.loads(s_ev.decode("utf-8", errors="replace")))
            finally:
                try:
                    os.remove(res.events_spill_path)
                except FileNotFoundError:
                    pass
        for ev in res.events:
            _handle_event_dict(ev.to_dict())

        if stream_fh is not None and any_ev:
            stream_fh.flush()

        uniq_ips = {k[0] for k in global_auth_agg.keys() if k[0] and k[0] != "<no-ip>"}
        uniq_users = {k[1] or k[2] for k in global_auth_agg.keys() if (k[1] or k[2])}

        if tui is not None:
            tui.completed_files = completed
            tui.completed_bytes = completed_bytes
            tui.user_created = user_created_total
            tui.cred_changes = cred_change_total
            tui.file_activity = file_activity_total
            tui.auth_events = auth_event_total
            tui.auth_success = auth_success_total
            tui.auth_failure = auth_failure_total
            tui.unique_ips = len(uniq_ips)
            tui.unique_users = len(uniq_users)
            tui.keyword_matches = keyword_match_total
            tui.prefilter_skipped = prefilter_skipped
            tui.worker_states[worker_id] = WorkerStatus(worker_id=worker_id)
        else:
            now = time.monotonic()
            if (now - last_plain_log) >= 5.0 and completed < total:
                last_plain_log = now
                pct = (completed_bytes / total_bytes * 100.0) if total_bytes else (completed / total * 100.0)
                print(
                    f"[PROGRESS] {completed:,}/{total:,} ({pct:.1f}%) | "
                    f"Users+: {user_created_total:,} | Creds: {cred_change_total:,} | "
                    f"Files: {file_activity_total:,} | Auth: {auth_event_total:,} "
                    f"(IPs={len(uniq_ips):,}) | Keywords: {keyword_match_total:,}",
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
            for file_path, is_gzip, file_size in binlogs:
                if tui is not None:
                    tui.worker_states[1] = WorkerStatus(
                        worker_id=1,
                        file_name=os.path.basename(file_path),
                        file_size=file_size,
                        is_gzip=is_gzip,
                        phase="scanning",
                    )
                    tui.render()

                def on_prog_1(
                    pos_b: int, uc: int, cc: int, fc: int, ac: int, kc: int, ts_now: str
                ) -> None:
                    nonlocal last_draw
                    if tui is not None:
                        ws = tui.worker_states[1]
                        ws.pos_bytes = pos_b
                        ws.user_created = uc
                        ws.cred_changes = cc
                        ws.file_activity = fc
                        ws.auth_events = ac
                        ws.keyword_matches = kc
                        ws.current_ts = ts_now
                        now = time.monotonic()
                        if now - last_draw >= 0.1:
                            last_draw = now
                            tui.render()

                res = process_one_file(file_path, is_gzip, file_size, config, progress_cb=on_prog_1)
                merge_result(res, worker_id=1)
                if tui is not None:
                    last_draw = time.monotonic()
                    tui.render()
        else:
            task_q: multiprocessing.Queue = multiprocessing.Queue(maxsize=max(workers * 4, 16))
            event_q: multiprocessing.Queue = multiprocessing.Queue(maxsize=max(workers * 32, 128))

            def feed() -> None:
                try:
                    for item in binlogs:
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
                p = multiprocessing.Process(
                    target=_worker_loop, args=(wid, config, task_q, event_q), daemon=True
                )
                p.start()
                procs.append(p)

            threading.Thread(target=feed, daemon=True).start()

            last_draw = 0.0
            while completed < total:
                try:
                    ev = event_q.get(timeout=0.1)
                except queue.Empty:
                    if not any(p.is_alive() for p in procs) and event_q.empty():
                        errors_list.append({"file": "<worker>", "message": "Worker process exited unexpectedly"})
                        break
                    if tui is not None:
                        now = time.monotonic()
                        if now - last_draw >= 0.1:
                            last_draw = now
                            tui.render()
                    continue

                kind = ev[0]
                if kind == "start":
                    _, wid, fname, fsize, is_gz = ev
                    if tui is not None:
                        tui.worker_states[wid] = WorkerStatus(
                            worker_id=wid,
                            file_name=fname,
                            file_size=fsize,
                            is_gzip=is_gz,
                            phase="scanning",
                        )
                elif kind == "prog":
                    _, wid, pos_b, uc, cc, fc, ac, kc, ts_now = ev
                    if tui is not None and wid in tui.worker_states:
                        ws = tui.worker_states[wid]
                        ws.pos_bytes = pos_b
                        ws.user_created = uc
                        ws.cred_changes = cc
                        ws.file_activity = fc
                        ws.auth_events = ac
                        ws.keyword_matches = kc
                        ws.current_ts = ts_now
                elif kind == "done":
                    _, wid, res = ev
                    merge_result(res, worker_id=wid)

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
        print("Interrupted by user — writing partial results...", file=sys.stderr)
    finally:
        elapsed = time.monotonic() - start_time
        finished_at_iso = datetime.now().astimezone().isoformat(timespec="seconds")

        sorted_auth = sorted(
            global_auth_agg.values(),
            key=lambda a: (-(a.success_count + a.failure_count + a.other_count), a.ip, a.user),
        )
        uniq_ips = sorted({a.ip for a in sorted_auth if a.ip and a.ip != "<no-ip>"})
        uniq_users = sorted({a.user or a.user_id for a in sorted_auth if (a.user or a.user_id)})

        succ_bf_alerts, fail_bf_alerts, multi_ip_alerts, unknown_user_failures_total = analyze_auth_correlations(
            global_auth_records,
            bf_threshold=args.bf_threshold,
            bf_window_mins=args.bf_window_mins,
            spray_users=args.spray_users,
            multi_ip_threshold=args.multi_ip_threshold,
        )
        all_bf_alerts = succ_bf_alerts + fail_bf_alerts
        spray_and_bf_alerts = [a for a in all_bf_alerts if a.get("pattern") == "spray_and_brute_force"]
        pure_spray_count = sum(1 for a in all_bf_alerts if a.get("pattern") == "password_spray")
        pure_bf_count = sum(1 for a in all_bf_alerts if a.get("pattern") == "brute_force")

        all_alerts_ordered = succ_bf_alerts + fail_bf_alerts + multi_ip_alerts
        all_alerts_ordered.sort(
            key=lambda a: (
                0 if a.get("alert_type") == "successful_brute_force" else (
                    1 if a.get("pattern") == "spray_and_brute_force" else (
                        2 if a.get("severity") == "HIGH" else 3
                    )
                )
            )
        )

        if tui is not None:
            tui.alert_succ_bf = len(succ_bf_alerts)
            tui.alert_spray_and_bf = len(spray_and_bf_alerts)
            tui.alert_fail_bf = len(fail_bf_alerts)
            tui.alert_multi_ip = len(multi_ip_alerts)

        summary_obj = {
            "started_at": started_at_iso,
            "finished_at": finished_at_iso,
            "elapsed_seconds": round(elapsed, 2),
            "interrupted": interrupted,
            "paths": args.paths,
            "categories": list(categories),
            "database": args.database,
            "start_date": start_dt.strftime("%Y-%m-%d %H:%M:%S") if start_dt else None,
            "end_date": end_dt.strftime("%Y-%m-%d %H:%M:%S") if end_dt else None,
            "ts_format": ts_format,
            "keywords": [
                {"pattern": k, "regex": is_re} for k, is_re in keywords
            ],
            "rows_query_enabled": args.rows_query,
            "bf_threshold": args.bf_threshold,
            "bf_window_mins": args.bf_window_mins,
            "spray_users": args.spray_users,
            "multi_ip_threshold": args.multi_ip_threshold,
            "files_total": total,
            "files_completed": completed,
            "files_fast_skipped": prefilter_skipped,
            "files_non_binlog": skipped_other,
            "files_encrypted": len(encrypted_files),
            "files_unreadable": len(unreadable),
            "files_error": len(errors_list),
            "bytes_total": total_bytes,
            "counts_by_category": {
                "user_created": user_created_total,
                "credential_change": cred_change_total,
                "file_activity": file_activity_total,
                "auth_event": auth_event_total,
                "keyword_match": keyword_match_total,
            },
            "counts_by_operation": dict(sorted(op_counts.items())),
            "counts_by_keyword": dict(sorted(keyword_counts.items())),
            "auth_stats": {
                "total_events": auth_event_total,
                "success_total": auth_success_total,
                "failure_total": auth_failure_total,
                "unknown_user_failures": unknown_user_failures_total,
                "unique_ips": len(uniq_ips),
                "unique_users": len(uniq_users),
            },
            "alert_stats": {
                "successful_brute_force": len(succ_bf_alerts),
                "failed_brute_force": len(fail_bf_alerts),
                "spray_and_brute_force": len(spray_and_bf_alerts),
                "password_spray": pure_spray_count,
                "brute_force": pure_bf_count,
                "multi_ip_users": len(multi_ip_alerts),
            },
        }

        written_files = [args.output]
        if out_fmt == "csv":
            if stream_fh is not None:
                stream_fh.close()
            stem, _ = os.path.splitext(args.output)
            stats_json_path = f"{stem}_stats.json"
            if "auth_event" in categories:
                auth_csv_path = f"{stem}_auth_ips.csv"
                with open(auth_csv_path, "w", encoding="utf-8", newline="") as afh:
                    aw = csv.writer(afh)
                    aw.writerow(CSV_AUTH_HEADERS)
                    for agg in sorted_auth:
                        aw.writerow(agg.to_csv_row())
                written_files.append(auth_csv_path)

                alerts_csv_path = f"{stem}_alerts.csv"
                with open(alerts_csv_path, "w", encoding="utf-8", newline="") as alfh:
                    alw = csv.writer(alfh)
                    alw.writerow(CSV_ALERT_HEADERS)
                    for alert in all_alerts_ordered:
                        alw.writerow(alert_to_csv_row(alert))
                written_files.append(alerts_csv_path)
            with open(stats_json_path, "w", encoding="utf-8") as sfh:
                json.dump(
                    {
                        "summary": summary_obj,
                        "alerts": {
                            "successful_brute_force": succ_bf_alerts,
                            "failed_brute_force": fail_bf_alerts,
                            "multi_ip_users": multi_ip_alerts,
                        },
                        "warnings": warnings_list,
                        "errors": errors_list,
                    },
                    sfh,
                    indent=2,
                    ensure_ascii=False,
                )
                sfh.write("\n")
            written_files.append(stats_json_path)
        elif out_fmt == "jsonl":
            assert stream_fh is not None
            for alert in all_alerts_ordered:
                stream_fh.write(json.dumps({"type": "alert", **alert}, ensure_ascii=False) + "\n")
            for agg in sorted_auth:
                rec = {"type": "auth_ip_user", **agg.to_dict()}
                stream_fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            for w in warnings_list:
                stream_fh.write(json.dumps({"type": "warning", **w}, ensure_ascii=False) + "\n")
            for e in errors_list:
                stream_fh.write(json.dumps({"type": "error", **e}, ensure_ascii=False) + "\n")
            stream_fh.write(json.dumps({"type": "summary", **summary_obj}, ensure_ascii=False) + "\n")
            stream_fh.close()
        else:
            if json_events_spill_fh is not None:
                try:
                    json_events_spill_fh.close()
                except OSError:
                    pass
            _write_binlog_json_streaming(
                args.output,
                summary_obj,
                {
                    "successful_brute_force": succ_bf_alerts,
                    "failed_brute_force": fail_bf_alerts,
                    "multi_ip_users": multi_ip_alerts,
                },
                [a.to_dict() for a in sorted_auth],
                buffered_events,
                json_events_spill_path,
                warnings_list,
                errors_list,
            )

        if tui is not None and not interrupted:
            tui.render(final=True)
            tui.stop()

    if succ_bf_alerts:
        banner = (
            "\x1b[1;31m[HIGH ALERT] Successful Brute-Force / Spray Compromise Detected:\x1b[0m"
            if use_color
            else "[HIGH ALERT] Successful Brute-Force / Spray Compromise Detected:"
        )
        print(banner, file=sys.stderr)
        for a in succ_bf_alerts[:10]:
            print(
                f"  - IP={a['ip']} [{a['pattern']}] | {a['detail']} | first_success={a['first_success_ts']}",
                file=sys.stderr,
            )
    if spray_and_bf_alerts:
        both_hdr = (
            "\x1b[1;31m[HIGH ALERT] Origins Performing BOTH Password Spray & Brute-Force:\x1b[0m"
            if use_color
            else "[HIGH ALERT] Origins Performing BOTH Password Spray & Brute-Force:"
        )
        print(both_hdr, file=sys.stderr)
        for a in spray_and_bf_alerts[:10]:
            print(f"  - IP={a['ip']} ({a['alert_type']}) | {a['detail']}", file=sys.stderr)
    if multi_ip_alerts:
        hdr = (
            "\x1b[33m[ALERT] Multi-IP Users Detected:\x1b[0m"
            if use_color
            else "[ALERT] Multi-IP Users Detected:"
        )
        print(hdr, file=sys.stderr)
        for a in multi_ip_alerts[:10]:
            print(f"  - [{a['severity']}] {a['detail']}", file=sys.stderr)

    print(
        f"Done in {elapsed:.1f}s. Written: {', '.join(written_files)}",
        file=sys.stderr,
    )
    if tui is None:
        print(
            f"Summary | Users+: {user_created_total:,} | Creds: {cred_change_total:,} | "
            f"Files: {file_activity_total:,} | Auth: {auth_event_total:,} "
            f"(IPs={len(uniq_ips):,}, Users={len(uniq_users):,}, Fail={auth_failure_total:,}, "
            f"UnknownUserFail={unknown_user_failures_total:,}) | "
            f"Alerts: SuccBF={len(succ_bf_alerts):,}, Spray+BF={len(spray_and_bf_alerts):,}, "
            f"FailBF/Spray={len(fail_bf_alerts):,}, MultiIP={len(multi_ip_alerts):,} | "
            f"Keywords: {keyword_match_total:,} | Errors: {len(errors_list):,}",
            file=sys.stderr,
        )

    if interrupted:
        return 130
    if errors_list or warnings_list:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
