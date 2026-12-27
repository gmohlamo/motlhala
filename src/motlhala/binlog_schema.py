"""Schema discovery for MySQL/MariaDB binary logs.

Answers "what is in these binlogs?" before you go hunting:

* every table that has row changes or DDL in the logs, with INSERT/UPDATE/DELETE counts,
  first/last seen time and the binlog files it appears in;
* for each table, every column position (``@1``, ``@2``, ...) with its name and declared type
  when they can be recovered, the binlog storage type, how many values / NULLs were seen,
  the longest value, content hints (code, JSON, hashes, IPs, ...) and a few sample values;
* DDL (CREATE/ALTER/DROP/TRUNCATE/RENAME) and statement-based DML seen per table.

Column names are taken, in order of preference, from:

1. table metadata written into the binlog itself (MySQL 8.0 with ``binlog_row_metadata=FULL``,
   read via ``mysqlbinlog --print-table-metadata``);
2. ``CREATE TABLE`` statements found inside the binlogs;
3. a schema file you supply (``mysqldump --no-data`` output or ``SHOW CREATE TABLE`` text).

Without any of these, columns are still listed by position with their storage type.
"""

from __future__ import annotations

import concurrent.futures
import csv
import fnmatch
import ipaddress
import json
import os
import re
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime
from typing import BinaryIO, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .binlog_hunt import (
    RE_COL_ASSIGN,
    RE_MYSQL_ESCAPE,
    RE_POS,
    RE_ROW_HEADER,
    RE_TS,
    RE_USE_DB,
    _drain_stderr,
    _feed_gzip_stdin,
    _replace_mysql_escape,
    format_bytes,
    parse_binlog_header_dt,
)

# ---------------------------------------------------------------------------
# Regexes
# ---------------------------------------------------------------------------

RE_TABLE_MAP = re.compile(rb"Table_map:\s+(?:`([^`]+)`\.)?`([^`]+)`\s+mapped to number\s+(\d+)")
# "-vv" appends a type comment to each column value: /* VARSTRING(1020) meta=1020 nullable=1 is_null=0 */
RE_VV_TYPE = re.compile(rb"\s+/\*\s+(.+?)\s+meta=\d+\s+nullable=([01])\s+is_null=([01])\s*\*/\s*$")
RE_SQL_IDENT = r"(?:`(?P<{p}a>[^`]+)`|(?P<{p}b>[A-Za-z0-9_$]+))"


def _ident_pair(prefix: str) -> str:
    """Regex for an optionally db-qualified identifier: db.tbl, `db`.`tbl`, tbl, `tbl`."""
    first = RE_SQL_IDENT.format(p=prefix + "1")
    second = RE_SQL_IDENT.format(p=prefix + "2")
    return rf"{first}(?:\s*\.\s*{second})?"


RE_STMT_TABLE = [
    ("CREATE", re.compile(r"^\s*CREATE\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?" + _ident_pair("t"), re.I)),
    ("ALTER", re.compile(r"^\s*ALTER\s+(?:ONLINE\s+|IGNORE\s+)*TABLE\s+" + _ident_pair("t"), re.I)),
    ("DROP", re.compile(r"^\s*DROP\s+(?:TEMPORARY\s+)?TABLE\s+(?:IF\s+EXISTS\s+)?" + _ident_pair("t"), re.I)),
    ("TRUNCATE", re.compile(r"^\s*TRUNCATE\s+(?:TABLE\s+)?" + _ident_pair("t"), re.I)),
    ("RENAME", re.compile(r"^\s*RENAME\s+TABLE\s+" + _ident_pair("t"), re.I)),
    ("INSERT", re.compile(r"^\s*(?:INSERT|REPLACE)\s+(?:LOW_PRIORITY\s+|DELAYED\s+|HIGH_PRIORITY\s+|IGNORE\s+)*(?:INTO\s+)?" + _ident_pair("t"), re.I)),
    ("UPDATE", re.compile(r"^\s*UPDATE\s+(?:LOW_PRIORITY\s+|IGNORE\s+)*" + _ident_pair("t"), re.I)),
    ("DELETE", re.compile(r"^\s*DELETE\s+(?:LOW_PRIORITY\s+|QUICK\s+|IGNORE\s+)*FROM\s+" + _ident_pair("t"), re.I)),
]
DDL_KINDS = {"CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME"}
STMT_SKIP_PREFIXES = ("SET ", "SET@", "BEGIN", "COMMIT", "ROLLBACK", "DELIMITER", "/*!", "XA ", "SAVEPOINT")
NON_COLUMN_DEF_WORDS = {
    "PRIMARY", "KEY", "UNIQUE", "INDEX", "CONSTRAINT", "FOREIGN", "FULLTEXT", "SPATIAL", "CHECK", "PERIOD",
}

# Content hints: (label, test(sample_str) -> bool). Order matters only for display.
RE_HINT_CODE = re.compile(
    r"\bimport\s+[\w.]+(?:\.\*)?\s*;?\s*$|\bdef\s+\w+\s*[=(]|\bprintln\b|GroovyShell|Eval\.me\b|\.execute\(\)|"
    r"Runtime\.getRuntime|ProcessBuilder|\bclass\s+\w+\s*(?:extends\s+\w+\s*)?\{|\bnew\s+[A-Z]\w*\s*\(|"
    r"\bfunction\s+\w*\s*\(|\bpublic\s+(?:static\s+)?\w+\s+\w+\s*\(",
    re.M,
)
RE_HINT_SHELL = re.compile(r"^#!/|\b(?:bash|/bin/sh|powershell|cmd\.exe|curl|wget|nc|chmod)\s", re.M)
RE_HINT_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
RE_HINT_UUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
RE_HINT_HEX = re.compile(r"^[0-9a-fA-F]+$")
RE_HINT_PWHASH = re.compile(r"^\$(?:2[abxy]?|1|5|6|argon2(?:id|i|d)|pbkdf2[\w-]*|scrypt)\$")
RE_HINT_JWT = re.compile(r"^eyJ[\w-]+\.[\w-]+\.[\w-]*$")
RE_HINT_B64 = re.compile(r"^[A-Za-z0-9+/\r\n]+={0,2}$")
RE_HINT_DATETIME = re.compile(r"^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?)?")
RE_HINT_NUMBER = re.compile(r"^-?\d+(?:\.\d+)?(?:[eE][-+]?\d+)?$")
RE_HINT_PATH = re.compile(r"^(?:/[^\s/]+)+/?$|^[A-Za-z]:\\")
RE_HINT_URL = re.compile(r"^[a-z][a-z0-9+.-]*://\S+$", re.I)

HINT_SAMPLE_LIMIT = 500  # values per column inspected for content hints
HINT_HEAD_BYTES = 4096  # bytes of each value inspected for content hints
EXACT_LEN_LIMIT = 1_048_576  # above this, value length is reported from the escaped form (approximate)
DDL_TEXT_LIMIT = 4000


def _unescape(raw: bytes) -> str:
    return RE_MYSQL_ESCAPE.sub(_replace_mysql_escape, raw).decode("utf-8", errors="replace")


def detect_hints(text: str) -> List[str]:
    """Return content-type labels for a (possibly truncated) column value."""
    s = text.strip()
    if not s:
        return ["empty"]
    hints: List[str] = []
    if RE_HINT_NUMBER.match(s):
        return ["number"]
    if RE_HINT_UUID.match(s):
        return ["uuid"]
    if RE_HINT_PWHASH.match(s):
        return ["password hash"]
    if RE_HINT_JWT.match(s):
        return ["jwt"]
    if RE_HINT_EMAIL.match(s):
        return ["email"]
    try:
        ipaddress.ip_address(s)
        return ["ip address"]
    except ValueError:
        pass
    if RE_HINT_HEX.match(s) and len(s) in (32, 40, 56, 64, 96, 128):
        return ["hex hash"]
    if RE_HINT_URL.match(s):
        return ["url"]
    if RE_HINT_PATH.match(s):
        return ["file path"]
    if RE_HINT_DATETIME.match(s) and len(s) <= 35:
        return ["datetime"]
    if s.startswith("CEF:"):
        hints.append("cef event")
    if s[0] in "{[" and (s[-1] in "}]" or len(s) >= HINT_HEAD_BYTES - 8):
        hints.append("json")
    elif s[0] == "<" and ">" in s:
        hints.append("xml/html")
    if RE_HINT_CODE.search(s):
        hints.append("code (groovy/java/js)")
    if RE_HINT_SHELL.search(s):
        hints.append("shell command")
    if not hints and len(s) >= 24 and len(s.replace("\n", "").replace("\r", "")) % 4 == 0 and RE_HINT_B64.match(s):
        hints.append("base64")
    if not hints:
        printable = sum(1 for ch in s[:512] if ch.isprintable() or ch in "\r\n\t")
        if printable < 0.85 * min(len(s), 512):
            hints.append("binary")
        elif "\n" in s or len(s) > 200:
            hints.append("long text")
        else:
            hints.append("text")
    return hints


def split_top_level(text: str, sep: str = ",") -> List[str]:
    """Split on ``sep`` ignoring separators inside (), quotes and backticks."""
    parts: List[str] = []
    depth = 0
    quote = ""
    buf: List[str] = []
    i = 0
    while i < len(text):
        ch = text[i]
        if quote:
            buf.append(ch)
            if ch == "\\" and quote != "`" and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 2
                continue
            if ch == quote:
                quote = ""
        elif ch in ("'", '"', "`"):
            quote = ch
            buf.append(ch)
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            buf.append(ch)
        elif ch == sep and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _outer_paren_body(text: str) -> Optional[str]:
    start = text.find("(")
    if start == -1:
        return None
    depth = 0
    quote = ""
    for i in range(start, len(text)):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = ""
            continue
        if ch in ("'", '"', "`"):
            quote = ch
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[start + 1 : i]
    return None


def parse_column_defs(body: str) -> List[Tuple[str, str]]:
    """Parse ``name TYPE ...`` column definitions (from CREATE TABLE or binlog metadata).

    Entries without a name (MINIMAL binlog metadata prints types only) yield ``("", TYPE)``.
    Index/constraint clauses are skipped.
    """
    cols: List[Tuple[str, str]] = []
    for part in split_top_level(body):
        if not part:
            continue
        if part.startswith("`"):
            end = part.find("`", 1)
            if end == -1:
                continue
            cols.append((part[1:end], part[end + 1 :].strip()))
            continue
        first = part.split(None, 1)[0].upper()
        if first in NON_COLUMN_DEF_WORDS:
            continue
        if re.match(r"^[A-Za-z_][\w$]*\s+[A-Za-z]", part):
            name, rest = part.split(None, 1)
            # Bare MINIMAL metadata entries look like "INT NOT NULL" - treat a SQL type keyword as unnamed.
            if name.upper() in _SQL_TYPE_WORDS:
                cols.append(("", part))
            else:
                cols.append((name, rest.strip()))
        else:
            cols.append(("", part))
    return cols


_SQL_TYPE_WORDS = {
    "TINYINT", "SMALLINT", "MEDIUMINT", "INT", "INTEGER", "BIGINT", "DECIMAL", "NUMERIC", "FLOAT", "DOUBLE",
    "REAL", "BIT", "BOOL", "BOOLEAN", "DATE", "DATETIME", "TIMESTAMP", "TIME", "YEAR", "CHAR", "VARCHAR",
    "BINARY", "VARBINARY", "TINYBLOB", "BLOB", "MEDIUMBLOB", "LONGBLOB", "TINYTEXT", "TEXT", "MEDIUMTEXT",
    "LONGTEXT", "ENUM", "SET", "JSON", "GEOMETRY", "POINT", "LINESTRING", "POLYGON", "UNSIGNED", "SIGNED",
}


def _short_type(decl: str) -> str:
    """Trim a column declaration down to its type, e.g. 'varchar(255) NOT NULL DEFAULT ...' -> 'varchar(255)'."""
    m = re.match(r"^\s*([A-Za-z]+(?:\s*\([^)]*\))?(?:\s+unsigned)?)", decl, re.I)
    return m.group(1) if m else decl.strip()[:40]


def _table_from_match(m: re.Match) -> Tuple[str, str]:
    a = m.group("t1a") or m.group("t1b") or ""
    b = m.group("t2a") or m.group("t2b") or ""
    return (a, b) if b else ("", a)


def classify_statement(sql: str) -> Optional[Tuple[str, str, str]]:
    """Return (kind, db, table) for DDL / statement-based DML, else None."""
    for kind, rx in RE_STMT_TABLE:
        m = rx.match(sql)
        if m:
            db, tbl = _table_from_match(m)
            return kind, db, tbl
    return None


def parse_schema_sql(text: str) -> Dict[str, List[Tuple[str, str]]]:
    """Extract column lists from CREATE TABLE statements (mysqldump --no-data / SHOW CREATE TABLE).

    Returns a mapping keyed by both ``table`` and ``db.table`` (lowercase) when the db is known.
    """
    out: Dict[str, List[Tuple[str, str]]] = {}
    current_db = ""
    # Strip line comments but remember "-- Current Database: `x`" markers.
    lines: List[str] = []
    for line in text.splitlines():
        m_cur = re.match(r"^--\s*Current Database:\s*`?([^`\s]+)`?", line, re.I)
        if m_cur:
            lines.append(f"USE `{m_cur.group(1)}`;")
            continue
        if line.lstrip().startswith("--"):
            continue
        lines.append(line)
    for stmt in split_top_level("\n".join(lines), sep=";"):
        s = stmt.strip()
        m_use = re.match(r"^USE\s+`?([^`;\s]+)`?", s, re.I)
        if m_use:
            current_db = m_use.group(1)
            continue
        cls = classify_statement(s)
        if not cls or cls[0] != "CREATE":
            continue
        _, db, tbl = cls
        body = _outer_paren_body(s)
        if body is None:
            continue
        cols = parse_column_defs(body)
        db = db or current_db
        out[tbl.lower()] = cols
        if db:
            out[f"{db}.{tbl}".lower()] = cols
    return out


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

NAME_SOURCE_RANK = {"": 0, "schema_file": 1, "ddl_in_binlog": 2, "binlog_metadata": 3}


@dataclass
class ColumnProfile:
    index: int
    name: str = ""
    name_source: str = ""
    declared_type: str = ""
    binlog_type: str = ""
    nullable: Optional[bool] = None
    values: int = 0
    nulls: int = 0
    max_len: int = 0
    total_len: int = 0
    hint_counts: Dict[str, int] = field(default_factory=dict)
    hinted_values: int = 0
    samples: List[str] = field(default_factory=list)

    def set_name(self, name: str, decl: str, source: str) -> None:
        if NAME_SOURCE_RANK.get(source, 0) >= NAME_SOURCE_RANK.get(self.name_source, 0):
            if name:
                self.name = name
                self.name_source = source
            if decl:
                self.declared_type = _short_type(decl)

    def merge(self, other: "ColumnProfile", max_samples: int) -> None:
        if other.name:
            self.set_name(other.name, "", other.name_source)
        if other.declared_type and not self.declared_type:
            self.declared_type = other.declared_type
        if other.binlog_type and not self.binlog_type:
            self.binlog_type = other.binlog_type
        if other.nullable:
            self.nullable = True
        elif self.nullable is None:
            self.nullable = other.nullable
        self.values += other.values
        self.nulls += other.nulls
        self.max_len = max(self.max_len, other.max_len)
        self.total_len += other.total_len
        self.hinted_values += other.hinted_values
        for k, v in other.hint_counts.items():
            self.hint_counts[k] = self.hint_counts.get(k, 0) + v
        for s in other.samples:
            if len(self.samples) >= max_samples:
                break
            if s not in self.samples:
                self.samples.append(s)

    def top_hints(self, n: int = 3) -> List[Tuple[str, int]]:
        denom = max(1, self.hinted_values)
        ranked = sorted(self.hint_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:n]
        return [(k, round(100 * v / denom)) for k, v in ranked]

    def to_dict(self) -> Dict[str, object]:
        return {
            "index": self.index,
            "ref": f"@{self.index}",
            "name": self.name,
            "name_source": self.name_source,
            "declared_type": self.declared_type,
            "binlog_type": self.binlog_type,
            "nullable": self.nullable,
            "values": self.values,
            "nulls": self.nulls,
            "max_len": self.max_len,
            "avg_len": round(self.total_len / self.values, 1) if self.values else 0,
            "hints": [{"hint": h, "pct": p} for h, p in self.top_hints(5)],
            "samples": self.samples,
        }


@dataclass
class TableProfile:
    db: str
    table: str
    inserts: int = 0
    updates: int = 0
    deletes: int = 0
    stmt_dml: int = 0
    first_ts: str = ""
    last_ts: str = ""
    files: Set[str] = field(default_factory=set)
    columns: Dict[int, ColumnProfile] = field(default_factory=dict)
    ddl: List[Dict[str, str]] = field(default_factory=list)
    primary_key: str = ""
    metadata_names: bool = False
    schema_changed: bool = False
    _meta_sig: Tuple[str, ...] = ()

    @property
    def key(self) -> str:
        return f"{self.db}.{self.table}" if self.db else self.table

    def touch(self, ts: str, file_path: str) -> None:
        if ts:
            if not self.first_ts or ts < self.first_ts:
                self.first_ts = ts
            if not self.last_ts or ts > self.last_ts:
                self.last_ts = ts
        self.files.add(file_path)

    def column(self, idx: int) -> ColumnProfile:
        col = self.columns.get(idx)
        if col is None:
            col = ColumnProfile(index=idx)
            self.columns[idx] = col
        return col

    def apply_names(self, cols: Sequence[Tuple[str, str]], source: str) -> None:
        sig = tuple(n for n, _ in cols)
        if source == "binlog_metadata":
            if self._meta_sig and sig != self._meta_sig:
                self.schema_changed = True
            self._meta_sig = sig
            if any(sig):
                self.metadata_names = True
        for i, (name, decl) in enumerate(cols, 1):
            self.column(i).set_name(name, decl, source)

    def merge(self, other: "TableProfile", max_samples: int) -> None:
        self.inserts += other.inserts
        self.updates += other.updates
        self.deletes += other.deletes
        self.stmt_dml += other.stmt_dml
        for ts in (other.first_ts, other.last_ts):
            if ts:
                self.touch(ts, next(iter(other.files)) if other.files else "")
        self.files |= other.files
        self.files.discard("")
        for idx, col in other.columns.items():
            self.column(idx).merge(col, max_samples)
        self.ddl.extend(other.ddl)
        self.primary_key = self.primary_key or other.primary_key
        self.metadata_names = self.metadata_names or other.metadata_names
        if other._meta_sig and self._meta_sig and other._meta_sig != self._meta_sig:
            self.schema_changed = True
        self._meta_sig = self._meta_sig or other._meta_sig
        self.schema_changed = self.schema_changed or other.schema_changed

    def names_from(self) -> str:
        if not self.columns:
            return "-"
        sources = {c.name_source for c in self.columns.values() if c.name}
        if not sources:
            return "positions only"
        labels = {"binlog_metadata": "binlog metadata", "ddl_in_binlog": "DDL in binlog", "schema_file": "schema file"}
        return ", ".join(labels[s] for s in sorted(sources, key=lambda s: -NAME_SOURCE_RANK[s]))

    def to_dict(self) -> Dict[str, object]:
        return {
            "table": self.key,
            "db": self.db,
            "name": self.table,
            "inserts": self.inserts,
            "updates": self.updates,
            "deletes": self.deletes,
            "statement_dml": self.stmt_dml,
            "first_seen": self.first_ts,
            "last_seen": self.last_ts,
            "files": sorted(self.files),
            "column_names_from": self.names_from(),
            "primary_key": self.primary_key,
            "schema_changed_in_window": self.schema_changed or any(d["kind"] == "ALTER" for d in self.ddl),
            "columns": [self.columns[i].to_dict() for i in sorted(self.columns)],
            "ddl": sorted(self.ddl, key=lambda d: (d.get("ts", ""), d.get("file", ""), int(d.get("pos") or 0))),
        }


@dataclass
class SchemaConfig:
    mysqlbinlog: str
    database: Optional[str] = None
    start_dt: Optional[datetime] = None
    end_dt: Optional[datetime] = None
    table_globs: Tuple[str, ...] = ()
    max_samples: int = 3
    sample_len: int = 80
    print_table_metadata: bool = True


@dataclass
class FileSchemaResult:
    path: str
    tables: Dict[str, TableProfile] = field(default_factory=dict)
    error: Optional[str] = None
    metadata_flag_unsupported: bool = False


def table_selected(db: str, tbl: str, globs: Sequence[str]) -> bool:
    if not globs:
        return True
    full = f"{db}.{tbl}".lower() if db else tbl.lower()
    short = tbl.lower()
    return any(fnmatch.fnmatchcase(full, g.lower()) or fnmatch.fnmatchcase(short, g.lower()) for g in globs)


# ---------------------------------------------------------------------------
# Stream parser
# ---------------------------------------------------------------------------


def profile_binlog_stream(stream: Iterable[bytes], file_path: str, config: SchemaConfig) -> FileSchemaResult:
    """Profile tables/columns from ``mysqlbinlog --base64-output=DECODE-ROWS -vv [--print-table-metadata]`` output."""
    res = FileSchemaResult(path=file_path)
    tables = res.tables
    db_filter = (config.database or "").lower()

    cur_ts = ""
    cur_pos = ""
    current_db = ""
    map_tbl: Optional[TableProfile] = None
    meta_buf: Optional[List[str]] = None
    meta_depth = 0

    row_tbl: Optional[TableProfile] = None
    row_op = ""
    row_section = ""

    stmt_chunks: List[str] = []
    stmt_ts = ""
    stmt_pos = ""
    in_b64 = False

    def get_table(db: str, tbl: str) -> Optional[TableProfile]:
        if db_filter and db and db.lower() != db_filter:
            return None
        if not table_selected(db, tbl, config.table_globs):
            return None
        key = f"{db}.{tbl}" if db else tbl
        tp = tables.get(key)
        if tp is None:
            tp = TableProfile(db=db, table=tbl)
            tables[key] = tp
        return tp

    def flush_meta() -> None:
        nonlocal meta_buf
        if meta_buf is None:
            return
        text = " ".join(meta_buf)
        meta_buf = None
        if map_tbl is None:
            return
        body = _outer_paren_body(text)
        if body is not None:
            map_tbl.apply_names(parse_column_defs(body), "binlog_metadata")

    def flush_statement() -> None:
        nonlocal stmt_chunks
        if not stmt_chunks:
            return
        sql = " ".join(stmt_chunks).strip()
        stmt_chunks = []
        if sql.endswith("/*!*/;"):
            sql = sql[: -len("/*!*/;")].strip()
        cls = classify_statement(sql)
        if not cls:
            return
        kind, db, tbl = cls
        tp = get_table(db or current_db, tbl)
        if tp is None:
            return
        tp.touch(stmt_ts, file_path)
        if kind in DDL_KINDS:
            tp.ddl.append({"kind": kind, "ts": stmt_ts, "pos": stmt_pos, "file": file_path, "sql": sql[:DDL_TEXT_LIMIT]})
            if kind == "CREATE":
                body = _outer_paren_body(sql)
                if body is not None:
                    tp.apply_names(parse_column_defs(body), "ddl_in_binlog")
        else:
            tp.stmt_dml += 1

    def record_value(tp: TableProfile, idx: int, raw_val: bytes) -> None:
        col = tp.column(idx)
        m_t = RE_VV_TYPE.search(raw_val)
        if m_t:
            if not col.binlog_type:
                col.binlog_type = m_t.group(1).decode("utf-8", errors="replace")
            if m_t.group(2) == b"1":
                col.nullable = True
            elif col.nullable is None:
                col.nullable = False
            raw_val = raw_val[: m_t.start()]
        if raw_val == b"NULL":
            col.nulls += 1
            return
        col.values += 1
        quoted = len(raw_val) >= 2 and raw_val[:1] == b"'" and raw_val[-1:] == b"'"
        payload = raw_val[1:-1] if quoted else raw_val
        if quoted and len(payload) <= EXACT_LEN_LIMIT:
            text_full = _unescape(payload)
            vlen = len(text_full)
            head = text_full[:HINT_HEAD_BYTES]
        else:
            vlen = len(payload)
            head = _unescape(payload[:HINT_HEAD_BYTES]) if quoted else payload[:HINT_HEAD_BYTES].decode("utf-8", errors="replace")
        col.max_len = max(col.max_len, vlen)
        col.total_len += vlen
        if col.hinted_values < HINT_SAMPLE_LIMIT:
            col.hinted_values += 1
            for h in detect_hints(head):
                col.hint_counts[h] = col.hint_counts.get(h, 0) + 1
        if config.max_samples > 0 and len(col.samples) < config.max_samples:
            snip = " ".join(head.split())
            if len(snip) > config.sample_len:
                snip = snip[: config.sample_len - 3] + "..."
            if snip and snip not in col.samples:
                col.samples.append(snip)

    for raw_line in stream:
        if raw_line.startswith(b"### "):
            if stmt_chunks:
                flush_statement()
            ch4 = raw_line[4:5]
            if ch4 in (b"I", b"U", b"D"):
                m_hdr = RE_ROW_HEADER.match(raw_line.rstrip(b"\r\n"))
                if m_hdr:
                    op_b, db_b, tbl_b = m_hdr.groups()
                    db_s = db_b.decode("utf-8", errors="replace") if db_b else ""
                    tbl_s = tbl_b.decode("utf-8", errors="replace")
                    row_tbl = get_table(db_s, tbl_s)
                    row_section = ""
                    if row_tbl is not None:
                        row_op = "INSERT" if op_b.startswith(b"INSERT") else ("UPDATE" if op_b.startswith(b"UPDATE") else "DELETE")
                        if row_op == "INSERT":
                            row_tbl.inserts += 1
                        elif row_op == "UPDATE":
                            row_tbl.updates += 1
                        else:
                            row_tbl.deletes += 1
                        row_tbl.touch(cur_ts, file_path)
                    continue
            if row_tbl is None:
                continue
            stripped = raw_line.rstrip(b"\r\n")
            if stripped == b"### WHERE":
                row_section = "WHERE"
                continue
            if stripped == b"### SET":
                row_section = "SET"
                continue
            # Profile the image that describes the row: after-image for INSERT/UPDATE, before-image for DELETE.
            want_section = "WHERE" if row_op == "DELETE" else "SET"
            m_col = RE_COL_ASSIGN.match(stripped)
            if m_col:
                idx = int(m_col.group(1))
                if row_section == want_section or (row_op == "UPDATE" and row_section == "WHERE"):
                    if row_section == want_section:
                        record_value(row_tbl, idx, m_col.group(2))
                    else:
                        # Before-image of an UPDATE: only learn the column's type, don't double count values.
                        m_t = RE_VV_TYPE.search(m_col.group(2))
                        if m_t and not row_tbl.column(idx).binlog_type:
                            row_tbl.column(idx).binlog_type = m_t.group(1).decode("utf-8", errors="replace")
            continue

        if raw_line.startswith(b"#"):
            row_tbl = None
            if stmt_chunks:
                flush_statement()
            if meta_buf is not None:
                body = raw_line[1:].decode("utf-8", errors="replace").strip()
                meta_buf.append(body)
                meta_depth += body.count("(") - body.count(")")
                if meta_depth <= 0:
                    flush_meta()
                continue
            if raw_line.startswith(b"# at "):
                m_pos = RE_POS.match(raw_line)
                if m_pos:
                    cur_pos = m_pos.group(1).decode()
                continue
            m_ts = RE_TS.match(raw_line)
            if m_ts:
                dt = parse_binlog_header_dt(m_ts.group(1).decode())
                cur_ts = dt.strftime("%Y-%m-%d %H:%M:%S") if dt else m_ts.group(1).decode()
                m_map = RE_TABLE_MAP.search(raw_line)
                if m_map:
                    db_b, tbl_b, _ = m_map.groups()
                    map_tbl = get_table(db_b.decode("utf-8", "replace") if db_b else "", tbl_b.decode("utf-8", "replace"))
                continue
            body = raw_line[1:].decode("utf-8", errors="replace").strip()
            if body.startswith("Columns(") or body.startswith("Columns ("):
                meta_buf = [body]
                meta_depth = body.count("(") - body.count(")")
                if meta_depth <= 0:
                    flush_meta()
                continue
            if body.startswith("Primary Key") and map_tbl is not None:
                pk = _outer_paren_body(body)
                if pk is not None:
                    map_tbl.primary_key = pk.strip()
            continue

        row_tbl = None
        if in_b64:
            if b"/*!*/;" in raw_line or raw_line.rstrip(b"\r\n").endswith(b"'"):
                in_b64 = False
            continue
        stripped_b = raw_line.strip()
        if not stripped_b:
            continue
        if stripped_b.startswith(b"BINLOG '"):
            if not (stripped_b.endswith(b"'/*!*/;") or stripped_b.endswith(b"';")):
                in_b64 = True
            continue
        if stripped_b == b"/*!*/;":
            flush_statement()
            continue
        text = stripped_b.decode("utf-8", errors="replace")
        if not stmt_chunks:
            if text[:4].lower() == "use ":
                m_use = RE_USE_DB.match(stripped_b)
                if m_use:
                    current_db = m_use.group(1).decode("utf-8", errors="replace")
                continue
            if text.upper().startswith(STMT_SKIP_PREFIXES):
                continue
            stmt_ts, stmt_pos = cur_ts, cur_pos
        if sum(len(c) for c in stmt_chunks) < 262_144:
            stmt_chunks.append(text)
        if text.endswith("/*!*/;"):
            flush_statement()

    if meta_buf is not None:
        flush_meta()
    if stmt_chunks:
        flush_statement()
    return res


# ---------------------------------------------------------------------------
# Running mysqlbinlog
# ---------------------------------------------------------------------------


def _build_cmd(path: str, is_gzip: bool, config: SchemaConfig, with_meta: bool) -> List[str]:
    from datetime import timedelta

    cmd = [config.mysqlbinlog, "--no-defaults", "--base64-output=DECODE-ROWS", "-vv"]
    if with_meta:
        cmd.append("--print-table-metadata")
    if config.start_dt is not None:
        cmd.append(f"--start-datetime={config.start_dt.strftime('%Y-%m-%d %H:%M:%S')}")
    if config.end_dt is not None:
        cmd.append(f"--stop-datetime={(config.end_dt + timedelta(seconds=1)).strftime('%Y-%m-%d %H:%M:%S')}")
    if config.database:
        cmd.extend(["--database", config.database])
    cmd.append("-" if is_gzip else path)
    return cmd


def _run_once(path: str, is_gzip: bool, config: SchemaConfig, with_meta: bool) -> Tuple[FileSchemaResult, int, str]:
    cmd = _build_cmd(path, is_gzip, config, with_meta)
    try:
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if is_gzip else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=262144,
        )
    except OSError as exc:
        return FileSchemaResult(path=path, error=f"Failed to launch mysqlbinlog: {exc}"), -1, ""
    err_chunks: List[bytes] = []
    t_err = threading.Thread(target=_drain_stderr, args=(proc.stderr, err_chunks), daemon=True)
    t_err.start()
    feed_errs: List[str] = []
    t_feed: Optional[threading.Thread] = None
    if is_gzip:
        t_feed = threading.Thread(target=_feed_gzip_stdin, args=(path, proc.stdin, feed_errs), daemon=True)
        t_feed.start()
    try:
        assert proc.stdout is not None
        res = profile_binlog_stream(proc.stdout, path, config)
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
        t_err.join(timeout=5)
        if t_feed is not None:
            t_feed.join(timeout=5)
    err_text = b"".join(err_chunks).decode("utf-8", errors="replace").strip()
    if feed_errs:
        res.error = f"Gzip read error: {feed_errs[0]}"
    elif rc != 0:
        first = err_text.splitlines()[0] if err_text else f"exit code {rc}"
        res.error = f"mysqlbinlog failed ({rc}): {first}"
    return res, rc, err_text


def profile_one_file(path: str, is_gzip: bool, config: SchemaConfig) -> FileSchemaResult:
    """Profile one binlog; retries without --print-table-metadata on builds that lack it (e.g. MariaDB)."""
    use_meta = config.print_table_metadata
    res, rc, err_text = _run_once(path, is_gzip, config, use_meta)
    if use_meta and rc != 0 and "print-table-metadata" in err_text:
        res, rc, err_text = _run_once(path, is_gzip, config, False)
        res.metadata_flag_unsupported = True
    return res


def merge_results(results: Iterable[FileSchemaResult], max_samples: int) -> Dict[str, TableProfile]:
    merged: Dict[str, TableProfile] = {}
    for r in results:
        for key, tp in r.tables.items():
            dst = merged.get(key)
            if dst is None:
                merged[key] = tp
            else:
                dst.merge(tp, max_samples)
    return merged


def apply_schema_file(tables: Dict[str, TableProfile], schema: Dict[str, List[Tuple[str, str]]]) -> None:
    for tp in tables.values():
        cols = schema.get(tp.key.lower()) or schema.get(tp.table.lower())
        if cols:
            tp.apply_names(cols, "schema_file")


# ---------------------------------------------------------------------------
# Reporting
# ---------------------------------------------------------------------------


def _fmt_hints(col: ColumnProfile) -> str:
    return ", ".join(f"{h} {p}%" for h, p in col.top_hints(2))


def _col_type(col: ColumnProfile) -> str:
    return col.declared_type or col.binlog_type or "-"


def _pad_table(headers: Sequence[str], rows: Sequence[Sequence[str]], right: Sequence[int] = ()) -> List[str]:
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))
    rset = set(right)

    def fmt(r: Sequence[str]) -> str:
        return "  ".join(c.rjust(widths[i]) if i in rset else c.ljust(widths[i]) for i, c in enumerate(r)).rstrip()

    return [fmt(headers), "  ".join("-" * w for w in widths), *[fmt(r) for r in rows]]


def _summary_rows(tables: Sequence[TableProfile]) -> List[List[str]]:
    return [
        [
            tp.key,
            f"{tp.inserts:,}",
            f"{tp.updates:,}",
            f"{tp.deletes:,}",
            f"{tp.stmt_dml:,}",
            f"{len(tp.ddl):,}",
            f"{len(tp.columns):,}",
            tp.first_ts or "-",
            tp.last_ts or "-",
            tp.names_from(),
        ]
        for tp in tables
    ]


SUMMARY_HEADERS = ["TABLE", "INSERT", "UPDATE", "DELETE", "STMT", "DDL", "COLS", "FIRST SEEN", "LAST SEEN", "COLUMN NAMES"]
COLUMN_HEADERS = ["@", "NAME", "TYPE", "BINLOG TYPE", "VALUES", "NULLS", "MAX LEN", "HINTS", "SAMPLES"]


def _column_rows(tp: TableProfile, sample_cell_len: int = 60) -> List[List[str]]:
    rows = []
    for i in sorted(tp.columns):
        c = tp.columns[i]
        samples = " | ".join(c.samples)
        if len(samples) > sample_cell_len:
            samples = samples[: sample_cell_len - 3] + "..."
        rows.append([
            f"@{i}",
            c.name or "?",
            _col_type(c) if c.declared_type else "-",
            c.binlog_type or "-",
            f"{c.values:,}",
            f"{c.nulls:,}",
            f"{c.max_len:,}",
            _fmt_hints(c) or "-",
            samples or "-",
        ])
    return rows


def render_text(tables: Sequence[TableProfile], meta: Dict[str, object]) -> str:
    out: List[str] = []
    rng = f"{meta.get('first_seen') or '?'} -> {meta.get('last_seen') or '?'}"
    out.append(
        f"Binlog schema discovery: {len(tables):,} table(s) across {meta['files_scanned']:,} binlog file(s) "
        f"({format_bytes(int(meta['bytes_scanned']))}) | {rng}"
    )
    out.append("")
    if not tables:
        out.append("No row events or DDL found.")
        return "\n".join(out) + "\n"
    out.extend(_pad_table(SUMMARY_HEADERS, _summary_rows(tables), right=(1, 2, 3, 4, 5, 6)))
    for tp in tables:
        out.append("")
        ops = f"INSERT {tp.inserts:,}, UPDATE {tp.updates:,}, DELETE {tp.deletes:,}"
        if tp.stmt_dml:
            ops += f", statement DML {tp.stmt_dml:,}"
        out.append(f"== {tp.key}  ({ops}; column names: {tp.names_from()}) ==")
        if tp.primary_key:
            out.append(f"   primary key: {tp.primary_key}")
        if tp.schema_changed or any(d["kind"] == "ALTER" for d in tp.ddl):
            out.append("   NOTE: table structure changed during this window - column positions may differ between events.")
        if tp.columns:
            out.extend("   " + ln for ln in _pad_table(COLUMN_HEADERS, _column_rows(tp), right=(4, 5, 6)))
        else:
            out.append("   (no row events - only DDL / statement-based changes)")
        for d in sorted(tp.ddl, key=lambda d: (d.get("ts", ""), int(d.get("pos") or 0))):
            sql = " ".join(d["sql"].split())
            if len(sql) > 160:
                sql = sql[:157] + "..."
            out.append(f"   {d['kind']:<8} {d.get('ts') or '-'}  {os.path.basename(d['file'])}@{d.get('pos') or '?'}  {sql}")
    for w in meta.get("warnings", []):  # type: ignore[union-attr]
        out.append("")
        out.append(f"[WARN] {w}")
    return "\n".join(out) + "\n"


def _md(s: str) -> str:
    return s.replace("|", "\\|").replace("`", "\\`").replace("\n", " ")


def _md_table(headers: Sequence[str], rows: Sequence[Sequence[str]], right: Sequence[int] = ()) -> List[str]:
    rset = set(right)
    widths = [max(3, len(h)) for h in headers]
    rows_e = [[_md(c) for c in r] for r in rows]
    for r in rows_e:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))

    def fmt(r: Sequence[str], hdr: bool = False) -> str:
        return "| " + " | ".join(
            (c.rjust(widths[i]) if (i in rset and not hdr) else c.ljust(widths[i])) for i, c in enumerate(r)
        ) + " |"

    sep = "| " + " | ".join(("-" * (widths[i] - 1) + ":") if i in rset else "-" * widths[i] for i in range(len(headers))) + " |"
    return [fmt(headers, True), sep, *[fmt(r) for r in rows_e]]


def render_markdown(tables: Sequence[TableProfile], meta: Dict[str, object]) -> str:
    out = ["# Binlog Schema Discovery", ""]
    out.append(f"- **Binlog files:** {meta['files_scanned']:,} ({format_bytes(int(meta['bytes_scanned']))})")
    out.append(f"- **Time range observed:** {meta.get('first_seen') or '?'} -> {meta.get('last_seen') or '?'}")
    out.append(f"- **Tables:** {len(tables):,}")
    if meta.get("schema_files"):
        out.append(f"- **Schema files:** {', '.join(str(p) for p in meta['schema_files'])}")  # type: ignore[union-attr]
    out.append("")
    if not tables:
        out.append("_No row events or DDL found._")
        return "\n".join(out) + "\n"
    out.extend(["## Tables", ""])
    out.extend(_md_table(SUMMARY_HEADERS, _summary_rows(tables), right=(1, 2, 3, 4, 5, 6)))
    for tp in tables:
        out.extend(["", f"## `{_md(tp.key)}`", ""])
        out.append(
            f"INSERT {tp.inserts:,} / UPDATE {tp.updates:,} / DELETE {tp.deletes:,}"
            + (f" / statement DML {tp.stmt_dml:,}" if tp.stmt_dml else "")
            + f" - column names: {tp.names_from()}"
            + (f" - primary key: `{_md(tp.primary_key)}`" if tp.primary_key else "")
        )
        if tp.schema_changed or any(d["kind"] == "ALTER" for d in tp.ddl):
            out.append("")
            out.append("> Table structure changed during this window; column positions may differ between events.")
        if tp.columns:
            out.append("")
            out.extend(_md_table(COLUMN_HEADERS, _column_rows(tp, 100), right=(4, 5, 6)))
        if tp.ddl:
            out.extend(["", "**DDL:**", ""])
            for d in sorted(tp.ddl, key=lambda d: (d.get("ts", ""), int(d.get("pos") or 0))):
                out.append(f"- `{d['kind']}` {d.get('ts') or '-'} ({_md(os.path.basename(d['file']))} @ {d.get('pos') or '?'})")
                out.extend(["", "```sql", d["sql"], "```", ""])
    warns = meta.get("warnings") or []
    if warns:
        out.extend(["", "## Warnings", ""])
        out.extend(f"- {_md(str(w))}" for w in warns)  # type: ignore[union-attr]
    return "\n".join(out) + "\n"


CSV_HEADERS = [
    "table", "column", "name", "name_source", "declared_type", "binlog_type", "nullable", "values", "nulls",
    "max_len", "avg_len", "hints", "samples", "table_inserts", "table_updates", "table_deletes",
    "table_first_seen", "table_last_seen",
]


def write_csv(path: str, tables: Sequence[TableProfile]) -> None:
    with open(path, "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(CSV_HEADERS)
        for tp in tables:
            if not tp.columns:
                w.writerow([tp.key, "", "", "", "", "", "", 0, 0, 0, 0, "", "", tp.inserts, tp.updates, tp.deletes, tp.first_ts, tp.last_ts])
            for i in sorted(tp.columns):
                c = tp.columns[i]
                d = c.to_dict()
                w.writerow([
                    tp.key, f"@{i}", c.name, c.name_source, c.declared_type, c.binlog_type,
                    "" if c.nullable is None else ("yes" if c.nullable else "no"),
                    c.values, c.nulls, c.max_len, d["avg_len"],
                    "; ".join(f"{h} {p}%" for h, p in c.top_hints(5)),
                    " | ".join(c.samples),
                    tp.inserts, tp.updates, tp.deletes, tp.first_ts, tp.last_ts,
                ])


# ---------------------------------------------------------------------------
# Entry point used by binlog_hunt --list-tables
# ---------------------------------------------------------------------------


def run_schema_discovery(
    binlogs: Sequence[Tuple[str, bool, int]],
    config: SchemaConfig,
    *,
    workers: int,
    schema_files: Sequence[str] = (),
    output: Optional[str] = None,
    warnings: Optional[List[str]] = None,
    show_progress: bool = True,
) -> int:
    warn_list: List[str] = list(warnings or [])
    schema_map: Dict[str, List[Tuple[str, str]]] = {}
    for sf in schema_files:
        try:
            with open(sf, "r", encoding="utf-8", errors="replace") as fh:
                parsed = parse_schema_sql(fh.read())
        except OSError as exc:
            print(f"Error reading --schema {sf!r}: {exc}", file=sys.stderr)
            return 2
        if not parsed:
            warn_list.append(f"No CREATE TABLE statements found in schema file {sf}")
        schema_map.update(parsed)

    total = len(binlogs)
    results: List[FileSchemaResult] = []
    done = 0

    def note(r: FileSchemaResult) -> None:
        nonlocal done
        done += 1
        if r.error:
            warn_list.append(f"{r.path}: {r.error}")
        if show_progress:
            sys.stderr.write(f"\r[{done}/{total}] profiled {os.path.basename(r.path)}\x1b[K")
            sys.stderr.flush()

    if workers <= 1 or total <= 1:
        for path, is_gz, _ in binlogs:
            r = profile_one_file(path, is_gz, config)
            results.append(r)
            note(r)
    else:
        with concurrent.futures.ProcessPoolExecutor(max_workers=min(workers, total)) as ex:
            futs = [ex.submit(profile_one_file, path, is_gz, config) for path, is_gz, _ in binlogs]
            for fut in concurrent.futures.as_completed(futs):
                r = fut.result()
                results.append(r)
                note(r)
    if show_progress:
        sys.stderr.write("\r\x1b[K")
        sys.stderr.flush()

    if any(r.metadata_flag_unsupported for r in results):
        warn_list.append(
            "This mysqlbinlog does not support --print-table-metadata (e.g. MariaDB); column names come only "
            "from DDL in the binlogs or --schema files."
        )

    results.sort(key=lambda r: r.path)
    merged = merge_results(results, config.max_samples)
    if schema_map:
        apply_schema_file(merged, schema_map)
    tables = sorted(merged.values(), key=lambda t: (-(t.inserts + t.updates + t.deletes + t.stmt_dml), t.key))

    if tables and not any(c.name for t in tables for c in t.columns.values()):
        warn_list.append(
            "No column names could be recovered. Enable binlog_row_metadata=FULL on the server, or pass "
            "--schema with `mysqldump --no-data` output to label columns."
        )

    firsts = [t.first_ts for t in tables if t.first_ts]
    lasts = [t.last_ts for t in tables if t.last_ts]
    meta: Dict[str, object] = {
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "files_scanned": total,
        "files_failed": sum(1 for r in results if r.error),
        "bytes_scanned": sum(sz for _, _, sz in binlogs),
        "first_seen": min(firsts) if firsts else "",
        "last_seen": max(lasts) if lasts else "",
        "database_filter": config.database or "",
        "table_filters": list(config.table_globs),
        "schema_files": list(schema_files),
        "warnings": warn_list,
    }

    fmt = "text"
    if output:
        ext = os.path.splitext(output)[1].lower()
        fmt = {".json": "json", ".csv": "csv", ".md": "md", ".markdown": "md"}.get(ext, "text")
        out_dir = os.path.dirname(os.path.abspath(output))
        if out_dir:
            os.makedirs(out_dir, exist_ok=True)

    if fmt == "json":
        with open(output, "w", encoding="utf-8") as fh:  # type: ignore[arg-type]
            json.dump({"summary": meta, "tables": [t.to_dict() for t in tables]}, fh, indent=2, ensure_ascii=False)
            fh.write("\n")
    elif fmt == "csv":
        write_csv(output, tables)  # type: ignore[arg-type]
    elif fmt == "md":
        with open(output, "w", encoding="utf-8") as fh:  # type: ignore[arg-type]
            fh.write(render_markdown(tables, meta))
    else:
        txt = render_text(tables, meta)
        if output:
            with open(output, "w", encoding="utf-8") as fh:
                fh.write(txt)
        else:
            sys.stdout.write(txt)

    if output:
        print(f"Schema discovery: {len(tables):,} table(s) from {total:,} binlog(s). Written: {output}", file=sys.stderr)
        for w in warn_list:
            print(f"[WARN] {w}", file=sys.stderr)
    return 2 if any(r.error for r in results) else 0
