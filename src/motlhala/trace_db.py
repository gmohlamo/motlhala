"""Persistent SQLite Case Graph database ("BloodHound for Defenders") and JSON-lines RPC server."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import hashlib
import ipaddress
import json
import os
import re
import sqlite3
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import log_hunt, trace_report, trace_rules
from .progress import ProgressReporter
from .trace_rules import (
    SEVERITY_RANK,
    ChainNode,
    EventChain,
    Finding,
    TraceEvent,
    TraceReport,
)

SQLITE_MAGIC = b"SQLite format 3\x00"

KNOWN_NODE_TYPES: Tuple[str, ...] = (
    "host",
    "ip",
    "cred",
    "user",
    "artifact",
    "domain",
    "process",
    "service",
    "url",
)

_RULE_TO_REL: Dict[str, str] = {
    "cmd_ssh": "SSH_TO",
    "cmd_telnet": "TELNET_TO",
    "cmd_psql": "DB_ACCESS",
    "cmd_mysql": "DB_ACCESS",
    "cmd_dev_tcp": "REV_SHELL_TO",
    "cmd_curl_wget": "HTTP_TO",
    "cmd_nmap": "SCANNED",
    "cmd_impacket": "IMPACKET_TO",
    "cmd_netcat_socat": "TUNNEL_TO",
    "host_lateral_movement": "LATERAL_TO",
    "enum_ad_ldap": "ENUMERATED",
    "enum_identity": "ENUMERATED",
    "enum_network": "ENUMERATED",
    "enum_process_env": "ENUMERATED",
    "enum_filesystem_search": "ENUMERATED",
    "cred_sensitive_files": "READ_CRED",
    "cred_config_search": "READ_CRED",
    "cred_dumping_tools": "DUMPED_CRED",
    "cred_inline_secret": "USED_CRED",
}

_STAGE_TO_REL: Dict[str, str] = {
    "download": "DOWNLOADED",
    "extract": "EXTRACTED",
    "create_write": "WROTE",
    "stage_perm": "STAGED",
    "execute": "EXECUTED",
    "network_use": "NETWORK_USE",
    "delete_cleanup": "DELETED",
    "reference": "REFERENCED",
}


def _higher_severity(a: str, b: str) -> str:
    ra = SEVERITY_RANK.get((a or "low").lower(), 1)
    rb = SEVERITY_RANK.get((b or "low").lower(), 1)
    return a.lower() if ra >= rb else b.lower()


def _infer_target_node_type(label: str) -> str:
    s = label.strip()
    try:
        ipaddress.ip_address(s)
        return "ip"
    except ValueError:
        pass
    if "/" in s or s.lower().endswith((".py", ".sh", ".ps1", ".exe", ".zip", ".gz", ".env", ".conf", ".php")):
        return "artifact"
    return "host"


def parse_node_spec(spec: str, default_type: str = "host") -> Tuple[str, str]:
    """Parse 'type:label' into (normalized_type, label), handling raw IPs/creds safely."""
    raw = (spec or "").strip()
    if not raw:
        raise ValueError("Node spec must be non-empty")
    if ":" in raw:
        prefix, rest = raw.split(":", 1)
        p_low = prefix.strip().lower()
        rest_clean = rest.strip()
        # Treat as explicit type:label when prefix is alphanumeric/underscore and isn't a raw credential like user:pass@host
        if (
            rest_clean
            and re.match(r"^[a-z][a-z0-9_-]{1,23}$", p_low)
            and (p_low in KNOWN_NODE_TYPES or ("@" not in rest_clean and not rest_clean.startswith("//")))
        ):
            if p_low == "http" or p_low == "https":
                return "url", raw
            return p_low, rest_clean
    if default_type == "host":
        return _infer_target_node_type(raw), raw
    return default_type.strip().lower() or "host", raw


def _event_fingerprint(ts: str, host: str, source: str, file_p: str, line_no: int, text: str) -> str:
    payload = "\x1f".join([ts, host.lower(), source, file_p, str(line_no), text])
    return hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()


def _safe_parse_ts_epoch(ts_str: str) -> Optional[float]:
    s = (ts_str or "").strip()
    if not s:
        return None
    dt = log_hunt._parse_ts_cell_value(s, datetime.now().year, datetime.now().month, log_hunt._local_tz(), log_hunt._local_tz())
    return dt.timestamp() if dt is not None else None


class TraceGraphDB:
    """Persistent SQLite graph store linking typed nodes, events, traces, and directed edges."""

    def __init__(self, db_path: str) -> None:
        self.db_path = os.path.abspath(db_path)
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if os.path.exists(self.db_path) and os.path.getsize(self.db_path) > 0:
            with open(self.db_path, "rb") as fh:
                if fh.read(16) != SQLITE_MAGIC:
                    raise ValueError(f"{db_path!r} exists and is not a valid SQLite database.")
        self.conn = sqlite3.connect(self.db_path)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA synchronous = NORMAL")
        self.conn.execute("PRAGMA temp_store = MEMORY")
        self.conn.execute("PRAGMA cache_size = -32768")
        try:
            self.conn.execute("PRAGMA mmap_size = 134217728")
        except sqlite3.OperationalError:
            pass
        self.fts5_enabled = False
        self._init_schema()

    def close(self) -> None:
        self.conn.close()

    def __enter__(self) -> "TraceGraphDB":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _init_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS ingestions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                sources_json TEXT NOT NULL,
                events_added INTEGER NOT NULL DEFAULT 0,
                events_skipped INTEGER NOT NULL DEFAULT 0,
                findings_added INTEGER NOT NULL DEFAULT 0,
                chains_added INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                ts TEXT NOT NULL DEFAULT '',
                ts_epoch REAL,
                host TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                file TEXT NOT NULL DEFAULT '',
                line_no INTEGER NOT NULL DEFAULT 0,
                text TEXT NOT NULL,
                decoded_text TEXT NOT NULL DEFAULT '',
                manual INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT ''
            );

            CREATE TABLE IF NOT EXISTS nodes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                node_key TEXT NOT NULL UNIQUE,
                node_type TEXT NOT NULL,
                label TEXT NOT NULL,
                severity TEXT NOT NULL DEFAULT 'medium',
                notes TEXT NOT NULL DEFAULT '',
                manual INTEGER NOT NULL DEFAULT 0,
                first_seen TEXT NOT NULL DEFAULT '',
                last_seen TEXT NOT NULL DEFAULT '',
                meta_json TEXT NOT NULL DEFAULT '{}'
            );

            CREATE TABLE IF NOT EXISTS traces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trace_id TEXT NOT NULL UNIQUE,
                kind TEXT NOT NULL DEFAULT 'manual',
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'medium',
                host TEXT NOT NULL DEFAULT '',
                target TEXT NOT NULL DEFAULT '',
                manual INTEGER NOT NULL DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS trace_steps (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                trace_db_id INTEGER NOT NULL,
                step_index INTEGER NOT NULL,
                stage TEXT NOT NULL DEFAULT 'reference',
                event_id INTEGER,
                node_id INTEGER,
                rule_id TEXT NOT NULL DEFAULT '',
                severity TEXT NOT NULL DEFAULT 'medium',
                summary TEXT NOT NULL DEFAULT '',
                FOREIGN KEY(trace_db_id) REFERENCES traces(id) ON DELETE CASCADE,
                FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE SET NULL,
                FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS edges (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                src_node_id INTEGER NOT NULL,
                rel_type TEXT NOT NULL,
                dst_node_id INTEGER NOT NULL,
                event_id INTEGER,
                trace_db_id INTEGER,
                ts TEXT NOT NULL DEFAULT '',
                ts_epoch REAL,
                severity TEXT NOT NULL DEFAULT 'medium',
                notes TEXT NOT NULL DEFAULT '',
                manual INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY(src_node_id) REFERENCES nodes(id) ON DELETE CASCADE,
                FOREIGN KEY(dst_node_id) REFERENCES nodes(id) ON DELETE CASCADE,
                FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE SET NULL,
                FOREIGN KEY(trace_db_id) REFERENCES traces(id) ON DELETE SET NULL
            );

            CREATE UNIQUE INDEX IF NOT EXISTS idx_edges_dedup
                ON edges (src_node_id, rel_type, dst_node_id, COALESCE(event_id, 0), manual);

            CREATE TABLE IF NOT EXISTS node_events (
                node_id INTEGER NOT NULL,
                event_id INTEGER NOT NULL,
                role TEXT NOT NULL DEFAULT 'involved',
                UNIQUE(node_id, event_id, role),
                FOREIGN KEY(node_id) REFERENCES nodes(id) ON DELETE CASCADE,
                FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
            );

            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                finding_code TEXT NOT NULL,
                event_id INTEGER NOT NULL,
                rule_id TEXT NOT NULL,
                rule_name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                matched_text TEXT NOT NULL,
                tags_json TEXT NOT NULL DEFAULT '[]',
                entities_json TEXT NOT NULL DEFAULT '{}',
                chain_ids_json TEXT NOT NULL DEFAULT '[]',
                chain_roles_json TEXT NOT NULL DEFAULT '[]',
                UNIQUE(event_id, rule_id, matched_text),
                FOREIGN KEY(event_id) REFERENCES events(id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_epoch);
            CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
            CREATE INDEX IF NOT EXISTS idx_nodes_type ON nodes(node_type);
            CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src_node_id);
            CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst_node_id);
            CREATE INDEX IF NOT EXISTS idx_edges_trace ON edges(trace_db_id);
            CREATE INDEX IF NOT EXISTS idx_edges_src_ts ON edges(src_node_id, ts_epoch);
            CREATE INDEX IF NOT EXISTS idx_edges_dst_ts ON edges(dst_node_id, ts_epoch);
            CREATE INDEX IF NOT EXISTS idx_edges_src_ts_id ON edges(src_node_id, ts_epoch, id);
            CREATE INDEX IF NOT EXISTS idx_edges_dst_ts_id ON edges(dst_node_id, ts_epoch, id);
            CREATE INDEX IF NOT EXISTS idx_edges_src_trace ON edges(src_node_id, trace_db_id) WHERE trace_db_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_edges_dst_trace ON edges(dst_node_id, trace_db_id) WHERE trace_db_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS idx_edges_src_dst_rel ON edges(src_node_id, dst_node_id, rel_type, ts_epoch);
            CREATE INDEX IF NOT EXISTS idx_trace_steps_tid ON trace_steps(trace_db_id);
            CREATE INDEX IF NOT EXISTS idx_trace_steps_node ON trace_steps(node_id);
            CREATE INDEX IF NOT EXISTS idx_node_events_ev ON node_events(event_id);
            """
        )
        try:
            self.conn.execute(
                """
                CREATE VIRTUAL TABLE IF NOT EXISTS events_fts USING fts5(
                    text, decoded_text, host, source, notes,
                    content='events', content_rowid='id'
                )
                """
            )
            self.fts5_enabled = True
        except sqlite3.OperationalError:
            self.fts5_enabled = False
        self.conn.commit()

    def _rebuild_fts(self) -> None:
        if not self.fts5_enabled:
            return
        try:
            self.conn.execute("INSERT INTO events_fts(events_fts) VALUES('rebuild')")
        except sqlite3.OperationalError:
            pass

    def _upsert_node(
        self,
        node_type: str,
        label: str,
        *,
        severity: str = "medium",
        ts: str = "",
        notes: str = "",
        manual: bool = False,
    ) -> int:
        ntype = (node_type or "host").strip().lower()
        clean_label = (label or "").strip()
        if not clean_label:
            raise ValueError("Node label cannot be empty")
        nkey = f"{ntype}:{clean_label.lower()}"
        sev = severity.lower() if severity.lower() in SEVERITY_RANK else "medium"
        row = self.conn.execute(
            "SELECT id, severity, first_seen, last_seen, notes, manual FROM nodes WHERE node_key = ?",
            (nkey,),
        ).fetchone()
        if row is not None:
            nid = int(row["id"])
            new_sev = _higher_severity(str(row["severity"]), sev)
            first_seen = str(row["first_seen"] or "")
            last_seen = str(row["last_seen"] or "")
            if ts and (not first_seen or ts < first_seen):
                first_seen = ts
            if ts and (not last_seen or ts > last_seen):
                last_seen = ts
            merged_notes = str(row["notes"] or "")
            if notes and notes not in merged_notes:
                merged_notes = f"{merged_notes}\n{notes}".strip() if merged_notes else notes
            new_manual = 1 if (manual or int(row["manual"])) else 0
            self.conn.execute(
                "UPDATE nodes SET severity = ?, first_seen = ?, last_seen = ?, notes = ?, manual = ? WHERE id = ?",
                (new_sev, first_seen, last_seen, merged_notes, new_manual, nid),
            )
            return nid
        cur = self.conn.execute(
            """
            INSERT INTO nodes (node_key, node_type, label, severity, notes, manual, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (nkey, ntype, clean_label, sev, notes, 1 if manual else 0, ts, ts),
        )
        return int(cur.lastrowid)

    def _upsert_event(
        self,
        *,
        ts: str,
        ts_epoch: Optional[float],
        host: str,
        source: str,
        file_p: str,
        line_no: int,
        text: str,
        decoded_text: str = "",
        manual: bool = False,
        notes: str = "",
    ) -> Tuple[int, bool]:
        fp = _event_fingerprint(ts, host, source, file_p, line_no, text)
        row = self.conn.execute("SELECT id FROM events WHERE fingerprint = ?", (fp,)).fetchone()
        if row is not None:
            return int(row["id"]), False
        cur = self.conn.execute(
            """
            INSERT INTO events (fingerprint, ts, ts_epoch, host, source, file, line_no, text, decoded_text, manual, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (fp, ts, ts_epoch, host, source, file_p, line_no, text, decoded_text, 1 if manual else 0, notes),
        )
        ev_id = int(cur.lastrowid)
        if self.fts5_enabled:
            try:
                self.conn.execute(
                    "INSERT INTO events_fts(rowid, text, decoded_text, host, source, notes) VALUES (?, ?, ?, ?, ?, ?)",
                    (ev_id, text, decoded_text, host, source, notes),
                )
            except sqlite3.OperationalError:
                pass
        return ev_id, True

    def _link_node_event(self, node_id: int, event_id: int, role: str = "involved") -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO node_events (node_id, event_id, role) VALUES (?, ?, ?)",
            (node_id, event_id, role),
        )

    def _upsert_edge(
        self,
        src_node_id: int,
        rel_type: str,
        dst_node_id: int,
        *,
        event_id: Optional[int] = None,
        trace_db_id: Optional[int] = None,
        ts: str = "",
        ts_epoch: Optional[float] = None,
        severity: str = "medium",
        notes: str = "",
        manual: bool = False,
    ) -> int:
        rel = re.sub(r"[^A-Z0-9_]+", "_", (rel_type or "RELATED_TO").strip().upper()).strip("_") or "RELATED_TO"
        sev = severity.lower() if severity.lower() in SEVERITY_RANK else "medium"
        row = self.conn.execute(
            """
            SELECT id, trace_db_id, severity FROM edges
            WHERE src_node_id = ? AND rel_type = ? AND dst_node_id = ? AND COALESCE(event_id, 0) = ? AND manual = ?
            """,
            (src_node_id, rel, dst_node_id, event_id or 0, 1 if manual else 0),
        ).fetchone()
        if row is not None:
            eid = int(row["id"])
            upd_trace = trace_db_id if trace_db_id is not None else row["trace_db_id"]
            upd_sev = _higher_severity(str(row["severity"]), sev)
            self.conn.execute(
                "UPDATE edges SET trace_db_id = ?, severity = ? WHERE id = ?",
                (upd_trace, upd_sev, eid),
            )
            return eid
        cur = self.conn.execute(
            """
            INSERT INTO edges (src_node_id, rel_type, dst_node_id, event_id, trace_db_id, ts, ts_epoch, severity, notes, manual)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (src_node_id, rel, dst_node_id, event_id, trace_db_id, ts, ts_epoch, sev, notes, 1 if manual else 0),
        )
        return int(cur.lastrowid)

    def _next_trace_code(self, prefix: str) -> str:
        rows = self.conn.execute(
            "SELECT trace_id FROM traces WHERE trace_id LIKE ?",
            (f"{prefix}-%",),
        ).fetchall()
        max_n = 0
        for r in rows:
            tid = str(r["trace_id"])
            tail = tid.split("-", 1)[1] if "-" in tid else ""
            if tail.isdigit():
                max_n = max(max_n, int(tail))
        return f"{prefix}-{max_n + 1:03d}"

    def ingest_report(
        self,
        report: TraceReport,
        events: Sequence[TraceEvent],
        *,
        record_ingestion: bool = True,
        progress: Optional[ProgressReporter] = None,
    ) -> Dict[str, int]:
        """Persist a TraceReport + raw TraceEvents idempotently and derive nodes/edges/traces."""
        events_added = 0
        events_skipped = 0
        findings_added = 0
        chains_added = 0
        ev_id_map: Dict[int, int] = {}
        total_work = len(events) + len(report.chains) + len(report.findings)
        done = 0

        if progress is not None:
            progress.start_phase(f"Updating {os.path.basename(self.db_path)}", total=total_work or None)

        def _tick() -> None:
            nonlocal done
            done += 1
            if progress is not None and (done & 255) == 0:
                progress.update(
                    f"+{events_added:,} events, +{findings_added:,} findings, +{chains_added:,} traces",
                    current=done,
                    total=total_work or None,
                )

        with self.conn:
            for ev in events:
                db_ev_id, created = self._upsert_event(
                    ts=ev.ts,
                    ts_epoch=ev.ts_epoch,
                    host=ev.host,
                    source=ev.source,
                    file_p=ev.file,
                    line_no=ev.line_no,
                    text=ev.text,
                    decoded_text=ev.decoded_text,
                    manual=False,
                    notes=ev.notes,
                )
                ev_id_map[ev.event_id] = db_ev_id
                if created:
                    events_added += 1
                else:
                    events_skipped += 1
                _tick()

            # Store chains/traces with deduplication by (kind, title, host, ordered event fingerprints)
            trace_code_to_db_id: Dict[str, int] = {}
            chain_ev_to_trace_db_id: Dict[int, int] = {}

            for ch in report.chains:
                _tick()
                node_ev_ids = [ev_id_map.get(n.event.event_id) for n in ch.nodes]
                existing_trace = self.conn.execute(
                    "SELECT id, trace_id FROM traces WHERE kind = ? AND title = ? AND host = ? AND target = ?",
                    (ch.kind, ch.title, ch.host, ch.target),
                ).fetchone()
                matched_existing_id: Optional[int] = None
                if existing_trace is not None:
                    ex_steps = self.conn.execute(
                        "SELECT event_id FROM trace_steps WHERE trace_db_id = ? ORDER BY step_index ASC",
                        (int(existing_trace["id"]),),
                    ).fetchall()
                    if [r["event_id"] for r in ex_steps] == node_ev_ids:
                        matched_existing_id = int(existing_trace["id"])

                if matched_existing_id is not None:
                    trace_db_id = matched_existing_id
                else:
                    prefix = "ORIGIN" if ch.kind == "provenance" else ("SEQ" if ch.kind == "sequence" else "TRACE")
                    cand_code = ch.chain_id
                    if self.conn.execute("SELECT 1 FROM traces WHERE trace_id = ?", (cand_code,)).fetchone():
                        cand_code = self._next_trace_code(prefix)
                    cur_t = self.conn.execute(
                        """
                        INSERT INTO traces (trace_id, kind, title, description, severity, host, target, manual)
                        VALUES (?, ?, ?, ?, ?, ?, ?, 0)
                        """,
                        (cand_code, ch.kind, ch.title, ch.description, ch.severity, ch.host, ch.target),
                    )
                    trace_db_id = int(cur_t.lastrowid)
                    chains_added += 1
                    tgt_node_id: Optional[int] = None
                    if ch.target:
                        t_type, t_lbl = parse_node_spec(ch.target, default_type="artifact")
                        tgt_node_id = self._upsert_node(t_type, t_lbl, severity=ch.severity, manual=False)
                    for n in ch.nodes:
                        db_ev_id = ev_id_map.get(n.event.event_id)
                        step_node_id = tgt_node_id
                        if step_node_id is None and n.event.host:
                            step_node_id = self._upsert_node(_infer_target_node_type(n.event.host), n.event.host, severity=n.severity, ts=n.event.ts, manual=False)
                        self.conn.execute(
                            """
                            INSERT INTO trace_steps (trace_db_id, step_index, stage, event_id, node_id, rule_id, severity, summary)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            (trace_db_id, n.step_index, n.stage, db_ev_id, step_node_id, n.rule_id, n.severity, n.summary),
                        )
                        if db_ev_id is not None and step_node_id is not None:
                            self._link_node_event(step_node_id, db_ev_id, role=n.stage)
                        if db_ev_id is not None and n.event.host and ch.target and tgt_node_id is not None:
                            h_nid = self._upsert_node(_infer_target_node_type(n.event.host), n.event.host, severity=n.severity, ts=n.event.ts, manual=False)
                            self._link_node_event(h_nid, db_ev_id, role="source_host")
                            rel = _STAGE_TO_REL.get(n.stage, "REFERENCED")
                            self._upsert_edge(
                                h_nid, rel, tgt_node_id,
                                event_id=db_ev_id, trace_db_id=trace_db_id,
                                ts=n.event.ts, ts_epoch=n.event.ts_epoch,
                                severity=n.severity, manual=False,
                            )

                trace_code_to_db_id[ch.chain_id] = trace_db_id
                for db_ev_id in node_ev_ids:
                    if db_ev_id is not None:
                        chain_ev_to_trace_db_id.setdefault(db_ev_id, trace_db_id)

            # Store findings & derive typed nodes and directed edges
            for f in report.findings:
                _tick()
                db_ev_id = ev_id_map.get(f.event.event_id)
                if db_ev_id is None:
                    db_ev_id, _ = self._upsert_event(
                        ts=f.event.ts,
                        ts_epoch=f.event.ts_epoch,
                        host=f.event.host,
                        source=f.event.source,
                        file_p=f.event.file,
                        line_no=f.event.line_no,
                        text=f.event.text,
                        decoded_text=f.event.decoded_text,
                        manual=False,
                        notes=f.event.notes,
                    )
                try:
                    cur_f = self.conn.execute(
                        """
                        INSERT INTO findings (
                            finding_code, event_id, rule_id, rule_name, category, severity,
                            matched_text, tags_json, entities_json, chain_ids_json, chain_roles_json
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            f.finding_id,
                            db_ev_id,
                            f.rule_id,
                            f.rule_name,
                            f.category,
                            f.severity,
                            f.matched_text,
                            json.dumps(list(f.tags)),
                            json.dumps(f.entities),
                            json.dumps(f.chain_ids),
                            json.dumps(f.chain_roles),
                        ),
                    )
                    if cur_f.rowcount:
                        findings_added += 1
                except sqlite3.IntegrityError:
                    pass

                src_host_label = f.event.host or "unknown-host"
                src_nid = self._upsert_node(_infer_target_node_type(src_host_label), src_host_label, severity=f.severity, ts=f.event.ts, manual=False)
                self._link_node_event(src_nid, db_ev_id, role=f.category)

                t_db_id = None
                for cid in f.chain_ids:
                    if cid in trace_code_to_db_id:
                        t_db_id = trace_code_to_db_id[cid]
                        break
                if t_db_id is None:
                    t_db_id = chain_ev_to_trace_db_id.get(db_ev_id)

                rel_type = _RULE_TO_REL.get(f.rule_id, f.category.upper())

                for h in f.entities.get("hosts", []):
                    dst_type = _infer_target_node_type(h)
                    dst_nid = self._upsert_node(dst_type, h, severity=f.severity, ts=f.event.ts, manual=False)
                    self._link_node_event(dst_nid, db_ev_id, role="target_host")
                    self._upsert_edge(
                        src_nid, rel_type, dst_nid,
                        event_id=db_ev_id, trace_db_id=t_db_id,
                        ts=f.event.ts, ts_epoch=f.event.ts_epoch,
                        severity=f.severity, manual=False,
                    )

                for c in f.entities.get("creds", []):
                    cred_nid = self._upsert_node("cred", c, severity=f.severity, ts=f.event.ts, manual=False)
                    self._link_node_event(cred_nid, db_ev_id, role="credential")
                    cred_rel = "READ_CRED" if f.category == "credential_access" else "USED_CRED"
                    self._upsert_edge(
                        src_nid, cred_rel, cred_nid,
                        event_id=db_ev_id, trace_db_id=t_db_id,
                        ts=f.event.ts, ts_epoch=f.event.ts_epoch,
                        severity=f.severity, manual=False,
                    )

                for art in f.entities.get("artifacts", []):
                    art_nid = self._upsert_node("artifact", art, severity=f.severity, ts=f.event.ts, manual=False)
                    self._link_node_event(art_nid, db_ev_id, role="artifact")
                    if f.category == "provenance" and f.chain_roles:
                        art_rel = _STAGE_TO_REL.get(f.chain_roles[0], "REFERENCED")
                    elif f.category == "credential_access":
                        art_rel = "READ_CRED"
                    else:
                        art_rel = "REFERENCED"
                    self._upsert_edge(
                        src_nid, art_rel, art_nid,
                        event_id=db_ev_id, trace_db_id=t_db_id,
                        ts=f.event.ts, ts_epoch=f.event.ts_epoch,
                        severity=f.severity, manual=False,
                    )

            if record_ingestion:
                now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
                self.conn.execute(
                    """
                    INSERT INTO ingestions (created_at, sources_json, events_added, events_skipped, findings_added, chains_added)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (now_iso, json.dumps(report.inputs), events_added, events_skipped, findings_added, chains_added),
                )

        if progress is not None and total_work > 0:
            progress.update(
                f"+{events_added:,} events, +{findings_added:,} findings, +{chains_added:,} traces",
                current=total_work,
                total=total_work,
                force=True,
            )

        return {
            "events_added": events_added,
            "events_skipped": events_skipped,
            "findings_added": findings_added,
            "chains_added": chains_added,
        }

    # ------------------------------------------------------------------
    # Manual Authoring (preserved across --rescan)
    # ------------------------------------------------------------------

    def add_node(
        self,
        node_type: str,
        label: str,
        *,
        severity: str = "medium",
        notes: str = "",
        manual: bool = True,
    ) -> Dict[str, object]:
        with self.conn:
            nid = self._upsert_node(node_type, label, severity=severity, notes=notes, manual=manual)
        row = self.conn.execute("SELECT * FROM nodes WHERE id = ?", (nid,)).fetchone()
        return dict(row) if row else {}

    def add_trace(
        self,
        title: str,
        *,
        trace_id: str = "",
        kind: str = "manual",
        description: str = "",
        severity: str = "medium",
        host: str = "",
        target: str = "",
        manual: bool = True,
    ) -> Dict[str, object]:
        clean_tid = (trace_id or "").strip()
        if clean_tid:
            row = self.conn.execute("SELECT * FROM traces WHERE trace_id = ?", (clean_tid,)).fetchone()
            if row is not None:
                return dict(row)
        else:
            clean_tid = self._next_trace_code("TRACE")
        sev = severity.lower() if severity.lower() in SEVERITY_RANK else "medium"
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO traces (trace_id, kind, title, description, severity, host, target, manual)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (clean_tid, kind, title or clean_tid, description, sev, host, target, 1 if manual else 0),
            )
        row = self.conn.execute("SELECT * FROM traces WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        return dict(row) if row else {}

    def add_trace_step(
        self,
        trace_id: str,
        *,
        stage: str,
        summary: str,
        event_id: Optional[int] = None,
        node_id: Optional[int] = None,
        rule_id: str = "manual",
        severity: str = "medium",
        title: str = "",
    ) -> Dict[str, object]:
        t_rec = self.add_trace(title or f"Manual Trace {trace_id}", trace_id=trace_id, severity=severity, manual=True)
        t_db_id = int(t_rec["id"])
        max_row = self.conn.execute(
            "SELECT COALESCE(MAX(step_index), 0) AS mx FROM trace_steps WHERE trace_db_id = ?",
            (t_db_id,),
        ).fetchone()
        next_step = int(max_row["mx"]) + 1 if max_row else 1
        with self.conn:
            cur = self.conn.execute(
                """
                INSERT INTO trace_steps (trace_db_id, step_index, stage, event_id, node_id, rule_id, severity, summary)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (t_db_id, next_step, stage or "manual", event_id, node_id, rule_id, severity, summary),
            )
        row = self.conn.execute("SELECT * FROM trace_steps WHERE id = ?", (int(cur.lastrowid),)).fetchone()
        out = dict(row) if row else {}
        out["trace_id"] = t_rec["trace_id"]
        return out

    def add_event(
        self,
        text: str,
        *,
        host: str = "",
        ts: str = "",
        source: str = "manual",
        node_specs: Sequence[str] = (),
        trace_id: str = "",
        stage: str = "manual",
        severity: str = "medium",
        notes: str = "",
        manual: bool = True,
    ) -> Dict[str, object]:
        ts_str = (ts or "").strip()
        ts_ep = _safe_parse_ts_epoch(ts_str)
        with self.conn:
            ev_id, _ = self._upsert_event(
                ts=ts_str,
                ts_epoch=ts_ep,
                host=host,
                source=source or "manual",
                file_p="manual",
                line_no=0,
                text=text,
                manual=manual,
                notes=notes,
            )
            linked_node_ids: List[int] = []
            if host:
                hnid = self._upsert_node(_infer_target_node_type(host), host, severity=severity, ts=ts_str, manual=manual)
                self._link_node_event(hnid, ev_id, role="host")
                linked_node_ids.append(hnid)
            for ns in node_specs:
                nt, nl = parse_node_spec(ns, default_type="host")
                nid = self._upsert_node(nt, nl, severity=severity, ts=ts_str, manual=manual)
                self._link_node_event(nid, ev_id, role="manual")
                linked_node_ids.append(nid)
            if trace_id:
                t_rec = self.add_trace(f"Trace {trace_id}", trace_id=trace_id, severity=severity, host=host, manual=True)
                t_db_id = int(t_rec["id"])
                mx_r = self.conn.execute(
                    "SELECT COALESCE(MAX(step_index), 0) AS mx FROM trace_steps WHERE trace_db_id = ?",
                    (t_db_id,),
                ).fetchone()
                self.conn.execute(
                    """
                    INSERT INTO trace_steps (trace_db_id, step_index, stage, event_id, node_id, rule_id, severity, summary)
                    VALUES (?, ?, ?, ?, ?, 'manual', ?, ?)
                    """,
                    (
                        t_db_id,
                        (int(mx_r["mx"]) + 1) if mx_r else 1,
                        stage or "manual",
                        ev_id,
                        linked_node_ids[0] if linked_node_ids else None,
                        severity,
                        text[:120],
                    ),
                )
        row = self.conn.execute("SELECT * FROM events WHERE id = ?", (ev_id,)).fetchone()
        return dict(row) if row else {}

    def add_edge(
        self,
        src_spec: str,
        rel_type: str,
        dst_spec: str,
        *,
        ts: str = "",
        event_text: str = "",
        trace_id: str = "",
        stage: str = "manual",
        severity: str = "medium",
        notes: str = "",
        manual: bool = True,
    ) -> Dict[str, object]:
        st, sl = parse_node_spec(src_spec, default_type="host")
        dt, dl = parse_node_spec(dst_spec, default_type="host")
        ts_str = (ts or "").strip()
        ts_ep = _safe_parse_ts_epoch(ts_str)
        with self.conn:
            src_nid = self._upsert_node(st, sl, severity=severity, ts=ts_str, manual=manual)
            dst_nid = self._upsert_node(dt, dl, severity=severity, ts=ts_str, manual=manual)
            ev_id: Optional[int] = None
            if event_text.strip():
                ev_id, _ = self._upsert_event(
                    ts=ts_str,
                    ts_epoch=ts_ep,
                    host=sl if st == "host" else "",
                    source="manual",
                    file_p="manual",
                    line_no=0,
                    text=event_text.strip(),
                    manual=manual,
                    notes=notes,
                )
                self._link_node_event(src_nid, ev_id, role="edge_src")
                self._link_node_event(dst_nid, ev_id, role="edge_dst")

            t_db_id: Optional[int] = None
            if trace_id.strip():
                t_rec = self.add_trace(
                    f"Trace {trace_id.strip()}",
                    trace_id=trace_id.strip(),
                    severity=severity,
                    host=sl if st == "host" else "",
                    target=dl,
                    manual=True,
                )
                t_db_id = int(t_rec["id"])
                mx_r = self.conn.execute(
                    "SELECT COALESCE(MAX(step_index), 0) AS mx FROM trace_steps WHERE trace_db_id = ?",
                    (t_db_id,),
                ).fetchone()
                self.conn.execute(
                    """
                    INSERT INTO trace_steps (trace_db_id, step_index, stage, event_id, node_id, rule_id, severity, summary)
                    VALUES (?, ?, ?, ?, ?, 'manual', ?, ?)
                    """,
                    (
                        t_db_id,
                        (int(mx_r["mx"]) + 1) if mx_r else 1,
                        stage or rel_type.lower(),
                        ev_id,
                        dst_nid,
                        severity,
                        f"{sl} --{rel_type.upper()}--> {dl}",
                    ),
                )

            eid = self._upsert_edge(
                src_nid, rel_type, dst_nid,
                event_id=ev_id, trace_db_id=t_db_id,
                ts=ts_str, ts_epoch=ts_ep,
                severity=severity, notes=notes, manual=manual,
            )
        row = self.conn.execute("SELECT * FROM edges WHERE id = ?", (eid,)).fetchone()
        return dict(row) if row else {}

    def update_node_note(self, node_id: int, notes: str) -> Dict[str, object]:
        with self.conn:
            self.conn.execute("UPDATE nodes SET notes = ?, manual = 1 WHERE id = ?", (notes, int(node_id)))
        row = self.conn.execute("SELECT * FROM nodes WHERE id = ?", (int(node_id),)).fetchone()
        if row is None:
            raise ValueError(f"Node id={node_id} not found")
        return dict(row)

    def delete_node(self, node_id: int) -> bool:
        with self.conn:
            cur = self.conn.execute("DELETE FROM nodes WHERE id = ?", (int(node_id),))
        return cur.rowcount > 0

    def delete_edge(self, edge_id: int) -> bool:
        with self.conn:
            cur = self.conn.execute("DELETE FROM edges WHERE id = ?", (int(edge_id),))
        return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Rescan support (keeps manual items & notes intact)
    # ------------------------------------------------------------------

    def load_all_events(self, *, progress: Optional[ProgressReporter] = None) -> List[TraceEvent]:
        if progress is not None:
            progress.start_phase("Loading events from DB")
        rows = self.conn.execute(
            "SELECT * FROM events ORDER BY (ts_epoch IS NULL) ASC, ts_epoch ASC, id ASC"
        ).fetchall()
        events = [
            TraceEvent(
                event_id=int(r["id"]),
                ts=str(r["ts"]),
                ts_epoch=r["ts_epoch"],
                host=str(r["host"]),
                source=str(r["source"]),
                file=str(r["file"]),
                line_no=int(r["line_no"]),
                text=str(r["text"]),
                decoded_text=str(r["decoded_text"]),
                notes=str(r["notes"]),
            )
            for r in rows
        ]
        if progress is not None:
            progress.finish_phase(f"Loaded {len(events):,} event(s) from {os.path.basename(self.db_path)}")
        return events

    def clear_auto_derived(self) -> None:
        """Remove auto-generated findings, edges, and traces while preserving all manual items & events."""
        with self.conn:
            self.conn.execute("DELETE FROM findings")
            self.conn.execute("DELETE FROM edges WHERE manual = 0")
            self.conn.execute(
                "DELETE FROM trace_steps WHERE trace_db_id IN (SELECT id FROM traces WHERE manual = 0)"
            )
            self.conn.execute("DELETE FROM traces WHERE manual = 0")
            self.conn.execute("DELETE FROM node_events WHERE role != 'manual' AND role != 'edge_src' AND role != 'edge_dst'")
            # Drop orphaned auto-created nodes that carry no analyst notes
            self.conn.execute(
                """
                DELETE FROM nodes
                WHERE manual = 0 AND notes = ''
                  AND id NOT IN (SELECT src_node_id FROM edges)
                  AND id NOT IN (SELECT dst_node_id FROM edges)
                  AND id NOT IN (SELECT node_id FROM trace_steps WHERE node_id IS NOT NULL)
                  AND id NOT IN (SELECT node_id FROM node_events)
                """
            )
            self._rebuild_fts()

    # ------------------------------------------------------------------
    # BloodHound-Style Queries
    # ------------------------------------------------------------------

    def get_graph_summary(self) -> Dict[str, object]:
        counts_by_type = {
            str(r["node_type"]): int(r["cnt"])
            for r in self.conn.execute(
                "SELECT node_type, COUNT(*) AS cnt FROM nodes GROUP BY node_type ORDER BY cnt DESC"
            ).fetchall()
        }
        return {
            "db_path": self.db_path,
            "events": int(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]),
            "findings": int(self.conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]),
            "nodes": int(self.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]),
            "edges": int(self.conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0]),
            "traces": int(self.conn.execute("SELECT COUNT(*) FROM traces").fetchone()[0]),
            "manual_nodes": int(self.conn.execute("SELECT COUNT(*) FROM nodes WHERE manual = 1").fetchone()[0]),
            "manual_edges": int(self.conn.execute("SELECT COUNT(*) FROM edges WHERE manual = 1").fetchone()[0]),
            "node_types": counts_by_type,
        }

    def list_nodes(
        self,
        *,
        node_type: str = "",
        query: str = "",
        limit: Optional[int] = None,
    ) -> List[Dict[str, object]]:
        clauses: List[str] = []
        params: List[object] = []
        if node_type and node_type.lower() != "all":
            nt = node_type.strip().lower()
            if nt == "other":
                clauses.append("LOWER(n.node_type) NOT IN ('host','ip','cred','user','artifact','domain')")
            elif nt == "cred_user":
                clauses.append("LOWER(n.node_type) IN ('cred','user')")
            elif nt == "ip_domain":
                clauses.append("LOWER(n.node_type) IN ('ip','domain')")
            else:
                clauses.append("LOWER(n.node_type) = ?")
                params.append(nt)
        if query and query.strip():
            q_like = f"%{query.strip().lower()}%"
            clauses.append("(LOWER(n.label) LIKE ? OR LOWER(n.node_type) LIKE ? OR LOWER(n.notes) LIKE ?)")
            params.extend([q_like, q_like, q_like])
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        limit_sql = ""
        if limit is not None and limit > 0:
            limit_sql = "LIMIT ?"
            params.append(int(limit))
        sql = f"""
            WITH in_deg AS (
                SELECT dst_node_id AS node_id, COUNT(*) AS cnt FROM edges GROUP BY dst_node_id
            ),
            out_deg AS (
                SELECT src_node_id AS node_id, COUNT(*) AS cnt FROM edges GROUP BY src_node_id
            ),
            ev_cnt AS (
                SELECT node_id, COUNT(DISTINCT event_id) AS cnt FROM node_events GROUP BY node_id
            ),
            tr_links AS (
                SELECT node_id, trace_db_id FROM trace_steps WHERE node_id IS NOT NULL
                UNION
                SELECT src_node_id AS node_id, trace_db_id FROM edges WHERE trace_db_id IS NOT NULL
                UNION
                SELECT dst_node_id AS node_id, trace_db_id FROM edges WHERE trace_db_id IS NOT NULL
            ),
            tr_cnt AS (
                SELECT node_id, COUNT(DISTINCT trace_db_id) AS cnt FROM tr_links GROUP BY node_id
            )
            SELECT
                n.id, n.node_key, n.node_type, n.label, n.severity, n.notes, n.manual, n.first_seen, n.last_seen,
                COALESCE(idg.cnt, 0) AS in_degree,
                COALESCE(odg.cnt, 0) AS out_degree,
                COALESCE(evc.cnt, 0) AS event_count,
                COALESCE(trc.cnt, 0) AS trace_count
            FROM nodes n
            LEFT JOIN in_deg idg ON idg.node_id = n.id
            LEFT JOIN out_deg odg ON odg.node_id = n.id
            LEFT JOIN ev_cnt evc ON evc.node_id = n.id
            LEFT JOIN tr_cnt trc ON trc.node_id = n.id
            {where_sql}
            ORDER BY
                CASE n.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC,
                (COALESCE(idg.cnt, 0) + COALESCE(odg.cnt, 0)) DESC,
                n.label ASC
            {limit_sql}
        """
        return [dict(r) for r in self.conn.execute(sql, params).fetchall()]

    def _resolve_node_row(self, ref: object) -> Optional[sqlite3.Row]:
        if isinstance(ref, int) or (isinstance(ref, str) and ref.isdigit()):
            r = self.conn.execute("SELECT * FROM nodes WHERE id = ?", (int(ref),)).fetchone()
            if r is not None:
                return r
        s = str(ref or "").strip()
        if not s:
            return None
        low = s.lower()
        # Exact node_key or label match first
        r = self.conn.execute("SELECT * FROM nodes WHERE node_key = ?", (low,)).fetchone()
        if r is not None:
            return r
        r = self.conn.execute("SELECT * FROM nodes WHERE LOWER(label) = ?", (low,)).fetchone()
        if r is not None:
            return r
        # Substring fallback
        return self.conn.execute(
            "SELECT * FROM nodes WHERE LOWER(label) LIKE ? ORDER BY LENGTH(label) ASC LIMIT 1",
            (f"%{low}%",),
        ).fetchone()

    def _fetch_edge_rows(
        self,
        node_id: int,
        direction: str,
        *,
        limit: Optional[int] = None,
        include_event_text: bool = True,
    ) -> List[Dict[str, object]]:
        where_col = "e.src_node_id" if direction == "out" else "e.dst_node_id"
        if include_event_text:
            ev_col = "ev.text AS event_text"
            ev_join = "LEFT JOIN events ev ON ev.id = e.event_id"
        else:
            ev_col = "'' AS event_text"
            ev_join = ""
        base_select = f"""
            SELECT e.id, e.src_node_id, e.rel_type, e.dst_node_id, e.event_id, e.trace_db_id,
                   e.ts, e.ts_epoch, e.severity, e.notes, e.manual,
                   sn.node_type AS src_type, sn.label AS src_label,
                   dn.node_type AS dst_type, dn.label AS dst_label,
                   {ev_col}, t.trace_id AS trace_code
            FROM edges e
            JOIN nodes sn ON sn.id = e.src_node_id
            JOIN nodes dn ON dn.id = e.dst_node_id
            {ev_join}
            LEFT JOIN traces t ON t.id = e.trace_db_id
        """
        if limit is not None and limit > 0:
            lim = int(limit)
            # Two index-ordered queries avoid USE TEMP B-TREE FOR ORDER BY on (ts_epoch IS NULL)
            dated_sql = f"""
                {base_select}
                WHERE {where_col} = ? AND e.ts_epoch IS NOT NULL
                ORDER BY e.ts_epoch ASC, e.id ASC
                LIMIT ?
            """
            rows = [dict(r) for r in self.conn.execute(dated_sql, (node_id, lim)).fetchall()]
            if len(rows) < lim:
                undated_sql = f"""
                    {base_select}
                    WHERE {where_col} = ? AND e.ts_epoch IS NULL
                    ORDER BY e.id ASC
                    LIMIT ?
                """
                rows.extend(dict(r) for r in self.conn.execute(undated_sql, (node_id, lim - len(rows))).fetchall())
            return rows

        sql = f"""
            {base_select}
            WHERE {where_col} = ?
            ORDER BY (e.ts_epoch IS NULL) ASC, e.ts_epoch ASC, e.id ASC
        """
        return [dict(r) for r in self.conn.execute(sql, (node_id,)).fetchall()]

    def get_node_detail(
        self,
        node_ref: object,
        *,
        edge_limit: int = 300,
        event_limit: int = 200,
        trace_limit: int = 50,
    ) -> Optional[Dict[str, object]]:
        nrow = self._resolve_node_row(node_ref)
        if nrow is None:
            return None
        nid = int(nrow["id"])
        total_inbound = int(
            self.conn.execute("SELECT COUNT(*) FROM edges WHERE dst_node_id = ?", (nid,)).fetchone()[0]
        )
        total_outbound = int(
            self.conn.execute("SELECT COUNT(*) FROM edges WHERE src_node_id = ?", (nid,)).fetchone()[0]
        )
        total_events = int(
            self.conn.execute("SELECT COUNT(*) FROM node_events WHERE node_id = ?", (nid,)).fetchone()[0]
        )
        inbound = self._fetch_edge_rows(nid, "in", limit=edge_limit, include_event_text=False)
        outbound = self._fetch_edge_rows(nid, "out", limit=edge_limit, include_event_text=False)
        ev_lim = max(0, int(event_limit))
        if total_events <= 5000:
            ev_rows = [
                dict(r)
                for r in self.conn.execute(
                    """
                    SELECT DISTINCT ev.id, ev.ts, ev.host, ev.source, ev.file, ev.line_no,
                           SUBSTR(ev.text, 1, 1000) AS text, ev.manual, ev.notes, ne.role
                    FROM node_events ne
                    JOIN events ev ON ev.id = ne.event_id
                    WHERE ne.node_id = ?
                    ORDER BY (ev.ts_epoch IS NULL) ASC, ev.ts_epoch ASC, ev.id ASC
                    LIMIT ?
                    """,
                    (nid, ev_lim),
                ).fetchall()
            ]
        elif ev_lim > 0:
            # Covering-index-only cap on giant hubs before hydrating event rows
            id_role_rows = self.conn.execute(
                """
                SELECT ne.event_id, MIN(ne.role) AS role
                FROM node_events ne
                WHERE ne.node_id = ?
                GROUP BY ne.event_id
                ORDER BY ne.event_id ASC
                LIMIT ?
                """,
                (nid, ev_lim),
            ).fetchall()
            ev_roles = {int(r["event_id"]): str(r["role"]) for r in id_role_rows}
            if ev_roles:
                ev_ids = list(ev_roles.keys())
                ev_ph = ",".join("?" for _ in ev_ids)
                raw_ev = self.conn.execute(
                    f"""
                    SELECT id, ts, ts_epoch, host, source, file, line_no,
                           SUBSTR(text, 1, 1000) AS text, manual, notes
                    FROM events
                    WHERE id IN ({ev_ph})
                    """,
                    ev_ids,
                ).fetchall()
                ev_rows = []
                for r in raw_ev:
                    d = dict(r)
                    d["role"] = ev_roles.get(int(d["id"]), "")
                    ev_rows.append(d)
                ev_rows.sort(
                    key=lambda d: (
                        1 if d.get("ts_epoch") is None else 0,
                        float(d["ts_epoch"]) if d.get("ts_epoch") is not None else 0.0,
                        int(d["id"]),
                    )
                )
                for d in ev_rows:
                    d.pop("ts_epoch", None)
            else:
                ev_rows = []
        else:
            ev_rows = []

        trace_ids = sorted(
            {
                int(r[0])
                for r in self.conn.execute(
                    """
                    SELECT ts.trace_db_id FROM trace_steps ts WHERE ts.node_id = ?
                    UNION
                    SELECT e.trace_db_id FROM edges e WHERE e.src_node_id = ? AND e.trace_db_id IS NOT NULL
                    UNION
                    SELECT e.trace_db_id FROM edges e WHERE e.dst_node_id = ? AND e.trace_db_id IS NOT NULL
                    """,
                    (nid, nid, nid),
                ).fetchall()
            }
        )[: max(0, int(trace_limit))]

        traces_out: List[Dict[str, object]] = []
        if trace_ids:
            placeholders = ",".join("?" for _ in trace_ids)
            tr_rows = self.conn.execute(
                f"SELECT * FROM traces WHERE id IN ({placeholders}) ORDER BY id ASC",
                trace_ids,
            ).fetchall()
            step_rows = self.conn.execute(
                f"""
                SELECT ts.trace_db_id, ts.step_index, ts.stage, ts.rule_id, ts.severity, ts.summary,
                       ev.ts AS event_ts, SUBSTR(ev.text, 1, 500) AS event_text, ev.host AS event_host
                FROM trace_steps ts
                LEFT JOIN events ev ON ev.id = ts.event_id
                WHERE ts.trace_db_id IN ({placeholders})
                ORDER BY ts.trace_db_id ASC, ts.step_index ASC
                """,
                trace_ids,
            ).fetchall()
            steps_by_tid: Dict[int, List[Dict[str, object]]] = {}
            for s in step_rows:
                sd = dict(s)
                tid_k = int(sd.pop("trace_db_id"))
                steps_by_tid.setdefault(tid_k, []).append(sd)
            for tr in tr_rows:
                td = dict(tr)
                td["steps"] = steps_by_tid.get(int(tr["id"]), [])
                traces_out.append(td)

        return {
            "node": dict(nrow),
            "inbound_edges": inbound,
            "outbound_edges": outbound,
            "total_inbound": total_inbound,
            "total_outbound": total_outbound,
            "total_events": total_events,
            "events": ev_rows,
            "traces": traces_out,
        }

    def list_traces(self) -> List[Dict[str, object]]:
        rows = self.conn.execute("SELECT * FROM traces ORDER BY id ASC").fetchall()
        out: List[Dict[str, object]] = []
        for r in rows:
            td = dict(r)
            td["step_count"] = int(
                self.conn.execute(
                    "SELECT COUNT(*) FROM trace_steps WHERE trace_db_id = ?",
                    (int(r["id"]),),
                ).fetchone()[0]
            )
            out.append(td)
        return out

    def pivot_subgraph(self, query: str, *, depth: int = 2) -> Dict[str, object]:
        root = self._resolve_node_row(query)
        if root is None:
            return {"root": None, "nodes": [], "edges": []}
        root_id = int(root["id"])
        visited: Set[int] = {root_id}
        q: deque[Tuple[int, int]] = deque([(root_id, 0)])
        edge_ids: Set[int] = set()
        edges_out: List[Dict[str, object]] = []

        while q:
            cur_id, d = q.popleft()
            if d >= max(0, depth):
                continue
            for edge in (*self._fetch_edge_rows(cur_id, "out"), *self._fetch_edge_rows(cur_id, "in")):
                eid = int(edge["id"])
                if eid not in edge_ids:
                    edge_ids.add(eid)
                    edges_out.append(edge)
                for nxt in (int(edge["src_node_id"]), int(edge["dst_node_id"])):
                    if nxt not in visited:
                        visited.add(nxt)
                        q.append((nxt, d + 1))

        placeholders = ",".join("?" for _ in visited)
        nodes_out = [
            dict(r)
            for r in self.conn.execute(
                f"SELECT * FROM nodes WHERE id IN ({placeholders}) ORDER BY id ASC",
                sorted(visited),
            ).fetchall()
        ]
        return {"root": dict(root), "nodes": nodes_out, "edges": edges_out}

    def find_paths(
        self,
        src_query: str,
        dst_query: str,
        *,
        max_depth: int = 6,
        chronological: bool = False,
        max_paths: int = 10,
    ) -> List[Dict[str, object]]:
        src = self._resolve_node_row(src_query)
        dst = self._resolve_node_row(dst_query)
        if src is None or dst is None:
            return []
        src_id = int(src["id"])
        dst_id = int(dst["id"])
        if src_id == dst_id:
            return []

        adj_cache: Dict[int, List[Tuple[int, int, Optional[float]]]] = {}
        raw_paths: List[List[int]] = []
        # BFS over (current_node_id, visited_nodes_set, edge_id_path, last_ts_epoch)
        q: deque[Tuple[int, Set[int], List[int], Optional[float]]] = deque(
            [(src_id, {src_id}, [], None)]
        )
        max_expansions = 20_000
        expansions = 0
        depth_cap = max(1, max_depth)

        while q and len(raw_paths) < max_paths and expansions < max_expansions:
            cur_id, visited, path_ids, last_ep = q.popleft()
            expansions += 1
            if len(path_ids) >= depth_cap:
                continue

            if chronological and last_ep is not None:
                # Filter directly in SQLite using idx_edges_src_dst_rel
                nbr_rows = self.conn.execute(
                    """
                    SELECT id, dst_node_id, MIN(ts_epoch) AS ts_epoch
                    FROM edges
                    WHERE src_node_id = ? AND (ts_epoch IS NULL OR ts_epoch >= ?)
                    GROUP BY dst_node_id, rel_type
                    """,
                    (cur_id, float(last_ep)),
                ).fetchall()
                neighbors = [
                    (int(r["id"]), int(r["dst_node_id"]), float(r["ts_epoch"]) if r["ts_epoch"] is not None else None)
                    for r in nbr_rows
                ]
            else:
                cached = adj_cache.get(cur_id)
                if cached is None:
                    nbr_rows = self.conn.execute(
                        """
                        SELECT id, dst_node_id, MIN(ts_epoch) AS ts_epoch
                        FROM edges
                        WHERE src_node_id = ?
                        GROUP BY dst_node_id, rel_type
                        """,
                        (cur_id,),
                    ).fetchall()
                    cached = [
                        (int(r["id"]), int(r["dst_node_id"]), float(r["ts_epoch"]) if r["ts_epoch"] is not None else None)
                        for r in nbr_rows
                    ]
                    adj_cache[cur_id] = cached
                neighbors = cached

            for edge_id, nxt_id, ep in neighbors:
                if nxt_id in visited:
                    continue
                new_path = [*path_ids, edge_id]
                if nxt_id == dst_id:
                    raw_paths.append(new_path)
                    if len(raw_paths) >= max_paths:
                        break
                    continue
                next_ep = ep if ep is not None else last_ep
                q.append((nxt_id, visited | {nxt_id}, new_path, next_ep))

        if not raw_paths:
            return []

        unique_eids = sorted({eid for p in raw_paths for eid in p})
        ph = ",".join("?" for _ in unique_eids)
        hydrated_rows = self.conn.execute(
            f"""
            SELECT e.id, e.src_node_id, e.rel_type, e.dst_node_id, e.ts, e.ts_epoch, e.severity,
                   sn.node_type AS src_type, sn.label AS src_label,
                   dn.node_type AS dst_type, dn.label AS dst_label,
                   SUBSTR(ev.text, 1, 500) AS event_text, t.trace_id AS trace_code
            FROM edges e
            JOIN nodes sn ON sn.id = e.src_node_id
            JOIN nodes dn ON dn.id = e.dst_node_id
            LEFT JOIN events ev ON ev.id = e.event_id
            LEFT JOIN traces t ON t.id = e.trace_db_id
            WHERE e.id IN ({ph})
            """,
            unique_eids,
        ).fetchall()
        edge_map = {int(r["id"]): dict(r) for r in hydrated_rows}

        src_lbl = f"{src['node_type']}:{src['label']}"
        dst_lbl = f"{dst['node_type']}:{dst['label']}"
        return [
            {
                "hops": len(eids),
                "src": src_lbl,
                "dst": dst_lbl,
                "chronological": chronological,
                "edges": [edge_map[eid] for eid in eids if eid in edge_map],
            }
            for eids in raw_paths
        ]

    def export_report(self, *, title: str = "Motlhala Case Graph") -> TraceReport:
        """Reconstruct a TraceReport from stored DB tables for CSV/Typst/Markdown/JSON export."""
        ev_rows = self.conn.execute("SELECT * FROM events").fetchall()
        ev_map: Dict[int, TraceEvent] = {
            int(r["id"]): TraceEvent(
                event_id=int(r["id"]),
                ts=str(r["ts"]),
                ts_epoch=r["ts_epoch"],
                host=str(r["host"]),
                source=str(r["source"]),
                file=str(r["file"]),
                line_no=int(r["line_no"]),
                text=str(r["text"]),
                decoded_text=str(r["decoded_text"]),
                notes=str(r["notes"]),
            )
            for r in ev_rows
        }

        f_rows = self.conn.execute(
            """
            SELECT f.* FROM findings f
            JOIN events e ON e.id = f.event_id
            ORDER BY (e.ts_epoch IS NULL) ASC, e.ts_epoch ASC, f.id ASC
            """
        ).fetchall()
        findings: List[Finding] = []
        for idx, r in enumerate(f_rows, 1):
            ev = ev_map.get(int(r["event_id"]))
            if ev is None:
                continue
            findings.append(
                Finding(
                    finding_id=str(r["finding_code"] or f"F{idx:04d}"),
                    event=ev,
                    rule_id=str(r["rule_id"]),
                    rule_name=str(r["rule_name"]),
                    category=str(r["category"]),
                    severity=str(r["severity"]),
                    matched_text=str(r["matched_text"]),
                    tags=tuple(json.loads(str(r["tags_json"] or "[]"))),
                    entities=json.loads(str(r["entities_json"] or "{}")),
                    chain_ids=json.loads(str(r["chain_ids_json"] or "[]")),
                    chain_roles=json.loads(str(r["chain_roles_json"] or "[]")),
                )
            )

        chains: List[EventChain] = []
        for tr in self.conn.execute("SELECT * FROM traces ORDER BY id ASC").fetchall():
            steps = self.conn.execute(
                "SELECT * FROM trace_steps WHERE trace_db_id = ? ORDER BY step_index ASC",
                (int(tr["id"]),),
            ).fetchall()
            cnodes: List[ChainNode] = []
            for st in steps:
                ev_id = st["event_id"]
                ev = ev_map.get(int(ev_id)) if ev_id is not None else TraceEvent(
                    event_id=0, ts="", ts_epoch=None, host=str(tr["host"]), source="manual", file="manual", line_no=0, text=str(st["summary"])
                )
                if ev is None:
                    ev = TraceEvent(
                        event_id=0, ts="", ts_epoch=None, host=str(tr["host"]), source="manual", file="manual", line_no=0, text=str(st["summary"])
                    )
                cnodes.append(
                    ChainNode(
                        step_index=int(st["step_index"]),
                        stage=str(st["stage"]),
                        event=ev,
                        category=str(tr["kind"]),
                        rule_id=str(st["rule_id"]),
                        severity=str(st["severity"]),
                        summary=str(st["summary"]),
                    )
                )
            chains.append(
                EventChain(
                    chain_id=str(tr["trace_id"]),
                    kind=str(tr["kind"]),
                    title=str(tr["title"]),
                    description=str(tr["description"]),
                    severity=str(tr["severity"]),
                    host=str(tr["host"]),
                    target=str(tr["target"]),
                    nodes=cnodes,
                )
            )

        hosts_map: Dict[str, Dict[str, object]] = {}
        creds_list: List[Dict[str, str]] = []
        for r in self.conn.execute("SELECT * FROM nodes ORDER BY label ASC").fetchall():
            nt = str(r["node_type"])
            if nt in ("ip", "host", "domain"):
                cnt = int(
                    self.conn.execute(
                        "SELECT COUNT(*) FROM edges WHERE dst_node_id = ?",
                        (int(r["id"]),),
                    ).fetchone()[0]
                )
                if cnt > 0:
                    hosts_map[str(r["label"])] = {
                        "count": cnt,
                        "first_seen": str(r["first_seen"]),
                        "last_seen": str(r["last_seen"]),
                        "rules": {nt},
                    }
            elif nt in ("cred", "user"):
                creds_list.append(
                    {
                        "ts": str(r["first_seen"]),
                        "host": "",
                        "rule_id": "manual" if int(r["manual"]) else "cred",
                        "indicator": str(r["label"]),
                        "file": self.db_path,
                    }
                )

        return TraceReport(
            title=title,
            inputs=[self.db_path],
            events_scanned=len(ev_map),
            findings=findings,
            chains=chains,
            additional_hosts=hosts_map,
            compromised_creds=creds_list,
        )


def serve_rpc(db_path: str) -> int:
    """Run a newline-delimited JSON RPC loop over stdin/stdout for the Go TUI."""
    with TraceGraphDB(db_path) as db:
        for raw_line in sys.stdin:
            line = raw_line.strip()
            if not line:
                continue
            req_id = None
            try:
                req = json.loads(line)
                req_id = req.get("id")
                method = str(req.get("method") or "")
                params = req.get("params") or {}
                if not isinstance(params, dict):
                    params = {}

                if method == "ping":
                    result: object = {"ok": True}
                elif method == "summary":
                    result = db.get_graph_summary()
                elif method == "list_nodes":
                    lim_raw = params.get("limit")
                    result = db.list_nodes(
                        node_type=str(params.get("node_type") or ""),
                        query=str(params.get("query") or ""),
                        limit=int(lim_raw) if lim_raw else None,
                    )
                elif method == "node_detail":
                    ref = params.get("node_id") if params.get("node_id") is not None else params.get("node_ref")
                    result = db.get_node_detail(ref)
                elif method == "list_traces":
                    result = db.list_traces()
                elif method == "pivot":
                    result = db.pivot_subgraph(str(params.get("query") or ""), depth=int(params.get("depth", 2)))
                elif method == "find_paths":
                    result = db.find_paths(
                        str(params.get("src") or ""),
                        str(params.get("dst") or ""),
                        max_depth=int(params.get("max_depth", 6)),
                        chronological=bool(params.get("chronological", False)),
                    )
                elif method == "add_node":
                    result = db.add_node(
                        str(params.get("node_type") or "host"),
                        str(params.get("label") or ""),
                        severity=str(params.get("severity") or "medium"),
                        notes=str(params.get("notes") or ""),
                        manual=True,
                    )
                elif method == "add_edge":
                    result = db.add_edge(
                        str(params.get("src") or ""),
                        str(params.get("rel_type") or "RELATED_TO"),
                        str(params.get("dst") or ""),
                        ts=str(params.get("ts") or ""),
                        event_text=str(params.get("event_text") or ""),
                        trace_id=str(params.get("trace_id") or ""),
                        stage=str(params.get("stage") or "manual"),
                        severity=str(params.get("severity") or "medium"),
                        notes=str(params.get("notes") or ""),
                        manual=True,
                    )
                elif method == "add_event":
                    ns = params.get("node_specs") or []
                    if isinstance(ns, str):
                        ns = [x.strip() for x in ns.split(",") if x.strip()]
                    result = db.add_event(
                        str(params.get("text") or ""),
                        host=str(params.get("host") or ""),
                        ts=str(params.get("ts") or ""),
                        source=str(params.get("source") or "manual"),
                        node_specs=ns,
                        trace_id=str(params.get("trace_id") or ""),
                        stage=str(params.get("stage") or "manual"),
                        severity=str(params.get("severity") or "medium"),
                        notes=str(params.get("notes") or ""),
                        manual=True,
                    )
                elif method == "add_to_trace":
                    nid = int(params["node_id"]) if params.get("node_id") is not None else None
                    evid = int(params["event_id"]) if params.get("event_id") is not None else None
                    result = db.add_trace_step(
                        str(params.get("trace_id") or ""),
                        stage=str(params.get("stage") or "manual"),
                        summary=str(params.get("summary") or ""),
                        event_id=evid,
                        node_id=nid,
                        severity=str(params.get("severity") or "medium"),
                        title=str(params.get("title") or ""),
                    )
                elif method == "update_note":
                    result = db.update_node_note(int(params["node_id"]), str(params.get("notes") or ""))
                elif method == "delete_node":
                    result = {"deleted": db.delete_node(int(params["node_id"]))}
                elif method == "delete_edge":
                    result = {"deleted": db.delete_edge(int(params["edge_id"]))}
                elif method == "export_outputs":
                    fmt = str(params.get("format") or "csv").lower()
                    out_p = str(params.get("path") or f"motlhala_case.{fmt}")
                    rep = db.export_report(title=str(params.get("title") or "Motlhala Case Graph"))
                    if fmt == "csv":
                        trace_report.write_trace_csv(rep, out_p)
                    elif fmt == "typst":
                        trace_report.write_typst_diagram(rep, out_p)
                    elif fmt in ("md", "markdown"):
                        trace_report.write_markdown_report(rep, out_p)
                    elif fmt == "json":
                        trace_report.write_trace_json(rep, out_p)
                    else:
                        raise ValueError(f"Unsupported export format {fmt!r}")
                    result = {"path": os.path.abspath(out_p), "format": fmt}
                else:
                    raise ValueError(f"Unknown RPC method: {method!r}")

                resp = {"id": req_id, "ok": True, "result": result}
            except Exception as exc:
                resp = {"id": req_id, "ok": False, "error": str(exc)}
            sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
            sys.stdout.flush()
    return 0
