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
import tempfile
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import log_hunt, mitre_attack, trace_creds, trace_dbquery, trace_enum, trace_rebuild, trace_report, trace_rules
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
    "cmd_reverse_shell": "REV_SHELL_TO",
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
    "exec_windows_lolbins": "LOLBIN_EXEC",
    "exec_powershell_suspicious": "PS_EXEC",
    "exec_web_shell_spawn": "WEBSHELL_SPAWN",
    "persist_scheduled_task_cron": "PERSISTED",
    "persist_registry_account_service": "PERSISTED",
    "evasion_impair_defenses": "IMPAIRED_DEFENSE",
    "evasion_log_clearing": "CLEARED_LOGS",
    "exec_shell_tty_and_staging": "SHELL_STAGE",
    "privesc_linux_suid_sudo": "PRIVESC",
    "privesc_windows_uac_token": "PRIVESC",
    "exfil_archive_staging": "STAGED_ARCHIVE",
    "exfil_transfer_tools": "EXFIL_TO",
    "cloud_metadata_k8s_creds": "CLOUD_CREDS",
    "impact_ransomware_recovery": "IMPACT",
}

_CATEGORY_TO_REL: Dict[str, str] = {
    "execution": "EXECUTED",
    "command_exec": "EXECUTED",
    "persistence": "PERSISTED",
    "privilege_escalation": "PRIVESC",
    "defense_evasion": "EVADED_DEFENSE",
    "credential_access": "CRED_ACCESS",
    "discovery": "DISCOVERED",
    "enumeration": "ENUMERATED",
    "lateral_movement": "LATERAL_TO",
    "command_and_control": "C2_CONN",
    "collection": "COLLECTED",
    "exfiltration": "EXFIL_TO",
    "impact": "IMPACT",
    "keyword": "MATCHED_KW",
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


def _normalize_hosts(host: str = "", hosts: Sequence[str] = ()) -> List[str]:
    """Normalize a single/comma-separated host string and/or host list to unique lowercase names."""
    seen: Set[str] = set()
    out: List[str] = []
    sources: List[str] = []
    if host:
        sources.append(host)
    if isinstance(hosts, str):
        sources.append(hosts)
    else:
        for h in hosts or ():
            if h is not None:
                sources.append(str(h))
    for raw in sources:
        for tok in raw.split(","):
            clean = tok.strip().lower()
            if clean and clean not in seen:
                seen.add(clean)
                out.append(clean)
    return out


def _parse_tags_json(raw: object) -> List[str]:
    try:
        parsed = json.loads(str(raw or "[]"))
    except Exception:
        return []
    if not isinstance(parsed, list):
        return []
    return [str(x).strip() for x in parsed if str(x or "").strip()]


def _attack_fields_from_rows(rows: Sequence[Tuple[int, str, str]]) -> Dict[str, object]:
    """Build ATT&CK dict from `(sev_rank, tags_json, category)` rows for an event."""
    if not rows:
        return {"mitre_techniques": "", "mitre_tactics": "", "mitre_urls": "", "mitre_attack": []}
    ordered = sorted(rows, key=lambda r: r[0], reverse=True)
    seen: Set[str] = set()
    merged: List[str] = []
    primary_cat = ordered[0][2]
    for _, t_json, _ in ordered:
        for tag in _parse_tags_json(t_json):
            if tag not in seen:
                seen.add(tag)
                merged.append(tag)
    return {
        "mitre_techniques": mitre_attack.format_attack_ids(merged),
        "mitre_tactics": mitre_attack.format_attack_tactics(merged, category=primary_cat),
        "mitre_urls": mitre_attack.format_attack_urls(merged),
        "mitre_attack": mitre_attack.resolve_attack_refs(merged, category=primary_cat),
    }


MITRE_OVERRIDE_NONE = "NONE"


def _override_marker_fields(mitre_override: str) -> Optional[Dict[str, object]]:
    """Build active marker fields when an event has a manual MITRE ATT&CK override (or 'NONE' to clear)."""
    raw = (mitre_override or "").strip()
    if not raw:
        return None
    if raw.upper() == MITRE_OVERRIDE_NONE:
        return {
            "cleared": True,
            "ids": [],
            "rule_name": "",
            "category": "",
            "mitre_techniques": "",
            "mitre_tactics": "",
            "mitre_urls": "",
            "mitre_attack": [],
        }
    ids = mitre_attack.extract_attack_ids(raw.split(","))
    if not ids:
        return None
    refs = mitre_attack.resolve_attack_refs(ids)
    primary = refs[0] if refs else {"id": ids[0], "name": ids[0], "tactic": "Other", "url": mitre_attack.technique_url(ids[0])}
    return {
        "cleared": False,
        "ids": ids,
        "rule_name": str(primary["name"]),
        "category": mitre_attack.tactic_to_category(str(primary["tactic"])),
        "mitre_techniques": mitre_attack.format_attack_ids(ids),
        "mitre_tactics": mitre_attack.format_attack_tactics(ids),
        "mitre_urls": mitre_attack.format_attack_urls(ids),
        "mitre_attack": refs,
    }


def _build_override_finding(
    ev: TraceEvent,
    ov: Dict[str, object],
    existing_findings: Sequence[Finding],
    *,
    severity_override: str = "",
) -> Finding:
    """Replace auto-detected findings on an event with a synthetic finding reflecting its manual marker."""
    merged_entities: Dict[str, List[str]] = {}
    max_sev = "medium"
    max_rank = SEVERITY_RANK.get("medium", 2)
    for f in existing_findings:
        r = SEVERITY_RANK.get((f.severity or "").lower(), 0)
        if r > max_rank:
            max_rank = r
            max_sev = f.severity.lower()
        for k, vals in (f.entities or {}).items():
            if not isinstance(vals, list):
                continue
            dst = merged_entities.setdefault(k, [])
            for v in vals:
                if v not in dst:
                    dst.append(v)
    eff_sev = (severity_override or "").strip().lower() or max_sev
    return Finding(
        finding_id=f"M{ev.event_id:04d}",
        event=ev,
        rule_id="manual_mitre",
        rule_name=str(ov["rule_name"]),
        category=str(ov["category"]),
        severity=eff_sev,
        matched_text=str(ov["rule_name"]),
        tags=tuple(ov["ids"]),  # type: ignore[arg-type]
        entities=merged_entities,
        chain_ids=[],
        chain_roles=[],
    )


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


def _resolve_event_user(raw_user: object, text: str = "", decoded_text: str = "") -> str:
    """Return stored event user when present, else infer best-effort from raw/decoded text."""
    s = str(raw_user or "").strip()
    if s:
        return s
    if not text and not decoded_text:
        return ""
    from . import trace_hunt

    return trace_hunt.extract_user_from_text(text, decoded_text)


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
                user TEXT NOT NULL DEFAULT '',
                source TEXT NOT NULL DEFAULT '',
                file TEXT NOT NULL DEFAULT '',
                line_no INTEGER NOT NULL DEFAULT 0,
                text TEXT NOT NULL,
                decoded_text TEXT NOT NULL DEFAULT '',
                manual INTEGER NOT NULL DEFAULT 0,
                notes TEXT NOT NULL DEFAULT '',
                triage_status TEXT NOT NULL DEFAULT 'active',
                severity_override TEXT NOT NULL DEFAULT '',
                mitre_override TEXT NOT NULL DEFAULT '',
                verified INTEGER NOT NULL DEFAULT 0,
                verified_at TEXT NOT NULL DEFAULT ''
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

            CREATE TABLE IF NOT EXISTS host_metadata (
                host_key TEXT PRIMARY KEY,
                host_label TEXT NOT NULL DEFAULT '',
                os_type TEXT NOT NULL DEFAULT '',
                updated_at TEXT NOT NULL DEFAULT ''
            );

            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts_epoch);
            CREATE INDEX IF NOT EXISTS idx_events_host ON events(host);
            CREATE INDEX IF NOT EXISTS idx_events_host_lower ON events(LOWER(host));
            CREATE INDEX IF NOT EXISTS idx_events_host_ts ON events(host, ts_epoch, id);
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
        # Backwards-compatible migration for existing SQLite case DBs
        ev_cols = {
            str(r[1])
            for r in self.conn.execute("PRAGMA table_info(events)").fetchall()
        }
        if "triage_status" not in ev_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN triage_status TEXT NOT NULL DEFAULT 'active'")
        if "severity_override" not in ev_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN severity_override TEXT NOT NULL DEFAULT ''")
        if "mitre_override" not in ev_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN mitre_override TEXT NOT NULL DEFAULT ''")
        if "verified" not in ev_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN verified INTEGER NOT NULL DEFAULT 0")
        if "verified_at" not in ev_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN verified_at TEXT NOT NULL DEFAULT ''")
        if "user" not in ev_cols:
            self.conn.execute("ALTER TABLE events ADD COLUMN user TEXT NOT NULL DEFAULT ''")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_triage ON events(triage_status)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_mitre_ov ON events(mitre_override)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_verified ON events(verified)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_user ON events(user)")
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
        user: str = "",
        manual: bool = False,
        notes: str = "",
    ) -> Tuple[int, bool]:
        fp = _event_fingerprint(ts, host, source, file_p, line_no, text)
        u_clean = (user or "").strip()
        row = self.conn.execute("SELECT id, user FROM events WHERE fingerprint = ?", (fp,)).fetchone()
        if row is not None:
            ev_id = int(row["id"])
            if u_clean and not str(row["user"] or "").strip():
                self.conn.execute("UPDATE events SET user = ? WHERE id = ? AND user = ''", (u_clean, ev_id))
            return ev_id, False
        cur = self.conn.execute(
            """
            INSERT INTO events (fingerprint, ts, ts_epoch, host, user, source, file, line_no, text, decoded_text, manual, notes)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (fp, ts, ts_epoch, host, u_clean, source, file_p, line_no, text, decoded_text, 1 if manual else 0, notes),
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
                    user=ev.user,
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
                        user=f.event.user,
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

                rel_type = _RULE_TO_REL.get(f.rule_id) or _CATEGORY_TO_REL.get(f.category, f.category.upper())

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
        user: str = "",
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
        user_val = _resolve_event_user(user, text)
        with self.conn:
            ev_id, _ = self._upsert_event(
                ts=ts_str,
                ts_epoch=ts_ep,
                host=host,
                source=source or "manual",
                file_p="manual",
                line_no=0,
                text=text,
                user=user_val,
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
                user=_resolve_event_user(r["user"] if "user" in r.keys() else "", str(r["text"]), str(r["decoded_text"])),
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

    VALID_TRIAGE_STATUSES: Tuple[str, ...] = ("active", "noise", "suspicious", "confirmed")
    VALID_SEVERITY_OVERRIDES: Tuple[str, ...] = ("", "info", "low", "medium", "high", "critical")

    def update_event_attributes(
        self,
        event_id: int,
        *,
        triage_status: Optional[str] = None,
        severity_override: Optional[str] = None,
        mitre_override: Optional[str] = None,
        verified: Optional[bool] = None,
        notes: Optional[str] = None,
        host: Optional[str] = None,
        source: Optional[str] = None,
    ) -> Dict[str, object]:
        """Update analyst-editable attributes on an event (persisted across rescans)."""
        eid = int(event_id)
        existing = self.conn.execute("SELECT id FROM events WHERE id = ?", (eid,)).fetchone()
        if existing is None:
            raise ValueError(f"Event #{eid} not found")

        updates: List[str] = []
        params: List[object] = []
        fts_dirty = False
        auto_verify: Optional[bool] = None

        if triage_status is not None:
            st = triage_status.strip().lower() or "active"
            if st not in self.VALID_TRIAGE_STATUSES:
                raise ValueError(
                    f"Invalid triage_status {triage_status!r}; choose from: {', '.join(self.VALID_TRIAGE_STATUSES)}"
                )
            updates.append("triage_status = ?")
            params.append(st)
            if st == "confirmed":
                auto_verify = True

        if severity_override is not None:
            sev = severity_override.strip().lower()
            if sev not in self.VALID_SEVERITY_OVERRIDES:
                raise ValueError(
                    f"Invalid severity_override {severity_override!r}; choose from: (blank), info, low, medium, high, critical"
                )
            updates.append("severity_override = ?")
            params.append(sev)
            if sev:
                auto_verify = True

        if mitre_override is not None:
            raw_m = mitre_override.strip()
            if not raw_m:
                updates.append("mitre_override = ?")
                params.append("")
                if auto_verify is None:
                    auto_verify = False
            elif raw_m.upper() == MITRE_OVERRIDE_NONE:
                updates.append("mitre_override = ?")
                params.append(MITRE_OVERRIDE_NONE)
                auto_verify = True
            else:
                parsed_ids = mitre_attack.parse_attack_override(raw_m)
                updates.append("mitre_override = ?")
                params.append(",".join(parsed_ids))
                auto_verify = True

        eff_verified = verified if verified is not None else auto_verify
        if eff_verified is not None:
            ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ") if eff_verified else ""
            updates.append("verified = ?")
            params.append(1 if eff_verified else 0)
            updates.append("verified_at = ?")
            params.append(ts_now)

        if notes is not None:
            updates.append("notes = ?")
            params.append(str(notes))
            fts_dirty = True

        if host is not None:
            updates.append("host = ?")
            params.append(str(host).strip())
            fts_dirty = True

        if source is not None:
            updates.append("source = ?")
            params.append(str(source).strip())
            fts_dirty = True

        if updates:
            params.append(eid)
            with self.conn:
                self.conn.execute(f"UPDATE events SET {', '.join(updates)} WHERE id = ?", params)
                if fts_dirty:
                    self._rebuild_fts()

        det = self.get_event_detail(eid)
        if det is None:
            raise ValueError(f"Event #{eid} not found")
        return det

    def set_events_triage(self, event_ids: Sequence[int], triage_status: str) -> Dict[str, object]:
        """Bulk-update triage_status (e.g. mark/unmark noise) for one or more event IDs."""
        st = (triage_status or "active").strip().lower()
        if st not in self.VALID_TRIAGE_STATUSES:
            raise ValueError(
                f"Invalid triage_status {triage_status!r}; choose from: {', '.join(self.VALID_TRIAGE_STATUSES)}"
            )
        clean_ids = sorted({int(x) for x in event_ids if int(x) > 0})
        updated = 0
        if clean_ids:
            with self.conn:
                for start in range(0, len(clean_ids), 900):
                    chunk = clean_ids[start : start + 900]
                    ph = ",".join("?" for _ in chunk)
                    cur = self.conn.execute(
                        f"UPDATE events SET triage_status = ? WHERE id IN ({ph})",
                        [st, *chunk],
                    )
                    updated += max(0, int(cur.rowcount or 0))
        return {"updated": updated, "triage_status": st}

    def set_events_verified(self, event_ids: Sequence[int], verified: bool) -> Dict[str, object]:
        """Bulk-update analyst verification flag (verified + verified_at UTC timestamp)."""
        flag = 1 if verified else 0
        ts_val = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ") if flag else ""
        clean_ids = sorted({int(x) for x in event_ids if int(x) > 0})
        updated = 0
        if clean_ids:
            with self.conn:
                for start in range(0, len(clean_ids), 900):
                    chunk = clean_ids[start : start + 900]
                    ph = ",".join("?" for _ in chunk)
                    cur = self.conn.execute(
                        f"UPDATE events SET verified = ?, verified_at = ? WHERE id IN ({ph})",
                        [flag, ts_val, *chunk],
                    )
                    updated += max(0, int(cur.rowcount or 0))
        return {"updated": updated, "verified": bool(flag), "verified_at": ts_val}

    def update_events_bulk(
        self,
        event_ids: Sequence[int],
        *,
        triage_status: Optional[str] = None,
        severity_override: Optional[str] = None,
        mitre_override: Optional[str] = None,
        verified: Optional[bool] = None,
        notes: Optional[str] = None,
    ) -> Dict[str, object]:
        """Bulk-update analyst attributes on multiple events (omitted/None fields stay unchanged)."""
        clean_ids = sorted({int(x) for x in event_ids if int(x) > 0})
        if not clean_ids:
            return {"updated": 0}

        set_parts: List[str] = []
        base_params: List[object] = []
        fts_dirty = False
        auto_verify: Optional[bool] = None

        if triage_status is not None:
            st = triage_status.strip().lower() or "active"
            if st not in self.VALID_TRIAGE_STATUSES:
                raise ValueError(
                    f"Invalid triage_status {triage_status!r}; choose from: {', '.join(self.VALID_TRIAGE_STATUSES)}"
                )
            set_parts.append("triage_status = ?")
            base_params.append(st)
            if st == "confirmed":
                auto_verify = True

        if severity_override is not None:
            sev = severity_override.strip().lower()
            if sev not in self.VALID_SEVERITY_OVERRIDES:
                raise ValueError(
                    f"Invalid severity_override {severity_override!r}; choose from: (blank), info, low, medium, high, critical"
                )
            set_parts.append("severity_override = ?")
            base_params.append(sev)
            if sev:
                auto_verify = True

        if mitre_override is not None:
            raw_m = mitre_override.strip()
            if not raw_m:
                set_parts.append("mitre_override = ?")
                base_params.append("")
                if auto_verify is None:
                    auto_verify = False
            elif raw_m.upper() == MITRE_OVERRIDE_NONE:
                set_parts.append("mitre_override = ?")
                base_params.append(MITRE_OVERRIDE_NONE)
                auto_verify = True
            else:
                parsed_ids = mitre_attack.parse_attack_override(raw_m)
                set_parts.append("mitre_override = ?")
                base_params.append(",".join(parsed_ids))
                auto_verify = True

        eff_verified = verified if verified is not None else auto_verify
        if eff_verified is not None:
            ts_now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ") if eff_verified else ""
            set_parts.append("verified = ?")
            base_params.append(1 if eff_verified else 0)
            set_parts.append("verified_at = ?")
            base_params.append(ts_now)

        if notes is not None:
            set_parts.append("notes = ?")
            base_params.append(str(notes))
            fts_dirty = True

        if not set_parts:
            return {"updated": 0}

        updated = 0
        with self.conn:
            for start in range(0, len(clean_ids), 900):
                chunk = clean_ids[start : start + 900]
                ph = ",".join("?" for _ in chunk)
                cur = self.conn.execute(
                    f"UPDATE events SET {', '.join(set_parts)} WHERE id IN ({ph})",
                    [*base_params, *chunk],
                )
                updated += max(0, int(cur.rowcount or 0))
            if fts_dirty:
                self._rebuild_fts()
        return {"updated": updated}

    def delete_events(self, event_ids: Sequence[int]) -> Dict[str, object]:
        """Permanently delete events, auto-derived edges/steps/findings, and orphaned auto nodes."""
        clean_ids = sorted({int(x) for x in event_ids if int(x) > 0})
        if not clean_ids:
            return {"deleted": 0}
        deleted = 0
        with self.conn:
            for start in range(0, len(clean_ids), 900):
                chunk = clean_ids[start : start + 900]
                ph = ",".join("?" for _ in chunk)
                self.conn.execute(f"DELETE FROM edges WHERE manual = 0 AND event_id IN ({ph})", chunk)
                self.conn.execute(f"DELETE FROM trace_steps WHERE event_id IN ({ph})", chunk)
                cur = self.conn.execute(f"DELETE FROM events WHERE id IN ({ph})", chunk)
                deleted += max(0, int(cur.rowcount or 0))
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
        return {"deleted": deleted}

    def set_host_os(self, host: str, os_type: str) -> Dict[str, object]:
        """Set or clear an explicit analyst OS classification for a host (survives --rescan)."""
        h_label = (host or "").strip()
        if not h_label:
            raise ValueError("Host name cannot be empty")
        h_key = h_label.lower()
        norm_os = trace_enum.normalize_host_os(os_type)
        now_utc = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        with self.conn:
            if norm_os == "":
                self.conn.execute("DELETE FROM host_metadata WHERE host_key = ?", (h_key,))
            else:
                self.conn.execute(
                    """
                    INSERT INTO host_metadata (host_key, host_label, os_type, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(host_key) DO UPDATE SET
                        host_label = excluded.host_label,
                        os_type = excluded.os_type,
                        updated_at = excluded.updated_at
                    """,
                    (h_key, h_label, norm_os, now_utc),
                )
        return {
            "host": h_label,
            "host_key": h_key,
            "os_type": norm_os,
            "os_source": "manual" if norm_os else "auto",
        }

    def get_host_os_map(self) -> Dict[str, str]:
        """Return lowercase host_key -> explicit analyst OS override map."""
        rows = self.conn.execute(
            "SELECT host_key, os_type FROM host_metadata WHERE os_type != ''"
        ).fetchall()
        return {str(r["host_key"]): str(r["os_type"]) for r in rows}

    def list_hosts(self, *, include_noise: bool = False) -> List[Dict[str, object]]:
        """Return all observed hostnames in the DB with event/finding/severity/OS metadata."""
        noise_sql = "" if include_noise else "AND e.triage_status != 'noise'"
        noise_ev_sql = "" if include_noise else "AND triage_status != 'noise'"
        manual_os = self.get_host_os_map()
        rows = self.conn.execute(
            f"""
            SELECT e.host AS host,
                   COUNT(DISTINCT e.id) AS events,
                   COUNT(f.id) AS findings,
                   SUM(CASE WHEN LOWER(f.severity) = 'critical' THEN 1 ELSE 0 END) AS critical,
                   SUM(CASE WHEN LOWER(f.severity) = 'high' THEN 1 ELSE 0 END) AS high,
                   MIN(CASE WHEN e.ts != '' THEN e.ts ELSE NULL END) AS first_seen,
                   MAX(CASE WHEN e.ts != '' THEN e.ts ELSE NULL END) AS last_seen
            FROM events e
            LEFT JOIN findings f ON f.event_id = e.id
            WHERE e.host != '' {noise_sql}
            GROUP BY e.host
            ORDER BY findings DESC, events DESC, LOWER(e.host) ASC
            """
        ).fetchall()
        out: List[Dict[str, object]] = []
        for r in rows:
            host_label = str(r["host"])
            hk = host_label.strip().lower()
            if hk in manual_os:
                os_type = manual_os[hk]
                os_source = "manual"
            else:
                lx_tot = 0
                wn_tot = 0
                sample_rows = self.conn.execute(
                    f"""
                    SELECT source, file, user, SUBSTR(text, 1, 500) AS text
                    FROM events
                    WHERE LOWER(host) = ? {noise_ev_sql}
                    LIMIT 40
                    """,
                    (hk,),
                ).fetchall()
                for sr in sample_rows:
                    lx, wn = trace_enum._score_os_cues(
                        str(sr["text"] or ""),
                        str(sr["source"] or ""),
                        str(sr["file"] or ""),
                        str(sr["user"] or ""),
                    )
                    lx_tot += lx
                    wn_tot += wn
                if lx_tot > wn_tot:
                    os_type = "linux"
                    os_source = "auto"
                elif wn_tot > lx_tot:
                    os_type = "windows"
                    os_source = "auto"
                else:
                    os_type = ""
                    os_source = ""
            out.append(
                {
                    "host": host_label,
                    "events": int(r["events"] or 0),
                    "findings": int(r["findings"] or 0),
                    "critical": int(r["critical"] or 0),
                    "high": int(r["high"] or 0),
                    "first_seen": str(r["first_seen"] or ""),
                    "last_seen": str(r["last_seen"] or ""),
                    "os_type": os_type,
                    "os_source": os_source,
                }
            )
        return out

    def get_graph_summary(self, *, hosts: Sequence[str] = (), include_noise: bool = False) -> Dict[str, object]:
        host_filter = _normalize_hosts(hosts=hosts)
        noise_ev_sql = "" if include_noise else "AND triage_status != 'noise'"
        noise_e_sql = "" if include_noise else "AND e.triage_status != 'noise'"
        total_hosts = int(
            self.conn.execute(f"SELECT COUNT(DISTINCT host) FROM events WHERE host != '' {noise_ev_sql}").fetchone()[0]
        )
        counts_by_type = {
            str(r["node_type"]): int(r["cnt"])
            for r in self.conn.execute(
                "SELECT node_type, COUNT(*) AS cnt FROM nodes GROUP BY node_type ORDER BY cnt DESC"
            ).fetchall()
        }
        sev_counts: Dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            noise_count = int(
                self.conn.execute(
                    f"SELECT COUNT(*) FROM events WHERE triage_status = 'noise' AND LOWER(host) IN ({hph})",
                    host_filter,
                ).fetchone()[0]
            )
            verified_count = int(
                self.conn.execute(
                    f"SELECT COUNT(*) FROM events WHERE verified = 1 AND LOWER(host) IN ({hph}) {noise_ev_sql}",
                    host_filter,
                ).fetchone()[0]
            )
            for r in self.conn.execute(
                f"""
                SELECT LOWER(f.severity) AS sev, COUNT(*) AS cnt
                FROM findings f
                JOIN events e ON e.id = f.event_id
                WHERE LOWER(e.host) IN ({hph}) {noise_e_sql}
                GROUP BY LOWER(f.severity)
                """,
                host_filter,
            ).fetchall():
                k = str(r["sev"])
                if k in sev_counts:
                    sev_counts[k] = int(r["cnt"])
            ev_count = int(
                self.conn.execute(
                    f"SELECT COUNT(*) FROM events WHERE LOWER(host) IN ({hph}) {noise_ev_sql}", host_filter
                ).fetchone()[0]
            )
            f_count = sum(sev_counts.values())
            hosts_count = int(
                self.conn.execute(
                    f"SELECT COUNT(DISTINCT host) FROM events WHERE host != '' AND LOWER(host) IN ({hph}) {noise_ev_sql}",
                    host_filter,
                ).fetchone()[0]
            )
            t_row = self.conn.execute(
                f"SELECT MIN(ts_epoch) AS min_ep, MAX(ts_epoch) AS max_ep FROM events WHERE ts_epoch IS NOT NULL AND LOWER(host) IN ({hph}) {noise_ev_sql}",
                host_filter,
            ).fetchone()
            ev_where = f"AND LOWER(host) IN ({hph}) {noise_ev_sql}"
            ev_params: List[object] = list(host_filter)
        else:
            noise_count = int(
                self.conn.execute("SELECT COUNT(*) FROM events WHERE triage_status = 'noise'").fetchone()[0]
            )
            verified_count = int(
                self.conn.execute(f"SELECT COUNT(*) FROM events WHERE verified = 1 {noise_ev_sql}").fetchone()[0]
            )
            for r in self.conn.execute(
                f"""
                SELECT LOWER(f.severity) AS sev, COUNT(*) AS cnt
                FROM findings f
                JOIN events e ON e.id = f.event_id
                WHERE 1=1 {noise_e_sql}
                GROUP BY LOWER(f.severity)
                """
            ).fetchall():
                k = str(r["sev"])
                if k in sev_counts:
                    sev_counts[k] = int(r["cnt"])
            ev_count = int(self.conn.execute(f"SELECT COUNT(*) FROM events WHERE 1=1 {noise_ev_sql}").fetchone()[0])
            f_count = int(
                self.conn.execute(
                    f"SELECT COUNT(*) FROM findings f JOIN events e ON e.id = f.event_id WHERE 1=1 {noise_e_sql}"
                ).fetchone()[0]
            )
            hosts_count = total_hosts
            t_row = self.conn.execute(
                f"SELECT MIN(ts_epoch) AS min_ep, MAX(ts_epoch) AS max_ep FROM events WHERE ts_epoch IS NOT NULL {noise_ev_sql}"
            ).fetchone()
            ev_where = noise_ev_sql
            ev_params = []
        sparkline: List[int] = [0] * 24
        time_start = ""
        time_end = ""
        if t_row is not None and t_row["min_ep"] is not None and t_row["max_ep"] is not None:
            min_ep = float(t_row["min_ep"])
            max_ep = float(t_row["max_ep"])
            s_row = self.conn.execute(
                f"SELECT ts FROM events WHERE ts_epoch IS NOT NULL {ev_where} ORDER BY ts_epoch ASC, id ASC LIMIT 1",
                ev_params,
            ).fetchone()
            e_row = self.conn.execute(
                f"SELECT ts FROM events WHERE ts_epoch IS NOT NULL {ev_where} ORDER BY ts_epoch DESC, id DESC LIMIT 1",
                ev_params,
            ).fetchone()
            time_start = str(s_row["ts"]) if s_row else ""
            time_end = str(e_row["ts"]) if e_row else ""
            span = max_ep - min_ep
            if span <= 0:
                cnt_dated = int(
                    self.conn.execute(
                        f"SELECT COUNT(*) FROM events WHERE ts_epoch IS NOT NULL {ev_where}", ev_params
                    ).fetchone()[0]
                )
                sparkline[12] = cnt_dated
            else:
                for r in self.conn.execute(
                    f"""
                    SELECT MIN(23, CAST(((ts_epoch - ?) / ?) * 24 AS INT)) AS bin, COUNT(*) AS cnt
                    FROM events
                    WHERE ts_epoch IS NOT NULL {ev_where}
                    GROUP BY bin
                    """,
                    [min_ep, span, *ev_params],
                ).fetchall():
                    b_idx = max(0, min(23, int(r["bin"])))
                    sparkline[b_idx] = int(r["cnt"])
        return {
            "db_path": self.db_path,
            "events": ev_count,
            "noise_count": noise_count,
            "verified_count": verified_count,
            "findings": f_count,
            "nodes": int(self.conn.execute("SELECT COUNT(*) FROM nodes").fetchone()[0]),
            "edges": int(self.conn.execute("SELECT COUNT(*) FROM edges").fetchone()[0]),
            "traces": int(self.conn.execute("SELECT COUNT(*) FROM traces").fetchone()[0]),
            "manual_nodes": int(self.conn.execute("SELECT COUNT(*) FROM nodes WHERE manual = 1").fetchone()[0]),
            "manual_edges": int(self.conn.execute("SELECT COUNT(*) FROM edges WHERE manual = 1").fetchone()[0]),
            "node_types": counts_by_type,
            "hosts_count": hosts_count,
            "total_hosts": total_hosts,
            "sev_counts": sev_counts,
            "sparkline": sparkline,
            "time_start": time_start,
            "time_end": time_end,
        }

    def list_events(
        self,
        *,
        query: str = "",
        host: str = "",
        hosts: Sequence[str] = (),
        mitre_filter: str = "",
        findings_only: bool = False,
        include_noise: bool = False,
        verified_only: bool = False,
        limit: int = 500,
        offset: int = 0,
    ) -> Dict[str, object]:
        """List chronological events with finding severity/rule enrichment for the TUI."""
        q_clean = (query or "").strip().lower()
        host_filter = _normalize_hosts(host=host, hosts=hosts)
        mf_clean = (mitre_filter or "").strip()
        lim = max(1, min(5000, int(limit)))
        off = max(0, int(offset))

        clauses: List[str] = []
        params: List[object] = []
        if not include_noise:
            clauses.append("e.triage_status != 'noise'")
        if verified_only:
            clauses.append("e.verified = 1")
        if findings_only:
            clauses.append("((e.mitre_override != '' AND UPPER(e.mitre_override) != 'NONE') OR (e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id)))")
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            clauses.append(f"LOWER(e.host) IN ({hph})")
            params.extend(host_filter)
        if mf_clean:
            if mitre_attack.is_attack_id(mf_clean):
                clauses.append(
                    "((e.mitre_override != '' AND LOWER(',' || e.mitre_override || ',') LIKE ?) "
                    "OR (e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id AND LOWER(f.tags_json) LIKE ?)))"
                )
                params.extend([f"%,{mf_clean.lower()},%", f'%"{mf_clean.lower()}"%'])
            else:
                tech_ids = mitre_attack.technique_ids_for_tactic(mf_clean)
                cats = mitre_attack.categories_for_tactic(mf_clean)
                ov_parts: List[str] = []
                ov_params: List[object] = []
                sub_parts: List[str] = []
                sub_params: List[object] = []
                for tid in tech_ids:
                    ov_parts.append("LOWER(',' || e.mitre_override || ',') LIKE ?")
                    ov_params.append(f"%,{tid.lower()},%")
                    sub_parts.append("LOWER(f.tags_json) LIKE ?")
                    sub_params.append(f'%"{tid.lower()}"%')
                if cats:
                    cph = ",".join("?" for _ in cats)
                    sub_parts.append(f"LOWER(f.category) IN ({cph})")
                    sub_params.extend(c.lower() for c in cats)
                if sub_parts:
                    ov_clause = f"({' OR '.join(ov_parts)})" if ov_parts else "0"
                    clauses.append(
                        f"((e.mitre_override != '' AND {ov_clause}) OR "
                        f"(e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id AND ({' OR '.join(sub_parts)}))))"
                    )
                    params.extend(ov_params)
                    params.extend(sub_params)
                else:
                    clauses.append(
                        "((e.mitre_override != '' AND LOWER(e.mitre_override) LIKE ?) OR "
                        "(e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id AND LOWER(f.tags_json) LIKE ?)))"
                    )
                    params.extend([f"%{mf_clean.lower()}%", f"%{mf_clean.lower()}%"])
        if q_clean:
            like = f"%{q_clean}%"
            clauses.append(
                "(LOWER(e.text) LIKE ? OR LOWER(e.decoded_text) LIKE ? OR LOWER(e.host) LIKE ? OR LOWER(e.user) LIKE ? OR LOWER(e.source) LIKE ? "
                "OR LOWER(e.notes) LIKE ? OR EXISTS ("
                "SELECT 1 FROM findings f WHERE f.event_id = e.id AND (LOWER(f.rule_name) LIKE ? OR LOWER(f.tags_json) LIKE ?)))"
            )
            params.extend([like, like, like, like, like, like, like, like])

        if not clauses:
            total = int(self.conn.execute("SELECT COUNT(*) FROM events").fetchone()[0])
            # 2-step index-ordered selection avoids USE TEMP B-TREE FOR ORDER BY on huge DBs
            dated_rows = self.conn.execute(
                """
                SELECT id FROM events
                WHERE ts_epoch IS NOT NULL
                ORDER BY ts_epoch ASC, id ASC
                LIMIT ? OFFSET ?
                """,
                (lim, off),
            ).fetchall()
            event_ids = [int(r["id"]) for r in dated_rows]
            if len(event_ids) < lim:
                dated_total = int(
                    self.conn.execute("SELECT COUNT(*) FROM events WHERE ts_epoch IS NOT NULL").fetchone()[0]
                )
                undated_off = max(0, off - dated_total)
                undated_rows = self.conn.execute(
                    """
                    SELECT id FROM events
                    WHERE ts_epoch IS NULL
                    ORDER BY id ASC
                    LIMIT ? OFFSET ?
                    """,
                    (lim - len(event_ids), undated_off),
                ).fetchall()
                event_ids.extend(int(r["id"]) for r in undated_rows)
        else:
            where_sql = f"WHERE {' AND '.join(clauses)}"
            total = int(self.conn.execute(f"SELECT COUNT(*) FROM events e {where_sql}", params).fetchone()[0])
            rows = self.conn.execute(
                f"""
                SELECT e.id FROM events e
                {where_sql}
                ORDER BY (e.ts_epoch IS NULL) ASC, e.ts_epoch ASC, e.id ASC
                LIMIT ? OFFSET ?
                """,
                [*params, lim, off],
            ).fetchall()
            event_ids = [int(r["id"]) for r in rows]

        if not event_ids:
            return {"events": [], "total": total}

        ph = ",".join("?" for _ in event_ids)
        ev_map = {
            int(r["id"]): dict(r)
            for r in self.conn.execute(
                f"""
                SELECT id, ts, host, user, source, file, line_no,
                       SUBSTR(text, 1, 500) AS text,
                       SUBSTR(decoded_text, 1, 500) AS decoded_text,
                       notes, manual, triage_status, severity_override, mitre_override, verified, verified_at
                FROM events
                WHERE id IN ({ph})
                """,
                event_ids,
            ).fetchall()
        }
        # Best finding & ATT&CK tags per event
        best_finding: Dict[int, Dict[str, str]] = {}
        ev_tag_rows: Dict[int, List[Tuple[int, str, str]]] = {}
        for r in self.conn.execute(
            f"""
            SELECT event_id, LOWER(severity) AS severity, rule_name, category, tags_json
            FROM findings
            WHERE event_id IN ({ph})
            """,
            event_ids,
        ).fetchall():
            eid_k = int(r["event_id"])
            sev = str(r["severity"] or "low")
            cat = str(r["category"] or "")
            rank = SEVERITY_RANK.get(sev, 1)
            ev_tag_rows.setdefault(eid_k, []).append((rank, str(r["tags_json"] or "[]"), cat))
            prev = best_finding.get(eid_k)
            if prev is None or rank > SEVERITY_RANK.get(prev["severity"], 0):
                best_finding[eid_k] = {
                    "severity": sev,
                    "rule_name": str(r["rule_name"] or ""),
                    "category": cat,
                }
        # Trace counts per event
        tr_counts: Dict[int, int] = {}
        for r in self.conn.execute(
            f"""
            SELECT event_id, COUNT(DISTINCT trace_db_id) AS cnt
            FROM (
                SELECT event_id, trace_db_id FROM trace_steps WHERE event_id IN ({ph})
                UNION
                SELECT event_id, trace_db_id FROM edges WHERE event_id IN ({ph}) AND trace_db_id IS NOT NULL
            )
            GROUP BY event_id
            """,
            [*event_ids, *event_ids],
        ).fetchall():
            tr_counts[int(r["event_id"])] = int(r["cnt"])
        # Fallback host label from linked nodes when e.host is blank
        missing_host_ids = [eid for eid in event_ids if not str(ev_map.get(eid, {}).get("host") or "").strip()]
        host_fallback: Dict[int, str] = {}
        if missing_host_ids:
            mph = ",".join("?" for _ in missing_host_ids)
            for r in self.conn.execute(
                f"""
                SELECT ne.event_id, n.label
                FROM node_events ne
                JOIN nodes n ON n.id = ne.node_id
                WHERE ne.event_id IN ({mph})
                ORDER BY CASE WHEN n.node_type = 'host' THEN 0 ELSE 1 END ASC, n.id ASC
                """,
                missing_host_ids,
            ).fetchall():
                host_fallback.setdefault(int(r["event_id"]), str(r["label"]))

        out: List[Dict[str, object]] = []
        for eid in event_ids:
            ev = ev_map.get(eid)
            if ev is None:
                continue
            bf = best_finding.get(eid)
            att = _attack_fields_from_rows(ev_tag_rows.get(eid, ()))
            mitre_ov_raw = str(ev.get("mitre_override") or "")
            ov = _override_marker_fields(mitre_ov_raw)
            host_val = str(ev.get("host") or "").strip() or host_fallback.get(eid, "")
            sev_ov = str(ev.get("severity_override") or "").strip().lower()
            if sev_ov:
                sev_val = sev_ov
            elif ov is not None and ov.get("cleared"):
                sev_val = "info"
            elif bf:
                sev_val = bf["severity"]
            elif ov is not None:
                sev_val = "medium"
            else:
                sev_val = "info"
            rule_name_val = str(ov["rule_name"]) if ov is not None else (bf["rule_name"] if bf else "")
            cat_val = str(ov["category"]) if ov is not None else (bf["category"] if bf else "")
            if ov is not None:
                att = {
                    "mitre_techniques": ov["mitre_techniques"],
                    "mitre_tactics": ov["mitre_tactics"],
                    "mitre_urls": ov["mitre_urls"],
                    "mitre_attack": ov["mitre_attack"],
                }
            out.append(
                {
                    "id": eid,
                    "ts": str(ev.get("ts") or ""),
                    "host": host_val,
                    "user": _resolve_event_user(ev.get("user"), str(ev.get("text") or ""), str(ev.get("decoded_text") or "")),
                    "source": str(ev.get("source") or ""),
                    "file": str(ev.get("file") or ""),
                    "line_no": int(ev.get("line_no") or 0),
                    "text": str(ev.get("text") or ""),
                    "decoded_text": str(ev.get("decoded_text") or ""),
                    "notes": str(ev.get("notes") or ""),
                    "manual": int(ev.get("manual") or 0),
                    "triage_status": str(ev.get("triage_status") or "active"),
                    "severity_override": sev_ov,
                    "mitre_override": mitre_ov_raw,
                    "verified": bool(ev.get("verified")),
                    "verified_at": str(ev.get("verified_at") or ""),
                    "severity": sev_val,
                    "rule_name": rule_name_val,
                    "category": cat_val,
                    "trace_count": tr_counts.get(eid, 0),
                    **att,
                }
            )
        return {"events": out, "total": total}

    def _load_enriched_events_for_net(
        self,
        *,
        hosts: Sequence[str] = (),
        include_noise: bool = False,
        verified_only: bool = False,
    ) -> List[Dict[str, object]]:
        host_filter = _normalize_hosts(hosts=hosts)
        clauses: List[str] = []
        params: List[object] = []
        if not include_noise:
            clauses.append("e.triage_status != 'noise'")
        if verified_only:
            clauses.append("e.verified = 1")
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            clauses.append(f"LOWER(e.host) IN ({hph})")
            params.extend(host_filter)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        ev_rows = self.conn.execute(
            f"""
            SELECT e.id, e.ts, e.host, e.user, e.source, e.file, e.line_no, e.text, e.decoded_text,
                   e.mitre_override, e.severity_override, COALESCE(e.verified, 0) AS verified
            FROM events e
            {where_sql}
            ORDER BY (e.ts_epoch IS NULL) ASC, e.ts_epoch ASC, e.id ASC
            """,
            params,
        ).fetchall()
        if not ev_rows:
            return []

        ev_ids = [int(r["id"]) for r in ev_rows]
        f_by_ev: Dict[int, List[Tuple[int, str, str, str]]] = {}
        for start in range(0, len(ev_ids), 900):
            chunk = ev_ids[start : start + 900]
            ph = ",".join("?" for _ in chunk)
            for fr in self.conn.execute(
                f"SELECT event_id, LOWER(severity) AS severity, category, tags_json FROM findings WHERE event_id IN ({ph})",
                chunk,
            ).fetchall():
                rk = SEVERITY_RANK.get(str(fr["severity"] or "low"), 1)
                f_by_ev.setdefault(int(fr["event_id"]), []).append(
                    (rk, str(fr["tags_json"] or "[]"), str(fr["category"] or ""), str(fr["severity"] or "low"))
                )

        enriched: List[Dict[str, object]] = []
        for r in ev_rows:
            eid = int(r["id"])
            ov = _override_marker_fields(str(r["mitre_override"] or ""))
            sev_ov = str(r["severity_override"] or "").strip().lower()
            best_sev = "info"
            mitre_techs = ""
            mitre_tactics_list: List[str] = []
            finding_cats: List[str] = []

            if ov is not None:
                best_sev = sev_ov or ("info" if ov.get("cleared") else "medium")
                mitre_techs = str(ov["mitre_techniques"] or "")
                mitre_tactics_list = [str(ref.get("tactic") or "") for ref in ov["mitre_attack"] if ref.get("tactic")]  # type: ignore[union-attr]
            else:
                frows = f_by_ev.get(eid, ())
                if frows:
                    att = _attack_fields_from_rows([(rk, tj, cat) for rk, tj, cat, _ in frows])
                    mitre_techs = str(att["mitre_techniques"] or "")
                    mitre_tactics_list = [
                        str(ref.get("tactic") or "") for ref in att["mitre_attack"] if isinstance(ref, dict) and ref.get("tactic")  # type: ignore[union-attr]
                    ]
                    finding_cats = sorted({cat for _, _, cat, _ in frows if cat})
                    top_sev = max(frows, key=lambda x: x[0])[3]
                    best_sev = sev_ov or top_sev
                elif sev_ov:
                    best_sev = sev_ov

            text_s = str(r["text"] or "")
            dec_s = str(r["decoded_text"] or "")
            enriched.append(
                {
                    "id": eid,
                    "ts": str(r["ts"] or ""),
                    "host": str(r["host"] or ""),
                    "user": _resolve_event_user(r["user"], text_s, dec_s),
                    "source": str(r["source"] or ""),
                    "file": str(r["file"] or ""),
                    "line_no": int(r["line_no"] or 0),
                    "text": text_s,
                    "decoded_text": dec_s,
                    "severity": best_sev,
                    "verified": bool(r["verified"]),
                    "mitre_techniques": mitre_techs,
                    "mitre_tactics_list": mitre_tactics_list,
                    "finding_categories": finding_cats,
                }
            )
        return enriched

    def get_connections_and_enum(
        self,
        *,
        hosts: Sequence[str] = (),
        include_noise: bool = False,
        verified_only: bool = False,
    ) -> Dict[str, object]:
        """Analyze DB events for programmatic loops, remote connections, and enumeration."""
        enriched = self._load_enriched_events_for_net(
            hosts=hosts,
            include_noise=include_noise,
            verified_only=verified_only,
        )
        return trace_enum.analyze_connections_and_enum(enriched, explicit_host_os=self.get_host_os_map())

    def get_contacted_endpoints(
        self,
        *,
        hosts: Sequence[str] = (),
        include_noise: bool = False,
        verified_only: bool = False,
        unique: bool = False,
        expand_ranges: bool = False,
    ) -> List[Dict[str, object]]:
        """Extract contacted network endpoints (direct connections + loops) from DB events."""
        enriched = self._load_enriched_events_for_net(
            hosts=hosts,
            include_noise=include_noise,
            verified_only=verified_only,
        )
        return trace_enum.extract_contacted_endpoints(
            enriched,
            explicit_host_os=self.get_host_os_map(),
            unique=unique,
            expand_ranges=expand_ranges,
        )

    def export_endpoints(
        self,
        out_path: str,
        *,
        fmt: str = "",
        hosts: Sequence[str] = (),
        unique: bool = False,
        expand_ranges: bool = False,
        include_noise: bool = False,
        verified_only: bool = False,
        title: str = "",
        csv_columns: Optional[Sequence[str] | str] = None,
    ) -> Dict[str, object]:
        """Export contacted network endpoints (direct connections + loops) to CSV, JSON, MD, Typst, or PDF."""
        abs_out = os.path.abspath(out_path or "motlhala_endpoints.csv")
        norm_fmt = (fmt or "").strip().lower()
        if not norm_fmt:
            ext_guess = os.path.splitext(abs_out)[1].lstrip(".").lower()
            norm_fmt = ext_guess if ext_guess in ("csv", "json", "md", "markdown", "typ", "typst", "pdf") else "csv"
        ext_map = {"csv": "csv", "json": "json", "md": "md", "markdown": "md", "typ": "typ", "typst": "typ", "pdf": "pdf"}
        if norm_fmt not in ext_map:
            raise ValueError(f"Unsupported endpoints format {fmt!r} (use csv, json, md, typst, or pdf)")
        ext = ext_map[norm_fmt]

        rows = self.get_contacted_endpoints(
            hosts=hosts,
            include_noise=include_noise,
            verified_only=verified_only,
            unique=unique,
            expand_ranges=expand_ranges,
        )
        host_list = [h.strip() for h in hosts if str(h).strip()]
        scope_lbl = f"Hosts: {', '.join(host_list)}" if host_list else "All hosts"
        mode_lbl = "unique scope rollup" if unique else "chronological (connections + loops)"
        doc_title = title or ("Contacted Endpoints Scope" if not host_list else f"Contacted Endpoints — {', '.join(host_list)}")
        subtitle = f"{scope_lbl} | {len(rows)} row(s) | {mode_lbl}"

        if ext == "csv":
            trace_report.write_endpoints_csv(rows, abs_out, unique=unique, columns=csv_columns)
        elif ext == "json":
            trace_report.write_endpoints_json(rows, abs_out, title=doc_title, subtitle=subtitle, unique=unique)
        elif ext == "md":
            trace_report.write_endpoints_markdown(rows, abs_out, title=doc_title, subtitle=subtitle, unique=unique)
        elif ext == "typ":
            trace_report.write_endpoints_typst(rows, abs_out, title=doc_title, subtitle=subtitle, unique=unique)
        elif ext == "pdf":
            with tempfile.TemporaryDirectory(prefix="motlhala_ep_pdf_") as tmp_dir:
                tmp_typ = os.path.join(tmp_dir, "endpoints.typ")
                trace_report.write_endpoints_typst(rows, tmp_typ, title=doc_title, subtitle=subtitle, unique=unique)
                ok, msg = trace_report.compile_typst_file(tmp_typ, out_format="pdf", out_path=abs_out)
                if not ok:
                    raise ValueError(msg)
        return {"path": abs_out, "format": ext, "scope": "endpoints", "count": len(rows), "unique": bool(unique)}

    def get_credential_records(
        self,
        *,
        hosts: Sequence[str] = (),
        include_noise: bool = False,
        verified_only: bool = False,
        unique: bool = False,
    ) -> List[Dict[str, object]]:
        """Extract obfuscated credential records (including file-only accesses) from DB events."""
        enriched = self._load_enriched_events_for_net(
            hosts=hosts,
            include_noise=include_noise,
            verified_only=verified_only,
        )
        return trace_creds.extract_credential_records(enriched, unique=unique)

    def export_credentials(
        self,
        out_path: str,
        *,
        fmt: str = "",
        hosts: Sequence[str] = (),
        unique: bool = False,
        include_noise: bool = False,
        verified_only: bool = False,
        title: str = "",
        csv_columns: Optional[Sequence[str] | str] = None,
    ) -> Dict[str, object]:
        """Export obfuscated credential records to CSV, JSON, MD, Typst, or PDF."""
        abs_out = os.path.abspath(out_path or "motlhala_credentials.csv")
        norm_fmt = (fmt or "").strip().lower()
        if not norm_fmt:
            ext_guess = os.path.splitext(abs_out)[1].lstrip(".").lower()
            norm_fmt = ext_guess if ext_guess in ("csv", "json", "md", "markdown", "typ", "typst", "pdf") else "csv"
        ext_map = {"csv": "csv", "json": "json", "md": "md", "markdown": "md", "typ": "typ", "typst": "typ", "pdf": "pdf"}
        if norm_fmt not in ext_map:
            raise ValueError(f"Unsupported credentials format {fmt!r} (use csv, json, md, typst, or pdf)")
        ext = ext_map[norm_fmt]

        rows = self.get_credential_records(
            hosts=hosts,
            include_noise=include_noise,
            verified_only=verified_only,
            unique=unique,
        )
        host_list = [h.strip() for h in hosts if str(h).strip()]
        scope_lbl = f"Hosts: {', '.join(host_list)}" if host_list else "All hosts"
        mode_lbl = "unique rollup" if unique else "chronological"
        doc_title = title or ("Credentials Scope" if not host_list else f"Credentials — {', '.join(host_list)}")
        subtitle = f"{scope_lbl} | {len(rows)} row(s) | {mode_lbl}"

        if ext == "csv":
            trace_report.write_credentials_csv(rows, abs_out, unique=unique, columns=csv_columns)
        elif ext == "json":
            trace_report.write_credentials_json(rows, abs_out, title=doc_title, subtitle=subtitle, unique=unique)
        elif ext == "md":
            trace_report.write_credentials_markdown(rows, abs_out, title=doc_title, subtitle=subtitle, unique=unique)
        elif ext == "typ":
            trace_report.write_credentials_typst(rows, abs_out, title=doc_title, subtitle=subtitle, unique=unique)
        elif ext == "pdf":
            with tempfile.TemporaryDirectory(prefix="motlhala_creds_pdf_") as tmp_dir:
                tmp_typ = os.path.join(tmp_dir, "credentials.typ")
                trace_report.write_credentials_typst(rows, tmp_typ, title=doc_title, subtitle=subtitle, unique=unique)
                ok, msg = trace_report.compile_typst_file(tmp_typ, out_format="pdf", out_path=abs_out)
                if not ok:
                    raise ValueError(msg)
        return {"path": abs_out, "format": ext, "scope": "credentials", "count": len(rows), "unique": bool(unique)}

    def get_db_queries(
        self,
        *,
        hosts: Sequence[str] = (),
        include_noise: bool = False,
        verified_only: bool = False,
    ) -> Dict[str, object]:
        """Analyze DB events for SQL queries, DB interpreters, and concatenated/obfuscated SQL."""
        host_filter = _normalize_hosts(hosts=hosts)
        clauses: List[str] = []
        params: List[object] = []
        if not include_noise:
            clauses.append("e.triage_status != 'noise'")
        if verified_only:
            clauses.append("e.verified = 1")
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            clauses.append(f"LOWER(e.host) IN ({hph})")
            params.extend(host_filter)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        ev_rows = self.conn.execute(
            f"""
            SELECT e.id, e.ts, e.ts_epoch, e.host, e.user, e.source, e.text, e.decoded_text,
                   e.mitre_override, e.severity_override, COALESCE(e.verified, 0) AS verified
            FROM events e
            {where_sql}
            ORDER BY (e.ts_epoch IS NULL) ASC, e.ts_epoch ASC, e.id ASC
            """,
            params,
        ).fetchall()
        if not ev_rows:
            return trace_dbquery.analyze_db_queries(())

        ev_ids = [int(r["id"]) for r in ev_rows]
        f_by_ev: Dict[int, List[Tuple[int, str, str, str]]] = {}
        for start in range(0, len(ev_ids), 900):
            chunk = ev_ids[start : start + 900]
            ph = ",".join("?" for _ in chunk)
            for fr in self.conn.execute(
                f"SELECT event_id, LOWER(severity) AS severity, category, tags_json FROM findings WHERE event_id IN ({ph})",
                chunk,
            ).fetchall():
                rk = SEVERITY_RANK.get(str(fr["severity"] or "low"), 1)
                f_by_ev.setdefault(int(fr["event_id"]), []).append(
                    (rk, str(fr["tags_json"] or "[]"), str(fr["category"] or ""), str(fr["severity"] or "low"))
                )

        enriched: List[Dict[str, object]] = []
        for r in ev_rows:
            eid = int(r["id"])
            ov = _override_marker_fields(str(r["mitre_override"] or ""))
            sev_ov = str(r["severity_override"] or "").strip().lower()
            best_sev = "info"
            mitre_techs = ""
            if ov is not None:
                best_sev = sev_ov or ("info" if ov.get("cleared") else "medium")
                mitre_techs = str(ov["mitre_techniques"] or "")
            else:
                frows = f_by_ev.get(eid, ())
                if frows:
                    att = _attack_fields_from_rows([(rk, tj, cat) for rk, tj, cat, _ in frows])
                    mitre_techs = str(att["mitre_techniques"] or "")
                    top_sev = max(frows, key=lambda x: x[0])[3]
                    best_sev = sev_ov or top_sev
                elif sev_ov:
                    best_sev = sev_ov

            text_s = str(r["text"] or "")
            dec_s = str(r["decoded_text"] or "")
            enriched.append(
                {
                    "id": eid,
                    "ts": str(r["ts"] or ""),
                    "ts_epoch": float(r["ts_epoch"]) if r["ts_epoch"] is not None else None,
                    "host": str(r["host"] or ""),
                    "user": _resolve_event_user(r["user"], text_s, dec_s),
                    "source": str(r["source"] or ""),
                    "text": text_s,
                    "decoded_text": dec_s,
                    "severity": best_sev,
                    "verified": bool(r["verified"]),
                    "mitre_techniques": mitre_techs,
                }
            )
        return trace_dbquery.analyze_db_queries(enriched)

    def get_mitre_breakdown(self, *, hosts: Sequence[str] = (), include_noise: bool = False) -> Dict[str, object]:
        """Aggregate findings (and manual marker overrides) into kill-chain-ordered MITRE ATT&CK stats."""
        host_filter = _normalize_hosts(hosts=hosts)
        noise_e_sql = "" if include_noise else "AND e.triage_status != 'noise'"
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            ov_rows = self.conn.execute(
                f"""
                SELECT e.id AS event_id, COALESCE(e.host, '') AS host, e.mitre_override, e.severity_override, e.verified
                FROM events e
                WHERE e.mitre_override != '' AND LOWER(e.host) IN ({hph}) {noise_e_sql}
                """,
                host_filter,
            ).fetchall()
            rows = self.conn.execute(
                f"""
                SELECT f.event_id, f.category, LOWER(f.severity) AS severity, f.tags_json,
                       COALESCE(e.host, '') AS host, COALESCE(e.verified, 0) AS verified
                FROM findings f
                JOIN events e ON e.id = f.event_id
                WHERE e.mitre_override = '' AND LOWER(e.host) IN ({hph}) {noise_e_sql}
                """,
                host_filter,
            ).fetchall()
        else:
            ov_rows = self.conn.execute(
                f"""
                SELECT e.id AS event_id, COALESCE(e.host, '') AS host, e.mitre_override, e.severity_override, e.verified
                FROM events e
                WHERE e.mitre_override != '' {noise_e_sql}
                """
            ).fetchall()
            rows = self.conn.execute(
                f"""
                SELECT f.event_id, f.category, LOWER(f.severity) AS severity, f.tags_json,
                       COALESCE(e.host, '') AS host, COALESCE(e.verified, 0) AS verified
                FROM findings f
                JOIN events e ON e.id = f.event_id
                WHERE e.mitre_override = '' {noise_e_sql}
                """
            ).fetchall()

        tech_acc: Dict[str, Dict[str, object]] = {}
        tactic_acc: Dict[str, Dict[str, object]] = {}
        total_mapped = 0
        total_verified_eids: Set[int] = set()

        def _acc_refs(ev_id: int, host: str, sev: str, refs: List[Dict[str, str]], is_verified: bool = False) -> None:
            nonlocal total_mapped
            if not refs:
                return
            total_mapped += 1
            if is_verified and ev_id:
                total_verified_eids.add(ev_id)
            seen_tactics: Set[str] = set()
            for ref in refs:
                tid = ref["id"]
                tac = ref["tactic"] or "Other"
                ta = tech_acc.get(tid)
                if ta is None:
                    ta = {
                        "id": tid,
                        "name": ref["name"],
                        "tactic": tac,
                        "url": ref["url"],
                        "findings": 0,
                        "event_ids": set(),
                        "verified_event_ids": set(),
                        "hosts": set(),
                        "max_severity": sev,
                    }
                    tech_acc[tid] = ta
                ta["findings"] = int(ta["findings"]) + 1
                if ev_id:
                    ta["event_ids"].add(ev_id)  # type: ignore[union-attr]
                    if is_verified:
                        ta["verified_event_ids"].add(ev_id)  # type: ignore[union-attr]
                if host:
                    ta["hosts"].add(host)  # type: ignore[union-attr]
                ta["max_severity"] = _higher_severity(str(ta["max_severity"]), sev)

                tc = tactic_acc.get(tac)
                if tc is None:
                    tc = {
                        "tactic": tac,
                        "findings": 0,
                        "event_ids": set(),
                        "verified_event_ids": set(),
                        "tech_ids": set(),
                        "hosts": set(),
                        "max_severity": sev,
                    }
                    tactic_acc[tac] = tc
                if tac not in seen_tactics:
                    tc["findings"] = int(tc["findings"]) + 1
                    seen_tactics.add(tac)
                tc["tech_ids"].add(tid)  # type: ignore[union-attr]
                if ev_id:
                    tc["event_ids"].add(ev_id)  # type: ignore[union-attr]
                    if is_verified:
                        tc["verified_event_ids"].add(ev_id)  # type: ignore[union-attr]
                if host:
                    tc["hosts"].add(host)  # type: ignore[union-attr]
                tc["max_severity"] = _higher_severity(str(tc["max_severity"]), sev)

        overridden_eids: Set[int] = set()
        for ovr in ov_rows:
            eid_o = int(ovr["event_id"])
            ov = _override_marker_fields(str(ovr["mitre_override"] or ""))
            if ov is None:
                continue
            overridden_eids.add(eid_o)
            sev_o = str(ovr["severity_override"] or "").strip().lower() or "medium"
            _acc_refs(eid_o, str(ovr["host"] or "").strip(), sev_o, list(ov["mitre_attack"]), is_verified=bool(ovr["verified"]))  # type: ignore[arg-type]

        for r in rows:
            ev_id = int(r["event_id"]) if r["event_id"] is not None else 0
            if ev_id in overridden_eids:
                continue
            cat = str(r["category"] or "")
            sev = str(r["severity"] or "low")
            host = str(r["host"] or "").strip()
            tags = _parse_tags_json(r["tags_json"])
            refs = mitre_attack.resolve_attack_refs(tags, category=cat)
            _acc_refs(ev_id, host, sev, refs, is_verified=bool(r["verified"]))

        tech_list: List[Dict[str, object]] = [
            {
                "id": str(ta["id"]),
                "name": str(ta["name"]),
                "tactic": str(ta["tactic"]),
                "url": str(ta["url"]),
                "findings": int(ta["findings"]),
                "events": len(ta["event_ids"]),  # type: ignore[arg-type]
                "verified_events": len(ta["verified_event_ids"]),  # type: ignore[arg-type]
                "hosts": sorted(ta["hosts"]),  # type: ignore[arg-type]
                "max_severity": str(ta["max_severity"]),
            }
            for ta in tech_acc.values()
        ]
        tech_list.sort(
            key=lambda item: (mitre_attack.tactic_rank(str(item["tactic"])), -int(item["findings"]), str(item["id"]))
        )

        tactic_list: List[Dict[str, object]] = [
            {
                "tactic": str(tc["tactic"]),
                "findings": int(tc["findings"]),
                "events": len(tc["event_ids"]),  # type: ignore[arg-type]
                "verified_events": len(tc["verified_event_ids"]),  # type: ignore[arg-type]
                "techniques": len(tc["tech_ids"]),  # type: ignore[arg-type]
                "hosts": len(tc["hosts"]),  # type: ignore[arg-type]
                "max_severity": str(tc["max_severity"]),
            }
            for tc in tactic_acc.values()
        ]
        tactic_list.sort(
            key=lambda item: (mitre_attack.tactic_rank(str(item["tactic"])), -int(item["findings"]), str(item["tactic"]))
        )

        return {
            "total_findings": total_mapped,
            "total_verified": len(total_verified_eids),
            "total_techniques": len(tech_list),
            "total_tactics": len(tactic_list),
            "tactics": tactic_list,
            "techniques": tech_list,
        }

    def get_event_leadup(
        self,
        event_id: int,
        *,
        lookback_seconds: float = 86400.0,
        max_steps: int = 80,
        include_noise: bool = False,
    ) -> Optional[Dict[str, object]]:
        """Build a chronological trace of events leading up to event_id (Trace > Entity > Host)."""
        tgt_row = self.conn.execute(
            "SELECT id, ts, ts_epoch, host, user, source, file, line_no, SUBSTR(text, 1, 600) AS text, SUBSTR(decoded_text, 1, 600) AS decoded_text, notes, manual, triage_status, severity_override, mitre_override, verified, verified_at FROM events WHERE id = ?",
            (int(event_id),),
        ).fetchone()
        noise_ev_sql = "" if include_noise else "AND triage_status != 'noise'"
        noise_ev_alias = "" if include_noise else "AND ev.triage_status != 'noise'"
        if tgt_row is None:
            return None
        tgt = dict(tgt_row)
        tid = int(tgt["id"])
        tgt_ep = float(tgt["ts_epoch"]) if tgt["ts_epoch"] is not None else None
        tgt_host = str(tgt.get("host") or "").strip()
        lb = max(0.0, float(lookback_seconds))

        # event_id -> (priority, stage, reason) where smaller priority wins: 0=target, 1=trace, 2=entity, 3=host
        picked: Dict[int, Tuple[int, str, str]] = {tid: (0, "target", "TARGET EVENT")}

        def _offer(eid: int, prio: int, stage: str, reason: str) -> None:
            prev = picked.get(eid)
            if prev is None or prio < prev[0]:
                picked[eid] = (prio, stage, reason)

        # Tier 1: Events in any trace linked to this event
        trace_links = self.conn.execute(
            """
            SELECT DISTINCT trace_db_id FROM (
                SELECT trace_db_id FROM trace_steps WHERE event_id = ?
                UNION
                SELECT trace_db_id FROM edges WHERE event_id = ? AND trace_db_id IS NOT NULL
            )
            """,
            (tid, tid),
        ).fetchall()
        trace_db_ids = [int(r[0]) for r in trace_links if r[0] is not None]
        if trace_db_ids:
            tph = ",".join("?" for _ in trace_db_ids)
            tr_codes = {
                int(r["id"]): str(r["trace_id"])
                for r in self.conn.execute(
                    f"SELECT id, trace_id FROM traces WHERE id IN ({tph})", trace_db_ids
                ).fetchall()
            }
            step_rows = self.conn.execute(
                f"""
                SELECT ts.trace_db_id, ts.step_index, ts.stage, ts.event_id, ev.ts_epoch
                FROM trace_steps ts
                LEFT JOIN events ev ON ev.id = ts.event_id
                WHERE ts.trace_db_id IN ({tph}) AND ts.event_id IS NOT NULL {noise_ev_alias}
                ORDER BY ts.trace_db_id ASC, ts.step_index ASC
                """,
                trace_db_ids,
            ).fetchall()
            tgt_step_by_tr: Dict[int, int] = {}
            for r in step_rows:
                if int(r["event_id"]) == tid:
                    tgt_step_by_tr[int(r["trace_db_id"])] = int(r["step_index"])
            for r in step_rows:
                ev_id_r = int(r["event_id"])
                if ev_id_r == tid:
                    continue
                tdb = int(r["trace_db_id"])
                s_idx = int(r["step_index"])
                r_ep = float(r["ts_epoch"]) if r["ts_epoch"] is not None else None
                before = False
                if tgt_ep is not None and r_ep is not None:
                    before = r_ep <= tgt_ep
                elif tdb in tgt_step_by_tr:
                    before = s_idx <= tgt_step_by_tr[tdb]
                else:
                    before = ev_id_r < tid
                if before:
                    tcode = tr_codes.get(tdb, f"TRACE-{tdb}")
                    stg = str(r["stage"] or "step")
                    _offer(ev_id_r, 1, "trace", f"TRACE:{tcode} ({stg})")

        # Linked nodes for context and Tier 2 entity lead-up
        linked_nodes = [
            dict(r)
            for r in self.conn.execute(
                """
                SELECT DISTINCT n.id, n.node_key, n.node_type, n.label, n.severity
                FROM node_events ne
                JOIN nodes n ON n.id = ne.node_id
                WHERE ne.event_id = ?
                ORDER BY n.node_type ASC, n.label ASC
                """,
                (tid,),
            ).fetchall()
        ]
        entity_nodes = [n for n in linked_nodes if str(n["node_type"]) != "host"][:12]
        for n in entity_nodes:
            nid = int(n["id"])
            n_reason = f"ENTITY:{n['node_type']}:{n['label']}"
            if tgt_ep is not None:
                min_ep = tgt_ep - lb if lb > 0 else -1e18
                cand_rows = self.conn.execute(
                    f"""
                    SELECT DISTINCT ne.event_id
                    FROM node_events ne
                    JOIN events ev ON ev.id = ne.event_id
                    WHERE ne.node_id = ? AND ne.event_id != ? {noise_ev_alias}
                      AND ev.ts_epoch IS NOT NULL AND ev.ts_epoch <= ? AND ev.ts_epoch >= ?
                    ORDER BY ev.ts_epoch DESC, ne.event_id DESC
                    LIMIT 40
                    """,
                    (nid, tid, tgt_ep, min_ep),
                ).fetchall()
            else:
                cand_rows = self.conn.execute(
                    f"""
                    SELECT DISTINCT ne.event_id
                    FROM node_events ne
                    JOIN events ev ON ev.id = ne.event_id
                    WHERE ne.node_id = ? AND ne.event_id < ? {noise_ev_alias}
                    ORDER BY ne.event_id DESC
                    LIMIT 40
                    """,
                    (nid, tid),
                ).fetchall()
            for r in cand_rows:
                _offer(int(r["event_id"]), 2, "entity", n_reason)

        # Tier 3: Recent earlier events on the same host
        if tgt_host:
            if tgt_ep is not None:
                min_ep = tgt_ep - lb if lb > 0 else -1e18
                host_rows = self.conn.execute(
                    f"""
                    SELECT id FROM events
                    WHERE host = ? AND id != ? AND ts_epoch IS NOT NULL {noise_ev_sql}
                      AND ts_epoch <= ? AND ts_epoch >= ?
                    ORDER BY ts_epoch DESC, id DESC
                    LIMIT 25
                    """,
                    (tgt_host, tid, tgt_ep, min_ep),
                ).fetchall()
            else:
                host_rows = self.conn.execute(
                    f"""
                    SELECT id FROM events
                    WHERE host = ? AND id < ? {noise_ev_sql}
                    ORDER BY id DESC
                    LIMIT 25
                    """,
                    (tgt_host, tid),
                ).fetchall()
            for r in host_rows:
                _offer(int(r["id"]), 3, "host", f"HOST:{tgt_host}")

        # Hydrate candidates
        all_eids = list(picked.keys())
        ph = ",".join("?" for _ in all_eids)
        ev_rows = {
            int(r["id"]): dict(r)
            for r in self.conn.execute(
                f"""
                SELECT id, ts, ts_epoch, host, user, source, file, line_no,
                       SUBSTR(text, 1, 600) AS text,
                       SUBSTR(decoded_text, 1, 600) AS decoded_text,
                       notes, manual, triage_status, severity_override, mitre_override, verified, verified_at
                FROM events
                WHERE id IN ({ph})
                """,
                all_eids,
            ).fetchall()
        }
        best_f: Dict[int, Dict[str, str]] = {}
        ev_tag_rows: Dict[int, List[Tuple[int, str, str]]] = {}
        for r in self.conn.execute(
            f"SELECT event_id, LOWER(severity) AS severity, rule_name, category, tags_json FROM findings WHERE event_id IN ({ph})",
            all_eids,
        ).fetchall():
            eid_k = int(r["event_id"])
            sev = str(r["severity"] or "low")
            cat = str(r["category"] or "")
            rank = SEVERITY_RANK.get(sev, 1)
            ev_tag_rows.setdefault(eid_k, []).append((rank, str(r["tags_json"] or "[]"), cat))
            prev = best_f.get(eid_k)
            if prev is None or rank > SEVERITY_RANK.get(prev["severity"], 0):
                best_f[eid_k] = {
                    "severity": sev,
                    "rule_name": str(r["rule_name"] or ""),
                    "category": cat,
                }
        ent_map: Dict[int, List[str]] = {}
        for r in self.conn.execute(
            f"""
            SELECT ne.event_id, n.node_key
            FROM node_events ne
            JOIN nodes n ON n.id = ne.node_id
            WHERE ne.event_id IN ({ph})
            ORDER BY ne.event_id ASC, n.node_type ASC, n.label ASC
            """,
            all_eids,
        ).fetchall():
            lst = ent_map.setdefault(int(r["event_id"]), [])
            nk = str(r["node_key"])
            if nk not in lst and len(lst) < 8:
                lst.append(nk)

        # Keep up to max_steps prioritizing Target (0) > Trace (1) > Entity (2) > Host (3)
        cap = max(1, int(max_steps))
        if len(all_eids) > cap:
            def _keep_key(eid: int) -> Tuple[int, float, int]:
                pr = picked[eid][0]
                ep = ev_rows.get(eid, {}).get("ts_epoch")
                return (pr, -(float(ep) if ep is not None else 0.0), -eid)
            keep_ids = set(sorted(all_eids, key=_keep_key)[:cap])
        else:
            keep_ids = set(all_eids)

        ordered_ids = sorted(
            [eid for eid in keep_ids if eid in ev_rows],
            key=lambda eid: (
                1 if ev_rows[eid].get("ts_epoch") is None else 0,
                float(ev_rows[eid]["ts_epoch"]) if ev_rows[eid].get("ts_epoch") is not None else 0.0,
                eid,
            ),
        )
        steps: List[Dict[str, object]] = []
        for idx, eid in enumerate(ordered_ids, 1):
            ev = ev_rows[eid]
            prio, stg, reason = picked[eid]
            bf = best_f.get(eid)
            mitre_ov_raw = str(ev.get("mitre_override") or "")
            ov = _override_marker_fields(mitre_ov_raw)
            rname_s = str(ov["rule_name"]) if ov is not None else (bf["rule_name"] if bf else "")
            cat_s = str(ov["category"]) if ov is not None else (bf["category"] if bf else "")
            att_s = (
                {
                    "mitre_techniques": ov["mitre_techniques"],
                    "mitre_tactics": ov["mitre_tactics"],
                    "mitre_urls": ov["mitre_urls"],
                    "mitre_attack": ov["mitre_attack"],
                }
                if ov is not None
                else _attack_fields_from_rows(ev_tag_rows.get(eid, ()))
            )
            if prio == 3 and rname_s:
                reason = f"FINDING:{rname_s[:24]}"
            steps.append(
                {
                    "step_index": idx,
                    "event_id": eid,
                    "priority": prio,
                    "stage": stg,
                    "reason": reason,
                    "is_target": eid == tid,
                    "ts": str(ev.get("ts") or ""),
                    "host": str(ev.get("host") or ""),
                    "user": _resolve_event_user(ev.get("user"), str(ev.get("text") or ""), str(ev.get("decoded_text") or "")),
                    "source": str(ev.get("source") or ""),
                    "file": str(ev.get("file") or ""),
                    "line_no": int(ev.get("line_no") or 0),
                    "text": str(ev.get("text") or ""),
                    "decoded_text": str(ev.get("decoded_text") or ""),
                    "notes": str(ev.get("notes") or ""),
                    "triage_status": str(ev.get("triage_status") or "active"),
                    "severity_override": str(ev.get("severity_override") or ""),
                    "mitre_override": mitre_ov_raw,
                    "verified": bool(ev.get("verified")),
                    "verified_at": str(ev.get("verified_at") or ""),
                    "severity": str(ev.get("severity_override") or "") or ("info" if (ov is not None and ov.get("cleared")) else (bf["severity"] if bf else ("medium" if ov is not None else "info"))),
                    "rule_name": rname_s,
                    "category": cat_s,
                    "entities": ", ".join(ent_map.get(eid, ())),
                    **att_s,
                }
            )
        tgt_out = {k: v for k, v in tgt.items() if k != "ts_epoch"}
        tgt_out["user"] = _resolve_event_user(tgt.get("user"), str(tgt.get("text") or ""), str(tgt.get("decoded_text") or ""))
        tgt_out["verified"] = bool(tgt.get("verified"))
        tgt_out["verified_at"] = str(tgt.get("verified_at") or "")
        tgt_ov = _override_marker_fields(str(tgt.get("mitre_override") or ""))
        if tgt_ov is not None:
            tgt_out.update(
                {
                    "rule_name": tgt_ov["rule_name"],
                    "category": tgt_ov["category"],
                    "mitre_techniques": tgt_ov["mitre_techniques"],
                    "mitre_tactics": tgt_ov["mitre_tactics"],
                    "mitre_urls": tgt_ov["mitre_urls"],
                    "mitre_attack": tgt_ov["mitre_attack"],
                }
            )
        else:
            tgt_out.update(_attack_fields_from_rows(ev_tag_rows.get(tid, ())))
        return {"target": tgt_out, "linked_nodes": linked_nodes, "steps": steps}

    def get_event_detail(self, event_id: int) -> Optional[Dict[str, object]]:
        """Return full untruncated event details, all findings + ATT&CK, linked nodes, and traces."""
        row = self.conn.execute(
            "SELECT id, ts, host, user, source, file, line_no, text, decoded_text, notes, manual, triage_status, severity_override, mitre_override, verified, verified_at FROM events WHERE id = ?",
            (int(event_id),),
        ).fetchone()
        if row is None:
            return None
        ev = dict(row)
        ev["user"] = _resolve_event_user(ev.get("user"), str(ev.get("text") or ""), str(ev.get("decoded_text") or ""))
        ev["verified"] = bool(ev.get("verified"))
        ev["verified_at"] = str(ev.get("verified_at") or "")
        eid = int(ev["id"])

        f_rows = self.conn.execute(
            """
            SELECT finding_code, rule_id, rule_name, category, LOWER(severity) AS severity,
                   matched_text, tags_json, entities_json, chain_ids_json
            FROM findings
            WHERE event_id = ?
            ORDER BY CASE LOWER(severity)
                WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END ASC, id ASC
            """,
            (eid,),
        ).fetchall()
        findings_out: List[Dict[str, object]] = []
        tag_rows_all: List[Tuple[int, str, str]] = []
        for fr in f_rows:
            sev = str(fr["severity"] or "low")
            cat = str(fr["category"] or "")
            tags = _parse_tags_json(fr["tags_json"])
            tag_rows_all.append((SEVERITY_RANK.get(sev, 1), str(fr["tags_json"] or "[]"), cat))
            findings_out.append(
                {
                    "finding_code": str(fr["finding_code"] or ""),
                    "rule_id": str(fr["rule_id"] or ""),
                    "rule_name": str(fr["rule_name"] or ""),
                    "category": cat,
                    "severity": sev,
                    "matched_text": str(fr["matched_text"] or ""),
                    "mitre_attack": mitre_attack.resolve_attack_refs(tags, category=cat),
                    "chain_ids": json.loads(str(fr["chain_ids_json"] or "[]")),
                }
            )
        ov = _override_marker_fields(str(ev.get("mitre_override") or ""))
        if ov is not None:
            for fo in findings_out:
                fo["overridden"] = True
            ev.update(
                {
                    "rule_name": ov["rule_name"],
                    "category": ov["category"],
                    "mitre_techniques": ov["mitre_techniques"],
                    "mitre_tactics": ov["mitre_tactics"],
                    "mitre_urls": ov["mitre_urls"],
                    "mitre_attack": ov["mitre_attack"],
                }
            )
        else:
            ev.update(_attack_fields_from_rows(tag_rows_all))
            if findings_out:
                ev["rule_name"] = str(findings_out[0]["rule_name"])
                ev["category"] = str(findings_out[0]["category"])
        sev_ov = str(ev.get("severity_override") or "").strip().lower()
        if sev_ov:
            ev["severity"] = sev_ov
        elif ov is not None and ov.get("cleared"):
            ev["severity"] = "info"
        elif findings_out:
            ev["severity"] = str(findings_out[0]["severity"])
        elif ov is not None:
            ev["severity"] = "medium"
        else:
            ev["severity"] = "info"

        linked_nodes = [
            dict(r)
            for r in self.conn.execute(
                """
                SELECT DISTINCT n.id, n.node_key, n.node_type, n.label, n.severity
                FROM node_events ne
                JOIN nodes n ON n.id = ne.node_id
                WHERE ne.event_id = ?
                ORDER BY n.node_type ASC, n.label ASC
                """,
                (eid,),
            ).fetchall()
        ]
        linked_traces = [
            dict(r)
            for r in self.conn.execute(
                """
                SELECT DISTINCT t.trace_id, t.kind, t.title, t.severity
                FROM traces t
                WHERE t.id IN (
                    SELECT trace_db_id FROM trace_steps WHERE event_id = ?
                    UNION
                    SELECT trace_db_id FROM edges WHERE event_id = ? AND trace_db_id IS NOT NULL
                )
                ORDER BY t.id ASC
                """,
                (eid, eid),
            ).fetchall()
        ]
        return {
            "event": ev,
            "findings": findings_out,
            "nodes": linked_nodes,
            "traces": linked_traces,
        }

    def _load_events_and_findings_for_hosts(
        self, *, hosts: Sequence[str] = (), include_noise: bool = False, verified_only: bool = False
    ) -> Tuple[List[TraceEvent], List[Finding]]:
        host_filter = _normalize_hosts(hosts=hosts)
        noise_sql = "" if include_noise else "AND triage_status != 'noise'"
        ver_sql = "AND verified = 1" if verified_only else ""
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            ev_rows = self.conn.execute(
                f"""
                SELECT id, ts, ts_epoch, host, user, source, file, line_no, text, decoded_text, notes, mitre_override, severity_override, verified, verified_at
                FROM events
                WHERE LOWER(host) IN ({hph}) {noise_sql} {ver_sql}
                ORDER BY (ts_epoch IS NULL) ASC, ts_epoch ASC, id ASC
                """,
                host_filter,
            ).fetchall()
        else:
            ev_rows = self.conn.execute(
                f"""
                SELECT id, ts, ts_epoch, host, user, source, file, line_no, text, decoded_text, notes, mitre_override, severity_override, verified, verified_at
                FROM events
                WHERE 1=1 {noise_sql} {ver_sql}
                ORDER BY (ts_epoch IS NULL) ASC, ts_epoch ASC, id ASC
                """
            ).fetchall()
        events: List[TraceEvent] = []
        ev_map: Dict[int, TraceEvent] = {}
        ev_ov_map: Dict[int, Tuple[Dict[str, object], str]] = {}
        for r in ev_rows:
            ev = TraceEvent(
                event_id=int(r["id"]),
                ts=str(r["ts"] or ""),
                ts_epoch=float(r["ts_epoch"]) if r["ts_epoch"] is not None else None,
                host=str(r["host"] or ""),
                source=str(r["source"] or ""),
                file=str(r["file"] or ""),
                line_no=int(r["line_no"] or 0),
                text=str(r["text"] or ""),
                decoded_text=str(r["decoded_text"] or ""),
                user=_resolve_event_user(r["user"], str(r["text"] or ""), str(r["decoded_text"] or "")),
                notes=str(r["notes"] or ""),
                verified=bool(r["verified"]),
                verified_at=str(r["verified_at"] or ""),
            )
            events.append(ev)
            ev_map[ev.event_id] = ev
            ov = _override_marker_fields(str(r["mitre_override"] or ""))
            if ov is not None:
                ev_ov_map[ev.event_id] = (ov, str(r["severity_override"] or ""))

        raw_findings: List[Finding] = []
        ev_ids = list(ev_map.keys())
        for start in range(0, len(ev_ids), 900):
            chunk = ev_ids[start : start + 900]
            ph = ",".join("?" for _ in chunk)
            for fr in self.conn.execute(
                f"""
                SELECT finding_code, event_id, rule_id, rule_name, category, severity,
                       matched_text, tags_json, entities_json, chain_ids_json, chain_roles_json
                FROM findings
                WHERE event_id IN ({ph})
                """,
                chunk,
            ).fetchall():
                ev_obj = ev_map.get(int(fr["event_id"]))
                if ev_obj is None:
                    continue
                raw_findings.append(
                    Finding(
                        finding_id=str(fr["finding_code"]),
                        event=ev_obj,
                        rule_id=str(fr["rule_id"]),
                        rule_name=str(fr["rule_name"]),
                        category=str(fr["category"]),
                        severity=str(fr["severity"]),
                        matched_text=str(fr["matched_text"]),
                        tags=tuple(_parse_tags_json(fr["tags_json"])),
                        entities=json.loads(str(fr["entities_json"] or "{}")),
                        chain_ids=json.loads(str(fr["chain_ids_json"] or "[]")),
                        chain_roles=json.loads(str(fr["chain_roles_json"] or "[]")),
                    )
                )
        if ev_ov_map:
            by_ev_rf: Dict[int, List[Finding]] = {}
            findings: List[Finding] = []
            for f in raw_findings:
                if f.event.event_id in ev_ov_map:
                    by_ev_rf.setdefault(f.event.event_id, []).append(f)
                else:
                    findings.append(f)
            for eid_ov, (ov_d, sev_ov_s) in ev_ov_map.items():
                if not ov_d.get("cleared"):
                    findings.append(_build_override_finding(ev_map[eid_ov], ov_d, by_ev_rf.get(eid_ov, ()), severity_override=sev_ov_s))
        else:
            findings = raw_findings
        return events, findings

    def list_rebuilt_files(self, *, hosts: Sequence[str] = (), include_noise: bool = False, verified_only: bool = False) -> List[Dict[str, object]]:
        """Reconstruct files written in DB events and return preview metadata for the TUI."""
        events, findings = self._load_events_and_findings_for_hosts(hosts=hosts, include_noise=include_noise, verified_only=verified_only)
        rebuilt = trace_rebuild.reconstruct_files(events, findings)
        return [
            {
                "key": rf.key,
                "host": rf.host,
                "path": rf.path,
                "size_bytes": rf.size_bytes,
                "sha256": rf.sha256,
                "is_binary": rf.is_binary,
                "write_count": rf.write_count,
                "overwritten_versions": rf.overwritten_versions,
                "first_seen": rf.first_seen,
                "last_seen": rf.last_seen,
                "methods": list(rf.methods),
                "mitre_tactics": rf.mitre_tactics,
                "mitre_techniques": rf.mitre_techniques,
                "mitre_urls": rf.mitre_urls,
                "preview": rf.preview,
                "event_ids": list(rf.event_ids),
            }
            for rf in rebuilt
        ]

    def export_rebuilt_files(
        self,
        out_dir: str,
        *,
        hosts: Sequence[str] = (),
        selected_keys: Sequence[str] = (),
        include_noise: bool = False,
        verified_only: bool = False,
    ) -> Dict[str, object]:
        """Reconstruct and safely export selected files (+ manifest) from the DB."""
        events, findings = self._load_events_and_findings_for_hosts(hosts=hosts, include_noise=include_noise, verified_only=verified_only)
        rebuilt = trace_rebuild.reconstruct_files(events, findings)
        key_set = {str(k) for k in selected_keys if str(k).strip()} or None
        return trace_rebuild.export_rebuilt_files(rebuilt, out_dir, selected_keys=key_set)

    def export_extract(
        self,
        *,
        scope: str = "leadup",
        fmt: str = "typst",
        out_path: str = "",
        event_id: Optional[int] = None,
        event_ids: Sequence[int] = (),
        node_id: Optional[int] = None,
        include_decoded: bool = True,
        include_cards: bool = True,
        include_table: bool = True,
        include_mitre: bool = True,
        include_notes: bool = True,
        include_noise: bool = False,
        verified_only: bool = False,
        hosts: Sequence[str] = (),
        title: str = "",
        csv_columns: Optional[Sequence[str] | str] = None,
    ) -> Dict[str, object]:
        """Export a lead-up trace, pinned events, node traces, or full case into a clean copy-friendly report."""
        norm_scope = (scope or "leadup").strip().lower()
        norm_fmt = (fmt or "typst").strip().lower()
        ext_map = {
            "pdf": "pdf",
            "csv": "csv",
            "typst": "typ",
            "typ": "typ",
            "md": "md",
            "markdown": "md",
            "json": "json",
        }
        if norm_fmt not in ext_map:
            raise ValueError(f"Unsupported extract format {fmt!r} (use pdf, typst, md, csv, or json)")
        ext = ext_map[norm_fmt]
        if not out_path:
            out_path = f"motlhala_{norm_scope}.{ext}"
        abs_out = os.path.abspath(out_path)

        if norm_scope == "endpoints":
            return self.export_endpoints(
                abs_out,
                fmt=ext,
                hosts=hosts,
                include_noise=include_noise,
                verified_only=verified_only,
                title=title,
                csv_columns=csv_columns,
            )

        if norm_scope == "credentials":
            return self.export_credentials(
                abs_out,
                fmt=ext,
                hosts=hosts,
                include_noise=include_noise,
                verified_only=verified_only,
                title=title,
                csv_columns=csv_columns,
            )

        if norm_scope == "case":
            rep = self.export_report(title=title or "Motlhala Case Graph", hosts=hosts, include_noise=include_noise, verified_only=verified_only)
            if ext == "csv":
                cnt = trace_report.write_trace_csv(rep, abs_out, columns=csv_columns, include_mitre=include_mitre)
            elif ext == "pdf":
                with tempfile.TemporaryDirectory(prefix="motlhala_pdf_") as tmp_dir:
                    tmp_typ = os.path.join(tmp_dir, "case.typ")
                    trace_report.write_typst_diagram(
                        rep,
                        tmp_typ,
                        title=title or "Motlhala Case Graph",
                        include_cards=include_cards,
                        include_table=include_table,
                        include_mitre=include_mitre,
                        include_notes=include_notes,
                        include_decoded=include_decoded,
                    )
                    ok, msg = trace_report.compile_typst_file(tmp_typ, out_format="pdf", out_path=abs_out)
                    if not ok:
                        raise ValueError(msg)
                cnt = len(rep.findings)
            elif ext == "typ":
                trace_report.write_typst_diagram(
                    rep,
                    abs_out,
                    title=title or "Motlhala Case Graph",
                    include_cards=include_cards,
                    include_table=include_table,
                    include_mitre=include_mitre,
                    include_notes=include_notes,
                    include_decoded=include_decoded,
                )
                cnt = len(rep.findings)
            elif ext == "md":
                trace_report.write_markdown_report(
                    rep,
                    abs_out,
                    title=title or "Motlhala Case Graph",
                    include_cards=include_cards,
                    include_table=include_table,
                    include_mitre=include_mitre,
                    include_notes=include_notes,
                    include_decoded=include_decoded,
                )
                cnt = len(rep.findings)
            else:
                trace_report.write_trace_json(rep, abs_out, include_mitre=include_mitre)
                cnt = len(rep.findings)
            return {"path": abs_out, "format": norm_fmt, "scope": norm_scope, "count": cnt}

        steps: List[Dict[str, object]] = []
        subtitle = ""
        if norm_scope == "leadup":
            if event_id is None:
                raise ValueError("event_id is required for leadup extract")
            lu = self.get_event_leadup(int(event_id), max_steps=200, include_noise=include_noise)
            if lu is None:
                raise ValueError(f"Event {event_id} not found")
            steps = list(lu["steps"])  # type: ignore[arg-type]
            # Hydrate full untruncated event text, decoded_text, and notes for copy-friendly exports
            eids = [int(s["event_id"]) for s in steps]
            if eids:
                ph = ",".join("?" for _ in eids)
                full_rows = {
                    int(r["id"]): (
                        str(r["user"] or ""),
                        str(r["text"] or ""),
                        str(r["decoded_text"] or ""),
                        str(r["notes"] or ""),
                    )
                    for r in self.conn.execute(
                        f"SELECT id, user, text, decoded_text, notes FROM events WHERE id IN ({ph})", eids
                    ).fetchall()
                }
                for s in steps:
                    eid_s = int(s["event_id"])
                    if eid_s in full_rows:
                        raw_u, full_t, full_d, full_n = full_rows[eid_s]
                        s["text"], s["decoded_text"], s["notes"] = full_t, full_d, full_n
                        s["user"] = _resolve_event_user(raw_u, full_t, full_d)
            if verified_only:
                steps = [s for s in steps if s.get("verified")]
                for idx_v, s_v in enumerate(steps, 1):
                    s_v["step_index"] = idx_v
            tgt = lu["target"]  # type: ignore[index]
            doc_title = title or f"Event #{tgt['id']} Lead-Up Trace"  # type: ignore[index]
            subtitle = f"Target event #{tgt['id']} at {tgt.get('ts') or 'undated'} on {tgt.get('host') or '-'}"  # type: ignore[union-attr]
        elif norm_scope == "node_traces":
            if node_id is None:
                raise ValueError("node_id is required for node_traces extract")
            nrow = self._resolve_node_row(node_id)
            if nrow is None:
                raise ValueError(f"Node {node_id} not found")
            nid = int(nrow["id"])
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
            )
            if not trace_ids:
                raise ValueError(f"No traces linked to node {nrow['node_key']}")
            tph = ",".join("?" for _ in trace_ids)
            tr_map = {
                int(r["id"]): dict(r)
                for r in self.conn.execute(f"SELECT * FROM traces WHERE id IN ({tph}) ORDER BY id ASC", trace_ids).fetchall()
            }
            step_rows = self.conn.execute(
                f"""
                SELECT ts.trace_db_id, ts.step_index, ts.stage, ts.rule_id, ts.severity, ts.summary,
                       ts.event_id, ev.ts AS event_ts, ev.host AS event_host, COALESCE(ev.user, '') AS event_user, ev.source AS event_source,
                       ev.file AS event_file, ev.line_no AS event_line_no,
                       ev.text AS event_text, ev.decoded_text AS event_decoded, ev.notes AS event_notes,
                       ev.mitre_override AS event_mitre_override,
                       COALESCE(ev.severity_override, '') AS event_severity_override,
                       COALESCE(ev.verified, 0) AS event_verified,
                       COALESCE(ev.verified_at, '') AS event_verified_at
                FROM trace_steps ts
                LEFT JOIN events ev ON ev.id = ts.event_id
                WHERE ts.trace_db_id IN ({tph}) {"" if include_noise else "AND (ev.id IS NULL OR ev.triage_status != 'noise')"} {"AND ev.verified = 1" if verified_only else ""}
                ORDER BY ts.trace_db_id ASC, ts.step_index ASC
                """,
                trace_ids,
            ).fetchall()
            st_eids = sorted({int(r["event_id"]) for r in step_rows if r["event_id"] is not None})
            by_ev_rule_t: Dict[Tuple[int, str], Tuple[int, str, str]] = {}
            by_ev_t: Dict[int, List[Tuple[int, str, str]]] = {}
            if st_eids:
                sph = ",".join("?" for _ in st_eids)
                for fr in self.conn.execute(
                    f"SELECT event_id, rule_id, LOWER(severity) AS severity, category, tags_json FROM findings WHERE event_id IN ({sph})",
                    st_eids,
                ).fetchall():
                    rk = SEVERITY_RANK.get(str(fr["severity"] or "low"), 1)
                    tup = (rk, str(fr["tags_json"] or "[]"), str(fr["category"] or ""))
                    by_ev_rule_t[(int(fr["event_id"]), str(fr["rule_id"] or ""))] = tup
                    by_ev_t.setdefault(int(fr["event_id"]), []).append(tup)
            for idx, r in enumerate(step_rows, 1):
                tr = tr_map.get(int(r["trace_db_id"])) or {}
                tcode = str(tr.get("trace_id") or f"TRACE-{r['trace_db_id']}")
                stg = str(r["stage"] or "step")
                ev_id_r = int(r["event_id"]) if r["event_id"] is not None else None
                rid_r = str(r["rule_id"] or "")
                ov_st = _override_marker_fields(str(r["event_mitre_override"] or ""))
                sev_ov_nt = str(r["event_severity_override"] or "").strip().lower()
                if sev_ov_nt:
                    sev_nt = sev_ov_nt
                elif ov_st is not None and ov_st.get("cleared"):
                    sev_nt = "info"
                else:
                    sev_nt = str(r["severity"] or tr.get("severity") or "info")
                rule_name_nt = str(ov_st["rule_name"]) if ov_st is not None else str(r["rule_id"] or tr.get("title") or "")
                if ov_st is not None:
                    att_s = {
                        "mitre_techniques": ov_st["mitre_techniques"],
                        "mitre_tactics": ov_st["mitre_tactics"],
                        "mitre_urls": ov_st["mitre_urls"],
                        "mitre_attack": ov_st["mitre_attack"],
                    }
                elif ev_id_r is not None and (ev_id_r, rid_r) in by_ev_rule_t:
                    att_s = _attack_fields_from_rows([by_ev_rule_t[(ev_id_r, rid_r)]])
                elif ev_id_r is not None:
                    att_s = _attack_fields_from_rows(by_ev_t.get(ev_id_r, ()))
                else:
                    att_s = _attack_fields_from_rows(())
                steps.append(
                    {
                        "step_index": idx,
                        "event_id": int(r["event_id"] or 0),
                        "stage": stg,
                        "reason": f"{tcode} ({stg})",
                        "is_target": False,
                        "ts": str(r["event_ts"] or ""),
                        "host": str(r["event_host"] or tr.get("host") or ""),
                        "user": _resolve_event_user(r["event_user"], str(r["event_text"] or r["summary"] or ""), str(r["event_decoded"] or "")),
                        "source": str(r["event_source"] or "trace"),
                        "file": str(r["event_file"] or ""),
                        "line_no": int(r["event_line_no"] or 0),
                        "text": str(r["event_text"] or r["summary"] or ""),
                        "decoded_text": str(r["event_decoded"] or ""),
                        "notes": str(r["event_notes"] or ""),
                        "severity": sev_nt,
                        "rule_name": rule_name_nt,
                        "entities": str(tr.get("target") or nrow["node_key"]),
                        "verified": bool(r["event_verified"]),
                        "verified_at": str(r["event_verified_at"] or ""),
                        **att_s,
                    }
                )
            doc_title = title or f"Traces for {nrow['node_key']}"
            subtitle = f"{len(trace_ids)} trace(s), {len(steps)} step(s) linked to {nrow['node_key']}"
        elif norm_scope == "pinned":
            clean_ids = sorted({int(x) for x in event_ids if int(x) > 0})
            if not clean_ids:
                raise ValueError("No pinned events selected")
            ph = ",".join("?" for _ in clean_ids)
            rows = self.conn.execute(
                f"""
                SELECT id, ts, ts_epoch, host, user, source, file, line_no, text, decoded_text, notes, mitre_override, severity_override, verified, verified_at
                FROM events
                WHERE id IN ({ph}) {"" if include_noise else "AND triage_status != 'noise'"} {"AND verified = 1" if verified_only else ""}
                ORDER BY (ts_epoch IS NULL) ASC, ts_epoch ASC, id ASC
                """,
                clean_ids,
            ).fetchall()
            best_f: Dict[int, Dict[str, str]] = {}
            pin_tag_rows: Dict[int, List[Tuple[int, str, str]]] = {}
            for r in self.conn.execute(
                f"SELECT event_id, LOWER(severity) AS severity, rule_name, category, tags_json FROM findings WHERE event_id IN ({ph})",
                clean_ids,
            ).fetchall():
                eid_k = int(r["event_id"])
                sev = str(r["severity"] or "low")
                cat = str(r["category"] or "")
                rank = SEVERITY_RANK.get(sev, 1)
                pin_tag_rows.setdefault(eid_k, []).append((rank, str(r["tags_json"] or "[]"), cat))
                prev = best_f.get(eid_k)
                if prev is None or rank > SEVERITY_RANK.get(prev["severity"], 0):
                    best_f[eid_k] = {"severity": sev, "rule_name": str(r["rule_name"] or "")}
            ent_map: Dict[int, List[str]] = {}
            for r in self.conn.execute(
                f"""
                SELECT ne.event_id, n.node_key
                FROM node_events ne
                JOIN nodes n ON n.id = ne.node_id
                WHERE ne.event_id IN ({ph})
                ORDER BY ne.event_id ASC, n.node_type ASC, n.label ASC
                """,
                clean_ids,
            ).fetchall():
                lst = ent_map.setdefault(int(r["event_id"]), [])
                nk = str(r["node_key"])
                if nk not in lst and len(lst) < 8:
                    lst.append(nk)
            for idx, r in enumerate(rows, 1):
                eid_r = int(r["id"])
                bf = best_f.get(eid_r)
                ov_p = _override_marker_fields(str(r["mitre_override"] or ""))
                att_p = (
                    {
                        "mitre_techniques": ov_p["mitre_techniques"],
                        "mitre_tactics": ov_p["mitre_tactics"],
                        "mitre_urls": ov_p["mitre_urls"],
                        "mitre_attack": ov_p["mitre_attack"],
                    }
                    if ov_p is not None
                    else _attack_fields_from_rows(pin_tag_rows.get(eid_r, ()))
                )
                steps.append(
                    {
                        "step_index": idx,
                        "event_id": eid_r,
                        "stage": "pinned",
                        "reason": "PINNED",
                        "is_target": False,
                        "ts": str(r["ts"] or ""),
                        "host": str(r["host"] or ""),
                        "user": _resolve_event_user(r["user"], str(r["text"] or ""), str(r["decoded_text"] or "")),
                        "source": str(r["source"] or ""),
                        "file": str(r["file"] or ""),
                        "line_no": int(r["line_no"] or 0),
                        "text": str(r["text"] or ""),
                        "decoded_text": str(r["decoded_text"] or ""),
                        "notes": str(r["notes"] or ""),
                        "severity": str(r["severity_override"] or "") or ("info" if (ov_p is not None and ov_p.get("cleared")) else (bf["severity"] if bf else ("medium" if ov_p is not None else "info"))),
                        "rule_name": str(ov_p["rule_name"]) if ov_p is not None else (bf["rule_name"] if bf else ""),
                        "entities": ", ".join(ent_map.get(eid_r, ())),
                        "verified": bool(r["verified"]),
                        "verified_at": str(r["verified_at"] or ""),
                        **att_p,
                    }
                )
            doc_title = title or "Pinned Events Extract"
            subtitle = f"{len(steps)} pinned event(s) from {os.path.basename(self.db_path)}"
        else:
            raise ValueError(f"Unsupported extract scope {scope!r} (use leadup, node_traces, pinned, or case)")

        if ext == "csv":
            trace_report.write_extract_csv(
                steps,
                abs_out,
                include_decoded=include_decoded,
                include_mitre=include_mitre,
                include_notes=include_notes,
                columns=csv_columns,
            )
        elif ext == "pdf":
            with tempfile.TemporaryDirectory(prefix="motlhala_pdf_") as tmp_dir:
                tmp_typ = os.path.join(tmp_dir, "extract.typ")
                trace_report.write_extract_typst(
                    steps,
                    tmp_typ,
                    title=doc_title,
                    subtitle=subtitle,
                    include_decoded=include_decoded,
                    include_cards=include_cards,
                    include_table=include_table,
                    include_mitre=include_mitre,
                    include_notes=include_notes,
                )
                ok, msg = trace_report.compile_typst_file(tmp_typ, out_format="pdf", out_path=abs_out)
                if not ok:
                    raise ValueError(msg)
        elif ext == "typ":
            trace_report.write_extract_typst(
                steps,
                abs_out,
                title=doc_title,
                subtitle=subtitle,
                include_decoded=include_decoded,
                include_cards=include_cards,
                include_table=include_table,
                include_mitre=include_mitre,
                include_notes=include_notes,
            )
        elif ext == "md":
            trace_report.write_extract_markdown(
                steps,
                abs_out,
                title=doc_title,
                subtitle=subtitle,
                include_decoded=include_decoded,
                include_cards=include_cards,
                include_table=include_table,
                include_mitre=include_mitre,
                include_notes=include_notes,
            )
        else:
            trace_report.write_extract_json(
                steps,
                abs_out,
                title=doc_title,
                subtitle=subtitle,
                include_decoded=include_decoded,
                include_mitre=include_mitre,
                include_notes=include_notes,
            )
        return {"path": abs_out, "format": norm_fmt, "scope": norm_scope, "count": len(steps)}

    def export_iocs_csv(
        self,
        ioc_types: Sequence[str],
        out_path: str = "",
        *,
        unique: bool = False,
        findings_only: bool = False,
        mitre_filter: str = "",
        query: str = "",
        host: str = "",
        hosts: Sequence[str] = (),
        redact_creds: bool = False,
        include_decoded: bool = True,
        include_noise: bool = False,
        verified_only: bool = False,
        csv_columns: Optional[Sequence[str] | str] = None,
    ) -> Dict[str, object]:
        """Extract specific IOC types (fqdn, ip, url, host, cred, artifact) into a CSV."""
        from . import trace_hunt

        parsed_types = trace_hunt.parse_ioc_types(ioc_types)
        if not parsed_types:
            raise ValueError("Specify at least one IOC type (e.g. fqdn,ip)")

        q_clean = (query or "").strip().lower()
        host_filter = _normalize_hosts(host=host, hosts=hosts)
        mf_clean = (mitre_filter or "").strip()

        clauses: List[str] = []
        params: List[object] = []
        if not include_noise:
            clauses.append("e.triage_status != 'noise'")
        if verified_only:
            clauses.append("e.verified = 1")
        if findings_only:
            clauses.append("((e.mitre_override != '' AND UPPER(e.mitre_override) != 'NONE') OR (e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id)))")
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            clauses.append(f"LOWER(e.host) IN ({hph})")
            params.extend(host_filter)
        if mf_clean:
            if mitre_attack.is_attack_id(mf_clean):
                clauses.append(
                    "((e.mitre_override != '' AND LOWER(',' || e.mitre_override || ',') LIKE ?) "
                    "OR (e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id AND LOWER(f.tags_json) LIKE ?)))"
                )
                params.extend([f"%,{mf_clean.lower()},%", f'%"{mf_clean.lower()}"%'])
            else:
                tech_ids = mitre_attack.technique_ids_for_tactic(mf_clean)
                cats = mitre_attack.categories_for_tactic(mf_clean)
                ov_parts: List[str] = []
                ov_params: List[object] = []
                sub_parts: List[str] = []
                sub_params: List[object] = []
                for tid in tech_ids:
                    ov_parts.append("LOWER(',' || e.mitre_override || ',') LIKE ?")
                    ov_params.append(f"%,{tid.lower()},%")
                    sub_parts.append("LOWER(f.tags_json) LIKE ?")
                    sub_params.append(f'%"{tid.lower()}"%')
                if cats:
                    cph = ",".join("?" for _ in cats)
                    sub_parts.append(f"LOWER(f.category) IN ({cph})")
                    sub_params.extend(c.lower() for c in cats)
                if sub_parts:
                    ov_clause = f"({' OR '.join(ov_parts)})" if ov_parts else "0"
                    clauses.append(
                        f"((e.mitre_override != '' AND {ov_clause}) OR "
                        f"(e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id AND ({' OR '.join(sub_parts)}))))"
                    )
                    params.extend(ov_params)
                    params.extend(sub_params)
                else:
                    clauses.append(
                        "((e.mitre_override != '' AND LOWER(e.mitre_override) LIKE ?) OR "
                        "(e.mitre_override = '' AND EXISTS (SELECT 1 FROM findings f WHERE f.event_id = e.id AND LOWER(f.tags_json) LIKE ?)))"
                    )
                    params.extend([f"%{mf_clean.lower()}%", f"%{mf_clean.lower()}%"])
        if q_clean:
            like = f"%{q_clean}%"
            clauses.append(
                "(LOWER(e.text) LIKE ? OR LOWER(e.decoded_text) LIKE ? OR LOWER(e.host) LIKE ? OR LOWER(e.user) LIKE ? OR LOWER(e.source) LIKE ? "
                "OR LOWER(e.notes) LIKE ? OR EXISTS ("
                "SELECT 1 FROM findings f WHERE f.event_id = e.id AND (LOWER(f.rule_name) LIKE ? OR LOWER(f.tags_json) LIKE ?)))"
            )
            params.extend([like, like, like, like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        ev_rows = self.conn.execute(
            f"""
            SELECT e.id, e.ts, e.ts_epoch, e.host, e.user, e.source, e.file, e.line_no,
                   e.text, e.decoded_text, e.notes, e.mitre_override, e.severity_override, e.verified, e.verified_at
            FROM events e
            {where_sql}
            ORDER BY (e.ts_epoch IS NULL) ASC, e.ts_epoch ASC, e.id ASC
            """,
            params,
        ).fetchall()

        events: List[TraceEvent] = []
        ev_map: Dict[int, TraceEvent] = {}
        ev_ov_map: Dict[int, Tuple[Dict[str, object], str]] = {}
        for r in ev_rows:
            ev = TraceEvent(
                event_id=int(r["id"]),
                ts=str(r["ts"] or ""),
                ts_epoch=float(r["ts_epoch"]) if r["ts_epoch"] is not None else None,
                host=str(r["host"] or ""),
                source=str(r["source"] or ""),
                file=str(r["file"] or ""),
                line_no=int(r["line_no"] or 0),
                text=str(r["text"] or ""),
                decoded_text=str(r["decoded_text"] or ""),
                user=_resolve_event_user(r["user"], str(r["text"] or ""), str(r["decoded_text"] or "")),
                notes=str(r["notes"] or ""),
                verified=bool(r["verified"]),
                verified_at=str(r["verified_at"] or ""),
            )
            events.append(ev)
            ev_map[ev.event_id] = ev
            ov = _override_marker_fields(str(r["mitre_override"] or ""))
            if ov is not None:
                ev_ov_map[ev.event_id] = (ov, str(r["severity_override"] or ""))

        raw_findings: List[Finding] = []
        if ev_map:
            ev_ids = list(ev_map.keys())
            for start in range(0, len(ev_ids), 900):
                chunk = ev_ids[start : start + 900]
                ph = ",".join("?" for _ in chunk)
                for fr in self.conn.execute(
                    f"""
                    SELECT finding_code, event_id, rule_id, rule_name, category, severity,
                           matched_text, tags_json, entities_json, chain_ids_json, chain_roles_json
                    FROM findings
                    WHERE event_id IN ({ph})
                    """,
                    chunk,
                ).fetchall():
                    ev_obj = ev_map.get(int(fr["event_id"]))
                    if ev_obj is None:
                        continue
                    raw_findings.append(
                        Finding(
                            finding_id=str(fr["finding_code"]),
                            event=ev_obj,
                            rule_id=str(fr["rule_id"]),
                            rule_name=str(fr["rule_name"]),
                            category=str(fr["category"]),
                            severity=str(fr["severity"]),
                            matched_text=str(fr["matched_text"]),
                            tags=tuple(_parse_tags_json(fr["tags_json"])),
                            entities=json.loads(str(fr["entities_json"] or "{}")),
                            chain_ids=json.loads(str(fr["chain_ids_json"] or "[]")),
                            chain_roles=json.loads(str(fr["chain_roles_json"] or "[]")),
                        )
                    )
        if ev_ov_map:
            by_ev_rf: Dict[int, List[Finding]] = {}
            findings: List[Finding] = []
            for f in raw_findings:
                if f.event.event_id in ev_ov_map:
                    by_ev_rf.setdefault(f.event.event_id, []).append(f)
                else:
                    findings.append(f)
            for eid_ov, (ov_d, sev_ov_s) in ev_ov_map.items():
                if not ov_d.get("cleared"):
                    findings.append(_build_override_finding(ev_map[eid_ov], ov_d, by_ev_rf.get(eid_ov, ()), severity_override=sev_ov_s))
        else:
            findings = raw_findings

        rows = trace_hunt.extract_ioc_rows(
            events,
            findings,
            parsed_types,
            unique=unique,
            findings_only=findings_only,
            redact_creds=redact_creds,
            include_decoded=include_decoded,
        )
        abs_out = os.path.abspath(out_path or "motlhala_iocs.csv")
        trace_report.write_iocs_csv(
            rows,
            abs_out,
            unique=unique,
            include_decoded=include_decoded,
            columns=csv_columns,
        )
        return {
            "path": abs_out,
            "count": len(rows),
            "ioc_types": list(parsed_types),
            "unique": bool(unique),
        }

    def list_nodes(
        self,
        *,
        node_type: str = "",
        query: str = "",
        hosts: Sequence[str] = (),
        limit: Optional[int] = None,
    ) -> List[Dict[str, object]]:
        clauses: List[str] = []
        params: List[object] = []
        host_filter = _normalize_hosts(hosts=hosts)
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            clauses.append(
                f"((LOWER(n.node_type) = 'host' AND LOWER(n.label) IN ({hph})) "
                f"OR EXISTS (SELECT 1 FROM node_events ne JOIN events e ON e.id = ne.event_id "
                f"WHERE ne.node_id = n.id AND LOWER(e.host) IN ({hph})))"
            )
            params.extend([*host_filter, *host_filter])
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
                           SUBSTR(ev.text, 1, 1000) AS text,
                           SUBSTR(ev.decoded_text, 1, 1000) AS decoded_text,
                           ev.manual, ev.notes, ne.role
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
                    SELECT id, ts, ts_epoch, host, user, source, file, line_no,
                           SUBSTR(text, 1, 1000) AS text,
                           SUBSTR(decoded_text, 1, 1000) AS decoded_text,
                           manual, notes
                    FROM events
                    WHERE id IN ({ev_ph})
                    """,
                    ev_ids,
                ).fetchall()
                ev_rows = []
                for r in raw_ev:
                    d = dict(r)
                    d["user"] = _resolve_event_user(d.get("user"), str(d.get("text") or ""), str(d.get("decoded_text") or ""))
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
                       ts.event_id,
                       ev.ts AS event_ts, SUBSTR(ev.text, 1, 500) AS event_text,
                       SUBSTR(ev.decoded_text, 1, 1000) AS event_decoded,
                       ev.host AS event_host,
                       COALESCE(ev.user, '') AS event_user
                FROM trace_steps ts
                LEFT JOIN events ev ON ev.id = ts.event_id
                WHERE ts.trace_db_id IN ({placeholders})
                ORDER BY ts.trace_db_id ASC, ts.step_index ASC
                """,
                trace_ids,
            ).fetchall()
            nd_eids = sorted({int(s["event_id"]) for s in step_rows if s["event_id"] is not None})
            nd_by_ev_rule: Dict[Tuple[int, str], Tuple[int, str, str]] = {}
            nd_by_ev: Dict[int, List[Tuple[int, str, str]]] = {}
            if nd_eids:
                nph = ",".join("?" for _ in nd_eids)
                for fr in self.conn.execute(
                    f"SELECT event_id, rule_id, LOWER(severity) AS severity, category, tags_json FROM findings WHERE event_id IN ({nph})",
                    nd_eids,
                ).fetchall():
                    rk = SEVERITY_RANK.get(str(fr["severity"] or "low"), 1)
                    tup = (rk, str(fr["tags_json"] or "[]"), str(fr["category"] or ""))
                    nd_by_ev_rule[(int(fr["event_id"]), str(fr["rule_id"] or ""))] = tup
                    nd_by_ev.setdefault(int(fr["event_id"]), []).append(tup)
            steps_by_tid: Dict[int, List[Dict[str, object]]] = {}
            for s in step_rows:
                sd = dict(s)
                tid_k = int(sd.pop("trace_db_id"))
                ev_id_s = sd.pop("event_id", None)
                sd["event_user"] = _resolve_event_user(
                    sd.get("event_user"),
                    str(sd.get("event_text") or ""),
                    str(sd.get("event_decoded") or ""),
                )
                rid_s = str(sd.get("rule_id") or "")
                if ev_id_s is not None and (int(ev_id_s), rid_s) in nd_by_ev_rule:
                    sd.update(_attack_fields_from_rows([nd_by_ev_rule[(int(ev_id_s), rid_s)]]))
                elif ev_id_s is not None:
                    sd.update(_attack_fields_from_rows(nd_by_ev.get(int(ev_id_s), ())))
                else:
                    sd.update(_attack_fields_from_rows(()))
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

    def export_report(
        self,
        *,
        title: str = "Motlhala Case Graph",
        hosts: Sequence[str] = (),
        include_noise: bool = False,
        verified_only: bool = False,
    ) -> TraceReport:
        """Reconstruct a TraceReport from stored DB tables for CSV/Typst/Markdown/JSON export."""
        host_filter = _normalize_hosts(hosts=hosts)
        host_set = set(host_filter)
        noise_sql = "" if include_noise else "AND triage_status != 'noise'"
        ver_sql = "AND verified = 1" if verified_only else ""
        if host_filter:
            hph = ",".join("?" for _ in host_filter)
            ev_rows = self.conn.execute(
                f"SELECT * FROM events WHERE LOWER(host) IN ({hph}) {noise_sql} {ver_sql}", host_filter
            ).fetchall()
        else:
            ev_rows = self.conn.execute(f"SELECT * FROM events WHERE 1=1 {noise_sql} {ver_sql}").fetchall()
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
                user=_resolve_event_user(r["user"] if "user" in r.keys() else "", str(r["text"]), str(r["decoded_text"])),
                notes=str(r["notes"]),
                verified=bool(r["verified"]) if "verified" in r.keys() else False,
                verified_at=str(r["verified_at"] or "") if "verified_at" in r.keys() else "",
            )
            for r in ev_rows
        }

        ev_ov_rep: Dict[int, Tuple[Dict[str, object], str]] = {}
        for r in ev_rows:
            ov_r = _override_marker_fields(str(r["mitre_override"] or "")) if "mitre_override" in r.keys() else None
            if ov_r is not None:
                sev_r = str(r["severity_override"] or "") if "severity_override" in r.keys() else ""
                ev_ov_rep[int(r["id"])] = (ov_r, sev_r)

        f_rows = self.conn.execute(
            """
            SELECT f.* FROM findings f
            JOIN events e ON e.id = f.event_id
            ORDER BY (e.ts_epoch IS NULL) ASC, e.ts_epoch ASC, f.id ASC
            """
        ).fetchall()
        raw_findings: List[Finding] = []
        for idx, r in enumerate(f_rows, 1):
            ev = ev_map.get(int(r["event_id"]))
            if ev is None:
                continue
            raw_findings.append(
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
        if ev_ov_rep:
            by_ev_rep: Dict[int, List[Finding]] = {}
            findings = []
            for f in raw_findings:
                if f.event.event_id in ev_ov_rep:
                    by_ev_rep.setdefault(f.event.event_id, []).append(f)
                else:
                    findings.append(f)
            for eid_ov, (ov_d, sev_ov_s) in ev_ov_rep.items():
                if eid_ov in ev_map and not ov_d.get("cleared"):
                    findings.append(_build_override_finding(ev_map[eid_ov], ov_d, by_ev_rep.get(eid_ov, ()), severity_override=sev_ov_s))
        else:
            findings = raw_findings

        tags_by_ev_rule: Dict[Tuple[int, str], Tuple[str, ...]] = {}
        tags_by_ev: Dict[int, Tuple[str, ...]] = {}
        for f_obj in findings:
            if f_obj.event.event_id:
                tags_by_ev_rule[(f_obj.event.event_id, f_obj.rule_id)] = f_obj.tags
                prev_t = tags_by_ev.get(f_obj.event.event_id, ())
                if not prev_t and f_obj.tags:
                    tags_by_ev[f_obj.event.event_id] = f_obj.tags

        chains: List[EventChain] = []
        for tr in self.conn.execute("SELECT * FROM traces ORDER BY id ASC").fetchall():
            steps = self.conn.execute(
                "SELECT * FROM trace_steps WHERE trace_db_id = ? ORDER BY step_index ASC",
                (int(tr["id"]),),
            ).fetchall()
            if host_set:
                tr_host_match = str(tr["host"] or "").strip().lower() in host_set
                step_match = any(
                    st["event_id"] is not None and int(st["event_id"]) in ev_map for st in steps
                )
                if not tr_host_match and not step_match:
                    continue
            cnodes: List[ChainNode] = []
            for st in steps:
                ev_id = st["event_id"]
                ev = ev_map.get(int(ev_id)) if ev_id is not None else TraceEvent(
                    event_id=0, ts="", ts_epoch=None, host=str(tr["host"]), source="manual", file="manual", line_no=0, text=str(st["summary"]), user=_resolve_event_user("", str(st["summary"]))
                )
                if ev is None:
                    ev = TraceEvent(
                        event_id=0, ts="", ts_epoch=None, host=str(tr["host"]), source="manual", file="manual", line_no=0, text=str(st["summary"]), user=_resolve_event_user("", str(st["summary"]))
                    )
                st_rid = str(st["rule_id"])
                st_tags: Tuple[str, ...] = ()
                if ev_id is not None:
                    st_tags = tags_by_ev_rule.get((int(ev_id), st_rid)) or tags_by_ev.get(int(ev_id), ())
                cnodes.append(
                    ChainNode(
                        step_index=int(st["step_index"]),
                        stage=str(st["stage"]),
                        event=ev,
                        category=str(tr["kind"]),
                        rule_id=st_rid,
                        severity=str(st["severity"]),
                        summary=str(st["summary"]),
                        tags=st_tags,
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
                elif method == "list_hosts":
                    result = db.list_hosts(include_noise=bool(params.get("include_noise", False)))
                elif method == "set_host_os":
                    res_os = db.set_host_os(
                        str(params.get("host") or ""),
                        str(params.get("os_type") or ""),
                    )
                    result = {
                        **res_os,
                        "hosts": db.list_hosts(include_noise=bool(params.get("include_noise", False))),
                    }
                elif method == "summary":
                    result = db.get_graph_summary(
                        hosts=params.get("hosts") or (),
                        include_noise=bool(params.get("include_noise", False)),
                    )
                elif method == "list_nodes":
                    lim_raw = params.get("limit")
                    result = db.list_nodes(
                        node_type=str(params.get("node_type") or ""),
                        query=str(params.get("query") or ""),
                        hosts=params.get("hosts") or (),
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
                elif method == "list_events":
                    result = db.list_events(
                        query=str(params.get("query") or ""),
                        host=str(params.get("host") or ""),
                        hosts=params.get("hosts") or (),
                        mitre_filter=str(params.get("mitre_filter") or ""),
                        findings_only=bool(params.get("findings_only", False)),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                        limit=int(params.get("limit", 500)),
                        offset=int(params.get("offset", 0)),
                    )
                elif method == "mitre_breakdown":
                    result = db.get_mitre_breakdown(
                        hosts=params.get("hosts") or (),
                        include_noise=bool(params.get("include_noise", False)),
                    )
                elif method == "connections_enum":
                    result = db.get_connections_and_enum(
                        hosts=params.get("hosts") or (),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                    )
                elif method == "db_queries":
                    result = db.get_db_queries(
                        hosts=params.get("hosts") or (),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                    )
                elif method == "mitre_catalog":
                    result = mitre_attack.list_attack_catalog()
                elif method == "event_leadup":
                    result = db.get_event_leadup(
                        int(params["event_id"]),
                        lookback_seconds=float(params.get("lookback_seconds", 86400.0)),
                        max_steps=int(params.get("max_steps", 80)),
                        include_noise=bool(params.get("include_noise", False)),
                    )
                elif method == "event_detail":
                    result = db.get_event_detail(int(params["event_id"]))
                elif method == "update_event":
                    result = db.update_event_attributes(
                        int(params["event_id"]),
                        triage_status=str(params["triage_status"]) if params.get("triage_status") is not None else None,
                        severity_override=str(params["severity_override"]) if params.get("severity_override") is not None else None,
                        mitre_override=str(params["mitre_override"]) if params.get("mitre_override") is not None else None,
                        verified=bool(params["verified"]) if params.get("verified") is not None else None,
                        notes=str(params["notes"]) if params.get("notes") is not None else None,
                        host=str(params["host"]) if params.get("host") is not None else None,
                        source=str(params["source"]) if params.get("source") is not None else None,
                    )
                elif method == "set_events_triage":
                    raw_ids = params.get("event_ids") or []
                    result = db.set_events_triage(
                        [int(x) for x in raw_ids if x is not None],
                        str(params.get("triage_status") or "active"),
                    )
                elif method == "set_events_verified":
                    raw_ids = params.get("event_ids") or []
                    result = db.set_events_verified(
                        [int(x) for x in raw_ids if x is not None],
                        bool(params.get("verified", True)),
                    )
                elif method == "update_events_bulk":
                    raw_ids = params.get("event_ids") or []
                    result = db.update_events_bulk(
                        [int(x) for x in raw_ids if x is not None],
                        triage_status=str(params["triage_status"]) if params.get("triage_status") is not None else None,
                        severity_override=str(params["severity_override"]) if params.get("severity_override") is not None else None,
                        mitre_override=str(params["mitre_override"]) if params.get("mitre_override") is not None else None,
                        verified=bool(params["verified"]) if params.get("verified") is not None else None,
                        notes=str(params["notes"]) if params.get("notes") is not None else None,
                    )
                elif method == "delete_events":
                    raw_ids = params.get("event_ids") or []
                    result = db.delete_events([int(x) for x in raw_ids if x is not None])
                elif method == "list_rebuilt_files":
                    result = db.list_rebuilt_files(
                        hosts=params.get("hosts") or (),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                    )
                elif method == "export_rebuilt_files":
                    result = db.export_rebuilt_files(
                        str(params.get("out_dir") or "rebuilt_files"),
                        hosts=params.get("hosts") or (),
                        selected_keys=params.get("selected_keys") or (),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                    )
                elif method == "csv_columns":
                    result = {k: list(v) for k, v in trace_report.CSV_COLUMN_SCHEMAS.items()}
                elif method == "export_extract":
                    eids_raw = params.get("event_ids") or []
                    eids_list = [int(x) for x in eids_raw if x is not None]
                    ev_id_raw = params.get("event_id")
                    node_id_raw = params.get("node_id")
                    result = db.export_extract(
                        scope=str(params.get("scope") or "leadup"),
                        fmt=str(params.get("format") or "typst"),
                        out_path=str(params.get("path") or ""),
                        event_id=int(ev_id_raw) if ev_id_raw is not None else None,
                        event_ids=eids_list,
                        node_id=int(node_id_raw) if node_id_raw is not None else None,
                        include_decoded=bool(params.get("include_decoded", True)),
                        include_cards=bool(params.get("include_cards", True)),
                        include_table=bool(params.get("include_table", True)),
                        include_mitre=bool(params.get("include_mitre", True)),
                        include_notes=bool(params.get("include_notes", True)),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                        hosts=params.get("hosts") or (),
                        title=str(params.get("title") or ""),
                        csv_columns=params.get("csv_columns") or None,
                    )
                elif method == "export_iocs":
                    raw_types = params.get("ioc_types") or []
                    if isinstance(raw_types, str):
                        type_list = [raw_types]
                    else:
                        type_list = [str(x) for x in raw_types if x is not None]
                    result = db.export_iocs_csv(
                        type_list,
                        str(params.get("path") or ""),
                        unique=bool(params.get("unique", False)),
                        findings_only=bool(params.get("findings_only", False)),
                        mitre_filter=str(params.get("mitre_filter") or ""),
                        query=str(params.get("query") or ""),
                        host=str(params.get("host") or ""),
                        hosts=params.get("hosts") or (),
                        redact_creds=bool(params.get("redact_creds", False)),
                        include_decoded=bool(params.get("include_decoded", True)),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                        csv_columns=params.get("csv_columns") or None,
                    )
                elif method == "export_outputs":
                    fmt = str(params.get("format") or "csv").lower()
                    out_p = str(params.get("path") or f"motlhala_case.{fmt}")
                    rep = db.export_report(
                        title=str(params.get("title") or "Motlhala Case Graph"),
                        hosts=params.get("hosts") or (),
                        include_noise=bool(params.get("include_noise", False)),
                        verified_only=bool(params.get("verified_only", False)),
                    )
                    if fmt == "csv":
                        trace_report.write_trace_csv(rep, out_p, columns=params.get("csv_columns") or None)
                    elif fmt == "pdf":
                        with tempfile.TemporaryDirectory(prefix="motlhala_pdf_") as tmp_dir:
                            tmp_typ = os.path.join(tmp_dir, "case.typ")
                            trace_report.write_typst_diagram(rep, tmp_typ)
                            ok, msg = trace_report.compile_typst_file(tmp_typ, out_format="pdf", out_path=out_p)
                            if not ok:
                                raise ValueError(msg)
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
