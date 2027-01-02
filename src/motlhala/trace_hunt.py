"""IOC extraction, sequence correlation, and backward provenance tracer (`motlhala trace`)."""

from __future__ import annotations

import argparse
import bz2
from collections import defaultdict
from datetime import datetime, tzinfo
import gzip
import ipaddress
import lzma
import os
import re
import shutil
import subprocess
import sys
from typing import Dict, List, Optional, Sequence, Set, Tuple

from . import csv_utils, log_hunt, mitre_attack, payloads, trace_creds, trace_db, trace_enum, trace_rebuild, trace_report, trace_rules
from .progress import ProgressReporter, format_bytes
from .trace_rules import (
    SEVERITY_RANK,
    ChainNode,
    EventChain,
    Finding,
    FindingRule,
    RuleRegistry,
    SequenceRule,
    SequenceStep,
    TraceEvent,
    TraceReport,
    build_default_registry,
)

_STRUCTURED_EXTS: Tuple[str, ...] = (
    ".csv",
    ".tsv",
    ".json",
    ".jsonl",
    ".ndjson",
)

_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$", re.IGNORECASE)
_DURATION_MULT: Dict[str, float] = {"": 1.0, "s": 1.0, "m": 60.0, "h": 3600.0, "d": 86400.0}

# Entity extraction regexes
_RE_IPV4 = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_RE_URL_HOST = re.compile(r"https?://(?:[^/@\s]+@)?([A-Za-z0-9.-]+\.[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})(?::\d+)?")
_RE_USER_AT_HOST = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}|(?:\d{1,3}\.){3}\d{1,3})\b")
_RE_REMOTE_CMD_HOST = re.compile(
    r"\b(?:ssh|scp|sftp|telnet|nmap|psql|mysql|mariadb|ping)\s+(?:-[^\s]+\s+)*"
    r"(?:[A-Za-z0-9._%+-]+@)?([A-Za-z0-9][A-Za-z0-9.-]{1,62})(?=$|[\s:/;&|])",
    re.IGNORECASE,
)
_RE_HOST_FLAG = re.compile(r"(?:--host[=\s]+|\s-h\s+)([A-Za-z0-9.-]+)", re.IGNORECASE)
_RE_UNC_HOST = re.compile(r"\\\\([A-Za-z0-9.-]+)\\")
_RE_DEV_TCP_HOST = re.compile(r"/dev/(?:tcp|udp)/([A-Za-z0-9.-]+)/\d+", re.IGNORECASE)
_RE_URL = re.compile(r"\b((?:https?|s?ftp|tftp|ldaps?|postgres(?:ql)?|mysql)://[^\s'\"<>)\]]+)", re.IGNORECASE)
_RE_STANDALONE_FQDN = re.compile(
    r"(?<![A-Za-z0-9_./\\-])"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9_-])"
)

CANONICAL_IOC_TYPES: Tuple[str, ...] = ("fqdn", "ip", "url", "host", "cred", "cred_access", "artifact")
IOC_TYPE_ALIASES: Dict[str, Tuple[str, ...]] = {
    "fqdn": ("fqdn",),
    "fqdns": ("fqdn",),
    "domain": ("fqdn",),
    "domains": ("fqdn",),
    "ip": ("ip",),
    "ips": ("ip",),
    "ipv4": ("ip",),
    "ipv6": ("ip",),
    "url": ("url",),
    "urls": ("url",),
    "host": ("host",),
    "hosts": ("host",),
    "cred": ("cred",),
    "creds": ("cred",),
    "credential": ("cred",),
    "credentials": ("cred",),
    "cred_access": ("cred_access",),
    "credential_access": ("cred_access",),
    "credentials_access": ("cred_access",),
    "artifact": ("artifact",),
    "artifacts": ("artifact",),
    "file": ("artifact",),
    "files": ("artifact",),
    "network": ("fqdn", "ip", "url"),
    "all": CANONICAL_IOC_TYPES,
}

_NET_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NET_TEST_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)


def classify_ip_scope(value: str) -> str:
    """Classify an IP address as internet-exposed (public/test-net) or internal."""
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except ValueError:
        return ""
    if ip.is_loopback:
        return "internal (loopback)"
    if ip.is_link_local:
        return "internal (link-local)"
    if ip.is_multicast:
        return "internal (multicast)"
    if ip.is_unspecified:
        return "internal (unspecified)"
    if isinstance(ip, ipaddress.IPv4Address) and ip in _NET_CGNAT:
        return "internal (cgnat)"
    if any(ip in net for net in _NET_TEST_NETS):
        return "internet (test-net)"
    if ip.is_global:
        return "internet (public)"
    if ip.is_private:
        return "internal (private)"
    return "internal (reserved)"

_NON_FQDN_EXTS: Set[str] = {
    "py", "sh", "ps1", "bat", "cmd", "exe", "dll", "sys", "so", "dylib", "bin", "elf",
    "js", "ts", "mjs", "cjs", "jsx", "tsx", "php", "rb", "pl", "go", "rs", "c", "h",
    "cpp", "hpp", "java", "class", "jar", "war", "cs", "vbs", "vbe", "hta", "sct",
    "wsf", "msi", "inf", "cpl", "log", "txt", "csv", "tsv", "json", "jsonl", "yml",
    "yaml", "xml", "html", "htm", "css", "md", "typ", "pdf", "sql", "db", "sqlite",
    "conf", "cfg", "ini", "env", "properties", "toml", "zip", "gz", "tgz", "bz2",
    "xz", "tar", "rar", "7z", "pem", "key", "pub", "crt", "cer", "pfx", "p12", "ppk",
    "kdbx", "dmp", "dit", "bak", "tmp", "old", "save", "service", "timer", "socket",
    "target", "plist", "lock", "pid", "sock", "out", "err", "doc", "docx", "xls",
    "xlsx", "png", "jpg", "jpeg", "svg", "gif", "ico", "pcap", "pcapng", "evtx",
    "localdomain", "localhost",
}

_NON_FQDN_PREFIXES: Tuple[str, ...] = (
    "system.", "microsoft.", "net.", "io.", "os.", "sys.", "runtime.", "process.",
    "wscript.", "win32_", "convert.", "console.", "socket.", "child_process.",
    "subprocess.", "network.", "tcpclient.", "streamreader.", "webclient.",
)

_RE_DOMAIN_USER_PASS_HOST = re.compile(
    r"\b([A-Za-z0-9_.-]+[\\/][A-Za-z0-9_.-]+:[^\s@/:]{2,}@[A-Za-z0-9.-]+)"
)
_RE_USER_PASS_HOST = re.compile(
    r"\b([A-Za-z0-9._%+-]+:[^\s@/:]{2,}@(?:[A-Za-z0-9.-]+|(?:\d{1,3}\.){3}\d{1,3}))"
)
_RE_ENV_CRED = re.compile(r"\b((?:PGPASSWORD|MYSQL_PWD|SSHPASS)\s*=\s*['\"]?[^\s'\";&|]+)")
_RE_SSHPASS_FLAG = re.compile(r"\bsshpass\s+-p\s*(['\"]?[^\s'\";&|]+)", re.IGNORECASE)
_RE_LONG_PASS_FLAG = re.compile(r"(--password(?:=|\s+)['\"]?[^\s'\";&|]+)", re.IGNORECASE)
_RE_DB_SHORT_PASS = re.compile(r"\b(?:mysql|mariadb|mysqldump)\b[^\n]*?\s(-p[^\s'\";&|]{2,})", re.IGNORECASE)
_RE_AUTH_HEADER = re.compile(r"\b(Authorization:\s*(?:Basic|Bearer)\s+[A-Za-z0-9._~+/=-]+)", re.IGNORECASE)
_RE_API_KEY_HEADER = re.compile(r"\b(X-API-Key:\s*[A-Za-z0-9._-]+)", re.IGNORECASE)
_RE_CURL_USER = re.compile(r"\b(?:curl|wget)\b[^\n]*?\s(?:-u|--user)[=\s]+(['\"]?[^\s'\"]+:[^\s'\"]+)", re.IGNORECASE)
_RE_KV_SECRET = re.compile(
    r"\b((?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?(?!(?:\*{3,}|<REDACTED>|REDACTED|null\b|none\b|true\b|false\b|empty\b|required\b|invalid\b|incorrect\b|expired\b|changed\b|failed\b|denied\b))[^\s'\",;&|]{3,})",
    re.IGNORECASE,
)
_RE_NTLM_HASH = re.compile(r"\s-H\s+((?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32})\b")

USER_CSV_CANDIDATES: Tuple[str, ...] = (
    "user",
    "username",
    "user_name",
    "accountname",
    "account_name",
    "initiatingprocessaccountname",
    "targetusername",
    "subjectusername",
    "account",
    "actor",
    "logonaccount",
    "logonuser",
    "user.name",
    "principal",
    "uid_name",
    "su_user",
)

_USER_STOP_WORDS: Set[str] = {
    "-",
    "null",
    "none",
    "n/a",
    "unknown",
    "true",
    "false",
    "agent",
    "id",
    "pass",
    "password",
    "name",
    "bin",
    "http",
    "https",
    "localhost",
    "invalid",
    "user",
    "users",
}

_RE_USER_SUDO = re.compile(
    r"sudo(?:\[\d+\])?:\s+([A-Za-z_][A-Za-z0-9_.-]{0,31})\s*:\s*(?:TTY=|PWD=|USER=|COMMAND=)",
    re.IGNORECASE,
)
_RE_USER_SU = re.compile(
    r"\bsu(?:\[\d+\])?:\s+\(to\s+[A-Za-z0-9_.-]{1,64}\)\s+([A-Za-z0-9_.-]{1,64})\b",
    re.IGNORECASE,
)
_RE_USER_SSH_AUTH = re.compile(
    r"(?:Accepted|Failed)\s+\S+\s+for\s+(?:invalid\s+user\s+)?([A-Za-z0-9_.-]{1,64})\s+from\b",
    re.IGNORECASE,
)
_RE_USER_PAM_SESSION = re.compile(
    r"session\s+(?:opened|closed)\s+for\s+user\s+([A-Za-z0-9_.-]{1,64})\b",
    re.IGNORECASE,
)
_RE_USER_KV = re.compile(
    r"(?<![A-Za-z0-9_-])"
    r"(?:InitiatingProcessAccountName|AccountName|TargetUserName|SubjectUserName|"
    r"UserName|user_name|account_name|logon_user|logon_account|SUDO_USER|RUSER|"
    r"AUID|euid_name|actor|username|user)"
    r"\s*[=:]\s*"
    r"(?:\"([^\"\r\n]{1,64})\"|'([^'\r\n]{1,64})'|"
    r"((?:NT\s+AUTHORITY|BUILTIN)\\(?:NETWORK\s+SERVICE|LOCAL\s+SERVICE|SYSTEM|[A-Za-z0-9_.\-]{1,32}))|"
    r"([^\s,;|\"'<>]{1,64}))",
    re.IGNORECASE,
)
_RE_USER_UID_NAME = re.compile(r"\buid=\d+\(([A-Za-z0-9_.-]{1,64})\)")
_RE_USER_SUDO_FLAG = re.compile(r"\b(?:sudo|su)\s+-u\s+([A-Za-z_][A-Za-z0-9_.-]{0,31})\b")
_RE_USER_SSH_CLI = re.compile(r"\b(?:ssh|scp|sftp|rsync)\b[^\n;|&]*?\b([A-Za-z_][A-Za-z0-9_.-]{0,31})@[A-Za-z0-9_.-]+", re.IGNORECASE)
_RE_USER_DB_CLI = re.compile(
    r"\b(?:mysql|psql|sqlcmd|impacket-\w+|psexec\.py|wmiexec\.py|smbexec\.py|secretsdump\.py)\b"
    r"[^\n;|&]*?(?:-u|--user|-U)\s+['\"]?([A-Za-z0-9_.\-\\$]{1,64})['\"]?",
    re.IGNORECASE,
)
_RE_WIN_DRIVE_PATH = re.compile(r"^[A-Za-z]:\\")
_RE_BUILTIN_SPACE_USER = re.compile(r"^(?:NT\s+AUTHORITY|BUILTIN)\\", re.IGNORECASE)


def _clean_extracted_user(val: str) -> str:
    s = (val or "").strip().strip("\"'[](),;")
    if not s:
        return ""
    if ":" in s or "/" in s or "@" in s:
        return ""
    if _RE_WIN_DRIVE_PATH.match(s):
        return ""
    if " " in s and not _RE_BUILTIN_SPACE_USER.match(s):
        return ""
    if s.isdigit():
        return ""
    if s.lower() in _USER_STOP_WORDS:
        return ""
    return s


def _extract_user_single(text: str) -> str:
    if not text:
        return ""
    for pat in (_RE_USER_SUDO, _RE_USER_SU, _RE_USER_SSH_AUTH, _RE_USER_PAM_SESSION):
        m = pat.search(text)
        if m:
            u = _clean_extracted_user(m.group(1))
            if u:
                return u
    for m in _RE_USER_KV.finditer(text):
        raw_val = m.group(1) or m.group(2) or m.group(3) or m.group(4) or ""
        u = _clean_extracted_user(raw_val)
        if u:
            return u
    m = _RE_USER_UID_NAME.search(text)
    if m:
        u = _clean_extracted_user(m.group(1))
        if u:
            return u
    for pat in (_RE_USER_SUDO_FLAG, _RE_USER_SSH_CLI, _RE_USER_DB_CLI):
        m = pat.search(text)
        if m:
            u = _clean_extracted_user(m.group(1))
            if u:
                return u
    return ""


def extract_user_from_text(text: str, decoded_text: str = "") -> str:
    """Best-effort extraction of username/account from raw or decoded log text."""
    found = _extract_user_single(text)
    if found:
        return found
    if decoded_text:
        return _extract_user_single(decoded_text)
    return ""

_RE_ARTIFACT = re.compile(
    r"(?:(?:/[A-Za-z0-9._-]+)+(?:\.[A-Za-z0-9_-]{1,10})?|"
    r"\b[A-Za-z0-9._-]+\.(?:py|sh|ps1|bat|exe|elf|bin|pl|rb|php|jar|war|"
    r"zip|tar\.gz|tgz|tar\.bz2|tar\.xz|7z|gz|env|conf|cfg|ini|yml|yaml|json|xml|key|pem|pfx|kdbx)\b|"
    r"\.(?:env|pgpass|netrc|my\.cnf|git-credentials|bash_history|zsh_history)\b)",
    re.IGNORECASE,
)
_RE_ARCHIVE = re.compile(r"([A-Za-z0-9._/-]+\.(?:zip|tar\.gz|tgz|tar\.bz2|tar\.xz|tar|7z|gz))\b", re.IGNORECASE)

# Hosts/tokens to ignore during host extraction
_IGNORED_HOSTS: Set[str] = {
    "localhost",
    "localhost.localdomain",
    "0.0.0.0",
    "255.255.255.255",
    "dev",
    "tmp",
    "etc",
    "var",
    "usr",
    "opt",
    "root",
    "home",
}


def parse_duration_seconds(spec: str) -> float:
    """Parse a duration string such as '30s', '15m', '6h', '24h', '7d', or raw seconds."""
    m = _DURATION_RE.match(spec or "")
    if not m:
        raise ValueError(f"Invalid duration {spec!r}; use formats like 30s, 15m, 6h, 24h, 7d, or seconds")
    return float(m.group(1)) * _DURATION_MULT[m.group(2).lower()]


def _dedupe_preserve(items: Sequence[str]) -> List[str]:
    seen: Set[str] = set()
    out: List[str] = []
    for item in items:
        clean = item.strip()
        if clean and clean not in seen:
            seen.add(clean)
            out.append(clean)
    return out


def _is_valid_remote_host(cand: str, exclude_host: str = "") -> bool:
    h = cand.strip().strip(".,;:()[]{}'\"").lower()
    if not h or h in _IGNORED_HOSTS:
        return False
    if exclude_host and h == exclude_host.strip().lower():
        return False
    if h.startswith("-"):
        return False
    try:
        ip = ipaddress.ip_address(h)
        if ip.is_loopback or ip.is_unspecified or ip.is_multicast:
            return False
        return True
    except ValueError:
        pass
    # Must look like a hostname/FQDN (contains dot or reasonable short hostname in remote cmd context)
    if "/" in h or "\\" in h:
        return False
    return bool(re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$", h))


def extract_hosts_from_text(text: str, *, exclude_host: str = "") -> List[str]:
    """Extract remote IPv4 addresses and hostnames referenced in a command or log line."""
    found: List[str] = []
    for pat in (_RE_IPV4, _RE_URL_HOST, _RE_USER_AT_HOST, _RE_HOST_FLAG, _RE_UNC_HOST, _RE_DEV_TCP_HOST):
        for m in pat.finditer(text):
            cand = m.group(1)
            if _is_valid_remote_host(cand, exclude_host=exclude_host):
                found.append(cand.strip(".,;:()[]{}'\""))
    for m in _RE_REMOTE_CMD_HOST.finditer(text):
        cand = m.group(1)
        if cand.lower() in ("true", "false", "null", "none", "echo", "cat", "grep"):
            continue
        if _is_valid_remote_host(cand, exclude_host=exclude_host) and ("." in cand or not cand.isdigit()):
            # Avoid grabbing bare command flags/subcommands or file names with script extensions
            if cand.lower().endswith((".py", ".sh", ".log", ".txt", ".csv", ".json", ".sql", ".conf")):
                continue
            found.append(cand.strip(".,;:()[]{}'\""))
    return _dedupe_preserve(found)


def parse_ioc_types(specs: Sequence[str]) -> Tuple[str, ...]:
    """Parse repeatable/comma-separated IOC type names into canonical unique types."""
    out: List[str] = []
    seen: Set[str] = set()
    for raw in specs:
        for tok in str(raw or "").split(","):
            key = tok.strip().lower()
            if not key:
                continue
            mapped = IOC_TYPE_ALIASES.get(key)
            if mapped is None:
                valid = ", ".join((*CANONICAL_IOC_TYPES, "network", "all"))
                raise ValueError(f"Unknown IOC type {tok.strip()!r}; choose from: {valid}")
            for canon in mapped:
                if canon not in seen:
                    seen.add(canon)
                    out.append(canon)
    return tuple(out)


def _is_ip_literal(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _is_plausible_fqdn(cand: str, *, strict: bool = False, exclude_host: str = "") -> bool:
    raw = cand.strip().strip(".,;:()[]{}'\"")
    low = raw.lower()
    if not low or "." not in low or _is_ip_literal(low):
        return False
    if exclude_host and low == exclude_host.strip().lower():
        return False
    if low in _IGNORED_HOSTS or low.startswith(_NON_FQDN_PREFIXES):
        return False
    parts = low.split(".")
    if len(parts) < 2 or any(not p for p in parts):
        return False
    tld = parts[-1]
    if tld in _NON_FQDN_EXTS or not tld.isalpha() or len(tld) < 2:
        return False
    if strict:
        raw_tld = raw.split(".")[-1]
        # Reject camelCase / code-member tokens like .TCPClient, .GetStream, .Shell, .Run
        if any(c.isupper() for c in raw_tld) and not raw.isupper():
            return False
        if any(c.isupper() for c in raw[:-len(raw_tld)]) and not raw.isupper():
            return False
    return bool(re.match(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$", low))


def extract_urls_from_text(text: str) -> List[str]:
    """Extract outbound HTTP/FTP/DB/LDAP URLs from event text."""
    hits: List[str] = []
    for m in _RE_URL.finditer(text or ""):
        val = m.group(1).strip().rstrip(".,;:'\"")
        if val:
            hits.append(val)
    return _dedupe_preserve(hits)


def extract_typed_network_iocs(text: str, *, exclude_host: str = "") -> Dict[str, List[str]]:
    """Classify network IOCs in text into `ip`, `fqdn`, `host` (short remote names), and `url`."""
    ips: List[str] = []
    fqdns: List[str] = []
    hosts: List[str] = []
    urls = extract_urls_from_text(text)

    for h in extract_hosts_from_text(text, exclude_host=exclude_host):
        clean = h.strip().strip(".,;:()[]{}'\"")
        if _is_ip_literal(clean):
            ips.append(clean)
        elif _is_plausible_fqdn(clean, strict=False, exclude_host=exclude_host):
            fqdns.append(clean)
        elif "." not in clean:
            hosts.append(clean)

    for m in _RE_STANDALONE_FQDN.finditer(text or ""):
        cand = m.group(1)
        if _is_plausible_fqdn(cand, strict=True, exclude_host=exclude_host):
            fqdns.append(cand)

    return {
        "ip": _dedupe_preserve(ips),
        "fqdn": _dedupe_preserve(fqdns),
        "host": _dedupe_preserve(hosts),
        "url": urls,
    }


def extract_ioc_rows(
    events: Sequence[TraceEvent],
    findings: Sequence[Finding],
    ioc_types: Sequence[str],
    *,
    unique: bool = False,
    findings_only: bool = False,
    redact_creds: bool = False,
    include_decoded: bool = True,
) -> List[Dict[str, object]]:
    """Extract selective IOCs (fqdn, ip, url, host, cred, artifact) enriched with timestamps & MITRE ATT&CK."""
    wanted = parse_ioc_types(ioc_types)
    if not wanted:
        return []
    wanted_set = set(wanted)

    by_event: Dict[int, List[Finding]] = defaultdict(list)
    for f in findings:
        by_event[f.event.event_id].append(f)

    occurrences: List[Dict[str, object]] = []
    stats: Dict[Tuple[str, str], Dict[str, object]] = {}

    for ev in events:
        ev_findings = by_event.get(ev.event_id, [])
        if findings_only and not ev_findings:
            continue

        top_f = max(ev_findings, key=lambda x: SEVERITY_RANK.get(x.severity, 1)) if ev_findings else None
        merged_tags: List[str] = []
        seen_tags: Set[str] = set()
        chain_ids: List[str] = []
        ent_hosts: List[str] = []
        ent_creds: List[str] = []
        ent_arts: List[str] = []
        for ef in sorted(ev_findings, key=lambda x: SEVERITY_RANK.get(x.severity, 1), reverse=True):
            for t in ef.tags:
                if t not in seen_tags:
                    seen_tags.add(t)
                    merged_tags.append(t)
            for cid in ef.chain_ids:
                if cid and cid not in chain_ids:
                    chain_ids.append(cid)
            ent_hosts.extend(ef.entities.get("hosts", []))
            ent_creds.extend(ef.entities.get("creds", []))
            ent_arts.extend(ef.entities.get("artifacts", []))

        scan_text = ev.searchable_text if include_decoded else ev.text
        net_iocs = extract_typed_network_iocs(scan_text, exclude_host=ev.host) if (wanted_set & {"fqdn", "ip", "url", "host"}) else {}
        if net_iocs and ent_hosts:
            for h in ent_hosts:
                clean_h = h.strip().strip(".,;:()[]{}'\"")
                if not _is_valid_remote_host(clean_h, exclude_host=ev.host):
                    continue
                if _is_ip_literal(clean_h):
                    net_iocs["ip"].append(clean_h)
                elif _is_plausible_fqdn(clean_h, strict=False, exclude_host=ev.host):
                    net_iocs["fqdn"].append(clean_h)
                elif "." not in clean_h:
                    net_iocs["host"].append(clean_h)

        found_pairs: List[Tuple[str, str]] = []
        seen_pairs: Set[Tuple[str, str]] = set()

        def _add_pair(itype: str, ival: str) -> None:
            clean = ival.strip()
            if not clean:
                return
            norm_k = (itype, clean.lower())
            if norm_k not in seen_pairs:
                seen_pairs.add(norm_k)
                found_pairs.append((itype, clean))

        wanted_set = set(wanted)
        emitted_cred_vals: Set[str] = set()
        for itype in wanted:
            if itype in ("fqdn", "ip", "url", "host"):
                for v in _dedupe_preserve(net_iocs.get(itype, [])):
                    _add_pair(itype, v)
            elif itype == "cred":
                creds = _dedupe_preserve(ent_creds + extract_creds_from_text(scan_text, redact=redact_creds))
                for v in creds:
                    emitted_cred_vals.add(v.strip().lower())
                    _add_pair("cred", v)
            elif itype == "cred_access":
                if "cred" not in wanted_set:
                    creds = _dedupe_preserve(ent_creds + extract_creds_from_text(scan_text, redact=redact_creds))
                    for v in creds:
                        _add_pair("cred_access", v)
                for ef in ev_findings:
                    if ef.category in ("credential_access", "compromised_cred"):
                        val = (ef.matched_text or ef.rule_name).strip()
                        val_low = val.lower()
                        is_dup = "cred" in wanted_set and (
                            val_low in emitted_cred_vals
                            or (
                                ef.category == "compromised_cred"
                                and any(cv and cv in val_low for cv in emitted_cred_vals)
                            )
                        )
                        if val and not is_dup:
                            _add_pair("cred_access", val)
            elif itype == "artifact":
                arts = _dedupe_preserve(ent_arts + extract_artifacts_from_text(scan_text))
                for v in arts:
                    _add_pair("artifact", v)

        if not found_pairs:
            continue

        cat = top_f.category if top_f else ""
        sev = top_f.severity if top_f else "info"
        sev_rank = SEVERITY_RANK.get(sev, 0)
        rid = top_f.rule_id if top_f else ""
        rname = top_f.rule_name if top_f else ""
        att_tactics = mitre_attack.format_attack_tactics(merged_tags, category=cat) if merged_tags else ""
        att_labeled = mitre_attack.format_attack_labeled(merged_tags, category=cat) if merged_tags else ""
        att_urls = mitre_attack.format_attack_urls(merged_tags) if merged_tags else ""
        chains_str = "; ".join(chain_ids)

        for itype, ival in found_pairs:
            s_key = (itype, ival.lower())
            st = stats.get(s_key)
            ip_scope_val = classify_ip_scope(ival) if itype == "ip" else ""
            if st is None:
                st = {
                    "ioc_type": itype,
                    "ioc_value": ival,
                    "ip_scope": ip_scope_val,
                    "first_seen": ev.ts,
                    "last_seen": ev.ts,
                    "hit_count": 0,
                    "max_severity": sev,
                    "max_rank": sev_rank,
                    "verified": bool(ev.verified),
                    "source_hosts": [],
                    "users": [],
                    "rules": [],
                    "tags": [],
                    "primary_cat": cat,
                    "chain_ids": [],
                    "sample_event": ev.text,
                    "sample_decoded": ev.decoded_text if include_decoded else "",
                    "sample_file": ev.file,
                    "sample_line_no": ev.line_no,
                }
                stats[s_key] = st
            st["hit_count"] = int(st["hit_count"]) + 1
            if ev.verified:
                st["verified"] = True
            if ev.ts:
                if not st["first_seen"] or ev.ts < str(st["first_seen"]):
                    st["first_seen"] = ev.ts
                if not st["last_seen"] or ev.ts > str(st["last_seen"]):
                    st["last_seen"] = ev.ts
            if sev_rank > int(st["max_rank"]):
                st["max_rank"] = sev_rank
                st["max_severity"] = sev
                if cat:
                    st["primary_cat"] = cat
            if ev.host and ev.host not in st["source_hosts"]:  # type: ignore[operator]
                st["source_hosts"].append(ev.host)  # type: ignore[union-attr]
            if ev.user and ev.user not in st["users"]:  # type: ignore[operator]
                st["users"].append(ev.user)  # type: ignore[union-attr]
            if rid and rid not in st["rules"]:  # type: ignore[operator]
                st["rules"].append(rid)  # type: ignore[union-attr]
            for t in merged_tags:
                if t not in st["tags"]:  # type: ignore[operator]
                    st["tags"].append(t)  # type: ignore[union-attr]
            for cid in chain_ids:
                if cid not in st["chain_ids"]:  # type: ignore[operator]
                    st["chain_ids"].append(cid)  # type: ignore[union-attr]

            occurrences.append(
                {
                    "ts": ev.ts,
                    "ioc_type": itype,
                    "ioc_value": ival,
                    "ip_scope": ip_scope_val,
                    "_key": s_key,
                    "source_host": ev.host,
                    "user": ev.user,
                    "source": ev.source,
                    "severity": sev,
                    "attribution": "analyst_verified" if ev.verified else "automated",
                    "rule_id": rid,
                    "rule_name": rname,
                    "mitre_tactics": att_tactics,
                    "mitre_techniques": att_labeled,
                    "mitre_urls": att_urls,
                    "chain_ids": chains_str,
                    "event_text": ev.text,
                    "decoded_text": ev.decoded_text if include_decoded else "",
                    "file": ev.file,
                    "line_no": ev.line_no,
                }
            )

    if unique:
        out_u: List[Dict[str, object]] = []
        for st in stats.values():
            tags_u = list(st["tags"])  # type: ignore[arg-type]
            cat_u = str(st["primary_cat"])
            out_u.append(
                {
                    "ioc_type": str(st["ioc_type"]),
                    "ioc_value": str(st["ioc_value"]),
                    "ip_scope": str(st.get("ip_scope") or ""),
                    "first_seen": str(st["first_seen"] or ""),
                    "last_seen": str(st["last_seen"] or ""),
                    "hit_count": int(st["hit_count"]),
                    "max_severity": str(st["max_severity"]),
                    "attribution": "analyst_verified" if st.get("verified") else "automated",
                    "source_hosts": "; ".join(st["source_hosts"]),  # type: ignore[arg-type]
                    "users": "; ".join(st["users"]),  # type: ignore[arg-type]
                    "rules": "; ".join(st["rules"]),  # type: ignore[arg-type]
                    "mitre_tactics": mitre_attack.format_attack_tactics(tags_u, category=cat_u) if tags_u else "",
                    "mitre_techniques": mitre_attack.format_attack_labeled(tags_u, category=cat_u) if tags_u else "",
                    "mitre_urls": mitre_attack.format_attack_urls(tags_u) if tags_u else "",
                    "chain_ids": "; ".join(st["chain_ids"]),  # type: ignore[arg-type]
                    "sample_event": str(st["sample_event"]),
                    "sample_decoded": str(st["sample_decoded"]),
                    "sample_file": str(st["sample_file"]),
                    "sample_line_no": st["sample_line_no"],
                }
            )
        out_u.sort(key=lambda r: (str(r["first_seen"]) or "9999", str(r["ioc_type"]), str(r["ioc_value"]).lower()))
        return out_u

    for row in occurrences:
        st = stats[row.pop("_key")]  # type: ignore[index]
        row["first_seen"] = str(st["first_seen"] or "")
        row["last_seen"] = str(st["last_seen"] or "")
        row["hit_count"] = int(st["hit_count"])
    return occurrences


def _redact_cred_indicator(raw: str) -> str:
    if ":" in raw and "@" in raw:
        # [domain/]user:pass@host -> [domain/]user:<REDACTED>@host
        head, tail = raw.rsplit("@", 1)
        if ":" in head:
            u, _ = head.split(":", 1)
            return f"{u}:<REDACTED>@{tail}"
    if "=" in raw:
        k, _ = raw.split("=", 1)
        return f"{k}=<REDACTED>"
    if ":" in raw:
        k, rest = raw.split(":", 1)
        low_rest = rest.lstrip()
        if low_rest.lower().startswith(("bearer ", "basic ")):
            scheme = low_rest.split(" ", 1)[0]
            return f"{k}: {scheme} <REDACTED>"
        if re.match(r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$", raw):
            return "<NTLM_HASH_REDACTED>"
        return f"{k}:<REDACTED>"
    if raw.startswith("-p") and len(raw) > 2:
        return "-p<REDACTED>"
    if re.match(r"^[0-9a-fA-F]{32}$", raw):
        return "<NTLM_HASH_REDACTED>"
    return "<REDACTED>"


def extract_creds_from_text(text: str, *, redact: bool = False) -> List[str]:
    """Extract credential indicators (URI creds, env vars, auth headers, passwords, hashes)."""
    raw_hits: List[str] = []
    for pat in (
        _RE_DOMAIN_USER_PASS_HOST,
        _RE_USER_PASS_HOST,
        _RE_ENV_CRED,
        _RE_SSHPASS_FLAG,
        _RE_LONG_PASS_FLAG,
        _RE_DB_SHORT_PASS,
        _RE_AUTH_HEADER,
        _RE_API_KEY_HEADER,
        _RE_CURL_USER,
        _RE_KV_SECRET,
        _RE_NTLM_HASH,
    ):
        for m in pat.finditer(text):
            val = m.group(1).strip().strip("'\"")
            if val:
                raw_hits.append(val)
    deduped = _dedupe_preserve(raw_hits)
    if redact:
        return _dedupe_preserve([_redact_cred_indicator(x) for x in deduped])
    return deduped


def extract_artifacts_from_text(text: str) -> List[str]:
    """Extract file paths and notable script, archive, or config artifacts from event text."""
    hits: List[str] = []
    for m in _RE_ARTIFACT.finditer(text):
        tok = m.group(0).strip(".,;:()[]{}'\"")
        # Skip URL path-like fragments that start with // or common /dev/null
        if not tok or tok in ("/dev/null", "/dev/stdout", "/dev/stderr"):
            continue
        hits.append(tok)
    return _dedupe_preserve(hits)


def _is_structured_input(path: str) -> bool:
    if not os.path.isfile(path):
        return False
    return path.lower().endswith(_STRUCTURED_EXTS)


def _parse_col_list(values: Sequence[str]) -> List[str]:
    """Split repeatable or comma-separated column names while preserving order."""
    out: List[str] = []
    seen: Set[str] = set()
    for raw in values:
        for part in str(raw).split(","):
            col = part.strip()
            low = col.lower()
            if col and low not in seen:
                seen.add(low)
                out.append(col)
    return out


def _ingest_custom_csv(
    path: str,
    *,
    alias: str,
    has_alias: bool,
    src_host: str,
    default_hostname: str,
    in_tz: tzinfo,
    out_tz: tzinfo,
    start_epoch: Optional[float],
    end_epoch: Optional[float],
    decode_b64: bool,
    b64_depth: int,
    ts_col: Optional[str],
    event_cols: Sequence[str],
    host_col: Optional[str],
    source_col: Optional[str],
    user_col: Optional[str] = None,
    progress: Optional[ProgressReporter] = None,
) -> List[TraceEvent]:
    """Ingest a CSV/TSV using explicit column mappings (failing fast on missing columns)."""
    raw_headers, reader = csv_utils.iter_csv_dicts_resilient(path, encoding="utf-8-sig")
    headers = [str(h).strip() for h in raw_headers if h is not None]
    low_to_orig = {h.lower(): h for h in headers}

    ts_key = (ts_col or "").strip().lower()
    host_key = (host_col or "").strip().lower()
    src_key = (source_col or "").strip().lower()
    user_key = (user_col or "").strip().lower()
    ev_keys = [c.strip().lower() for c in event_cols if c.strip()]

    for col_name, col_key in (
        (ts_col, ts_key),
        (host_col, host_key),
        (source_col, src_key),
        (user_col, user_key),
    ):
        if col_key and col_key not in low_to_orig:
            raise ValueError(
                f"Column {col_name!r} not found in CSV headers of {path!r}: {', '.join(headers)}"
            )
    for col_name, col_key in zip(event_cols, ev_keys):
        if col_key and col_key not in low_to_orig:
            raise ValueError(
                f"Column {col_name!r} not found in CSV headers of {path!r}: {', '.join(headers)}"
            )

    try:
        mtime_dt = datetime.fromtimestamp(os.path.getmtime(path))
    except OSError:
        mtime_dt = datetime.now()
    fb_year, fb_month = mtime_dt.year, mtime_dt.month

    events: List[TraceEvent] = []
    csv_base = os.path.basename(path)
    for idx, row in enumerate(reader, 1):
        if progress is not None and (idx & 1023) == 0:
            progress.update(f"{csv_base}: {idx:,} rows")
        low_row = {str(k).strip().lower(): str(v or "") for k, v in row.items() if k is not None}

        if len(ev_keys) == 1:
            text = low_row.get(ev_keys[0], "").strip()
        elif len(ev_keys) > 1:
            parts: List[str] = []
            for ek in ev_keys:
                val = low_row.get(ek, "").strip()
                if val:
                    parts.append(f"{low_to_orig[ek]}={val}")
            text = " | ".join(parts)
        elif "line" in low_row and low_row["line"].strip():
            text = low_row["line"].strip()
        else:
            text = " | ".join(
                f"{str(k).strip()}={v}" for k, v in row.items() if k is not None and str(v or "").strip()
            )
        if not text:
            continue

        raw_ts = ""
        dt: Optional[datetime] = None
        if ts_key:
            raw_ts = low_row.get(ts_key, "").strip()
            if raw_ts:
                dt = log_hunt._parse_ts_cell_value(raw_ts, fb_year, fb_month, in_tz, out_tz)
        else:
            for cand in log_hunt._TS_CSV_CANDIDATES:
                val = low_row.get(cand, "").strip()
                if val:
                    raw_ts = val
                    dt = log_hunt._parse_ts_cell_value(raw_ts, fb_year, fb_month, in_tz, out_tz)
                    if dt is not None:
                        break
            if dt is None:
                dt = log_hunt.extract_line_timestamp(
                    text, fallback_year=fb_year, fallback_month=fb_month, input_tz=in_tz, output_tz=out_tz
                )

        ts_epoch = dt.timestamp() if dt is not None else None
        if start_epoch is not None and (ts_epoch is None or ts_epoch < start_epoch):
            continue
        if end_epoch is not None and (ts_epoch is None or ts_epoch > end_epoch):
            continue
        ts_str = log_hunt.format_dt(dt, "%Y-%m-%d %H:%M:%S") if dt is not None else raw_ts

        if src_host:
            host_val = src_host
        elif host_key:
            host_val = low_row.get(host_key, "").strip() or default_hostname
        else:
            host_val = ""
            for h_cand in ("hostname", "host", "devicename", "computer", "computername", "_hostname"):
                hv = low_row.get(h_cand, "").strip()
                if hv:
                    host_val = hv
                    break
            if not host_val:
                host_val = default_hostname

        if has_alias:
            src_val = alias
        elif src_key:
            src_val = low_row.get(src_key, "").strip() or os.path.basename(path)
        else:
            src_val = low_row.get("source", "").strip() or os.path.basename(path)

        dec = ""
        if decode_b64:
            dec, _ = payloads.extract_searchable_payload_text(text, max_depth=b64_depth)

        if user_key:
            user_val = low_row.get(user_key, "").strip()
        else:
            user_val = ""
            for u_cand in USER_CSV_CANDIDATES:
                uv = low_row.get(u_cand, "").strip()
                if uv:
                    user_val = uv
                    break
        if not user_val:
            user_val = extract_user_from_text(text, dec)

        events.append(
            TraceEvent(
                event_id=0,
                ts=ts_str,
                ts_epoch=ts_epoch,
                host=host_val,
                source=src_val,
                file=path,
                line_no=idx,
                text=text,
                decoded_text=dec,
                user=user_val,
            )
        )
    return events


def ingest_trace_events(
    input_specs: Sequence[str],
    *,
    recursive: bool = True,
    includes: Sequence[str] = (),
    excludes: Sequence[str] = (),
    default_hostname: str = "",
    input_tz: str = "local",
    output_tz: str = "local",
    start_dt: Optional[datetime] = None,
    end_dt: Optional[datetime] = None,
    decode_b64: bool = True,
    b64_depth: int = payloads.DEFAULT_MAX_B64_DEPTH,
    ts_col: Optional[str] = None,
    event_cols: Sequence[str] = (),
    host_col: Optional[str] = None,
    source_col: Optional[str] = None,
    user_col: Optional[str] = None,
    progress: Optional[ProgressReporter] = None,
) -> Tuple[List[TraceEvent], List[Tuple[str, str]]]:
    """Ingest raw logs, compressed archives, journals, and saved exports into sorted TraceEvents."""
    events: List[TraceEvent] = []
    errors: List[Tuple[str, str]] = []
    in_tz_obj: tzinfo = log_hunt.resolve_timezone(input_tz)
    out_tz_obj: tzinfo = log_hunt.resolve_timezone(output_tz)
    start_epoch = start_dt.timestamp() if start_dt else None
    end_epoch = end_dt.timestamp() if end_dt else None

    if progress is not None:
        progress.start_phase("Ingesting inputs")

    sources_count = 0
    raw_targets: List[Tuple[str, str, Optional[str], str]] = []

    for spec in input_specs:
        alias, path, has_alias, src_tz, src_host = log_hunt._parse_source_spec(spec)
        if not os.path.exists(path):
            errors.append((path, "Path does not exist"))
            continue
        if _is_structured_input(path):
            sources_count += 1
            base_name = os.path.basename(path)
            if progress is not None:
                progress.update(f"Reading {base_name} ({len(events):,} events)")
            eff_in_tz = log_hunt.resolve_timezone(src_tz) if src_tz else in_tz_obj
            has_col_override = bool(ts_col or event_cols or host_col or source_col or user_col)
            if path.lower().endswith((".csv", ".tsv")) and has_col_override:
                events.extend(
                    _ingest_custom_csv(
                        path,
                        alias=alias,
                        has_alias=has_alias,
                        src_host=src_host,
                        default_hostname=default_hostname,
                        in_tz=eff_in_tz,
                        out_tz=out_tz_obj,
                        start_epoch=start_epoch,
                        end_epoch=end_epoch,
                        decode_b64=decode_b64,
                        b64_depth=b64_depth,
                        ts_col=ts_col,
                        event_cols=event_cols,
                        host_col=host_col,
                        source_col=source_col,
                        user_col=user_col,
                        progress=progress,
                    )
                )
                continue
            try:
                rec_idx = 0
                for rec in log_hunt.iter_records_from_file(
                    path,
                    default_source=alias if has_alias else "",
                    override_source=has_alias,
                    input_tz=eff_in_tz,
                    output_tz=out_tz_obj,
                    start_epoch=start_epoch,
                    end_epoch=end_epoch,
                    include_undated=(start_epoch is None and end_epoch is None),
                    default_hostname=src_host or default_hostname,
                    override_hostname=bool(src_host),
                    ts_col=ts_col,
                    focus_col=event_cols[0] if len(event_cols) == 1 else None,
                ):
                    rec_idx += 1
                    if progress is not None and (rec_idx & 1023) == 0:
                        progress.update(f"{base_name}: {rec_idx:,} rows ({len(events):,} events)")
                    text = rec.focus_text or rec.line
                    dec = rec.decoded_text or ""
                    if decode_b64 and text:
                        extra_dec, _ = payloads.extract_searchable_payload_text(
                            text, max_depth=b64_depth
                        )
                        if extra_dec and extra_dec not in dec:
                            dec = f"{dec} | {extra_dec}" if dec else extra_dec
                    events.append(
                        TraceEvent(
                            event_id=0,
                            ts=rec.ts,
                            ts_epoch=rec.ts_epoch,
                            host=rec.hostname or src_host or default_hostname,
                            source=rec.source or (alias if has_alias else os.path.basename(path)),
                            file=rec.file or path,
                            line_no=rec.line_no,
                            text=text,
                            decoded_text=dec,
                            user=rec.user or extract_user_from_text(text, dec),
                            raw_keyword=rec.keyword,
                            notes=rec.notes,
                        )
                    )
            except ValueError:
                if has_col_override:
                    raise
                errors.append((path, "Failed to parse structured input"))
            except Exception as exc:
                errors.append((path, str(exc)))
        else:
            raw_targets.append((alias if has_alias else "", path, src_tz, src_host))

    if raw_targets:
        def _on_disc(_scanned: int, matched: int, tot_b: int) -> None:
            if progress is not None:
                progress.update(f"Discovering files: {matched:,} matched ({format_bytes(tot_b)})")

        discovered, _, disc_errs = log_hunt.discover_log_files(
            raw_targets,
            recursive=recursive,
            includes=includes,
            excludes=excludes,
            on_progress=_on_disc if progress is not None else None,
        )
        errors.extend(disc_errs)
        sources_count += len(discovered)
        total_raw_bytes = sum(max(0, int(sz)) for _, _, sz, *_ in discovered)
        done_bytes = 0
        for f_idx, (fpath, comp, fsize, src_alias, src_tz, src_host) in enumerate(discovered, 1):
            try:
                mtime_dt = datetime.fromtimestamp(os.path.getmtime(fpath))
            except OSError:
                mtime_dt = datetime.now()
            eff_in_tz = log_hunt.resolve_timezone(src_tz) if src_tz else in_tz_obj
            eff_host = src_host or default_hostname
            eff_src = src_alias or os.path.basename(fpath)
            f_base = os.path.basename(fpath)
            fsize_i = max(0, int(fsize))
            file_bytes = 0

            if progress is not None:
                progress.update(
                    f"[{f_idx}/{len(discovered)}] {f_base} ({len(events):,} events)",
                    current=min(done_bytes, total_raw_bytes) if total_raw_bytes else None,
                    total=total_raw_bytes or None,
                )

            def _open_file(p: str, c: str):
                if c == "gz":
                    return gzip.open(p, "rb")
                if c == "bz2":
                    return bz2.open(p, "rb")
                if c == "xz":
                    return lzma.open(p, "rb")
                if c == "journal":
                    return log_hunt._JournalStream(p)
                return open(p, "rb")

            try:
                with _open_file(fpath, comp) as fh:
                    for line_no, raw_line in enumerate(fh, 1):
                        if isinstance(raw_line, bytes):
                            file_bytes += len(raw_line)
                            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                        else:
                            raw_s = str(raw_line)
                            file_bytes += len(raw_s)
                            line = raw_s.rstrip("\r\n")
                        if progress is not None and (line_no & 2047) == 0:
                            cur_total = min(done_bytes + min(file_bytes, fsize_i), total_raw_bytes) if total_raw_bytes else None
                            progress.update(
                                f"[{f_idx}/{len(discovered)}] {f_base} ({len(events):,} events)",
                                current=cur_total,
                                total=total_raw_bytes or None,
                            )
                        if not line.strip():
                            continue
                        dt = log_hunt.extract_line_timestamp(
                            line,
                            fallback_year=mtime_dt.year,
                            fallback_month=mtime_dt.month,
                            input_tz=eff_in_tz,
                            output_tz=out_tz_obj,
                        )
                        ts_epoch = dt.timestamp() if dt is not None else None
                        if start_epoch is not None and (ts_epoch is None or ts_epoch < start_epoch):
                            continue
                        if end_epoch is not None and (ts_epoch is None or ts_epoch > end_epoch):
                            continue
                        ts_str = log_hunt.format_dt(dt, "%Y-%m-%d %H:%M:%S") if dt is not None else ""
                        dec = ""
                        if decode_b64:
                            dec, _ = payloads.extract_searchable_payload_text(
                                line, max_depth=b64_depth
                            )
                        events.append(
                            TraceEvent(
                                event_id=0,
                                ts=ts_str,
                                ts_epoch=ts_epoch,
                                host=eff_host,
                                source=eff_src,
                                file=fpath,
                                line_no=line_no,
                                text=line,
                                decoded_text=dec,
                                user=extract_user_from_text(line, dec),
                            )
                        )
            except OSError as exc:
                errors.append((fpath, str(exc)))
            done_bytes += fsize_i

    if progress is not None and len(events) > 5000:
        progress.update(f"Sorting {len(events):,} events chronologically...", force=True)
    events.sort(key=lambda ev: (0 if ev.ts_epoch is not None else 1, ev.ts_epoch or 0.0, ev.file, ev.line_no))
    for idx, ev in enumerate(events, 1):
        ev.event_id = idx
    if progress is not None:
        progress.finish_phase(f"Ingested {len(events):,} event(s) from {sources_count:,} source(s)")
    return events, errors


def _compile_rule(rule: FindingRule):
    flags = 0 if rule.case_sensitive else re.IGNORECASE
    pats = [re.compile(p, flags) for p in rule.patterns]
    ex_pats = [re.compile(p, flags) for p in rule.exclude_patterns]
    kws = [k if rule.case_sensitive else k.lower() for k in rule.keywords if k]
    prefilters = tuple(p if rule.case_sensitive else p.lower() for p in rule.prefilter if p)
    return rule, pats, ex_pats, kws, prefilters


def evaluate_findings(
    events: Sequence[TraceEvent],
    registry: RuleRegistry,
    *,
    categories: Optional[Set[str]] = None,
    min_severity: str = "low",
    redact_creds: bool = False,
    progress: Optional[ProgressReporter] = None,
) -> List[Finding]:
    """Evaluate all active FindingRules against chronological TraceEvents."""
    min_rank = SEVERITY_RANK.get((min_severity or "low").lower(), 1)
    cat_filter = {c.strip().lower() for c in categories if c.strip()} if categories else None
    compiled = [
        _compile_rule(r)
        for r in registry.finding_rules
        if (cat_filter is None or r.category in cat_filter)
        and SEVERITY_RANK.get(r.severity, 2) >= min_rank
    ]

    total_events = len(events)
    if progress is not None:
        progress.start_phase("Scanning IOC rules", total=total_events or None)

    findings: List[Finding] = []
    fid = 1
    for i, ev in enumerate(events, 1):
        if progress is not None and (i & 511) == 0:
            progress.update(
                f"{i:,}/{total_events:,} events | {len(findings):,} findings",
                current=i,
                total=total_events or None,
            )
        hay = ev.searchable_text
        hay_low = hay.lower()
        for rule, pats, ex_pats, kws, prefilters in compiled:
            if prefilters:
                target_hay = hay if rule.case_sensitive else hay_low
                if not any(tok in target_hay for tok in prefilters):
                    continue
            if ex_pats and any(ep.search(hay) for ep in ex_pats):
                continue

            matched_text = ""
            plugin_entities: Dict[str, List[str]] = {}

            if rule.matcher is not None:
                res = rule.matcher(ev)
                if res is not None:
                    matched_text, raw_ent = res
                    if isinstance(raw_ent, dict):
                        for k, vals in raw_ent.items():
                            plugin_entities[str(k)] = [str(v) for v in vals if v]
            if not matched_text and pats:
                for p in pats:
                    m = p.search(hay)
                    if m:
                        matched_text = m.group(0)
                        break
            if not matched_text and kws:
                for raw_kw, cmp_kw in zip(rule.keywords, kws):
                    if (raw_kw in hay) if rule.case_sensitive else (cmp_kw in hay_low):
                        matched_text = raw_kw
                        break
            if not matched_text:
                continue

            entities: Dict[str, List[str]] = {k: list(v) for k, v in plugin_entities.items()}
            if rule.extract_hosts:
                hosts = extract_hosts_from_text(hay, exclude_host=ev.host)
                if hosts:
                    entities["hosts"] = _dedupe_preserve(entities.get("hosts", []) + hosts)
            if rule.extract_creds:
                creds = extract_creds_from_text(hay, redact=redact_creds)
                if creds:
                    entities["creds"] = _dedupe_preserve(entities.get("creds", []) + creds)
            if rule.extract_artifacts:
                arts = extract_artifacts_from_text(hay)
                if arts:
                    entities["artifacts"] = _dedupe_preserve(entities.get("artifacts", []) + arts)

            findings.append(
                Finding(
                    finding_id=f"F{fid:04d}",
                    event=ev,
                    rule_id=rule.id,
                    rule_name=rule.name,
                    category=rule.category,
                    severity=rule.severity,
                    matched_text=matched_text.strip(),
                    tags=rule.tags,
                    entities=entities,
                )
            )
            fid += 1
    if progress is not None:
        progress.finish_phase(
            f"Matched {len(findings):,} finding(s) across {total_events:,} event(s) ({len(compiled)} rule(s))"
        )
    return findings


def _step_matches_finding(step: SequenceStep, finding: Finding, step_pats: Sequence[re.Pattern[str]]) -> bool:
    if step.categories and finding.category not in step.categories:
        return False
    if step.rule_ids and finding.rule_id not in step.rule_ids:
        return False
    if step.tags and not any(t in finding.tags for t in step.tags):
        return False
    if step_pats and not any(p.search(finding.event.searchable_text) for p in step_pats):
        return False
    return True


def _shared_entity_present(prev: Finding, cur: Finding, entity_key: str) -> bool:
    a = set(prev.entities.get(entity_key, []))
    b = set(cur.entities.get(entity_key, []))
    return bool(a and b and (a & b))


def match_sequences(
    findings: Sequence[Finding],
    registry: RuleRegistry,
    *,
    window_override: Optional[float] = None,
    cross_host: bool = False,
    progress: Optional[ProgressReporter] = None,
) -> List[EventChain]:
    """Correlate ordered multi-step SequenceRules across findings."""
    chains: List[EventChain] = []
    seq_idx = 1
    total_rules = len(registry.sequence_rules)
    show_seq_prog = bool(progress is not None and total_rules and findings)
    if show_seq_prog and progress is not None:
        progress.start_phase("Correlating sequences", total=total_rules)
    for r_idx, rule in enumerate(registry.sequence_rules, 1):
        if show_seq_prog and progress is not None:
            progress.update(
                f"{rule.id} ({len(chains):,} chains)",
                current=r_idx,
                total=total_rules,
            )
        eff_win = window_override if window_override is not None else rule.window_seconds
        step_pats = [[re.compile(p, re.IGNORECASE) for p in st.patterns] for st in rule.steps]
        # Track active partial chains keyed by host scope ("" when cross-host)
        active_by_scope: Dict[str, List[Tuple[Finding, SequenceStep]]] = {}
        emitted_signatures: Set[Tuple[int, ...]] = set()

        for f in findings:
            scope = "" if (cross_host or not rule.same_host) else (f.event.host or "__default__")
            partial = active_by_scope.get(scope, [])

            if partial:
                next_idx = len(partial)
                if next_idx < len(rule.steps):
                    st = rule.steps[next_idx]
                    prev_f, _ = partial[-1]
                    first_f, _ = partial[0]
                    in_window = True
                    if eff_win > 0 and first_f.event.ts_epoch is not None and f.event.ts_epoch is not None:
                        in_window = (f.event.ts_epoch - first_f.event.ts_epoch) <= eff_win
                    if not in_window:
                        partial = []
                        active_by_scope[scope] = partial

            # Re-evaluate step match cleanly
            if partial and len(partial) < len(rule.steps):
                next_idx = len(partial)
                st = rule.steps[next_idx]
                prev_f, _ = partial[-1]
                if f.event.event_id > prev_f.event.event_id and _step_matches_finding(st, f, step_pats[next_idx]):
                    ent_ok = True
                    if st.require_shared_entity:
                        ent_ok = _shared_entity_present(prev_f, f, st.require_shared_entity)
                    if ent_ok:
                        partial.append((f, st))
                        active_by_scope[scope] = partial
                        if len(partial) == len(rule.steps):
                            sig = tuple(pf.event.event_id for pf, _ in partial)
                            if sig not in emitted_signatures:
                                emitted_signatures.add(sig)
                                cid = f"SEQ-{seq_idx:03d}"
                                seq_idx += 1
                                nodes: List[ChainNode] = []
                                for s_i, (pf, pst) in enumerate(partial, 1):
                                    if cid not in pf.chain_ids:
                                        pf.chain_ids.append(cid)
                                    role = f"{pst.name}"
                                    if role not in pf.chain_roles:
                                        pf.chain_roles.append(role)
                                    nodes.append(
                                        ChainNode(
                                            step_index=s_i,
                                            stage=pst.name,
                                            event=pf.event,
                                            category=pf.category,
                                            rule_id=pf.rule_id,
                                            severity=pf.severity,
                                            summary=pf.rule_name,
                                            matched_text=pf.matched_text,
                                            entities=dict(pf.entities),
                                            tags=pf.tags,
                                        )
                                    )
                                chains.append(
                                    EventChain(
                                        chain_id=cid,
                                        kind="sequence",
                                        title=rule.name,
                                        description=rule.description,
                                        severity=rule.severity,
                                        host=partial[0][0].event.host if scope else "cross-host",
                                        target="",
                                        nodes=nodes,
                                        tags=rule.tags,
                                    )
                                )
                            active_by_scope[scope] = []
                        continue

            # Start a new partial chain if this finding matches step 0
            if _step_matches_finding(rule.steps[0], f, step_pats[0]):
                active_by_scope[scope] = [(f, rule.steps[0])]

    if show_seq_prog and progress is not None:
        progress.finish_phase(f"Correlated {len(chains):,} sequence chain(s)")
    return chains


def classify_artifact_action(text: str, target: str) -> str:
    """Classify how an event interacts with a traced artifact (e.g. `ldap.py`)."""
    low = text.lower()
    if re.search(r"\b(?:curl|wget|scp|sftp|rsync|ftp|git\s+clone|Invoke-WebRequest|iwr|certutil)\b", low):
        return "download"
    if re.search(r"\b(?:unzip|tar\s+[^\n]*x|gunzip|7z\s+x|bunzip2|unxz)\b", low):
        return "extract"
    if re.search(r"\b(?:cat|printf|echo|tee|base64\s+-d|vi|vim|nano|sed\s+-i|touch|cp)\b", low) or ">" in low:
        if re.search(r"(?:cat\s*>|tee\s+|echo\s+.*>|printf\s+.*>|base64\s+-d|>\s*\S*" + re.escape(target.lower()) + r"|\b(?:vi|vim|nano|touch|cp)\b)", low):
            return "create_write"
    if re.search(r"\b(?:chmod|chown|mv|install)\b", low):
        return "stage_perm"
    if re.search(r"\b(?:rm|unlink|shred|del|Remove-Item)\b", low):
        return "delete_cleanup"
    if re.search(r"\b(?:python\d*|bash|sh|perl|ruby|node|powershell|pwsh|php|./)\b", low):
        return "execute"
    if re.search(r"\b(?:ssh|telnet|psql|mysql|nmap|nc|ncat|socat|/dev/tcp)\b", low):
        return "network_use"
    return "reference"


def _event_mentions_target(ev: TraceEvent, target: str) -> bool:
    t_low = target.strip().lower()
    if not t_low:
        return False
    base = os.path.basename(t_low)
    hay = ev.searchable_text.lower()
    return (t_low in hay) or (bool(base) and base in hay)


def trace_artifact_provenance(
    events: Sequence[TraceEvent],
    findings: List[Finding],
    targets: Sequence[str],
    *,
    lookback_seconds: float = 86400.0,
    cross_host: bool = False,
    redact_creds: bool = False,
    progress: Optional[ProgressReporter] = None,
) -> Tuple[List[EventChain], List[Finding]]:
    """Trace backward (plus cleanup follow-ons) for how each target keyword/file came into play."""
    chains: List[EventChain] = []
    added_findings: List[Finding] = []
    by_event_id: Dict[int, List[Finding]] = defaultdict(list)
    for f in findings:
        by_event_id[f.event.event_id].append(f)

    next_fid = len(findings) + 1
    origin_idx = 1
    dedup_targets = _dedupe_preserve(targets)
    show_prov = bool(progress is not None and dedup_targets)
    if show_prov and progress is not None:
        progress.start_phase("Tracing provenance", total=len(dedup_targets))

    for t_idx, raw_target in enumerate(dedup_targets, 1):
        tgt = raw_target.strip()
        if not tgt:
            continue
        if show_prov and progress is not None:
            progress.update(
                f"target '{tgt}'",
                current=t_idx,
                total=len(dedup_targets),
            )
        direct_events = [ev for ev in events if _event_mentions_target(ev, tgt)]
        if not direct_events:
            continue

        grouped: Dict[str, List[TraceEvent]] = defaultdict(list)
        for ev in direct_events:
            key = "" if cross_host else (ev.host or "__default__")
            grouped[key].append(ev)

        for scope_host, host_events in grouped.items():
            # Anchor at the last execution/primary mention, walk backward for origins
            exec_events = [
                ev for ev in host_events if classify_artifact_action(ev.searchable_text, tgt) == "execute"
            ]
            anchor = exec_events[-1] if exec_events else host_events[-1]
            selected_map: Dict[int, Tuple[TraceEvent, str]] = {}

            for ev in host_events:
                in_lookback = True
                if (
                    lookback_seconds > 0
                    and anchor.ts_epoch is not None
                    and ev.ts_epoch is not None
                ):
                    delta = anchor.ts_epoch - ev.ts_epoch
                    # Keep events within lookback before anchor, or follow-on actions (e.g. rm) shortly after
                    in_lookback = (-lookback_seconds <= delta <= lookback_seconds)
                if in_lookback:
                    selected_map[ev.event_id] = (ev, classify_artifact_action(ev.searchable_text, tgt))

            # 1-hop archive provenance: if an extract event references an archive (e.g., tools.zip),
            # also pull earlier download/create_write events referencing that archive.
            archive_names: Set[str] = set()
            for ev, stg in list(selected_map.values()):
                if stg == "extract":
                    for am in _RE_ARCHIVE.finditer(ev.searchable_text):
                        arch = os.path.basename(am.group(1)).lower()
                        if arch and arch != os.path.basename(tgt).lower():
                            archive_names.add(arch)
            if archive_names:
                for ev in events:
                    if not cross_host and (ev.host or "__default__") != scope_host:
                        continue
                    if ev.event_id >= anchor.event_id or ev.event_id in selected_map:
                        continue
                    if (
                        lookback_seconds > 0
                        and anchor.ts_epoch is not None
                        and ev.ts_epoch is not None
                        and (anchor.ts_epoch - ev.ts_epoch) > lookback_seconds
                    ):
                        continue
                    low = ev.searchable_text.lower()
                    matched_arch = next((an for an in archive_names if an in low), None)
                    if matched_arch:
                        stg = classify_artifact_action(ev.searchable_text, matched_arch)
                        if stg in ("download", "create_write", "stage_perm"):
                            selected_map[ev.event_id] = (ev, stg)

            ordered = sorted(
                selected_map.values(),
                key=lambda item: (0 if item[0].ts_epoch is not None else 1, item[0].ts_epoch or 0.0, item[0].event_id),
            )
            if not ordered:
                continue

            cid = f"ORIGIN-{origin_idx:03d}"
            origin_idx += 1
            nodes: List[ChainNode] = []
            max_sev_rank = 2
            max_sev = "medium"

            for step_i, (ev, stage) in enumerate(ordered, 1):
                existing = by_event_id.get(ev.event_id, [])
                if existing:
                    rep_f = max(existing, key=lambda item: SEVERITY_RANK.get(item.severity, 1))
                    for ef in existing:
                        if cid not in ef.chain_ids:
                            ef.chain_ids.append(cid)
                        if stage not in ef.chain_roles:
                            ef.chain_roles.append(stage)
                    node_cat = rep_f.category
                    node_rule = rep_f.rule_id
                    node_sev = rep_f.severity
                    node_ent = dict(rep_f.entities)
                    node_tags = rep_f.tags
                else:
                    # Promote untracked origin event into Findings so CSV shows the complete chain
                    hosts = extract_hosts_from_text(ev.searchable_text, exclude_host=ev.host)
                    creds = extract_creds_from_text(ev.searchable_text, redact=redact_creds)
                    arts = extract_artifacts_from_text(ev.searchable_text)
                    node_ent = {}
                    if hosts:
                        node_ent["hosts"] = hosts
                    if creds:
                        node_ent["creds"] = creds
                    if arts:
                        node_ent["artifacts"] = arts
                    new_f = Finding(
                        finding_id=f"F{next_fid:04d}",
                        event=ev,
                        rule_id=f"trace_{stage}",
                        rule_name=f"Provenance ({stage}): {tgt}",
                        category="provenance",
                        severity="medium" if stage in ("download", "extract", "create_write", "execute") else "low",
                        matched_text=tgt,
                        tags=("provenance", stage),
                        entities=node_ent,
                        chain_ids=[cid],
                        chain_roles=[stage],
                    )
                    next_fid += 1
                    findings.append(new_f)
                    added_findings.append(new_f)
                    by_event_id[ev.event_id].append(new_f)
                    node_cat = new_f.category
                    node_rule = new_f.rule_id
                    node_sev = new_f.severity
                    node_tags = new_f.tags

                r_rank = SEVERITY_RANK.get(node_sev, 2)
                if r_rank > max_sev_rank:
                    max_sev_rank = r_rank
                    max_sev = node_sev

                summary_map = {
                    "download": f"Download/fetch related to {tgt}",
                    "extract": f"Archive extracted for {tgt}",
                    "create_write": f"Created/wrote {tgt}",
                    "stage_perm": f"Staged/changed permissions for {tgt}",
                    "execute": f"Executed {tgt}",
                    "network_use": f"Network usage involving {tgt}",
                    "delete_cleanup": f"Cleanup/removal of {tgt}",
                    "reference": f"Referenced {tgt}",
                }
                nodes.append(
                    ChainNode(
                        step_index=step_i,
                        stage=stage,
                        event=ev,
                        category=node_cat,
                        rule_id=node_rule,
                        severity=node_sev,
                        summary=summary_map.get(stage, f"Activity involving {tgt}"),
                        matched_text=tgt,
                        entities=node_ent,
                        tags=node_tags,
                    )
                )

            chains.append(
                EventChain(
                    chain_id=cid,
                    kind="provenance",
                    title=f"Provenance Trace: {tgt}",
                    description=f"Backward lifecycle trace showing how '{tgt}' was staged, used, and cleaned up.",
                    severity=max_sev,
                    host=scope_host if scope_host and scope_host != "__default__" else (ordered[0][0].host or "multi-host"),
                    target=tgt,
                    nodes=nodes,
                    tags=("provenance",),
                )
            )

    if show_prov and progress is not None:
        progress.finish_phase(
            f"Built {len(chains):,} provenance trace(s) for {len(dedup_targets)} target(s)"
        )
    return chains, added_findings


def _summarize_hosts_and_creds(
    findings: Sequence[Finding],
) -> Tuple[Dict[str, Dict[str, object]], List[Dict[str, str]]]:
    host_summary: Dict[str, Dict[str, object]] = {}
    creds_out: List[Dict[str, str]] = []
    seen_creds: Set[Tuple[str, str, str]] = set()

    for f in findings:
        for h in f.entities.get("hosts", []):
            key = h.lower()
            entry = host_summary.get(key)
            if entry is None:
                entry = {
                    "display": h,
                    "count": 0,
                    "first_seen": f.event.ts,
                    "last_seen": f.event.ts,
                    "rules": set(),
                }
                host_summary[key] = entry
            entry["count"] = int(entry["count"]) + 1  # type: ignore[arg-type]
            if f.event.ts and (not entry["first_seen"] or f.event.ts < str(entry["first_seen"])):
                entry["first_seen"] = f.event.ts
            if f.event.ts and (not entry["last_seen"] or f.event.ts > str(entry["last_seen"])):
                entry["last_seen"] = f.event.ts
            entry["rules"].add(f.rule_id)  # type: ignore[union-attr]

        for c in f.entities.get("creds", []):
            sig = (f.event.host, f.rule_id, c)
            if sig in seen_creds:
                continue
            seen_creds.add(sig)
            creds_out.append(
                {
                    "ts": f.event.ts,
                    "host": f.event.host,
                    "rule_id": f.rule_id,
                    "indicator": c,
                    "file": f.event.file,
                }
            )

    out_hosts = {
        str(meta["display"]): {
            "count": meta["count"],
            "first_seen": meta["first_seen"],
            "last_seen": meta["last_seen"],
            "rules": meta["rules"],
        }
        for meta in host_summary.values()
    }
    return out_hosts, creds_out


def _run_analysis_on_events(
    events: Sequence[TraceEvent],
    *,
    input_specs: Sequence[str],
    errors: Sequence[Tuple[str, str]],
    reg: RuleRegistry,
    trace_targets: Sequence[str],
    categories: Optional[Set[str]],
    min_severity: str,
    window_override: Optional[float],
    lookback_seconds: float,
    cross_host: bool,
    redact_creds: bool,
    title: str,
    progress: Optional[ProgressReporter] = None,
) -> TraceReport:
    findings = evaluate_findings(
        events,
        reg,
        categories=categories,
        min_severity=min_severity,
        redact_creds=redact_creds,
        progress=progress,
    )
    seq_chains = match_sequences(
        findings,
        reg,
        window_override=window_override,
        cross_host=cross_host,
        progress=progress,
    )
    prov_chains, _ = trace_artifact_provenance(
        events,
        findings,
        trace_targets,
        lookback_seconds=lookback_seconds,
        cross_host=cross_host,
        redact_creds=redact_creds,
        progress=progress,
    )
    findings.sort(
        key=lambda f: (0 if f.event.ts_epoch is not None else 1, f.event.ts_epoch or 0.0, f.event.event_id, f.finding_id)
    )
    hosts_map, creds_list = _summarize_hosts_and_creds(findings)
    return TraceReport(
        title=title,
        inputs=list(input_specs),
        events_scanned=len(events),
        findings=findings,
        chains=[*seq_chains, *prov_chains],
        additional_hosts=hosts_map,
        compromised_creds=creds_list,
        errors=list(errors),
    )


def run_trace_with_events(
    input_specs: Sequence[str],
    *,
    registry: Optional[RuleRegistry] = None,
    keywords: Sequence[str] = (),
    trace_targets: Sequence[str] = (),
    categories: Optional[Set[str]] = None,
    min_severity: str = "low",
    window_override: Optional[float] = None,
    lookback_seconds: float = 86400.0,
    cross_host: bool = False,
    redact_creds: bool = False,
    recursive: bool = True,
    includes: Sequence[str] = (),
    excludes: Sequence[str] = (),
    default_hostname: str = "",
    input_tz: str = "local",
    output_tz: str = "local",
    start_dt: Optional[datetime] = None,
    end_dt: Optional[datetime] = None,
    decode_b64: bool = True,
    b64_depth: int = payloads.DEFAULT_MAX_B64_DEPTH,
    case_sensitive: bool = False,
    ts_col: Optional[str] = None,
    event_cols: Sequence[str] = (),
    host_col: Optional[str] = None,
    source_col: Optional[str] = None,
    user_col: Optional[str] = None,
    only_hosts: Sequence[str] = (),
    title: str = "Motlhala Trace Report",
    progress: Optional[ProgressReporter] = None,
) -> Tuple[TraceReport, List[TraceEvent]]:
    """Run ingestion + analysis and return both the TraceReport and normalized TraceEvents."""
    reg = registry if registry is not None else build_default_registry()
    if keywords:
        reg.add_keyword_rules(keywords, case_sensitive=case_sensitive)

    events, errors = ingest_trace_events(
        input_specs,
        recursive=recursive,
        includes=includes,
        excludes=excludes,
        default_hostname=default_hostname,
        input_tz=input_tz,
        output_tz=output_tz,
        start_dt=start_dt,
        end_dt=end_dt,
        decode_b64=decode_b64,
        b64_depth=b64_depth,
        ts_col=ts_col,
        event_cols=event_cols,
        host_col=host_col,
        source_col=source_col,
        user_col=user_col,
        progress=progress,
    )
    all_targets = list(trace_targets)
    if not all_targets and keywords:
        all_targets.extend(keywords)
    host_allow = {h.strip().lower() for raw in only_hosts for h in str(raw).split(",") if h.strip()}
    if host_allow:
        events = [ev for ev in events if ev.host.strip().lower() in host_allow]
    report = _run_analysis_on_events(
        events,
        input_specs=input_specs,
        errors=errors,
        reg=reg,
        trace_targets=all_targets,
        categories=categories,
        min_severity=min_severity,
        window_override=window_override,
        lookback_seconds=lookback_seconds,
        cross_host=cross_host,
        redact_creds=redact_creds,
        title=title,
        progress=progress,
    )
    return report, events


def run_trace(
    input_specs: Sequence[str],
    *,
    registry: Optional[RuleRegistry] = None,
    keywords: Sequence[str] = (),
    trace_targets: Sequence[str] = (),
    categories: Optional[Set[str]] = None,
    min_severity: str = "low",
    window_override: Optional[float] = None,
    lookback_seconds: float = 86400.0,
    cross_host: bool = False,
    redact_creds: bool = False,
    recursive: bool = True,
    includes: Sequence[str] = (),
    excludes: Sequence[str] = (),
    default_hostname: str = "",
    input_tz: str = "local",
    output_tz: str = "local",
    start_dt: Optional[datetime] = None,
    end_dt: Optional[datetime] = None,
    decode_b64: bool = True,
    b64_depth: int = payloads.DEFAULT_MAX_B64_DEPTH,
    case_sensitive: bool = False,
    ts_col: Optional[str] = None,
    event_cols: Sequence[str] = (),
    host_col: Optional[str] = None,
    source_col: Optional[str] = None,
    user_col: Optional[str] = None,
    title: str = "Motlhala Trace Report",
    progress: Optional[ProgressReporter] = None,
) -> TraceReport:
    """Execute end-to-end ingestion, IOC extraction, sequence correlation, and provenance tracing."""
    report, _ = run_trace_with_events(
        input_specs,
        registry=registry,
        keywords=keywords,
        trace_targets=trace_targets,
        categories=categories,
        min_severity=min_severity,
        window_override=window_override,
        lookback_seconds=lookback_seconds,
        cross_host=cross_host,
        redact_creds=redact_creds,
        recursive=recursive,
        includes=includes,
        excludes=excludes,
        default_hostname=default_hostname,
        input_tz=input_tz,
        output_tz=output_tz,
        start_dt=start_dt,
        end_dt=end_dt,
        decode_b64=decode_b64,
        b64_depth=b64_depth,
        case_sensitive=case_sensitive,
        ts_col=ts_col,
        event_cols=event_cols,
        host_col=host_col,
        source_col=source_col,
        user_col=user_col,
        title=title,
        progress=progress,
    )
    return report


def build_arg_parser() -> argparse.ArgumentParser:
    epilog = (
        "Examples:\n"
        "  motlhala trace -f auth=/var/log/auth.log -k ldap.py -o trace.csv --typst chain.typ --md report.md\n"
        "  motlhala trace hits.csv --trace ldap.py --lookback 24h --typst chain.typ --typst-style style.typ\n"
        "  motlhala trace edr.csv --ts-col EventTime --host-col DeviceName --event-col ProcessCommandLine,FileName --trace ldap.py\n"
        "  motlhala trace logs/ --rules custom_rules.json --rules my_plugin.py --redact-creds -o trace.csv\n"
        "  motlhala trace --db case.db web01_auth.log --host web01\n"
        "  motlhala trace --db case.db --path-from web01 --path-to db01 --chronological\n"
        "  motlhala trace --db case.db --tui\n"
        "  motlhala trace --print-rule-schema > custom_rules.json\n"
        "  motlhala trace --print-typst-style > trace_style.typ\n"
    )
    parser = argparse.ArgumentParser(
        prog="motlhala trace",
        description=(
            "Expandable IOC extractor, sequence correlator, and backward provenance tracer "
            "with CSV, pure-native Typst diagram, Markdown, and JSON outputs."
        ),
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "paths",
        nargs="*",
        help="Input log files, directories, .gz/.bz2/.xz/.journal files, or saved CSV/JSON/JSONL exports.",
    )
    parser.add_argument(
        "-f",
        "--file",
        dest="files",
        action="append",
        default=[],
        metavar="[HOST:][ALIAS][@TZ]=PATH",
        help="Explicit input source specification (repeatable).",
    )
    parser.add_argument("--no-recursive", action="store_true", help="Do not recurse into subdirectories.")
    parser.add_argument("--include", action="append", default=[], metavar="GLOB", help="Only scan files matching GLOB.")
    parser.add_argument("--exclude", action="append", default=[], metavar="GLOB", help="Skip files matching GLOB.")
    parser.add_argument("--host", "--hostname", dest="hostname", default="", metavar="HOST", help="Default hostname tag.")
    parser.add_argument(
        "--host-os",
        dest="host_os",
        default="",
        metavar="OS",
        help="Specify OS for ingested host(s) or --host in --db (linux, windows, macos, other, auto). Overrides OS heuristics.",
    )
    parser.add_argument(
        "--only-host",
        "--filter-host",
        dest="only_hosts",
        action="append",
        default=[],
        metavar="HOST[,HOST2...]",
        help="Focus analysis, reports, and --extract CSVs on specific host(s) (repeatable or comma-separated).",
    )
    parser.add_argument("--input-tz", default="local", metavar="TZ", help="Assumed timezone for naive timestamps.")
    parser.add_argument("--output-tz", default=None, metavar="TZ", help="Convert output timestamps to TZ.")
    parser.add_argument("--utc", action="store_true", help="Format output timestamps in UTC.")
    parser.add_argument("--from", "--start-date", dest="start_date", default=None, metavar="DT", help="Start timestamp filter.")
    parser.add_argument("--to", "--end-date", dest="end_date", default=None, metavar="DT", help="End timestamp filter.")
    parser.add_argument(
        "--ts-col",
        dest="ts_col",
        default=None,
        metavar="COL",
        help="CSV/structured column containing the event timestamp (case-insensitive).",
    )
    parser.add_argument(
        "--event-col",
        dest="event_cols",
        action="append",
        default=[],
        metavar="COL[,COL2...]",
        help="CSV column(s) containing event/command text to scan and trace (repeatable or comma-separated; ignores unselected columns).",
    )
    parser.add_argument(
        "--host-col",
        dest="host_col",
        default=None,
        metavar="COL",
        help="CSV column identifying the host/device for attribution and per-host chaining.",
    )
    parser.add_argument(
        "--source-col",
        dest="source_col",
        default=None,
        metavar="COL",
        help="CSV column identifying the event source or table/channel name.",
    )
    parser.add_argument(
        "--user-col",
        dest="user_col",
        default=None,
        metavar="COL",
        help="CSV column identifying the user/account for attribution in extracts and reports.",
    )
    parser.add_argument(
        "--clean-csv",
        nargs="?",
        const="__AUTO__",
        default=None,
        metavar="OUT.csv",
        help="Write a repaired RFC-4180 copy of broken CSV inputs (defaults to <stem>_cleaned.csv).",
    )
    parser.add_argument(
        "--no-clean-prompt",
        action="store_true",
        help="Skip interactive prompt when broken CSV rows are detected (still parses resiliently).",
    )
    parser.add_argument(
        "-q",
        "--quiet",
        action="store_true",
        help="Suppress live progress and status updates on stderr.",
    )
    parser.add_argument(
        "--no-progress",
        action="store_true",
        help="Disable animated progress bar and print plain status lines to stderr.",
    )

    parser.add_argument(
        "-k",
        "--keyword",
        dest="keywords",
        action="append",
        default=[],
        metavar="WORD",
        help="Keyword to match inside commands/logs and trace backward (repeatable).",
    )
    parser.add_argument(
        "-K",
        "--keyword-file",
        dest="keyword_files",
        action="append",
        default=[],
        metavar="FILE",
        help="File containing one keyword per line (comments starting with # ignored).",
    )
    parser.add_argument(
        "--trace",
        dest="trace_targets",
        action="append",
        default=[],
        metavar="TARGET",
        help="Explicit artifact/filename/keyword to trace backward (e.g. ldap.py; repeatable).",
    )
    parser.add_argument("--case-sensitive", action="store_true", help="Enable case-sensitive keyword matching.")
    parser.add_argument("--rules", action="append", default=[], metavar="PATH", help="Extra JSON rule pack, Python plugin (.py), or directory.")
    parser.add_argument("--no-default-rules", action="store_true", help="Disable built-in rules (use only --rules and -k/-K).")
    parser.add_argument("--category", action="append", default=[], metavar="CAT", help="Restrict findings to category (repeatable or comma-separated).")
    parser.add_argument(
        "--min-severity",
        choices=("low", "medium", "high", "critical"),
        default="low",
        help="Minimum severity threshold (default: low).",
    )
    parser.add_argument("--window", default=None, metavar="DUR", help="Override sequence correlation window (e.g. 30m, 1h, 6h).")
    parser.add_argument("--lookback", default="24h", metavar="DUR", help="Backward provenance lookback window (default: 24h).")
    parser.add_argument("--cross-host", action="store_true", help="Allow sequences and provenance traces to span multiple hosts.")
    parser.add_argument("--redact-creds", action="store_true", help="Mask secret values in extracted credential indicators.")
    parser.add_argument("--no-decode-b64", action="store_true", help="Disable embedded Base64/payload decoding before rule evaluation.")
    parser.add_argument("--b64-depth", type=int, default=payloads.DEFAULT_MAX_B64_DEPTH, metavar="N", help="Maximum recursive Base64 decode depth.")

    parser.add_argument("-o", "--csv", dest="csv_out", default=None, metavar="PATH", help="Output CSV path (default: ./motlhala_trace.csv if no output flag given).")
    parser.add_argument(
        "--csv-columns",
        action="append",
        default=[],
        metavar="COLS",
        help="Select and order CSV export columns (comma-separated or repeatable; applies to -o/--csv and --extract). Use --list-csv-columns to inspect valid names.",
    )
    parser.add_argument(
        "--list-csv-columns",
        action="store_true",
        help="List available CSV export columns for trace, extract, ioc, and ioc_unique schemas and exit.",
    )
    parser.add_argument(
        "--extract",
        action="append",
        default=[],
        metavar="TYPES",
        help="Extract specific IOC types to a dedicated CSV (comma-separated or repeatable: fqdn, ip, url, host, cred, cred_access, artifact, network, all).",
    )
    parser.add_argument(
        "--extract-out",
        default=None,
        metavar="PATH",
        help="Output CSV path for --extract (default: motlhala_iocs.csv).",
    )
    parser.add_argument(
        "--extract-unique",
        action="store_true",
        help="Collapse --extract CSV to one deduplicated row per unique IOC with first_seen/last_seen/hit_count.",
    )
    parser.add_argument(
        "--extract-findings-only",
        action="store_true",
        help="Only extract IOCs from events that matched a detection rule.",
    )
    parser.add_argument(
        "--rebuild-files",
        dest="rebuild_dir",
        default=None,
        metavar="DIR",
        help="Reconstruct files written in logs (echo/base64/heredoc/PowerShell) and export them + manifest.csv into DIR.",
    )
    parser.add_argument(
        "--export-endpoints",
        dest="endpoints_out",
        default=None,
        metavar="PATH",
        help="Export contacted network endpoints (direct connections + programmatic loops) with times, ports, IP/FQDNs, and commands (.csv, .json, .md, .typ, .pdf).",
    )
    parser.add_argument(
        "--endpoints-unique",
        action="store_true",
        help="Collapse --export-endpoints to one deduplicated scope row per (source_host, endpoint).",
    )
    parser.add_argument(
        "--expand-ranges",
        action="store_true",
        help="Expand bounded loop IP/hostname ranges (up to 256 targets per loop) into individual rows in --export-endpoints.",
    )
    parser.add_argument(
        "--export-creds",
        dest="creds_out",
        default=None,
        metavar="PATH",
        help="Export obfuscated credentials (user, masked password, where seen; file-only accesses place filename in username) (.csv, .json, .md, .typ, .pdf).",
    )
    parser.add_argument(
        "--creds-unique",
        action="store_true",
        help="Collapse --export-creds to one deduplicated row per (username, obfuscated_password, source_host).",
    )
    parser.add_argument("--typst", dest="typst_out", default=None, metavar="PATH", help="Write pure-native Typst (.typ) event-chain diagram.")
    parser.add_argument("--typst-style", dest="typst_style", default=None, metavar="PATH", help="Custom Typst style override file imported by the generated diagram.")
    parser.add_argument("--compile", dest="compile_fmt", nargs="?", const="pdf", default=None, metavar="FMT", help="Compile the generated Typst diagram (pdf, svg, png) if `typst` is installed.")
    parser.add_argument("--md", dest="md_out", default=None, metavar="PATH", help="Write Markdown report with summary tables and Mermaid chains.")
    parser.add_argument("--json", dest="json_out", default=None, metavar="PATH", help="Write structured JSON report.")
    parser.add_argument("--title", default="Motlhala Trace Report", metavar="TEXT", help="Report and diagram title.")

    parser.add_argument("--list-rules", action="store_true", help="List active finding and sequence rules and exit.")
    parser.add_argument("--print-rule-schema", action="store_true", help="Print an example JSON rule pack and exit.")
    parser.add_argument("--print-plugin-template", action="store_true", help="Print an example Python plugin template and exit.")
    parser.add_argument("--print-typst-style", action="store_true", help="Print an example Typst style override file and exit.")

    # Persistent SQLite Case Graph ("BloodHound for Defenders") & Go TUI
    parser.add_argument("--db", dest="db_path", default=None, metavar="PATH", help="Persistent SQLite Case Graph DB path (append inputs, query paths/pivots, or launch TUI).")
    parser.add_argument("--tui", action="store_true", help="Launch the interactive Go BloodHound-style graph TUI against --db.")
    parser.add_argument("--graph-summary", action="store_true", help="Print node/edge/event/trace summary for --db.")
    parser.add_argument("--pivot", default=None, metavar="NODE", help="Show k-hop neighborhood subgraph around NODE in --db.")
    parser.add_argument("--depth", type=int, default=2, metavar="N", help="Hop depth for --pivot (default: 2).")
    parser.add_argument("--path-from", default=None, metavar="SRC", help="Source node for directed path query in --db.")
    parser.add_argument("--path-to", default=None, metavar="DST", help="Destination node for directed path query in --db.")
    parser.add_argument("--max-depth", type=int, default=6, metavar="N", help="Maximum hops for --path-from/--path-to (default: 6).")
    parser.add_argument("--chronological", action="store_true", help="Enforce non-decreasing timestamps along --path-from/--path-to paths.")
    parser.add_argument("--rescan", action="store_true", help="Re-evaluate rules over all events stored in --db (preserves manual nodes/edges/events/traces/notes).")
    parser.add_argument("--mark-noise", action="append", default=[], metavar="EVENT_IDS", help="Mark event ID(s) (comma-separated or repeatable) as noise in --db (excluded from exports/IOCs/rebuilds).")
    parser.add_argument("--unmark-noise", action="append", default=[], metavar="EVENT_IDS", help="Restore event ID(s) from noise back to active in --db.")
    parser.add_argument("--include-noise", action="store_true", help="Include noise-marked events in --db summaries, IOC extracts, file rebuilds, and report exports.")
    parser.add_argument("--set-mitre", action="append", default=[], metavar="EVENT_ID=TECH_IDS", help="Override an event's MITRE ATT&CK marker in --db (e.g. 42=T1518.001, or 42= to reset to auto).")
    parser.add_argument(
        "--set-host-os",
        dest="set_host_os",
        action="append",
        default=[],
        metavar="HOST=OS",
        help="Set or clear OS for a host in --db (e.g. web01=linux, dc01=windows, or web01=auto; repeatable).",
    )
    parser.add_argument("--verify", action="append", default=[], metavar="EVENT_IDS", help="Mark event ID(s) as analyst-verified in --db.")
    parser.add_argument("--unverify", action="append", default=[], metavar="EVENT_IDS", help="Clear analyst-verified flag on event ID(s) in --db.")
    parser.add_argument("--verified-only", action="store_true", help="Include only analyst-verified events in --db IOC extracts, file rebuilds, and report exports.")

    # Manual authoring into --db
    parser.add_argument("--add-node", default=None, metavar="TYPE:LABEL", help="Manually add a typed node (e.g. host:dc01, cred:svc_sql, artifact:ldap.py) to --db.")
    parser.add_argument("--add-edge", nargs=3, metavar=("SRC", "REL", "DST"), help="Manually add a directed edge SRC REL DST to --db.")
    parser.add_argument("--add-event", default=None, metavar="TEXT", help="Manually add an event line to --db.")
    parser.add_argument("--link-node", dest="link_nodes", action="append", default=[], metavar="TYPE:LABEL", help="Link --add-event to this node (repeatable).")
    parser.add_argument("--trace-id", default="", metavar="ID", help="Associate manual edge/event with trace ID (creates trace if new).")
    parser.add_argument("--stage", default="manual", metavar="STAGE", help="Stage name for manual trace step (default: manual).")
    parser.add_argument("--ts", default="", metavar="TS", help="Timestamp string for manual event/edge.")
    parser.add_argument("--severity", choices=("low", "medium", "high", "critical"), default="medium", help="Severity for manual node/edge/event.")
    parser.add_argument("--note", default="", metavar="TEXT", help="Analyst note attached to manual node/edge/event.")
    parser.add_argument("--event-text", default="", metavar="TEXT", help="Optional evidence event text attached to --add-edge.")
    parser.add_argument("--_rpc", action="store_true", help=argparse.SUPPRESS)
    return parser


def _load_keyword_files(paths: Sequence[str]) -> List[str]:
    out: List[str] = []
    for p in paths:
        with open(p, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#"):
                    out.append(s)
    return out


def _tui_binary_stale(tui_dir: str, bin_path: str) -> bool:
    """Return True if any .go file or go.mod in tui_dir is newer than bin_path."""
    try:
        bin_mtime = os.path.getmtime(bin_path)
    except OSError:
        return True
    try:
        for name in os.listdir(tui_dir):
            if name.endswith(".go") or name == "go.mod":
                if os.path.getmtime(os.path.join(tui_dir, name)) > bin_mtime:
                    return True
    except OSError:
        return False
    return False


def _locate_or_build_tui() -> str:
    """Locate the compiled Go `motlhala-tui` binary or build/rebuild it from `motlhala/tui/`."""
    repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
    tui_dir = os.path.join(repo_root, "tui")
    local_bin = os.path.join(tui_dir, "motlhala-tui")
    go_bin = shutil.which("go")
    if os.path.isfile(local_bin) and os.access(local_bin, os.X_OK):
        if go_bin and _tui_binary_stale(tui_dir, local_bin):
            print("Rebuilding motlhala-tui (Go source files changed)...", file=sys.stderr)
            proc = subprocess.run([go_bin, "build", "-o", local_bin, "."], cwd=tui_dir, capture_output=True, text=True)
            if proc.returncode != 0:
                raise RuntimeError(f"Failed to rebuild motlhala-tui: {(proc.stderr or proc.stdout).strip()}")
        return local_bin
    on_path = shutil.which("motlhala-tui")
    if on_path:
        return on_path
    if go_bin and os.path.isfile(os.path.join(tui_dir, "main.go")):
        print("Building motlhala-tui (zero-dependency Go binary)...", file=sys.stderr)
        proc = subprocess.run([go_bin, "build", "-o", local_bin, "."], cwd=tui_dir, capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"Failed to build motlhala-tui: {(proc.stderr or proc.stdout).strip()}")
        return local_bin
    raise RuntimeError(
        "motlhala-tui binary not found and 'go' is unavailable to build it from motlhala/tui/."
    )


def _write_trace_outputs(
    report: TraceReport,
    *,
    csv_out: Optional[str],
    typst_out: Optional[str],
    typst_style: Optional[str],
    compile_fmt: Optional[str],
    md_out: Optional[str],
    json_out: Optional[str],
    title: str,
    progress: Optional[ProgressReporter] = None,
    csv_columns: Optional[Sequence[str]] = None,
) -> List[str]:
    if compile_fmt and not typst_out:
        base_stem = os.path.splitext(csv_out or "motlhala_trace")[0]
        typst_out = f"{base_stem}.typ"
    any_out = any((csv_out, typst_out, md_out, json_out))
    if progress is not None and any_out:
        progress.start_phase("Writing reports")
    written: List[str] = []
    if csv_out:
        if progress is not None:
            progress.update(f"CSV -> {csv_out}", force=True)
        trace_report.write_trace_csv(report, csv_out, columns=csv_columns)
        written.append(f"CSV={os.path.abspath(csv_out)}")
    if typst_out:
        if progress is not None:
            progress.update(f"Typst -> {typst_out}", force=True)
        t_path = trace_report.write_typst_diagram(report, typst_out, style_path=typst_style, title=title)
        written.append(f"Typst={t_path}")
        if compile_fmt:
            if progress is not None:
                progress.update(f"Compiling Typst -> {compile_fmt}", force=True)
            ok, msg = trace_report.compile_typst_file(t_path, out_format=compile_fmt)
            if ok:
                written.append(f"Compiled={msg}")
            elif progress is not None:
                progress.log(f"[WARN] {msg}")
            else:
                print(f"[WARN] {msg}", file=sys.stderr)
    if md_out:
        if progress is not None:
            progress.update(f"Markdown -> {md_out}", force=True)
        m_path = trace_report.write_markdown_report(report, md_out, title=title)
        written.append(f"MD={m_path}")
    if json_out:
        if progress is not None:
            progress.update(f"JSON -> {json_out}", force=True)
        j_path = trace_report.write_trace_json(report, json_out)
        written.append(f"JSON={j_path}")
    if progress is not None and any_out:
        if written:
            progress.finish_phase(f"Wrote {', '.join(written)}")
        else:
            progress.clear()
    return written


def _preprocess_csv_inputs(
    input_specs: Sequence[str],
    *,
    clean_csv: Optional[str],
    interactive: bool,
    progress: Optional[ProgressReporter] = None,
) -> List[str]:
    out: List[str] = []
    for spec in input_specs:
        alias, path, has_alias, src_tz, src_host = log_hunt._parse_source_spec(spec)
        if path.lower().endswith((".csv", ".tsv")) and os.path.isfile(path):
            cleaned_p, _ = csv_utils.maybe_clean_broken_csv(
                path,
                clean_csv=clean_csv,
                interactive=interactive,
                progress=progress,
            )
            if cleaned_p != path:
                prefix = ""
                if src_host:
                    prefix += f"{src_host}:"
                if has_alias:
                    prefix += alias
                if src_tz:
                    prefix += f"@{src_tz}"
                out.append(f"{prefix}={cleaned_p}" if prefix else cleaned_p)
                continue
        out.append(spec)
    return out


def _run_db_mode(args: argparse.Namespace, reg: RuleRegistry, all_keywords: List[str], inputs: List[str]) -> int:
    db_path = args.db_path
    out_tz_spec = "UTC" if args.utc else (args.output_tz or "local")
    try:
        out_tz_obj = log_hunt.resolve_timezone(out_tz_spec)
        log_hunt.resolve_timezone(args.input_tz)
        start_dt = log_hunt.parse_user_datetime(args.start_date, is_end=False, tz=out_tz_obj) if args.start_date else None
        end_dt = log_hunt.parse_user_datetime(args.end_date, is_end=True, tz=out_tz_obj) if args.end_date else None
        window_override = parse_duration_seconds(args.window) if args.window is not None else None
        lookback_sec = parse_duration_seconds(args.lookback)
        if args.host_os:
            trace_enum.normalize_host_os(args.host_os)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    cats: Optional[Set[str]] = None
    if args.category:
        cats = {item.strip().lower() for raw_c in args.category for item in raw_c.split(",") if item.strip()}
    only_hosts = _parse_col_list(args.only_hosts)
    event_cols = _parse_col_list(args.event_cols)
    prog = ProgressReporter(enabled=not args.quiet, plain=args.no_progress)

    try:
        with prog, trace_db.TraceGraphDB(db_path) as db:
            did_action = False

            if args.add_node:
                nt, nl = trace_db.parse_node_spec(args.add_node, default_type="host")
                node = db.add_node(nt, nl, severity=args.severity, notes=args.note, manual=True)
                print(f"Added node [{node['node_type']}] {node['label']} (id={node['id']})")
                did_action = True

            if args.add_edge:
                src_s, rel_s, dst_s = args.add_edge
                edge = db.add_edge(
                    src_s, rel_s, dst_s,
                    ts=args.ts, event_text=args.event_text, trace_id=args.trace_id,
                    stage=args.stage, severity=args.severity, notes=args.note, manual=True,
                )
                print(f"Added edge {src_s} --[{edge['rel_type']}]--> {dst_s} (id={edge['id']})")
                did_action = True

            if args.add_event:
                ev = db.add_event(
                    args.add_event,
                    host=args.hostname, ts=args.ts, source="manual",
                    node_specs=args.link_nodes, trace_id=args.trace_id,
                    stage=args.stage, severity=args.severity, notes=args.note, manual=True,
                )
                print(f"Added event (id={ev['id']}) {args.add_event}")
                did_action = True

            if inputs:
                inputs = _preprocess_csv_inputs(
                    inputs,
                    clean_csv=args.clean_csv,
                    interactive=not args.no_clean_prompt,
                    progress=prog,
                )
                rep, evs = run_trace_with_events(
                    inputs,
                    registry=reg,
                    keywords=(),
                    trace_targets=[*args.trace_targets, *all_keywords],
                    categories=cats,
                    min_severity=args.min_severity,
                    window_override=window_override,
                    lookback_seconds=lookback_sec,
                    cross_host=args.cross_host,
                    redact_creds=args.redact_creds,
                    recursive=not args.no_recursive,
                    includes=args.include,
                    excludes=args.exclude,
                    default_hostname=args.hostname,
                    input_tz=args.input_tz,
                    output_tz=out_tz_spec,
                    start_dt=start_dt,
                    end_dt=end_dt,
                    decode_b64=not args.no_decode_b64,
                    b64_depth=args.b64_depth,
                    case_sensitive=args.case_sensitive,
                    ts_col=args.ts_col,
                    event_cols=event_cols,
                    host_col=args.host_col,
                    source_col=args.source_col,
                    user_col=args.user_col,
                    title=args.title,
                    progress=prog,
                )
                stats = db.ingest_report(rep, evs, progress=prog)
                if args.host_os:
                    hosts_to_tag = sorted({ev.host.strip() for ev in evs if ev.host.strip()} | ({args.hostname.strip()} if args.hostname.strip() else set()))
                    for h_tag in hosts_to_tag:
                        db.set_host_os(h_tag, args.host_os)
                prog.finish_phase(
                    f"Ingested into {db.db_path}: +{stats['events_added']} event(s) "
                    f"({stats['events_skipped']} duplicate(s) skipped), "
                    f"+{stats['findings_added']} finding(s), +{stats['chains_added']} trace(s)"
                )
                for p, err in rep.errors:
                    prog.log(f"[ERROR] {p}: {err}")
                did_action = True

            if not inputs and args.host_os and args.hostname.strip():
                res_os = db.set_host_os(args.hostname.strip(), args.host_os)
                prog.clear()
                if not args.quiet:
                    os_lbl = res_os["os_type"] or "auto-detect"
                    print(f"Set host OS: {res_os['host']} -> {os_lbl}", file=sys.stderr)
                did_action = True

            if args.set_host_os:
                for spec in args.set_host_os:
                    if "=" not in spec:
                        raise ValueError(f"Invalid --set-host-os value {spec!r}; expected HOST=OS (e.g. dc01=windows)")
                    h_s, os_s = spec.split("=", 1)
                    res_os = db.set_host_os(h_s, os_s)
                    prog.clear()
                    if not args.quiet:
                        os_lbl = res_os["os_type"] or "auto-detect"
                        print(f"Set host OS: {res_os['host']} -> {os_lbl}", file=sys.stderr)
                did_action = True

            if args.rescan:
                stored_evs = db.load_all_events(progress=prog)
                db.clear_auto_derived()
                rep_r = _run_analysis_on_events(
                    stored_evs,
                    input_specs=[db.db_path],
                    errors=(),
                    reg=reg,
                    trace_targets=[*args.trace_targets, *all_keywords],
                    categories=cats,
                    min_severity=args.min_severity,
                    window_override=window_override,
                    lookback_seconds=lookback_sec,
                    cross_host=args.cross_host,
                    redact_creds=args.redact_creds,
                    title=args.title,
                    progress=prog,
                )
                stats_r = db.ingest_report(rep_r, stored_evs, record_ingestion=False, progress=prog)
                prog.finish_phase(
                    f"Rescanned {len(stored_evs)} event(s) in {db.db_path}: "
                    f"{stats_r['findings_added']} finding(s), {stats_r['chains_added']} trace(s) (manual items preserved)"
                )
                did_action = True

            if args.mark_noise:
                raw_ids = _parse_col_list(args.mark_noise)
                noise_ids = [int(x) for x in raw_ids]
                res_n = db.set_events_triage(noise_ids, "noise")
                prog.clear()
                if not args.quiet:
                    print(f"Marked {res_n['updated']} event(s) as noise in {db.db_path}", file=sys.stderr)
                did_action = True

            if args.unmark_noise:
                raw_ids = _parse_col_list(args.unmark_noise)
                act_ids = [int(x) for x in raw_ids]
                res_a = db.set_events_triage(act_ids, "active")
                prog.clear()
                if not args.quiet:
                    print(f"Restored {res_a['updated']} event(s) to active in {db.db_path}", file=sys.stderr)
                did_action = True

            if args.set_mitre:
                for spec in args.set_mitre:
                    if "=" not in spec:
                        raise ValueError(f"Invalid --set-mitre value {spec!r}; expected EVENT_ID=TECH_IDS (e.g. 42=T1518.001)")
                    eid_s, tech_s = spec.split("=", 1)
                    det_m = db.update_event_attributes(int(eid_s.strip()), mitre_override=tech_s.strip())
                    prog.clear()
                    if not args.quiet:
                        ev_m = det_m["event"]  # type: ignore[index]
                        lbl = ev_m["mitre_override"] or "auto-detected rules"  # type: ignore[index]
                        print(f"Updated Event #{ev_m['id']} marker -> {lbl}", file=sys.stderr)  # type: ignore[index]
                did_action = True

            if args.verify:
                v_ids = [int(x) for x in _parse_col_list(args.verify)]
                res_v = db.set_events_verified(v_ids, True)
                prog.clear()
                if not args.quiet:
                    print(f"Verified {res_v['updated']} event(s) in {db.db_path}", file=sys.stderr)
                did_action = True

            if args.unverify:
                u_ids = [int(x) for x in _parse_col_list(args.unverify)]
                res_u = db.set_events_verified(u_ids, False)
                prog.clear()
                if not args.quiet:
                    print(f"Unverified {res_u['updated']} event(s) in {db.db_path}", file=sys.stderr)
                did_action = True

            if args.graph_summary or (not did_action and not args.pivot and not args.path_from and not args.tui and not args.extract and not args.rebuild_dir and not args.endpoints_out and not args.creds_out and not any((args.csv_out, args.typst_out, args.md_out, args.json_out))):
                prog.clear()
                s = db.get_graph_summary(hosts=only_hosts, include_noise=args.include_noise)
                print(f"Case Graph: {s['db_path']}")
                noise_sfx = f" (noise hidden: {s['noise_count']})" if s.get("noise_count") and not args.include_noise else ""
                print(f"  Events: {s['events']}{noise_sfx} | Findings: {s['findings']} | Traces: {s['traces']}")
                print(f"  Nodes:  {s['nodes']} (manual: {s['manual_nodes']}) | Edges: {s['edges']} (manual: {s['manual_edges']})")
                if s["node_types"]:
                    parts = ", ".join(f"{k}={v}" for k, v in s["node_types"].items())  # type: ignore[union-attr]
                    print(f"  Types:  {parts}")
                manual_os_map = db.get_host_os_map()
                if manual_os_map:
                    os_parts = ", ".join(f"{k}={v}" for k, v in sorted(manual_os_map.items()))
                    print(f"  Host OS: {os_parts}")
                did_action = True

            if args.pivot:
                prog.clear()
                sub = db.pivot_subgraph(args.pivot, depth=args.depth)
                if sub["root"] is None:
                    print(f"No node matching {args.pivot!r} found in {db.db_path}", file=sys.stderr)
                else:
                    root = sub["root"]
                    print(f"Pivot [{root['node_type']}] {root['label']} (depth={args.depth}): {len(sub['nodes'])} node(s), {len(sub['edges'])} edge(s)")
                    for e in sub["edges"]:  # type: ignore[union-attr]
                        ts_p = f"[{e['ts']}] " if e.get("ts") else ""
                        print(f"  {ts_p}{e['src_type']}:{e['src_label']} --[{e['rel_type']}]--> {e['dst_type']}:{e['dst_label']}")
                did_action = True

            if args.path_from or args.path_to:
                if not (args.path_from and args.path_to):
                    print("Error: Specify both --path-from and --path-to.", file=sys.stderr)
                    return 2
                prog.start_phase("Searching paths...", f"{args.path_from} -> {args.path_to}")
                paths = db.find_paths(
                    args.path_from, args.path_to,
                    max_depth=args.max_depth, chronological=args.chronological,
                )
                prog.clear()
                if not paths:
                    print(f"No {'chronological ' if args.chronological else ''}path found from {args.path_from!r} to {args.path_to!r}.")
                else:
                    for idx_p, p_item in enumerate(paths, 1):
                        print(f"Path #{idx_p} ({p_item['hops']} hop(s)):")
                        for e in p_item["edges"]:  # type: ignore[union-attr]
                            ts_p = f"[{e['ts']}] " if e.get("ts") else ""
                            print(f"  {ts_p}{e['src_type']}:{e['src_label']} --[{e['rel_type']}]--> {e['dst_type']}:{e['dst_label']}")
                did_action = True

            if any((args.csv_out, args.typst_out, args.md_out, args.json_out, args.compile_fmt)):
                csv_cols = _parse_col_list(args.csv_columns) or None
                rep_exp = db.export_report(title=args.title, hosts=only_hosts, include_noise=args.include_noise, verified_only=args.verified_only)
                written = _write_trace_outputs(
                    rep_exp,
                    csv_out=args.csv_out,
                    typst_out=args.typst_out,
                    typst_style=args.typst_style,
                    compile_fmt=args.compile_fmt,
                    md_out=args.md_out,
                    json_out=args.json_out,
                    title=args.title,
                    progress=prog,
                    csv_columns=csv_cols,
                )
                if written and args.quiet:
                    pass
                did_action = True

            if args.extract:
                ioc_types = parse_ioc_types(args.extract)
                csv_cols = _parse_col_list(args.csv_columns) or None
                ioc_out = args.extract_out or "motlhala_iocs.csv"
                res_ioc = db.export_iocs_csv(
                    ioc_types,
                    ioc_out,
                    unique=args.extract_unique,
                    findings_only=args.extract_findings_only,
                    host="",
                    hosts=only_hosts,
                    redact_creds=args.redact_creds,
                    include_decoded=not args.no_decode_b64,
                    include_noise=args.include_noise,
                    verified_only=args.verified_only,
                    csv_columns=csv_cols,
                )
                prog.clear()
                if not args.quiet:
                    print(
                        f"Extracted {res_ioc['count']:,} IOC row(s) [{','.join(res_ioc['ioc_types'])}] -> {res_ioc['path']}",
                        file=sys.stderr,
                    )
                did_action = True

            if args.rebuild_dir:
                res_rb = db.export_rebuilt_files(args.rebuild_dir, hosts=only_hosts, include_noise=args.include_noise, verified_only=args.verified_only)
                prog.clear()
                if not args.quiet:
                    print(
                        f"Rebuilt {res_rb['count']:,} file(s) -> {res_rb['out_dir']} (manifest: {res_rb['manifest_csv']})",
                        file=sys.stderr,
                    )
                did_action = True

            if args.endpoints_out:
                csv_cols = _parse_col_list(args.csv_columns) or None
                res_ep = db.export_endpoints(
                    args.endpoints_out,
                    hosts=only_hosts,
                    unique=args.endpoints_unique,
                    expand_ranges=args.expand_ranges,
                    include_noise=args.include_noise,
                    verified_only=args.verified_only,
                    title=args.title if args.title != "Motlhala Trace Report" else "",
                    csv_columns=csv_cols,
                )
                prog.clear()
                if not args.quiet:
                    print(
                        f"Exported {res_ep['count']:,} endpoint row(s) [{res_ep['format']}] -> {res_ep['path']}",
                        file=sys.stderr,
                    )
                did_action = True

            if args.creds_out:
                csv_cols = _parse_col_list(args.csv_columns) or None
                res_cr = db.export_credentials(
                    args.creds_out,
                    hosts=only_hosts,
                    unique=args.creds_unique,
                    include_noise=args.include_noise,
                    verified_only=args.verified_only,
                    title=args.title if args.title != "Motlhala Trace Report" else "",
                    csv_columns=csv_cols,
                )
                prog.clear()
                if not args.quiet:
                    print(
                        f"Exported {res_cr['count']:,} credential row(s) [{res_cr['format']}] -> {res_cr['path']}",
                        file=sys.stderr,
                    )
                did_action = True
    except (ValueError, OSError) as exc:
        prog.clear()
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.tui:
        prog.clear()
        try:
            tui_bin = _locate_or_build_tui()
            src_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
            proc = subprocess.run(
                [tui_bin, "--db", os.path.abspath(db_path), "--python", sys.executable, "--pythonpath", src_dir]
            )
            return proc.returncode
        except RuntimeError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args._rpc:
        if not args.db_path:
            print("Error: --_rpc requires --db PATH.", file=sys.stderr)
            return 2
        return trace_db.serve_rpc(args.db_path)

    if args.print_rule_schema:
        sys.stdout.write(trace_rules.dump_example_rule_pack())
        return 0
    if args.print_plugin_template:
        sys.stdout.write(trace_rules.dump_example_plugin())
        return 0
    if args.print_typst_style:
        sys.stdout.write(trace_report.dump_example_typst_style())
        return 0
    if args.list_csv_columns:
        for schema_name in ("trace", "extract", "ioc", "ioc_unique", "endpoints", "endpoints_unique", "credentials", "credentials_unique"):
            cols = trace_report.CSV_COLUMN_SCHEMAS[schema_name]
            print(f"{schema_name}:")
            print(f"  {', '.join(cols)}")
        return 0

    if args.utc and args.output_tz is not None:
        print("Error: Specify either --utc or --output-tz, not both.", file=sys.stderr)
        return 2
    if args.b64_depth < 1:
        print("Error: --b64-depth must be >= 1.", file=sys.stderr)
        return 2
    if args.host_os:
        try:
            trace_enum.normalize_host_os(args.host_os)
        except ValueError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

    reg = RuleRegistry() if args.no_default_rules else build_default_registry()
    for rp in args.rules:
        try:
            reg.load_rules_path(rp)
        except (OSError, ValueError, SyntaxError) as exc:
            print(f"Error loading rules from {rp!r}: {exc}", file=sys.stderr)
            return 2

    all_keywords = list(args.keywords)
    if args.keyword_files:
        try:
            all_keywords.extend(_load_keyword_files(args.keyword_files))
        except OSError as exc:
            print(f"Error reading --keyword-file: {exc}", file=sys.stderr)
            return 2
    if all_keywords:
        reg.add_keyword_rules(all_keywords, case_sensitive=args.case_sensitive)

    if args.list_rules:
        print("Finding Rules:")
        for r in reg.finding_rules:
            att_ids = mitre_attack.format_attack_ids(r.tags)
            att_sfx = f" [{att_ids}]" if att_ids else ""
            print(f"  - {r.id:<26} [{r.category:<17}] ({r.severity:<8}) {r.name}{att_sfx}")
        print("\nSequence Rules:")
        for s in reg.sequence_rules:
            steps_s = " -> ".join(st.name for st in s.steps)
            print(f"  - {s.id:<26} ({s.severity:<8}) {s.name} [{steps_s}]")
        return 0

    inputs = [*args.files, *args.paths]
    if args.db_path:
        return _run_db_mode(args, reg, all_keywords, inputs)
    if args.tui:
        print("Error: --tui requires --db PATH.", file=sys.stderr)
        return 2
    if not inputs:
        print("Error: Specify at least one input path, -f/--file source, or --db PATH.", file=sys.stderr)
        return 2

    out_tz_spec = "UTC" if args.utc else (args.output_tz or "local")
    try:
        out_tz_obj = log_hunt.resolve_timezone(out_tz_spec)
        log_hunt.resolve_timezone(args.input_tz)
        start_dt = log_hunt.parse_user_datetime(args.start_date, is_end=False, tz=out_tz_obj) if args.start_date else None
        end_dt = log_hunt.parse_user_datetime(args.end_date, is_end=True, tz=out_tz_obj) if args.end_date else None
        window_override = parse_duration_seconds(args.window) if args.window is not None else None
        lookback_sec = parse_duration_seconds(args.lookback)
        if args.host_os:
            trace_enum.normalize_host_os(args.host_os)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    cats: Optional[Set[str]] = None
    if args.category:
        cats = set()
        for raw_c in args.category:
            for item in raw_c.split(","):
                if item.strip():
                    cats.add(item.strip().lower())

    try:
        extract_types = parse_ioc_types(args.extract) if args.extract else ()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    only_hosts = _parse_col_list(args.only_hosts)
    event_cols = _parse_col_list(args.event_cols)
    csv_cols = _parse_col_list(args.csv_columns) or None
    csv_out = args.csv_out
    if not any((csv_out, args.typst_out, args.md_out, args.json_out)) and not extract_types and not args.rebuild_dir and not args.endpoints_out and not args.creds_out:
        csv_out = "motlhala_trace.csv"

    prog = ProgressReporter(enabled=not args.quiet, plain=args.no_progress)
    try:
        with prog:
            inputs = _preprocess_csv_inputs(
                inputs,
                clean_csv=args.clean_csv,
                interactive=not args.no_clean_prompt,
                progress=prog,
            )
            report, events = run_trace_with_events(
                inputs,
                registry=reg,
                keywords=(),  # already registered above
                trace_targets=[*args.trace_targets, *all_keywords],
                categories=cats,
                min_severity=args.min_severity,
                window_override=window_override,
                lookback_seconds=lookback_sec,
                cross_host=args.cross_host,
                redact_creds=args.redact_creds,
                recursive=not args.no_recursive,
                includes=args.include,
                excludes=args.exclude,
                default_hostname=args.hostname,
                input_tz=args.input_tz,
                output_tz=out_tz_spec,
                start_dt=start_dt,
                end_dt=end_dt,
                decode_b64=not args.no_decode_b64,
                b64_depth=args.b64_depth,
                case_sensitive=args.case_sensitive,
                ts_col=args.ts_col,
                event_cols=event_cols,
                host_col=args.host_col,
                source_col=args.source_col,
                user_col=args.user_col,
                only_hosts=only_hosts,
                title=args.title,
                progress=prog,
            )

            written = _write_trace_outputs(
                report,
                csv_out=csv_out,
                typst_out=args.typst_out,
                typst_style=args.typst_style,
                compile_fmt=args.compile_fmt,
                md_out=args.md_out,
                json_out=args.json_out,
                title=args.title,
                progress=prog,
                csv_columns=csv_cols,
            )
            if extract_types:
                ioc_out = args.extract_out or "motlhala_iocs.csv"
                ioc_rows = extract_ioc_rows(
                    events,
                    report.findings,
                    extract_types,
                    unique=args.extract_unique,
                    findings_only=args.extract_findings_only,
                    redact_creds=args.redact_creds,
                    include_decoded=not args.no_decode_b64,
                )
                cnt_ioc = trace_report.write_iocs_csv(
                    ioc_rows,
                    ioc_out,
                    unique=args.extract_unique,
                    include_decoded=not args.no_decode_b64,
                    columns=csv_cols,
                )
                written.append(f"IOCs({cnt_ioc})={os.path.abspath(ioc_out)}")
            if args.rebuild_dir:
                rebuilt = trace_rebuild.reconstruct_files(events, report.findings)
                res_rb = trace_rebuild.export_rebuilt_files(rebuilt, args.rebuild_dir)
                written.append(f"Rebuilt({res_rb['count']})={res_rb['out_dir']}")
            if args.endpoints_out:
                best_by_ev: Dict[int, Finding] = {}
                tactics_by_ev: Dict[int, Set[str]] = defaultdict(set)
                cats_by_ev: Dict[int, Set[str]] = defaultdict(set)
                techs_by_ev: Dict[int, Set[str]] = defaultdict(set)
                for f in report.findings:
                    eid_f = f.event.event_id
                    prev = best_by_ev.get(eid_f)
                    if prev is None or SEVERITY_RANK.get(f.severity, 0) > SEVERITY_RANK.get(prev.severity, 0):
                        best_by_ev[eid_f] = f
                    cats_by_ev[eid_f].add(f.category)
                    for ref in mitre_attack.resolve_attack_refs(f.tags, category=f.category):
                        if ref.get("id"):
                            techs_by_ev[eid_f].add(str(ref["id"]))
                        if ref.get("tactic"):
                            tactics_by_ev[eid_f].add(str(ref["tactic"]))
                enriched_ep: List[Dict[str, object]] = []
                for ev in events:
                    eid_e = ev.event_id
                    bf = best_by_ev.get(eid_e)
                    enriched_ep.append(
                        {
                            "id": eid_e,
                            "ts": ev.ts,
                            "host": ev.host,
                            "user": ev.user,
                            "source": ev.source,
                            "file": ev.file,
                            "line_no": ev.line_no,
                            "text": ev.text,
                            "decoded_text": ev.decoded_text,
                            "severity": bf.severity if bf is not None else "info",
                            "verified": bool(ev.verified),
                            "mitre_techniques": ", ".join(sorted(techs_by_ev.get(eid_e, ()))),
                            "mitre_tactics_list": sorted(tactics_by_ev.get(eid_e, ())),
                            "finding_categories": sorted(cats_by_ev.get(eid_e, ())),
                        }
                    )
                explicit_os_map: Optional[Dict[str, str]] = None
                if args.host_os:
                    norm_os = trace_enum.normalize_host_os(args.host_os)
                    if norm_os:
                        explicit_os_map = {ev.host.strip().lower(): norm_os for ev in events if ev.host.strip()}
                ep_rows = trace_enum.extract_contacted_endpoints(
                    enriched_ep,
                    explicit_host_os=explicit_os_map,
                    unique=args.endpoints_unique,
                    expand_ranges=args.expand_ranges,
                )
                abs_ep = os.path.abspath(args.endpoints_out)
                ep_ext = os.path.splitext(abs_ep)[1].lstrip(".").lower() or "csv"
                ep_title = args.title if args.title != "Motlhala Trace Report" else "Contacted Endpoints Scope"
                ep_sub = f"{len(ep_rows)} row(s) | {'unique scope rollup' if args.endpoints_unique else 'chronological (connections + loops)'}"
                if ep_ext == "json":
                    trace_report.write_endpoints_json(ep_rows, abs_ep, title=ep_title, subtitle=ep_sub, unique=args.endpoints_unique)
                elif ep_ext in ("md", "markdown"):
                    trace_report.write_endpoints_markdown(ep_rows, abs_ep, title=ep_title, subtitle=ep_sub, unique=args.endpoints_unique)
                elif ep_ext in ("typ", "typst"):
                    trace_report.write_endpoints_typst(ep_rows, abs_ep, title=ep_title, subtitle=ep_sub, unique=args.endpoints_unique)
                elif ep_ext == "pdf":
                    import tempfile as _tempfile
                    with _tempfile.TemporaryDirectory(prefix="motlhala_ep_pdf_") as _td:
                        _tmp_typ = os.path.join(_td, "endpoints.typ")
                        trace_report.write_endpoints_typst(ep_rows, _tmp_typ, title=ep_title, subtitle=ep_sub, unique=args.endpoints_unique)
                        ok_pdf, msg_pdf = trace_report.compile_typst_file(_tmp_typ, out_format="pdf", out_path=abs_ep)
                        if not ok_pdf:
                            raise ValueError(msg_pdf)
                else:
                    trace_report.write_endpoints_csv(ep_rows, abs_ep, unique=args.endpoints_unique, columns=csv_cols)
                written.append(f"Endpoints({len(ep_rows)})={abs_ep}")
            if args.creds_out:
                enriched_cr: List[Dict[str, object]] = [
                    {
                        "id": ev.event_id,
                        "ts": ev.ts,
                        "host": ev.host,
                        "user": ev.user,
                        "source": ev.source,
                        "file": ev.file,
                        "line_no": ev.line_no,
                        "text": ev.text,
                        "decoded_text": ev.decoded_text,
                    }
                    for ev in events
                ]
                cr_rows = trace_creds.extract_credential_records(enriched_cr, unique=args.creds_unique)
                abs_cr = os.path.abspath(args.creds_out)
                cr_ext = os.path.splitext(abs_cr)[1].lstrip(".").lower() or "csv"
                cr_title = args.title if args.title != "Motlhala Trace Report" else "Credentials Scope"
                cr_sub = f"{len(cr_rows)} row(s) | {'unique rollup' if args.creds_unique else 'chronological'}"
                if cr_ext == "json":
                    trace_report.write_credentials_json(cr_rows, abs_cr, title=cr_title, subtitle=cr_sub, unique=args.creds_unique)
                elif cr_ext in ("md", "markdown"):
                    trace_report.write_credentials_markdown(cr_rows, abs_cr, title=cr_title, subtitle=cr_sub, unique=args.creds_unique)
                elif cr_ext in ("typ", "typst"):
                    trace_report.write_credentials_typst(cr_rows, abs_cr, title=cr_title, subtitle=cr_sub, unique=args.creds_unique)
                elif cr_ext == "pdf":
                    import tempfile as _tempfile
                    with _tempfile.TemporaryDirectory(prefix="motlhala_creds_pdf_") as _td:
                        _tmp_typ = os.path.join(_td, "credentials.typ")
                        trace_report.write_credentials_typst(cr_rows, _tmp_typ, title=cr_title, subtitle=cr_sub, unique=args.creds_unique)
                        ok_pdf, msg_pdf = trace_report.compile_typst_file(_tmp_typ, out_format="pdf", out_path=abs_cr)
                        if not ok_pdf:
                            raise ValueError(msg_pdf)
                else:
                    trace_report.write_credentials_csv(cr_rows, abs_cr, unique=args.creds_unique, columns=csv_cols)
                written.append(f"Creds({len(cr_rows)})={abs_cr}")
            prog.clear()
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    for p, err in report.errors:
        print(f"[ERROR] {p}: {err}", file=sys.stderr)

    if not args.quiet:
        print(
            f"Trace complete: {report.events_scanned:,} event(s) scanned | "
            f"{len(report.findings):,} finding(s) | {len(report.chains):,} chain(s) | "
            f"{len(report.additional_hosts):,} host(s) | {len(report.compromised_creds):,} cred(s)"
            + (f" -> {', '.join(written)}" if written else ""),
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
