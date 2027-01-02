"""MITRE ATT&CK Enterprise technique lookup and link formatting helpers (zero dependencies).

Provides a single source of truth mapping ATT&CK technique / sub-technique IDs
(`T####` and `T####.###`) to official technique names, primary tactics, and
canonical `https://attack.mitre.org/techniques/...` reference URLs.
No APT/group attribution is performed.
"""

from __future__ import annotations

import re
from typing import Dict, List, Sequence, Tuple

_RE_ATTACK_ID = re.compile(r"^T\d{4}(?:\.\d{3})?$", re.IGNORECASE)

TACTIC_ORDER: Tuple[str, ...] = (
    "Reconnaissance",
    "Resource Development",
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
    "Other",
)

_TACTIC_INDEX: Dict[str, int] = {t.lower(): i for i, t in enumerate(TACTIC_ORDER)}

_CATEGORY_TACTIC: Dict[str, str] = {
    "execution": "Execution",
    "command_exec": "Execution",
    "persistence": "Persistence",
    "privilege_escalation": "Privilege Escalation",
    "defense_evasion": "Defense Evasion",
    "credential_access": "Credential Access",
    "compromised_cred": "Credential Access",
    "discovery": "Discovery",
    "enumeration": "Discovery",
    "lateral_movement": "Lateral Movement",
    "compromised_host": "Lateral Movement",
    "collection": "Collection",
    "command_and_control": "Command and Control",
    "exfiltration": "Exfiltration",
    "impact": "Impact",
    "cloud_container": "Credential Access",
}

# Mapping: ATT&CK ID -> (Official Technique Name, Primary Enterprise Tactic)
ATTACK_TECHNIQUES: Dict[str, Tuple[str, str]] = {
    # Reconnaissance
    "T1592": ("Gather Victim Host Information", "Reconnaissance"),
    "T1595": ("Active Scanning", "Reconnaissance"),
    # Initial Access
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    # Credential Access & OS Dumping
    "T1003": ("OS Credential Dumping", "Credential Access"),
    "T1003.001": ("LSASS Memory", "Credential Access"),
    "T1003.002": ("Security Account Manager", "Credential Access"),
    "T1003.003": ("NTDS", "Credential Access"),
    "T1003.006": ("DCSync", "Credential Access"),
    "T1003.008": ("/etc/passwd and /etc/shadow", "Credential Access"),
    "T1110": ("Brute Force", "Credential Access"),
    "T1110.003": ("Password Spraying", "Credential Access"),
    "T1187": ("Forced Authentication", "Credential Access"),
    "T1552": ("Unsecured Credentials", "Credential Access"),
    "T1552.001": ("Credentials In Files", "Credential Access"),
    "T1552.004": ("Private Keys", "Credential Access"),
    "T1552.005": ("Cloud Instance Metadata API", "Credential Access"),
    "T1552.006": ("Group Policy Preferences", "Credential Access"),
    "T1552.007": ("Container API", "Credential Access"),
    "T1555": ("Credentials from Password Stores", "Credential Access"),
    "T1555.001": ("Keychain", "Credential Access"),
    "T1555.003": ("Credentials from Web Browsers", "Credential Access"),
    "T1556": ("Modify Authentication Process", "Credential Access"),
    "T1556.003": ("Pluggable Authentication Modules", "Credential Access"),
    "T1558": ("Steal or Forge Kerberos Tickets", "Credential Access"),
    "T1558.001": ("Golden Ticket", "Credential Access"),
    "T1558.002": ("Silver Ticket", "Credential Access"),
    "T1558.003": ("Kerberoasting", "Credential Access"),
    "T1558.004": ("AS-REP Roasting", "Credential Access"),
    "T1649": ("Steal or Forge Authentication Certificates", "Credential Access"),
    # Collection
    "T1005": ("Data from Local System", "Collection"),
    "T1560": ("Archive Collected Data", "Collection"),
    "T1560.001": ("Archive via Utility", "Collection"),
    # Discovery
    "T1007": ("System Service Discovery", "Discovery"),
    "T1012": ("Query Registry", "Discovery"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1018": ("Remote System Discovery", "Discovery"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1040": ("Network Sniffing", "Discovery"),
    "T1046": ("Network Service Discovery", "Discovery"),
    "T1049": ("System Network Connections Discovery", "Discovery"),
    "T1057": ("Process Discovery", "Discovery"),
    "T1069": ("Permission Groups Discovery", "Discovery"),
    "T1069.001": ("Local Groups", "Discovery"),
    "T1069.002": ("Domain Groups", "Discovery"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1087": ("Account Discovery", "Discovery"),
    "T1087.001": ("Local Account", "Discovery"),
    "T1087.002": ("Domain Account", "Discovery"),
    "T1135": ("Network Share Discovery", "Discovery"),
    "T1482": ("Domain Trust Discovery", "Discovery"),
    "T1518": ("Software Discovery", "Discovery"),
    "T1518.001": ("Security Software Discovery", "Discovery"),
    "T1613": ("Container and Resource Discovery", "Discovery"),
    # Lateral Movement
    "T1021": ("Remote Services", "Lateral Movement"),
    "T1021.001": ("Remote Desktop Protocol", "Lateral Movement"),
    "T1021.002": ("SMB/Windows Admin Shares", "Lateral Movement"),
    "T1021.003": ("Distributed Component Object Model", "Lateral Movement"),
    "T1021.004": ("SSH", "Lateral Movement"),
    "T1021.006": ("Windows Remote Management", "Lateral Movement"),
    "T1550": ("Use Alternate Authentication Material", "Lateral Movement"),
    "T1550.003": ("Pass the Ticket", "Lateral Movement"),
    # Execution
    "T1047": ("Windows Management Instrumentation", "Execution"),
    "T1053": ("Scheduled Task/Job", "Execution"),
    "T1053.003": ("Cron", "Execution"),
    "T1053.005": ("Scheduled Task", "Execution"),
    "T1059": ("Command and Scripting Interpreter", "Execution"),
    "T1059.001": ("PowerShell", "Execution"),
    "T1059.002": ("AppleScript", "Execution"),
    "T1059.004": ("Unix Shell", "Execution"),
    "T1059.005": ("Visual Basic", "Execution"),
    "T1059.007": ("JavaScript", "Execution"),
    "T1204": ("User Execution", "Execution"),
    "T1569": ("System Services", "Execution"),
    "T1569.002": ("Service Execution", "Execution"),
    "T1609": ("Container Administration Command", "Execution"),
    # Persistence
    "T1078": ("Valid Accounts", "Persistence"),
    "T1098": ("Account Manipulation", "Persistence"),
    "T1098.001": ("Additional Cloud Credentials", "Persistence"),
    "T1098.004": ("SSH Authorized Keys", "Persistence"),
    "T1136": ("Create Account", "Persistence"),
    "T1136.001": ("Local Account", "Persistence"),
    "T1197": ("BITS Jobs", "Persistence"),
    "T1505": ("Server Software Component", "Persistence"),
    "T1505.003": ("Web Shell", "Persistence"),
    "T1543": ("Create or Modify System Process", "Persistence"),
    "T1543.001": ("Launch Agent", "Persistence"),
    "T1543.002": ("Systemd Service", "Persistence"),
    "T1543.003": ("Windows Service", "Persistence"),
    "T1543.004": ("Launch Daemon", "Persistence"),
    "T1546": ("Event Triggered Execution", "Persistence"),
    "T1546.003": ("Windows Management Instrumentation Event Subscription", "Persistence"),
    "T1546.004": ("Unix Shell Configuration Modification", "Persistence"),
    "T1546.008": ("Accessibility Features", "Persistence"),
    "T1546.010": ("AppInit DLLs", "Persistence"),
    "T1546.012": ("Image File Execution Options Injection", "Persistence"),
    "T1546.013": ("PowerShell Profile", "Persistence"),
    "T1547": ("Boot or Logon Autostart Execution", "Persistence"),
    "T1547.001": ("Registry Run Keys / Startup Folder", "Persistence"),
    "T1547.004": ("Winlogon Helper DLL", "Persistence"),
    "T1574": ("Hijack Execution Flow", "Persistence"),
    "T1574.006": ("Dynamic Linker Hijacking", "Persistence"),
    # Privilege Escalation
    "T1068": ("Exploitation for Privilege Escalation", "Privilege Escalation"),
    "T1134": ("Access Token Manipulation", "Privilege Escalation"),
    "T1134.001": ("Token Impersonation/Theft", "Privilege Escalation"),
    "T1548": ("Abuse Elevation Control Mechanism", "Privilege Escalation"),
    "T1548.001": ("Setuid and Setgid", "Privilege Escalation"),
    "T1548.002": ("Bypass User Account Control", "Privilege Escalation"),
    "T1548.003": ("Sudo and Sudo Caching", "Privilege Escalation"),
    "T1611": ("Escape to Host", "Privilege Escalation"),
    # Defense Evasion
    "T1027": ("Obfuscated Files or Information", "Defense Evasion"),
    "T1036": ("Masquerading", "Defense Evasion"),
    "T1036.003": ("Rename Legitimate Utilities", "Defense Evasion"),
    "T1036.005": ("Match Legitimate Resource Name or Location", "Defense Evasion"),
    "T1055": ("Process Injection", "Defense Evasion"),
    "T1070": ("Indicator Removal", "Defense Evasion"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion"),
    "T1070.002": ("Clear Linux or Mac System Logs", "Defense Evasion"),
    "T1070.003": ("Clear Command History", "Defense Evasion"),
    "T1070.004": ("File Deletion", "Defense Evasion"),
    "T1070.006": ("Timestomp", "Defense Evasion"),
    "T1127": ("Trusted Developer Utilities Proxy Execution", "Defense Evasion"),
    "T1127.001": ("MSBuild", "Defense Evasion"),
    "T1140": ("Deobfuscate/Decode Files or Information", "Defense Evasion"),
    "T1202": ("Indirect Command Execution", "Defense Evasion"),
    "T1218": ("System Binary Proxy Execution", "Defense Evasion"),
    "T1218.003": ("CMSTP", "Defense Evasion"),
    "T1218.004": ("InstallUtil", "Defense Evasion"),
    "T1218.005": ("Mshta", "Defense Evasion"),
    "T1218.007": ("Msiexec", "Defense Evasion"),
    "T1218.010": ("Regsvr32", "Defense Evasion"),
    "T1218.011": ("Rundll32", "Defense Evasion"),
    "T1220": ("XSL Script Processing", "Defense Evasion"),
    "T1222": ("File and Directory Permissions Modification", "Defense Evasion"),
    "T1497": ("Virtualization/Sandbox Evasion", "Defense Evasion"),
    "T1497.001": ("System Checks", "Defense Evasion"),
    "T1553": ("Subvert Trust Controls", "Defense Evasion"),
    "T1553.001": ("Gatekeeper Bypass", "Defense Evasion"),
    "T1562": ("Impair Defenses", "Defense Evasion"),
    "T1562.001": ("Disable or Modify Tools", "Defense Evasion"),
    "T1562.002": ("Disable Windows Event Logging", "Defense Evasion"),
    "T1562.004": ("Disable or Modify System Firewall", "Defense Evasion"),
    "T1562.006": ("Indicator Blocking", "Defense Evasion"),
    "T1564": ("Hide Artifacts", "Defense Evasion"),
    "T1564.001": ("Hidden Files and Directories", "Defense Evasion"),
    "T1564.004": ("NTFS File Attributes", "Defense Evasion"),
    "T1620": ("Reflective Code Loading", "Defense Evasion"),
    # Command and Control
    "T1071": ("Application Layer Protocol", "Command and Control"),
    "T1090": ("Proxy", "Command and Control"),
    "T1090.001": ("Internal Proxy", "Command and Control"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
    "T1572": ("Protocol Tunneling", "Command and Control"),
    # Exfiltration
    "T1020": ("Automated Exfiltration", "Exfiltration"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration"),
    "T1048.003": ("Exfiltration Over Unencrypted Non-C2 Protocol", "Exfiltration"),
    "T1567": ("Exfiltration Over Web Service", "Exfiltration"),
    "T1567.002": ("Exfiltration to Cloud Storage", "Exfiltration"),
    # Impact
    "T1485": ("Data Destruction", "Impact"),
    "T1486": ("Data Encrypted for Impact", "Impact"),
    "T1490": ("Inhibit System Recovery", "Impact"),
}


def is_attack_id(value: str) -> bool:
    """Return True when value looks like a MITRE ATT&CK technique/sub-technique ID."""
    return bool(_RE_ATTACK_ID.match((value or "").strip()))


def tactic_rank(tactic: str) -> int:
    """Return canonical kill-chain ordering index for an Enterprise ATT&CK tactic."""
    return _TACTIC_INDEX.get((tactic or "").strip().lower(), len(TACTIC_ORDER))


def technique_ids_for_tactic(tactic: str) -> Tuple[str, ...]:
    """Return all known technique IDs mapped to the given tactic (case-insensitive)."""
    target = (tactic or "").strip().lower()
    if not target:
        return ()
    return tuple(sorted(tid for tid, (_, tac) in ATTACK_TECHNIQUES.items() if tac.lower() == target))


def categories_for_tactic(tactic: str) -> Tuple[str, ...]:
    """Return motlhala rule categories whose fallback tactic matches the given tactic."""
    target = (tactic or "").strip().lower()
    if not target:
        return ()
    return tuple(sorted(cat for cat, tac in _CATEGORY_TACTIC.items() if tac.lower() == target))


_TACTIC_TO_CATEGORY: Dict[str, str] = {
    "reconnaissance": "reconnaissance",
    "resource development": "resource_development",
    "initial access": "initial_access",
    "execution": "execution",
    "persistence": "persistence",
    "privilege escalation": "privilege_escalation",
    "defense evasion": "defense_evasion",
    "credential access": "credential_access",
    "discovery": "discovery",
    "lateral movement": "lateral_movement",
    "collection": "collection",
    "command and control": "command_and_control",
    "exfiltration": "exfiltration",
    "impact": "impact",
}


def tactic_to_category(tactic: str) -> str:
    """Map an Enterprise ATT&CK tactic name to a canonical motlhala rule category."""
    return _TACTIC_TO_CATEGORY.get((tactic or "").strip().lower(), "other")


def parse_attack_override(raw: str) -> Tuple[str, ...]:
    """Validate and normalize comma/space-separated ATT&CK IDs for manual event overrides."""
    seen: set[str] = set()
    out: List[str] = []
    for tok in re.split(r"[,\s]+", (raw or "").strip()):
        if not tok:
            continue
        if not is_attack_id(tok):
            raise ValueError(
                f"Invalid MITRE ATT&CK ID {tok!r} (expected format like T1518.001 or T1082)"
            )
        up = tok.upper()
        if up not in seen:
            seen.add(up)
            out.append(up)
    return tuple(out)


def list_attack_catalog() -> List[Dict[str, str]]:
    """Return the full ATT&CK technique catalog ordered by kill-chain tactic then ID."""
    items = [
        {
            "id": tid,
            "name": name,
            "tactic": tactic,
            "category": tactic_to_category(tactic),
            "url": technique_url(tid),
        }
        for tid, (name, tactic) in ATTACK_TECHNIQUES.items()
    ]
    items.sort(key=lambda r: (tactic_rank(r["tactic"]), r["id"]))
    return items


def technique_url(tech_id: str) -> str:
    """Return canonical MITRE ATT&CK Enterprise URL for a technique or sub-technique ID."""
    clean = (tech_id or "").strip().upper()
    if "." in clean:
        parent, sub = clean.split(".", 1)
        return f"https://attack.mitre.org/techniques/{parent}/{sub}/"
    return f"https://attack.mitre.org/techniques/{clean}/"


def extract_attack_ids(tags: Sequence[str]) -> Tuple[str, ...]:
    """Extract unique uppercase MITRE ATT&CK IDs from rule tags, preserving order."""
    seen: set[str] = set()
    out: List[str] = []
    for raw in tags or ():
        s = str(raw or "").strip()
        if _RE_ATTACK_ID.match(s):
            up = s.upper()
            if up not in seen:
                seen.add(up)
                out.append(up)
    return tuple(out)


def resolve_attack_refs(tags: Sequence[str], *, category: str = "") -> List[Dict[str, str]]:
    """Resolve ATT&CK tags into structured `{id, name, tactic, url}` records."""
    cat_tactic = _CATEGORY_TACTIC.get((category or "").strip().lower(), "")
    refs: List[Dict[str, str]] = []
    for tid in extract_attack_ids(tags):
        entry = ATTACK_TECHNIQUES.get(tid)
        if entry is None and "." in tid:
            entry = ATTACK_TECHNIQUES.get(tid.split(".", 1)[0])
        if entry is not None:
            name, tactic = entry
        else:
            name, tactic = tid, cat_tactic
        refs.append(
            {
                "id": tid,
                "name": name,
                "tactic": tactic or cat_tactic,
                "url": technique_url(tid),
            }
        )
    return refs


def format_attack_ids(tags: Sequence[str]) -> str:
    """Return comma-separated ATT&CK IDs (e.g., `T1059.001, T1105`)."""
    return ", ".join(extract_attack_ids(tags))


def format_attack_labeled(tags: Sequence[str], *, category: str = "") -> str:
    """Return labeled ATT&CK techniques suitable for CSV cells."""
    refs = resolve_attack_refs(tags, category=category)
    return "; ".join(f"{r['id']} ({r['name']})" if r["name"] != r["id"] else r["id"] for r in refs)


def format_attack_tactics(tags: Sequence[str], *, category: str = "") -> str:
    """Return unique ATT&CK tactics joined by `; ` preserving order."""
    seen: set[str] = set()
    out: List[str] = []
    for r in resolve_attack_refs(tags, category=category):
        tac = r.get("tactic") or ""
        if tac and tac not in seen:
            seen.add(tac)
            out.append(tac)
    return "; ".join(out)


def format_attack_urls(tags: Sequence[str]) -> str:
    """Return canonical ATT&CK URLs joined by `; `."""
    return "; ".join(technique_url(tid) for tid in extract_attack_ids(tags))


def format_attack_markdown(tags: Sequence[str]) -> str:
    """Return clickable Markdown badge links for each ATT&CK ID."""
    return " ".join(f"[`{tid}`]({technique_url(tid)})" for tid in extract_attack_ids(tags))


def summarize_attack_coverage(
    items: Sequence[Tuple[Sequence[str], str]],
) -> List[Dict[str, object]]:
    """Aggregate `(tags, category)` tuples into sorted tactic/technique coverage rows."""
    counts: Dict[str, int] = {}
    meta: Dict[str, Dict[str, str]] = {}
    for tags, category in items:
        seen_in_item: set[str] = set()
        for ref in resolve_attack_refs(tags, category=category):
            tid = ref["id"]
            if tid in seen_in_item:
                continue
            seen_in_item.add(tid)
            counts[tid] = counts.get(tid, 0) + 1
            meta.setdefault(tid, ref)
    rows: List[Dict[str, object]] = [
        {
            "tactic": meta[tid]["tactic"] or "Other",
            "id": tid,
            "name": meta[tid]["name"],
            "url": meta[tid]["url"],
            "count": cnt,
        }
        for tid, cnt in counts.items()
    ]
    rows.sort(key=lambda r: (str(r["tactic"]), -int(r["count"]), str(r["id"])))
    return rows
