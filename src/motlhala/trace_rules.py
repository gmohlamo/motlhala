"""Data models, expandable rule registry, built-in detections, and plugin loaders for `motlhala trace`."""

from __future__ import annotations

from dataclasses import dataclass, field
import importlib.util
import json
import os
import re
import sys
from typing import Callable, Dict, List, Optional, Sequence, Tuple
import uuid

SEVERITY_RANK: Dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

VALID_CATEGORIES: Tuple[str, ...] = (
    "enumeration",
    "credential_access",
    "command_exec",
    "keyword",
    "compromised_host",
    "compromised_cred",
    "provenance",
)

PluginMatcher = Callable[["TraceEvent"], Optional[Tuple[str, Dict[str, List[str]]]]]


@dataclass
class TraceEvent:
    """Single normalized chronological event fed into `trace` rules and provenance tracking."""

    event_id: int
    ts: str
    ts_epoch: Optional[float]
    host: str
    source: str
    file: str
    line_no: int
    text: str
    decoded_text: str = ""
    raw_keyword: str = ""
    notes: str = ""

    @property
    def searchable_text(self) -> str:
        if self.decoded_text and self.decoded_text not in self.text:
            return f"{self.text}\n{self.decoded_text}"
        return self.text


@dataclass
class FindingRule:
    """Atomic IOC/behavior rule evaluated against each normalized TraceEvent."""

    id: str
    name: str
    category: str
    severity: str = "medium"
    description: str = ""
    patterns: Tuple[str, ...] = ()
    keywords: Tuple[str, ...] = ()
    exclude_patterns: Tuple[str, ...] = ()
    tags: Tuple[str, ...] = ()
    extract_hosts: bool = False
    extract_creds: bool = False
    extract_artifacts: bool = False
    case_sensitive: bool = False
    matcher: Optional[PluginMatcher] = None


@dataclass
class SequenceStep:
    """One ordered stage inside a SequenceRule."""

    name: str
    categories: Tuple[str, ...] = ()
    rule_ids: Tuple[str, ...] = ()
    tags: Tuple[str, ...] = ()
    patterns: Tuple[str, ...] = ()
    require_shared_entity: Optional[str] = None


@dataclass
class SequenceRule:
    """Multi-step event chain rule correlated chronologically across findings."""

    id: str
    name: str
    description: str
    severity: str = "high"
    steps: Tuple[SequenceStep, ...] = ()
    window_seconds: float = 3600.0
    same_host: bool = True
    tags: Tuple[str, ...] = ()


@dataclass
class Finding:
    """Concrete rule hit on a TraceEvent, enriched with extracted entities and chain membership."""

    finding_id: str
    event: TraceEvent
    rule_id: str
    rule_name: str
    category: str
    severity: str
    matched_text: str
    tags: Tuple[str, ...] = ()
    entities: Dict[str, List[str]] = field(default_factory=dict)
    chain_ids: List[str] = field(default_factory=list)
    chain_roles: List[str] = field(default_factory=list)


@dataclass
class ChainNode:
    """One node inside an EventChain (either a sequence correlation or backward provenance)."""

    step_index: int
    stage: str
    event: TraceEvent
    category: str
    rule_id: str
    severity: str
    summary: str
    matched_text: str = ""
    entities: Dict[str, List[str]] = field(default_factory=dict)


@dataclass
class EventChain:
    """Ordered sequence of correlated events or backward provenance trace for an artifact."""

    chain_id: str
    kind: str  # "sequence" or "provenance"
    title: str
    description: str
    severity: str
    host: str
    target: str = ""
    nodes: List[ChainNode] = field(default_factory=list)
    tags: Tuple[str, ...] = ()


@dataclass
class TraceReport:
    """Complete output of a `motlhala trace` run."""

    title: str
    inputs: List[str]
    events_scanned: int
    findings: List[Finding]
    chains: List[EventChain]
    additional_hosts: Dict[str, Dict[str, object]]
    compromised_creds: List[Dict[str, str]]
    errors: List[Tuple[str, str]] = field(default_factory=list)


def _as_str_tuple(val: object, field_name: str) -> Tuple[str, ...]:
    if val is None:
        return ()
    if isinstance(val, str):
        return (val,) if val else ()
    if isinstance(val, (list, tuple)):
        out: List[str] = []
        for item in val:
            if not isinstance(item, str):
                raise ValueError(f"Expected string items in '{field_name}', got {type(item).__name__}")
            if item:
                out.append(item)
        return tuple(out)
    raise ValueError(f"Expected string or list for '{field_name}', got {type(val).__name__}")


def _validate_severity(sev: str) -> str:
    norm = (sev or "medium").strip().lower()
    if norm not in SEVERITY_RANK:
        raise ValueError(f"Invalid severity {sev!r}; expected one of: {', '.join(SEVERITY_RANK)}")
    return norm


def _compile_patterns_or_fail(patterns: Sequence[str], rule_id: str, case_sensitive: bool) -> None:
    flags = 0 if case_sensitive else re.IGNORECASE
    for pat in patterns:
        try:
            re.compile(pat, flags)
        except re.error as exc:
            raise ValueError(f"Rule {rule_id!r} has invalid regex {pat!r}: {exc}") from exc


class RuleRegistry:
    """Expandable registry holding FindingRules and SequenceRules (built-in, JSON packs, Python plugins)."""

    def __init__(self) -> None:
        self._finding_rules: List[FindingRule] = []
        self._finding_index: Dict[str, int] = {}
        self._sequence_rules: List[SequenceRule] = []
        self._sequence_index: Dict[str, int] = {}

    @property
    def finding_rules(self) -> Tuple[FindingRule, ...]:
        return tuple(self._finding_rules)

    @property
    def sequence_rules(self) -> Tuple[SequenceRule, ...]:
        return tuple(self._sequence_rules)

    def add_finding_rule(self, rule: FindingRule) -> None:
        """Register or replace a FindingRule by its unique id."""
        if not rule.id or not rule.id.strip():
            raise ValueError("FindingRule.id must be non-empty")
        sev = _validate_severity(rule.severity)
        _compile_patterns_or_fail(rule.patterns, rule.id, rule.case_sensitive)
        _compile_patterns_or_fail(rule.exclude_patterns, rule.id, rule.case_sensitive)
        normalized = FindingRule(
            id=rule.id.strip(),
            name=rule.name or rule.id.strip(),
            category=(rule.category or "custom").strip().lower(),
            severity=sev,
            description=rule.description,
            patterns=tuple(rule.patterns),
            keywords=tuple(rule.keywords),
            exclude_patterns=tuple(rule.exclude_patterns),
            tags=tuple(rule.tags),
            extract_hosts=bool(rule.extract_hosts),
            extract_creds=bool(rule.extract_creds),
            extract_artifacts=bool(rule.extract_artifacts),
            case_sensitive=bool(rule.case_sensitive),
            matcher=rule.matcher,
        )
        if normalized.id in self._finding_index:
            self._finding_rules[self._finding_index[normalized.id]] = normalized
        else:
            self._finding_index[normalized.id] = len(self._finding_rules)
            self._finding_rules.append(normalized)

    def add_sequence_rule(self, rule: SequenceRule) -> None:
        """Register or replace a SequenceRule by its unique id."""
        if not rule.id or not rule.id.strip():
            raise ValueError("SequenceRule.id must be non-empty")
        if len(rule.steps) < 2:
            raise ValueError(f"SequenceRule {rule.id!r} must define at least 2 steps")
        sev = _validate_severity(rule.severity)
        for st in rule.steps:
            _compile_patterns_or_fail(st.patterns, f"{rule.id}:{st.name}", False)
        normalized = SequenceRule(
            id=rule.id.strip(),
            name=rule.name or rule.id.strip(),
            description=rule.description,
            severity=sev,
            steps=tuple(rule.steps),
            window_seconds=max(0.0, float(rule.window_seconds)),
            same_host=bool(rule.same_host),
            tags=tuple(rule.tags),
        )
        if normalized.id in self._sequence_index:
            self._sequence_rules[self._sequence_index[normalized.id]] = normalized
        else:
            self._sequence_index[normalized.id] = len(self._sequence_rules)
            self._sequence_rules.append(normalized)

    def add_keyword_rules(self, keywords: Sequence[str], *, case_sensitive: bool = False) -> List[str]:
        """Register user-supplied keywords as traceable keyword rules."""
        added_ids: List[str] = []
        idx = 1
        for kw in keywords:
            clean = kw.strip()
            if not clean:
                continue
            while f"kw_{idx}" in self._finding_index:
                idx += 1
            rid = f"kw_{idx}"
            self.add_finding_rule(
                FindingRule(
                    id=rid,
                    name=f"Keyword: {clean}",
                    category="keyword",
                    severity="medium",
                    description=f"User-supplied keyword match for {clean!r}",
                    keywords=(clean,),
                    tags=("keyword", "user_ioc"),
                    extract_hosts=True,
                    extract_creds=True,
                    extract_artifacts=True,
                    case_sensitive=case_sensitive,
                )
            )
            added_ids.append(rid)
            idx += 1
        return added_ids

    def load_json_file(self, path: str) -> Tuple[int, int]:
        """Load declarative finding_rules and sequence_rules from a JSON rule pack."""
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError(f"Rule pack {path!r} must be a JSON object")

        f_count = 0
        s_count = 0
        raw_findings = data.get("finding_rules") or []
        if not isinstance(raw_findings, list):
            raise ValueError(f"'finding_rules' in {path!r} must be a JSON list")
        for idx, entry in enumerate(raw_findings, 1):
            if not isinstance(entry, dict):
                raise ValueError(f"finding_rules[{idx}] in {path!r} must be an object")
            rid = str(entry.get("id") or "").strip()
            if not rid:
                raise ValueError(f"finding_rules[{idx}] in {path!r} is missing 'id'")
            rule = FindingRule(
                id=rid,
                name=str(entry.get("name") or rid),
                category=str(entry.get("category") or "custom"),
                severity=str(entry.get("severity") or "medium"),
                description=str(entry.get("description") or ""),
                patterns=_as_str_tuple(entry.get("patterns"), "patterns"),
                keywords=_as_str_tuple(entry.get("keywords"), "keywords"),
                exclude_patterns=_as_str_tuple(entry.get("exclude_patterns"), "exclude_patterns"),
                tags=_as_str_tuple(entry.get("tags"), "tags"),
                extract_hosts=bool(entry.get("extract_hosts", False)),
                extract_creds=bool(entry.get("extract_creds", False)),
                extract_artifacts=bool(entry.get("extract_artifacts", False)),
                case_sensitive=bool(entry.get("case_sensitive", False)),
            )
            self.add_finding_rule(rule)
            f_count += 1

        raw_seqs = data.get("sequence_rules") or []
        if not isinstance(raw_seqs, list):
            raise ValueError(f"'sequence_rules' in {path!r} must be a JSON list")
        for idx, entry in enumerate(raw_seqs, 1):
            if not isinstance(entry, dict):
                raise ValueError(f"sequence_rules[{idx}] in {path!r} must be an object")
            sid = str(entry.get("id") or "").strip()
            if not sid:
                raise ValueError(f"sequence_rules[{idx}] in {path!r} is missing 'id'")
            raw_steps = entry.get("steps") or []
            if not isinstance(raw_steps, list):
                raise ValueError(f"sequence_rules[{idx}].steps in {path!r} must be a list")
            steps: List[SequenceStep] = []
            for s_idx, raw_st in enumerate(raw_steps, 1):
                if not isinstance(raw_st, dict):
                    raise ValueError(f"sequence_rules[{idx}].steps[{s_idx}] in {path!r} must be an object")
                req_ent = raw_st.get("require_shared_entity")
                steps.append(
                    SequenceStep(
                        name=str(raw_st.get("name") or f"step_{s_idx}"),
                        categories=_as_str_tuple(raw_st.get("categories"), "categories"),
                        rule_ids=_as_str_tuple(raw_st.get("rule_ids"), "rule_ids"),
                        tags=_as_str_tuple(raw_st.get("tags"), "tags"),
                        patterns=_as_str_tuple(raw_st.get("patterns"), "patterns"),
                        require_shared_entity=str(req_ent).strip() if req_ent else None,
                    )
                )
            seq_rule = SequenceRule(
                id=sid,
                name=str(entry.get("name") or sid),
                description=str(entry.get("description") or ""),
                severity=str(entry.get("severity") or "high"),
                steps=tuple(steps),
                window_seconds=float(entry.get("window_seconds", 3600.0)),
                same_host=bool(entry.get("same_host", True)),
                tags=_as_str_tuple(entry.get("tags"), "tags"),
            )
            self.add_sequence_rule(seq_rule)
            s_count += 1

        return f_count, s_count

    def load_python_plugin(self, path: str) -> Tuple[int, int]:
        """Load a Python rule plugin exposing register(registry) and/or FINDING_RULES/SEQUENCE_RULES."""
        abs_path = os.path.abspath(path)
        mod_name = f"motlhala_trace_plugin_{uuid.uuid4().hex[:12]}"
        spec = importlib.util.spec_from_file_location(mod_name, abs_path)
        if spec is None or spec.loader is None:
            raise ValueError(f"Unable to load Python plugin: {path!r}")
        module = importlib.util.module_from_spec(spec)
        sys.modules[mod_name] = module
        try:
            spec.loader.exec_module(module)
        except Exception as exc:
            sys.modules.pop(mod_name, None)
            raise ValueError(f"Failed executing Python plugin {path!r}: {exc}") from exc

        before_f = len(self._finding_rules)
        before_s = len(self._sequence_rules)
        has_hook = False

        finding_list = getattr(module, "FINDING_RULES", None)
        if finding_list is not None:
            has_hook = True
            for rule in finding_list:
                self.add_finding_rule(rule)

        seq_list = getattr(module, "SEQUENCE_RULES", None)
        if seq_list is not None:
            has_hook = True
            for rule in seq_list:
                self.add_sequence_rule(rule)

        register_fn = getattr(module, "register", None)
        if callable(register_fn):
            has_hook = True
            register_fn(self)

        if not has_hook:
            raise ValueError(
                f"Plugin {path!r} must define register(registry), FINDING_RULES, or SEQUENCE_RULES"
            )
        return max(0, len(self._finding_rules) - before_f), max(0, len(self._sequence_rules) - before_s)

    def load_rules_path(self, path: str) -> Tuple[int, int]:
        """Load a single .json/.py rule file or all *.json/*.py files inside a directory."""
        if os.path.isdir(path):
            total_f = 0
            total_s = 0
            for entry in sorted(os.listdir(path)):
                full = os.path.join(path, entry)
                if not os.path.isfile(full):
                    continue
                low = entry.lower()
                if low.endswith(".json"):
                    fc, sc = self.load_json_file(full)
                elif low.endswith(".py") and not entry.startswith("_"):
                    fc, sc = self.load_python_plugin(full)
                else:
                    continue
                total_f += fc
                total_s += sc
            return total_f, total_s
        if not os.path.isfile(path):
            raise FileNotFoundError(f"Rule path not found: {path}")
        low = path.lower()
        if low.endswith(".json"):
            return self.load_json_file(path)
        if low.endswith(".py"):
            return self.load_python_plugin(path)
        raise ValueError(f"Unsupported rule file extension for {path!r}; expected .json, .py, or directory")


def build_default_registry() -> RuleRegistry:
    """Build the default RuleRegistry with built-in DFIR/threat-hunting findings and sequences."""
    reg = RuleRegistry()

    # ------------------------------------------------------------------
    # Enumeration
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="enum_identity",
            name="Identity & Account Enumeration",
            category="enumeration",
            severity="low",
            description="Commands querying current user, groups, hostname, OS version, or local account databases.",
            patterns=(
                r"\bwhoami\b",
                r"(?:^|[;&|]\s*|\s)id(?:\s+-[A-Za-z]+|\s*$|\s*[;&|])",
                r"\buname\s+-[a-zA-Z]*[arsmn]",
                r"\bhostnamectl\b",
                r"(?:^|[;&|]\s*|\s)hostname(?:\s+-+[a-zA-Z]+|\s*$|\s*[;&|])",
                r"\b(?:cat|less|more|head|tail|awk|cut|grep)\b[^\n]*(?:/etc/passwd|/etc/group)",
                r"\bgetent\s+(?:passwd|group)\b",
                r"\bnet\s+(?:user|group|localgroup)\b",
                r"\b(?:quser|qwinsta)\b",
            ),
            tags=("enumeration", "discovery", "identity"),
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="enum_network",
            name="Network & Routing Enumeration",
            category="enumeration",
            severity="low",
            description="Commands enumerating interfaces, routes, ARP neighbors, listening sockets, or hosts files.",
            patterns=(
                r"\bip\s+(?:addr|a|route|r|neigh|n|link)\b",
                r"\bifconfig\b",
                r"\b(?:netstat|ss)\s+-[a-zA-Z]+",
                r"\barp\s+-a\b",
                r"\bipconfig(?:\s+/all)?\b",
                r"\broute\s+print\b",
                r"\b(?:cat|type|grep)\b[^\n]*/etc/hosts\b",
            ),
            tags=("enumeration", "discovery", "network"),
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="enum_process_env",
            name="Process, Environment & Persistence Enumeration",
            category="enumeration",
            severity="low",
            description="Commands inspecting running processes, environment variables, cron jobs, or services.",
            patterns=(
                r"\bps\s+(?:aux|ef|-ef|-aux|a\s+u\s+x)\b",
                r"\bprintenv\b",
                r"(?:^|[;&|]\s*)env(?:\s*$|\s*[|;&>])",
                r"\btasklist\b",
                r"\bcrontab\s+-l\b",
                r"\bsystemctl\s+list-(?:units|timers|unit-files)\b",
            ),
            tags=("enumeration", "discovery", "host"),
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="enum_ad_ldap",
            name="Active Directory / LDAP / SMB Enumeration",
            category="enumeration",
            severity="medium",
            description="Directory, SMB, or AD reconnaissance commands.",
            patterns=(
                r"\b(?:ldapsearch|nltest|dsquery|bloodhound|sharphound|adfind|rpcclient|enum4linux|kerbrute)\b",
                r"\b(?:crackmapexec|netexec|nxc)\b",
            ),
            tags=("enumeration", "ad", "ldap"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="enum_filesystem_search",
            name="Filesystem & Secret Keyword Search",
            category="enumeration",
            severity="medium",
            description="Filesystem traversal or text searches looking for credentials, keys, or config files.",
            patterns=(
                r"\bfind\s+[/~.]\S*[^\n]*(?:-name|-iname|-perm|-user|pass|cred|key|conf|\.env|shadow|id_rsa)",
                r"\b(?:grep|egrep|rg|findstr|Select-String)\b[^\n]*(?:password|passwd|secret|token|api[_-]?key|jdbc|dsn|db_pass)",
            ),
            tags=("enumeration", "discovery", "secret_search"),
            extract_artifacts=True,
        )
    )

    # ------------------------------------------------------------------
    # Credential Access
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="cred_sensitive_files",
            name="Sensitive Credential File Access",
            category="credential_access",
            severity="high",
            description="Access to password hashes, SSH keys, cloud/DB credential stores, history files, or key vaults.",
            patterns=(
                r"(?:/etc/shadow|/etc/gshadow)",
                r"\.ssh/(?:id_rsa|id_ed25519|id_ecdsa|authorized_keys)",
                r"\.(?:aws/credentials|pgpass|my\.cnf|netrc|git-credentials|bash_history|zsh_history)",
                r"(?:\.kdbx\b|\bNTDS\.dit\b)",
            ),
            tags=("credential_access", "sensitive_file"),
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cred_config_search",
            name="Config File Credential Access",
            category="credential_access",
            severity="high",
            description="Reading or searching application configuration files commonly containing secrets or tokens.",
            patterns=(
                r"\b(?:cat|less|more|head|tail|grep|egrep|rg|awk|sed|strings|type|findstr|Select-String)\b[^\n]*"
                r"(?:\.env\b|\bconfig\.(?:php|py|yml|yaml|json|ini|xml|conf)\b|\bsettings\.py\b|"
                r"\bwp-config\.php\b|\bapplication\.(?:properties|yml|yaml)\b|\bweb\.config\b|"
                r"\bsecrets?\.(?:yml|yaml|json|toml|ini)\b|\bdatabase\.yml\b|\bcredentials\b)",
            ),
            tags=("credential_access", "config"),
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cred_dumping_tools",
            name="Credential Dumping / Secret Harvesting Tool",
            category="credential_access",
            severity="critical",
            description="Known credential dumping, Kerberoasting, or automated secret discovery tools.",
            patterns=(
                r"\b(?:mimikatz|sekurlsa|lsadump|secretsdump|pypykatz|lazagne|linpeas|winpeas|gitleaks|trufflehog)\b",
                r"\bprocdump[^\n]*lsass\b",
                r"comsvcs\.dll[^\n]*MiniDump",
                r"\b(?:GetUserSPNs|GetNPUsers)(?:\.py)?\b",
            ),
            tags=("credential_access", "dumping"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )

    # ------------------------------------------------------------------
    # Commands & Tools (ssh, telnet, psql, mysql, /dev/tcp, curl, nmap, impacket)
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="cmd_ssh",
            name="SSH / SCP / SFTP Execution",
            category="command_exec",
            severity="medium",
            description="Interactive or automated SSH, SCP, SFTP, or sshpass command.",
            patterns=(r"\b(?:ssh|scp|sftp|sshpass)\s+[^\s;&|]+",),
            tags=("command_exec", "remote_access", "ssh"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_telnet",
            name="Telnet Connection",
            category="command_exec",
            severity="medium",
            description="Telnet command used for remote access or port/service probing.",
            patterns=(r"\btelnet\s+[^\s;&|]+",),
            tags=("command_exec", "remote_access", "telnet"),
            extract_hosts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_psql",
            name="PostgreSQL Client (psql)",
            category="command_exec",
            severity="medium",
            description="PostgreSQL CLI client invocation.",
            patterns=(r"\bpsql\b",),
            tags=("command_exec", "database", "psql"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_mysql",
            name="MySQL / MariaDB Client",
            category="command_exec",
            severity="medium",
            description="MySQL, MariaDB, or mysqldump CLI invocation.",
            patterns=(r"\b(?:mysql|mariadb|mysqldump)\b",),
            tags=("command_exec", "database", "mysql"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_dev_tcp",
            name="Bash /dev/tcp or /dev/udp Socket",
            category="command_exec",
            severity="critical",
            description="Direct shell TCP/UDP device redirection commonly used for reverse shells or exfiltration.",
            patterns=(r"/dev/(?:tcp|udp)/[^\s/'\";&|]+",),
            tags=("command_exec", "reverse_shell", "network"),
            extract_hosts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_curl_wget",
            name="HTTP Client (curl / wget / IWR)",
            category="command_exec",
            severity="medium",
            description="Outbound HTTP(S) client used for payload retrieval, API calls, or exfiltration.",
            patterns=(
                r"\b(?:curl|wget)\s+[^\s;&|]+",
                r"\b(?:Invoke-WebRequest|iwr)\b",
                r"\bcertutil\b[^\n]*-urlcache",
            ),
            tags=("command_exec", "http", "network"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_nmap",
            name="Network Scanner (nmap / masscan / rustscan)",
            category="command_exec",
            severity="high",
            description="Active network port/service scanning command.",
            patterns=(r"\b(?:nmap|masscan|rustscan|naabu)\b",),
            tags=("command_exec", "enumeration", "scan"),
            extract_hosts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_impacket",
            name="Impacket Tool Execution",
            category="command_exec",
            severity="critical",
            description="Execution of Impacket suite scripts or wrappers.",
            patterns=(
                r"\bimpacket-[a-z0-9_-]+\b",
                r"\b(?:psexec|wmiexec|smbexec|atexec|dcomexec|secretsdump|ntlmrelayx|mssqlclient|smbclient|"
                r"GetUserSPNs|GetNPUsers|getTGT|getST|ticketer)\.py\b",
            ),
            tags=("command_exec", "lateral_movement", "impacket"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_netcat_socat",
            name="Socket / Tunneling Utility (nc / socat / chisel)",
            category="command_exec",
            severity="high",
            description="Raw socket, reverse shell, or tunneling utility execution.",
            patterns=(
                r"(?:^|[;&|]\s*|\s)(?:nc|ncat|netcat|socat|chisel|ligolo|proxychains4?|plink)\s+[^\s;&|]+",
            ),
            tags=("command_exec", "reverse_shell", "tunnel"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )

    # ------------------------------------------------------------------
    # Additional Compromised Hosts
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="host_lateral_movement",
            name="Potential Lateral Movement / Remote Host Pivot",
            category="compromised_host",
            severity="high",
            description="Evidence of authentication, connection, or remote execution involving another host.",
            patterns=(
                r"\bssh\s+(?:-[^\s]+\s+)*[A-Za-z0-9._-]+@[A-Za-z0-9.-]+",
                r"\b(?:evil-winrm|xfreerdp|rdesktop|smbclient|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py)\b",
                r"\bnet\s+use\s+\\\\[A-Za-z0-9.-]+",
                r"Accepted\s+(?:password|publickey)\s+for\s+\S+\s+from\s+(?:\d{1,3}\.){3}\d{1,3}",
                r"\bconnect\s+to\s+(?:\d{1,3}\.){3}\d{1,3}",
            ),
            tags=("lateral_movement", "host_pivot"),
            extract_hosts=True,
            extract_creds=True,
        )
    )

    # ------------------------------------------------------------------
    # Compromised Credentials
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="cred_inline_secret",
            name="Inline Credential / Token Exposure",
            category="compromised_cred",
            severity="critical",
            description="Cleartext passwords, auth headers, API tokens, URI credentials, or NTLM hashes in event text.",
            patterns=(
                r"\b(?:PGPASSWORD|MYSQL_PWD|SSHPASS)\s*=\s*\S+",
                r"\bsshpass\s+-p\s*\S+",
                r"--password(?:=|\s+)\S+",
                r"\bAuthorization:\s*(?:Basic|Bearer)\s+[A-Za-z0-9._~+/=-]+",
                r"\bX-API-Key:\s*[A-Za-z0-9._-]+",
                r"\b(?:curl|wget)\b[^\n]*(?:\s-u\s+|\s--user[=\s])\S+:\S+",
                r"\b[A-Za-z0-9._%+-]+:[^\s@/:]{3,}@(?:[A-Za-z0-9.-]+|(?:\d{1,3}\.){3}\d{1,3})",
                r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?[^\s'\",;]{4,}",
                r"\s-H\s+(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}\b",
            ),
            tags=("credential", "compromised_cred"),
            extract_creds=True,
            extract_hosts=True,
        )
    )

    # ------------------------------------------------------------------
    # Multi-step Sequence Rules
    # ------------------------------------------------------------------
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_cred_to_curl",
            name="Credential Access -> Authenticated HTTP Request",
            description="Credential/config discovery followed by a curl/wget/HTTP request using credentials or tokens.",
            severity="critical",
            steps=(
                SequenceStep(name="cred_access", categories=("credential_access",)),
                SequenceStep(
                    name="http_with_creds",
                    rule_ids=("cmd_curl_wget", "cred_inline_secret"),
                    patterns=(r"\b(?:curl|wget|Invoke-WebRequest|iwr)\b", r"Authorization:\s*(?:Basic|Bearer)", r"\s-u\s+\S+:\S+"),
                ),
            ),
            window_seconds=3600.0,
            same_host=True,
            tags=("sequence", "exfiltration", "credential_abuse"),
        )
    )
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_cred_to_db_or_lateral",
            name="Credential Access -> Remote / Database Access",
            description="Credential discovery or inline secret followed by SSH, DB client, or Impacket lateral movement.",
            severity="critical",
            steps=(
                SequenceStep(name="cred_source", categories=("credential_access", "compromised_cred")),
                SequenceStep(
                    name="lateral_or_db",
                    rule_ids=("cmd_ssh", "cmd_psql", "cmd_mysql", "cmd_impacket", "host_lateral_movement"),
                ),
            ),
            window_seconds=3600.0,
            same_host=True,
            tags=("sequence", "lateral_movement", "credential_abuse"),
        )
    )
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_enum_to_lateral",
            name="Enumeration -> Scanning / Lateral Pivot",
            description="Host/directory enumeration followed by network scanning or remote access execution.",
            severity="high",
            steps=(
                SequenceStep(name="enumeration", categories=("enumeration",)),
                SequenceStep(
                    name="pivot_or_scan",
                    rule_ids=("cmd_ssh", "cmd_telnet", "cmd_nmap", "cmd_impacket", "host_lateral_movement"),
                ),
            ),
            window_seconds=3600.0,
            same_host=True,
            tags=("sequence", "discovery", "lateral_movement"),
        )
    )
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_download_to_reverse_shell",
            name="Download -> Reverse Shell / Tunnel",
            description="HTTP download or outbound web fetch followed by /dev/tcp or netcat/socat tunneling.",
            severity="critical",
            steps=(
                SequenceStep(name="download", rule_ids=("cmd_curl_wget",)),
                SequenceStep(name="shell_or_tunnel", rule_ids=("cmd_dev_tcp", "cmd_netcat_socat")),
            ),
            window_seconds=1800.0,
            same_host=True,
            tags=("sequence", "staging", "reverse_shell"),
        )
    )

    return reg


def dump_example_rule_pack() -> str:
    """Return a starter declarative JSON rule pack showing custom findings and sequences."""
    example = {
        "finding_rules": [
            {
                "id": "custom_ldap_tool",
                "name": "Custom LDAP Script Activity",
                "category": "command_exec",
                "severity": "high",
                "description": "Detects execution or staging of ldap.py helper scripts.",
                "patterns": ["\\bldap\\.py\\b"],
                "exclude_patterns": [],
                "tags": ["custom", "ldap"],
                "extract_hosts": True,
                "extract_creds": True,
                "extract_artifacts": True,
                "case_sensitive": False,
            }
        ],
        "sequence_rules": [
            {
                "id": "custom_config_to_ldap",
                "name": "Config Read -> ldap.py Execution",
                "description": "Flags reading a config file followed by running ldap.py within 30 minutes.",
                "severity": "critical",
                "window_seconds": 1800,
                "same_host": True,
                "tags": ["custom", "sequence"],
                "steps": [
                    {"name": "read_config", "categories": ["credential_access"]},
                    {"name": "run_ldap", "rule_ids": ["custom_ldap_tool"]},
                ],
            }
        ],
    }
    return json.dumps(example, indent=2) + "\n"


def dump_example_plugin() -> str:
    """Return a starter Python plugin template for custom programmatic `motlhala trace` rules."""
    return '''"""Example Python plugin for `motlhala trace --rules plugin.py`.

You can define FINDING_RULES, SEQUENCE_RULES, and/or register(registry).
"""

from motlhala.trace_rules import FindingRule, RuleRegistry, SequenceRule, SequenceStep, TraceEvent


def match_suspicious_python(event: TraceEvent):
    text = event.searchable_text
    if "python" in text.lower() and "/tmp/" in text:
        return "/tmp/ python exec", {"artifacts": ["/tmp/script.py"]}
    return None


def register(registry: RuleRegistry) -> None:
    registry.add_finding_rule(
        FindingRule(
            id="plugin_tmp_python",
            name="Python Executed from /tmp",
            category="command_exec",
            severity="high",
            description="Detects Python scripts invoked directly out of /tmp.",
            tags=("plugin", "staging"),
            extract_hosts=True,
            extract_artifacts=True,
            matcher=match_suspicious_python,
        )
    )
    registry.add_sequence_rule(
        SequenceRule(
            id="plugin_cred_to_tmp_python",
            name="Credential Access -> /tmp Python Script",
            description="Credential discovery followed by executing a script from /tmp.",
            severity="critical",
            window_seconds=1800.0,
            same_host=True,
            steps=(
                SequenceStep(name="cred_access", categories=("credential_access",)),
                SequenceStep(name="tmp_exec", rule_ids=("plugin_tmp_python",)),
            ),
        )
    )
'''
