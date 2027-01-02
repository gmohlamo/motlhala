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
    user: str = ""
    raw_keyword: str = ""
    notes: str = ""
    verified: bool = False
    verified_at: str = ""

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
    prefilter: Tuple[str, ...] = ()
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
    tags: Tuple[str, ...] = ()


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
            prefilter=tuple(rule.prefilter),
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
                prefilter=_as_str_tuple(entry.get("prefilter"), "prefilter"),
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
                r"(?:^|\d{2}:\d{2}:\d{2}\s+|[;&|`(]\s*|\bsudo\s+)(?:/usr/bin/|/bin/)?id(?:\s+-[aAugGnrzZ]+|\s*$|\s*[;&|)])",
                r"\bid\s+-(?:un|gn|Gn|u|g|G|a|r|z|Z)\b",
                r"\buname\s+-[a-zA-Z]*[arsmn]",
                r"\bhostnamectl\b",
                r"(?:^|\d{2}:\d{2}:\d{2}\s+|[;&|`(]\s*|\bsudo\s+)(?:/usr/bin/|/bin/)?hostname(?:\s+-[fFiIsadA]+|\s*$|\s*[;&|)])",
                r"\bhostname\s+-[fFiIsadA]\b",
                r"\b(?:cat|less|more|head|tail|awk|cut|grep)\b[^\n]*(?:/etc/passwd|/etc/group)",
                r"\bgetent\s+(?:passwd|group)\b",
                r"\bnet\s+(?:user|group|localgroup)\b",
                r"\bwhoami\s+/(?:all|priv|groups)\b",
                r"\bsysteminfo\b",
                r"\bcmdkey\s+/list\b",
                r"\bvaultcmd\s+/list\b",
                r"\b(?:quser|qwinsta)\b",
            ),
            tags=("enumeration", "discovery", "identity", "T1033", "T1082", "T1087"),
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
            tags=("enumeration", "discovery", "network", "T1016", "T1049"),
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
            tags=("enumeration", "discovery", "host", "T1057", "T1082"),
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
                r"\bnltest\s+/(?:dclist|domain_trusts)\b",
                r"\bnet(?:\.exe)?\s+(?:group|view|accounts)\b[^\n]*/domain\b",
                r"\b(?:Get-ADUser|Get-ADComputer|Get-ADGroup|Get-DomainUser|Get-NetUser|PowerView|adidnsdump)\b",
            ),
            tags=("enumeration", "ad", "ldap", "T1087.002", "T1482", "T1069.002"),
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
            tags=("enumeration", "discovery", "secret_search", "T1083", "T1552.001"),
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
            tags=("credential_access", "sensitive_file", "T1003.008", "T1552.001", "T1552.004"),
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
            tags=("credential_access", "config", "T1552.001"),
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
                r"\bntdsutil(?:\.exe)?\b[^\n]*(?:ac\s+i\s+ntds|\bifm\b|create\s+full)",
                r"\breg(?:\.exe)?\s+save\s+hklm\\(?:sam|system|security)\b",
                r"\bvssadmin(?:\.exe)?\s+create\s+shadow\b|GLOBALROOT\\Device\\HarddiskVolumeShadowCopy",
                r"\b(?:rubeus|nanodump|handlekatz|certipy|certify|sharpdpapi|seatbelt|pspy|linenum)\b",
                r"\b(?:crackmapexec|netexec|nxc)\b[^\n]*(?:--sam|--lsa|--ntds)\b",
                r"\bgcore\s+\d+|/proc/\d+/(?:mem|maps)\b",
            ),
            tags=("credential_access", "dumping", "T1003.001", "T1003.002", "T1003.003"),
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
            patterns=(
                r"\bsshpass\s+-[pef]\s*\S+",
                r"\b(?:ssh|scp|sftp)\s+(?:-[1246AaCfGgKkMNnqsTtVvXxYy]+\s+|-[bcDEeFIiJLlmOopQRSWw]\s+\S+\s+)*[A-Za-z0-9._-]+@[A-Za-z0-9._-]+",
                r"\b(?:ssh|scp|sftp)\s+(?:-[bcDEeFIiJLlmOopQRSWw]\s+\S+|-[LRD]\s*\S+)",
            ),
            exclude_patterns=(
                r"\bssh\s+(?:connection|daemon|service|server|session|login|auth|error|failed|timeout|protocol)\b",
            ),
            tags=("command_exec", "remote_access", "ssh", "T1021.004"),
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
            patterns=(
                r"\btelnet\s+(?:-[468ELadr]\s+)*(?:(?:\d{1,3}\.){3}\d{1,3}|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+|[A-Za-z0-9_-]+\s+\d{1,5})\b",
            ),
            tags=("command_exec", "remote_access", "telnet", "T1021"),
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
            patterns=(
                r"(?:\bPGPASSWORD=\S+\s+)?\bpsql\b\s+(?:-[hUpdWcfaAlq]|--(?:host|username|dbname|port|command|file)|postgres(?:ql)?://)",
            ),
            tags=("command_exec", "database", "psql", "T1005"),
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
            patterns=(
                r"(?:\bMYSQL_PWD=\S+\s+)?\b(?:mysql|mariadb|mysqldump)\b\s+(?:-[hupPeDfB]|--(?:host|user|password|port|execute|database|all-databases))",
            ),
            exclude_patterns=(r"\b(?:mysql|mariadb)\.service\b|\bsystemd\[",),
            tags=("command_exec", "database", "mysql", "T1005"),
            extract_hosts=True,
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_dev_tcp",
            name="Bash /dev/tcp or /dev/udp Reverse Shell",
            category="command_exec",
            severity="critical",
            description="Interactive shell or file-descriptor redirection over /dev/tcp or /dev/udp (tuned to exclude simple port/health probes).",
            patterns=(
                r"\b(?:ba|z|k|a|da)?sh\b[^\n]*(?:\s-[a-zA-Z]*i\b|\s--interactive\b)[^\n]*(?:>&|&>|>\s*)/dev/(?:tcp|udp)/[^\s/'\";&|]+",
                r"\b(?:ba|z|k|a|da)?sh\b[^\n]*-c\s+['\"][^\n]*(?:ba|z|k|a|da)?sh\s+-[a-zA-Z]*i[^\n]*/dev/(?:tcp|udp)/[^\s/'\";&|]+",
                r"(?:>&|&>)\s*/dev/(?:tcp|udp)/[^\s/'\";&|]+[^\n]*0>&1",
                r"\bexec\s+\d+<>/dev/(?:tcp|udp)/[^\s/'\";&|]+[^\n]*(?:\b(?:ba|z|k|a|da)?sh\b|while\s+read|<&\d+)",
                r"\d+<&\d+\s*;?\s*exec\s+\d+<>/dev/(?:tcp|udp)/[^\s/'\";&|]+",
                r"\bzmodload\s+zsh/net/tcp\b[^\n]*\bztcp\b",
            ),
            tags=("command_exec", "reverse_shell", "network", "T1059.004"),
            extract_hosts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="cmd_reverse_shell",
            name="Reverse Shell / Staged Execution Payload",
            category="command_exec",
            severity="critical",
            description="Cross-platform reverse shell and staged execution one-liners modeled after 0dayCTF/reverse-shell-generator (Linux, Windows, macOS, multi-language).",
            patterns=(
                # Windows PowerShell #1-#4 (TCP / TLS / ConPtyShell / PowerCat / DownloadString / ASCIIEncoding)
                r"\b(?:System\.)?Net\.Sockets\.TCPClient\b[^\n]*(?:GetStream|StreamReader|\bIEX\b|Invoke-Expression|ASCIIEncoding)",
                r"System\.Text\.ASCIIEncoding[^\n]*TCPClient",
                r"\b(?:System\.)?Net\.Security\.SslStream\b[^\n]*AuthenticateAsClient",
                r"\b(?:Invoke-ConPtyShell|CreatePseudoConsole[^\n]*(?:TCPClient|cmd(?:\.exe)?))\b",
                r"\b(?:powercat\b[^\n]*-c\s+\S+[^\n]*-e\s+|Invoke-PowerShellTcp)\b",
                r"\b(?:IEX|Invoke-Expression)\b[^\n]*(?:DownloadString|Net\.WebClient|Invoke-WebRequest|\biwr\b|Invoke-RestMethod|\birm\b)",
                # Netcat / Ncat / BusyBox / Rustcat (Linux + Windows nc.exe/ncat.exe)
                r"\b(?:(?:busybox\s+)?(?:nc|ncat|netcat|rustcat|rcat)(?:\.exe)?)\b[^\n]*(?:\s-(?:[a-zA-Z]*[ec])\s+|--(?:sh-)?exec[=\s]+)(?:/\S*/)?(?:(?:ba|z|k|a|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)\b",
                # Named pipe (mkfifo) + socket client + shell
                r"\bmkfifo\s+\S+[^\n]*(?:\b(?:nc|ncat|netcat|telnet|openssl)\b[^\n]*\b(?:ba|z|k|a|da)?sh\b|\b(?:ba|z|k|a|da)?sh\b[^\n]*\b(?:nc|ncat|netcat|telnet|openssl)\b)",
                # Socat (Linux + Windows socat.exe)
                r"\bsocat(?:\.exe)?\b[^\n]*(?:(?:TCP|TCP4|TCP6|UDP|OPENSSL)\S*[^\n]*(?:EXEC|SYSTEM):|(?:EXEC|SYSTEM):[^\n]*(?:TCP|TCP4|TCP6|UDP|OPENSSL))",
                # Python (Linux + Windows)
                r"\bpython(?:\d(?:\.\d+)?)?(?:\.exe)?\b[^\n]*-c\b[^\n]*socket[^\n]*connect[^\n]*(?:dup2|pty\.spawn|subprocess|Popen|os\.system|cmd(?:\.exe)?|threading)",
                # PHP (Linux + Windows)
                r"\bphp[0-9.]*(?:\.exe)?\b[^\n]*-r\b[^\n]*(?:fsockopen|pfsockopen|stream_socket_client|socket_create)[^\n]*(?:proc_open|shell_exec|\bexec\b|\bsystem\b|passthru|popen|cmd(?:\.exe)?|/bin/(?:ba)?sh)",
                # Node.js (Linux + Windows)
                r"require\(['\"]net['\"]\)[^\n]*child_process|child_process[^\n]*require\(['\"]net['\"]\)",
                # Java & Groovy (cross-platform)
                r"Runtime\.getRuntime\(\)[^\n]*\.exec\([^\n]*(?:Socket|/bin/(?:ba)?sh|cmd(?:\.exe)?|powershell)",
                r"ProcessBuilder\([^\n]*(?:\bsh\b|cmd(?:\.exe)?|powershell)[^\n]*Socket|new\s+Socket\([^\n]*ProcessBuilder",
                # Golang
                r"\bnet\.Dial\(['\"]tcp['\"][^\n]*exec\.Command\([^\n]*(?:\bsh\b|cmd|powershell)",
                # C# / .NET
                r"ProcessStartInfo[^\n]*(?:cmd(?:\.exe)?|powershell|/bin/(?:ba)?sh)[^\n]*(?:TcpClient|NetworkStream|Socket)|(?:TcpClient|NetworkStream)[^\n]*ProcessStartInfo[^\n]*(?:cmd(?:\.exe)?|powershell|/bin/(?:ba)?sh)",
                # Perl (Linux + Windows IO::Socket::INET)
                r"\bperl(?:\.exe)?\b[^\n]*-(?:e|MIO)[^\n]*(?:Socket|IO::Socket::INET)[^\n]*(?:STDIN|STDOUT|\bexec\b|cmd(?:\.exe)?|/bin/(?:ba)?sh)",
                # Ruby (Linux + Windows)
                r"\bruby(?:\.exe)?\b[^\n]*-rsocket\b[^\n]*TCPSocket[^\n]*(?:\bexec\b|popen|system|IO\.popen|\bsh\b|\bcmd\b)",
                # Lua (Linux + Windows)
                r"\blua[0-9.]*(?:\.exe)?\b[^\n]*-e\b[^\n]*socket[^\n]*\.tcp[^\n]*(?:io\.popen|os\.execute)",
                # Awk / Gawk
                r"\b(?:g|m|n)?awk\b[^\n]*/inet/tcp/",
                # Rust / Dart / Haskell / Crystal / V / JScript / Tclsh / SQLite3
                r"TcpStream::connect[^\n]*Command::new\([^\n]*(?:\bsh\b|cmd)",
                r"Socket\.connect\([^\n]*Process\.start\(",
                r"Network\.Socket[^\n]*(?:System\.Process|callCommand)",
                r"TCPSocket\.new[^\n]*Process\.run",
                r"\bnet\.dial_tcp[^\n]*os\.execute",
                r"ActiveXObject\(['\"]WScript\.Shell['\"]\)[^\n]*(?:XMLHTTP|Run|Exec)",
                r"\btclsh\b[^\n]*socket[^\n]*\bexec\b",
                r"\bsqlite3\s+/dev/null\s+['\"]\.shell\s+",
                # OpenSSL / Telnet / curl|sh
                r"\bopenssl(?:\.exe)?\s+s_client\b[^\n]*-connect\b[^\n]*(?:\|\s*(?:/\S*/)?(?:ba|z|k|a|da)?sh\b|mkfifo|cmd(?:\.exe)?)",
                r"\btelnet\s+\S+\s+\d+\s*\|\s*(?:/\S*/)?(?:ba|z|k|a|da)?sh\b",
                r"\b(?:curl|wget)\b[^\n]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|z|k|a|da)?sh\b",
            ),
            tags=("command_exec", "reverse_shell", "network", "T1059"),
            extract_hosts=True,
            extract_artifacts=True,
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
                r"\b(?:curl|wget)\s+(?:[^\n]*?(?:https?|s?ftp|tftp)://|(?:-[sSLkoOuHdXFAxqT]\b|--(?:header|data|user|output|upload-file|proxy|insecure)\b))",
                r"\b(?:Invoke-WebRequest|iwr)\s+(?:[^\n]*?(?:https?://|-Uri\b|-OutFile\b))",
                r"\bcertutil\b[^\n]*(?:-urlcache|-split\s+-f)",
            ),
            tags=("command_exec", "http", "network", "T1105"),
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
            patterns=(
                r"\b(?:nmap|masscan|rustscan|naabu)\s+(?:-[a-zA-Z0-9]+|(?:\d{1,3}\.){3}\d{1,3}(?:/\d{1,2})?|[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)",
            ),
            tags=("command_exec", "enumeration", "scan", "T1046"),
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
            tags=("command_exec", "lateral_movement", "impacket", "T1021.002", "T1047", "T1003.003"),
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
                r"(?:^|[;&|]\s*|\s)(?:nc|ncat|netcat|socat)\s+(?:-[a-zA-Z0-9]+|(?:\d{1,3}\.){3}\d{1,3}\s+\d{1,5}|[A-Za-z0-9.-]+\s+\d{1,5}|(?:TCP|UDP|OPENSSL|EXEC|SYSTEM):)",
                r"(?:^|[;&|]\s*|\s)(?:chisel|ligolo|proxychains4?|plink)\s+[^\s;&|]+",
            ),
            exclude_patterns=(
                r"\b(?:nc|ncat|netcat)\s+-[a-zA-Z]*z[a-zA-Z]*\s+(?:localhost|127\.0\.0\.1)\b",
            ),
            tags=("command_exec", "reverse_shell", "tunnel", "T1090", "T1572"),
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
                r"\bwmic\s+/node:\S+",
                r"\b(?:Enter-PSSession|Invoke-Command)\b[^\n]*-ComputerName\s+\S+",
                r"Accepted\s+(?:password|publickey)\s+for\s+\S+\s+from\s+(?:\d{1,3}\.){3}\d{1,3}",
            ),
            tags=("lateral_movement", "host_pivot", "T1021"),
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
                r"\b(?:mysql|mariadb|mysqldump)\b[^\n]*\s-p[^\s'\";&|]{3,}",
                r"\bAuthorization:\s*(?:Basic|Bearer)\s+[A-Za-z0-9._~+/=-]+",
                r"\bX-API-Key:\s*[A-Za-z0-9._-]+",
                r"\b(?:curl|wget)\b[^\n]*(?:\s-u\s+|\s--user[=\s])\S+:\S+",
                r"\b(?!(?:https?|ftp|ssh|mailto):)[A-Za-z0-9._%+-]+:[^\s@/:]{3,}@(?:[A-Za-z0-9.-]+|(?:\d{1,3}\.){3}\d{1,3})",
                r"\b(?:password|passwd|secret|api[_-]?key|access[_-]?token)\s*[:=]\s*['\"]?(?!(?:\*{3,}|<REDACTED>|REDACTED|null\b|none\b|true\b|false\b|empty\b|required\b|invalid\b|incorrect\b|expired\b|changed\b|failed\b|denied\b))[^\s'\",;]{4,}",
                r"\s-H\s+(?:[0-9a-fA-F]{32}:)?[0-9a-fA-F]{32}\b",
            ),
            tags=("credential", "compromised_cred", "T1552.001", "T1078"),
            extract_creds=True,
            extract_hosts=True,
        )
    )

    # ------------------------------------------------------------------
    # Atomic Red Team & SigmaHQ: Execution / Persistence / Defense Evasion
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="exec_windows_lolbins",
            name="Windows LOLBin Proxy Execution",
            category="execution",
            severity="high",
            description="Abuse of signed Windows binaries for remote fetch or proxy execution (Atomic Red Team / SigmaHQ).",
            patterns=(
                r"\bmshta(?:\.exe)?\b[^\n]*(?:https?://|javascript:|vbscript:|\.hta\b)",
                r"\bregsvr32(?:\.exe)?\b[^\n]*(?:/i:https?://|scrobj\.dll)",
                r"\brundll32(?:\.exe)?\b[^\n]*(?:javascript:|comsvcs\.dll|ShellExec_RunDLL|FileProtocolHandler|advpack\.dll|ieadvpack\.dll|\\Temp\\|\\Users\\Public\\)",
                r"\bbitsadmin(?:\.exe)?\b[^\n]*(?:/transfer|/addfile)[^\n]*https?://",
                r"\bmsiexec(?:\.exe)?\b[^\n]*/(?:i|q)\S*\s+https?://",
                r"\bwmic(?:\.exe)?\b[^\n]*(?:process\s+call\s+create|/format:https?://)",
                r"\b(?:cmstp|installutil|msbuild)(?:\.exe)?\b[^\n]*(?:\s/s\b|\s/ni\b|\\Temp\\|\\Users\\Public\\|\\AppData\\)",
                r"\bforfiles(?:\.exe)?\b[^\n]*/c\s+[^\n]*(?:cmd|powershell|mshta)",
                r"\b(?:wscript|cscript)(?:\.exe)?\b[^\n]*(?://e:(?:vbscript|jscript)|\\Temp\\|\\Users\\Public\\|\\AppData\\)",
            ),
            tags=("execution", "lolbin", "T1218"),
            extract_hosts=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="exec_powershell_suspicious",
            name="Suspicious PowerShell Execution",
            category="execution",
            severity="high",
            description="Encoded, hidden, execution-policy-bypassing, or AMSI-tampering PowerShell activity.",
            patterns=(
                r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]*(?:\s-(?:enc|encodedcommand|ec)\s+[A-Za-z0-9+/=]{12,}|\s-(?:w|windowstyle)\s+hidden\b|\s-(?:ep|executionpolicy)\s+bypass\b[^\n]*(?:-nop|-c\b|-f\b|-enc|DownloadString|IEX))",
                r"\[(?:System\.)?Convert\]::FromBase64String\(",
                r"\b(?:AmsiUtils|amsiInitFailed|AmsiScanBuffer)\b",
            ),
            tags=("execution", "powershell", "T1059.001"),
            extract_hosts=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="exec_web_shell_spawn",
            name="Web Server Spawning Shell / Recon Process",
            category="execution",
            severity="critical",
            description="Potential webshell RCE indicator where IIS/Apache/Nginx/PHP-FPM/Tomcat spawns a shell or utility.",
            patterns=(
                r"\b(?:w3wp\.exe|httpd|apache2|nginx|php-fpm|tomcat\d*|caddy)\b[^\n]{0,120}(?:cmd\.exe|powershell(?:\.exe)?|/bin/(?:ba|da|z)?sh\b|\bwhoami\b|\bcertutil\b)",
            ),
            tags=("execution", "webshell", "T1505.003"),
            extract_hosts=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="persist_scheduled_task_cron",
            name="Scheduled Task / Cron Persistence",
            category="persistence",
            severity="high",
            description="Creation or modification of scheduled tasks, cron jobs, or staged systemd units.",
            patterns=(
                r"\bschtasks(?:\.exe)?\s+/create\b",
                r"\bRegister-ScheduledTask\b",
                r"(?:echo|cat|tee)[^\n]*>>?\s*(?:/etc/crontab|/etc/cron\.[^\s]+|/var/spool/cron/\S+)",
                r"\bsystemctl\s+enable\s+\S+[^\n]*(?:/tmp/|/dev/shm/|/var/tmp/)",
            ),
            tags=("persistence", "scheduled_task", "T1053"),
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="persist_registry_account_service",
            name="Registry / Account / Service Persistence",
            category="persistence",
            severity="high",
            description="Autostart registry edits, service creation, account creation/privilege addition, SSH key injection, or sudoers modification.",
            patterns=(
                r"\breg(?:\.exe)?\s+add\b[^\n]*(?:\\CurrentVersion\\Run|\\Winlogon|\\Image File Execution Options|\\Services\\)",
                r"\bsc(?:\.exe)?\s+(?:create|config)\b[^\n]*binPath=",
                r"\bnet(?:\.exe)?\s+user\s+\S+\s+\S+\s+/add\b",
                r"\bnet(?:\.exe)?\s+localgroup\s+(?:\"?administrators\"?|\"?remote desktop users\"?)\s+\S+\s+/add\b",
                r"\buseradd\b|\busermod\b[^\n]*-(?:aG|G)\s+[^\n]*(?:sudo|wheel|root|docker)\b",
                r">>\s*\S*authorized_keys\b|NOPASSWD[^\n]*/etc/sudoers",
            ),
            tags=("persistence", "account_or_registry", "T1547", "T1136"),
            extract_creds=True,
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="evasion_impair_defenses",
            name="Impair Defenses / Disable Security Controls",
            category="defense_evasion",
            severity="critical",
            description="Disabling Defender/AV, firewalls, SELinux, auditd, or EDR agents.",
            patterns=(
                r"\b(?:Set|Add)-MpPreference\b[^\n]*(?:-DisableRealtimeMonitoring|-DisableBehaviorMonitoring|-DisableIOAVProtection|-ExclusionPath|-ExclusionProcess)",
                r"\bnetsh(?:\.exe)?\s+advfirewall\s+set\b[^\n]*state\s+off\b",
                r"\bsc(?:\.exe)?\s+(?:stop|config|delete)\s+(?:WinDefend|Sense|Sysmon|EventLog|MpsSvc)\b",
                r"\bsetenforce\s+0\b|\bufw\s+disable\b|\biptables\s+-F\b",
                r"\bsystemctl\s+(?:stop|disable)\s+(?:auditd|firewalld|ufw|apparmor|falco|wazuh|ossec|falcon-sensor)\b",
            ),
            tags=("defense_evasion", "impair_defenses", "T1562"),
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="evasion_log_clearing",
            name="Log Clearing / Indicator Removal",
            category="defense_evasion",
            severity="critical",
            description="Clearing Windows Event Logs, shadow copies, bash history, or Linux log files.",
            patterns=(
                r"\bwevtutil(?:\.exe)?\s+(?:cl|clear-log)\s+\S+",
                r"\bClear-EventLog\b|Remove-Item\b[^\n]*ConsoleHost_history\.txt",
                r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b|\bwbadmin\s+delete\s+catalog\b|\bbcdedit(?:\.exe)?\s+/set\b[^\n]*recoveryenabled\s+no\b",
                r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|\bHISTSIZE=0\b",
                r"(?:>|truncate\s+-s\s*0|shred\b|rm\s+-[rf]+)\s+[^\n]*(?:/var/log/|bash_history|zsh_history|/var/run/utmp|/var/log/wtmp|/var/log/btmp)",
            ),
            tags=("defense_evasion", "indicator_removal", "T1070"),
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="exec_shell_tty_and_staging",
            name="Shell TTY Upgrade / Temp Staging / Decoded Exec",
            category="execution",
            severity="high",
            description="Interactive TTY upgrade tricks, staging executables in /tmp or /dev/shm, or piped Base64/certutil decoding.",
            patterns=(
                r"\bpython[23]?\b[^\n]*-c\b[^\n]*pty\.spawn|\bscript\s+-q?c\s+(?:/bin/)?(?:ba|da|z)?sh\s+/dev/null|\bstty\s+raw\s+-echo\b",
                r"\bchmod\s+(?:\+x|[0-7]*[1357][0-7]*)\s+(?:/tmp/|/dev/shm/|/var/tmp/)\S+",
                r"(?:^|\d{2}:\d{2}:\d{2}\s+|[;&|]\s*)(?:/tmp/|/dev/shm/|/var/tmp/)\.?[A-Za-z0-9._-]{2,}(?:\s|$|[;&|])",
                r"\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sudo\s+)?(?:/bin/)?(?:ba|z|k|a|da)?sh\b|\bcertutil(?:\.exe)?\s+-decode\b",
            ),
            tags=("execution", "staging", "T1059.004", "T1105"),
            extract_artifacts=True,
        )
    )

    # ------------------------------------------------------------------
    # Privilege Escalation (Linux / Windows / Containers)
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="privesc_linux_suid_sudo",
            name="Linux Privilege Escalation / Container Escape",
            category="privilege_escalation",
            severity="high",
            description="sudo -l, GTFOBins sudo escapes, SUID/SGID abuse, dangerous capabilities, container escapes, or LPE exploits.",
            patterns=(
                r"\bsudo\s+-l\b",
                r"\bsudo\s+(?:su\b|(?:/bin/)?(?:ba|da|z)?sh\b|python[23]?\b|perl\b|ruby\b|awk\b|find\b[^\n]*-exec|vim?\b|less\b|more\b|tar\b[^\n]*checkpoint-action|nmap\b[^\n]*--interactive|env\s+/bin/)",
                r"\bchmod\s+(?:[ugoa]*\+s|[246][0-7]{3})\s+\S+",
                r"\bfind\s+\S+[^\n]*-perm\s+(?:-4000|-u=s|/4000|/u=s)",
                r"\b(?:setcap\s+cap_(?:setuid|sys_admin|dac_override)|getcap\s+-r\s+/)",
                r"\bdocker\s+run\b[^\n]*(?:-v\s+/:/|--privileged)|\bnsenter\b[^\n]*--mount",
                r"\b(?:pkexec\b[^\n]*pwnkit|dirtypipe|dirtycow)\b",
            ),
            tags=("privilege_escalation", "linux", "T1548", "T1611"),
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="privesc_windows_uac_token",
            name="Windows UAC Bypass / Token Abuse",
            category="privilege_escalation",
            severity="high",
            description="UAC bypasses, Potato/token-impersonation utilities, or high-privilege token abuse.",
            patterns=(
                r"\b(?:fodhelper|eventvwr|computerdefaults|sdclt)(?:\.exe)?\b[^\n]*(?:ms-settings|mscfile|Shell\\Open\\command)|ms-settings\\Shell\\Open\\command",
                r"\b(?:PrintSpoofer|JuicyPotato|RoguePotato|SweetPotato|GodPotato|SigmaPotato|SharpUp|PowerUp|Invoke-AllChecks)\b",
                r"\b(?:SeImpersonatePrivilege|SeAssignPrimaryTokenPrivilege|SeDebugPrivilege|SeTakeOwnershipPrivilege|SeRestorePrivilege)\b",
                r"\brunas(?:\.exe)?\s+/user:\S+",
            ),
            tags=("privilege_escalation", "windows", "T1548.002", "T1134"),
            extract_artifacts=True,
        )
    )

    # ------------------------------------------------------------------
    # Staging & Exfiltration
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="exfil_archive_staging",
            name="Archive Staging / Database Dump",
            category="exfiltration",
            severity="medium",
            description="Password-protected archiving, sensitive-directory tarballs, Compress-Archive staging, or redirected DB dumps.",
            patterns=(
                r"\b(?:7z|7za|rar|zip)\b[^\n]*(?:-p\S+|-mhe=on)\b",
                r"\btar\b[^\n]*-[a-zA-Z]*c[a-zA-Z]*f\s+\S+[^\n]*(?:/etc|/home|/var/www|/opt|/root|/srv|\.ssh|backup|dump|\.sql)",
                r"\bCompress-Archive\b[^\n]*(?:\\Users\\|\\Temp\\|\\Public\\)",
                r"\b(?:mysqldump|pg_dump|pg_dumpall|mongodump)\b[^\n]*(?:>|\s-f\s+|\s-r\s+|\s--result-file)",
            ),
            tags=("exfiltration", "staging", "T1560"),
            extract_artifacts=True,
        )
    )
    reg.add_finding_rule(
        FindingRule(
            id="exfil_transfer_tools",
            name="Data Exfiltration / Tunnel Upload",
            category="exfiltration",
            severity="high",
            description="Bulk upload utilities, cloud sync/copy exfil, reverse tunneling, or DNS exfiltration tools.",
            patterns=(
                r"\brclone\b[^\n]*(?:copy|sync|move|mega|s3|gdrive|dropbox)",
                r"\bcurl\b[^\n]*(?:-T\s+\S+|--upload-file|--data-binary\s+@|-F\s+['\"]?\w+=@)",
                r"\b(?:scp|sftp|rsync)\b[^\n]*(?:/tmp/|/var/tmp/|/dev/shm/|\.zip\b|\.tar\.gz\b|\.7z\b|\.sql\b|\.dmp\b|lsass|ntds|\bsam\b)",
                r"\b(?:mega-put|megacmd|azcopy|aws\s+s3\s+cp|gsutil\s+cp|ngrok|cloudflared\s+tunnel|bore\s+local|serveo\.net|localhost\.run)\b",
                r"\b(?:dnscat2?|iodine|dns2tcp)\b|\b(?:nslookup|dig|host)\b[^\n]*\$\(",
            ),
            tags=("exfiltration", "transfer", "T1048", "T1567"),
            extract_hosts=True,
            extract_artifacts=True,
        )
    )

    # ------------------------------------------------------------------
    # Cloud & Kubernetes
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="cloud_metadata_k8s_creds",
            name="Cloud Metadata / Kubernetes / CLI Secret Access",
            category="cloud_container",
            severity="critical",
            description="Queries against cloud IMDS endpoints, Kubernetes service account tokens/secrets, or cloud CLI secret dumps.",
            patterns=(
                r"169\.254\.169\.254/(?:latest/meta-data|metadata/instance|computeMetadata)|169\.254\.170\.2|metadata\.google\.internal",
                r"/var/run/secrets/kubernetes\.io/serviceaccount/token|\bkubectl\b[^\n]*(?:get\s+secrets?|exec\s+-it|auth\s+can-i|create\s+clusterrolebinding)",
                r"\baws\s+(?:sts\s+get-caller-identity|iam\s+list-|secretsmanager\s+get-secret-value|ssm\s+get-parameter)|\baz\s+(?:account\s+get-access-token|keyvault\s+secret\s+show)|\bgcloud\s+auth\s+print-(?:access|identity)-token",
            ),
            tags=("cloud", "kubernetes", "credential_access", "T1552.005", "T1613"),
            extract_hosts=True,
            extract_artifacts=True,
        )
    )

    # ------------------------------------------------------------------
    # Impact / Ransomware Recovery Inhibition
    # ------------------------------------------------------------------
    reg.add_finding_rule(
        FindingRule(
            id="impact_ransomware_recovery",
            name="Recovery Inhibition / Destructive Impact",
            category="impact",
            severity="critical",
            description="Deleting Volume Shadow Copies, disabling Windows recovery, wiping free space, wiping backups, or killing ESXi VMs.",
            patterns=(
                r"\bwmic(?:\.exe)?\s+shadowcopy\s+delete\b",
                r"Win32_ShadowCopy[^\n]*Delete",
                r"\bbcdedit(?:\.exe)?\s+/set\b[^\n]*(?:bootstatuspolicy\s+ignoreallfailures|recoveryenabled\s+no)",
                r"\bcipher(?:\.exe)?\s+/w:\S*",
                r"\bwbadmin(?:\.exe)?\s+delete\s+(?:systemstatebackup|backup|catalog)\b",
                r"\besxcli\s+vm\s+process\s+kill\b",
            ),
            tags=("impact", "ransomware", "T1490", "T1486"),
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
                SequenceStep(name="shell_or_tunnel", rule_ids=("cmd_dev_tcp", "cmd_reverse_shell", "cmd_netcat_socat")),
            ),
            window_seconds=1800.0,
            same_host=True,
            tags=("sequence", "staging", "reverse_shell"),
        )
    )
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_lolbin_to_persist_or_cred",
            name="LOLBin / Suspicious Execution -> Persistence or Credential Dump",
            description="Proxy/suspicious execution followed by credential dumping or persistence setup.",
            severity="critical",
            steps=(
                SequenceStep(
                    name="execution",
                    rule_ids=("exec_windows_lolbins", "exec_powershell_suspicious", "exec_web_shell_spawn"),
                ),
                SequenceStep(
                    name="persist_or_cred",
                    rule_ids=("cred_dumping_tools", "persist_scheduled_task_cron", "persist_registry_account_service"),
                ),
            ),
            window_seconds=3600.0,
            same_host=True,
            tags=("sequence", "execution", "persistence"),
        )
    )
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_evasion_to_dump_or_shell",
            name="Defense Evasion -> Credential Dump / Reverse Shell",
            description="Disabling defenses or clearing logs followed by credential dumping or reverse shell execution.",
            severity="critical",
            steps=(
                SequenceStep(
                    name="evasion",
                    rule_ids=("evasion_impair_defenses", "evasion_log_clearing"),
                ),
                SequenceStep(
                    name="dump_or_shell",
                    rule_ids=("cred_dumping_tools", "cmd_dev_tcp", "cmd_reverse_shell"),
                ),
            ),
            window_seconds=3600.0,
            same_host=True,
            tags=("sequence", "defense_evasion", "post_exploit"),
        )
    )
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_privesc_to_cred_or_persist",
            name="Privilege Escalation -> Credential Access or Persistence",
            description="Privilege escalation activity followed by credential dumping, sensitive file access, or persistence.",
            severity="critical",
            steps=(
                SequenceStep(
                    name="privesc",
                    rule_ids=("privesc_linux_suid_sudo", "privesc_windows_uac_token"),
                ),
                SequenceStep(
                    name="cred_or_persist",
                    rule_ids=(
                        "cred_dumping_tools",
                        "cred_sensitive_files",
                        "persist_scheduled_task_cron",
                        "persist_registry_account_service",
                    ),
                ),
            ),
            window_seconds=3600.0,
            same_host=True,
            tags=("sequence", "privilege_escalation", "post_exploit"),
        )
    )
    reg.add_sequence_rule(
        SequenceRule(
            id="seq_stage_to_exfil",
            name="Secret / Archive Staging -> Exfiltration",
            description="Credential/cloud secret access or archive staging followed by outbound upload/exfiltration.",
            severity="critical",
            steps=(
                SequenceStep(
                    name="staging",
                    rule_ids=(
                        "cred_dumping_tools",
                        "cred_sensitive_files",
                        "exfil_archive_staging",
                        "cloud_metadata_k8s_creds",
                    ),
                ),
                SequenceStep(
                    name="exfil",
                    rule_ids=("exfil_transfer_tools", "cmd_curl_wget"),
                ),
            ),
            window_seconds=3600.0,
            same_host=True,
            tags=("sequence", "exfiltration", "staging"),
        )
    )

    from .trace_rules_sigma import register_atomic_and_sigma_rules

    register_atomic_and_sigma_rules(reg)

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
