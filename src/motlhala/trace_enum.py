"""Programmatic loop, remote connection attempt, and enumeration analyzer.

Extracts:
1. Programmatic loops (Bash/POSIX ``for``, ``while read``, ``xargs``, PowerShell
   ``foreach`` / ``ForEach-Object`` / ``%``, Python ``for ... in range(...)`` /
   list comprehensions), expanding IP ranges, brace templates, port sweeps,
   explicit host lists, and file-fed targets when possible.
2. Direct remote connection attempts (``/dev/tcp``, ``/dev/udp``, ``ssh``,
   ``scp``, ``telnet``, ``nc``/``ncat``, ``curl``, ``wget``, ``psql``, ``mysql``,
   ``smbclient``, ``impacket-*``, ``evil-winrm``, ``xfreerdp``, ``nmap``,
   ``masscan``, ``ping``, ``Test-NetConnection``, etc.).
3. Enumeration activity grouped into DFIR categories (network sweeps, network
   enum, AD/domain enum, host/system enum, user/privilege enum, defense enum).
"""

from __future__ import annotations

import ipaddress
import os
import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .trace_rules import SEVERITY_RANK

_MAX_SCAN_CHARS = 16_000

VALID_HOST_OS: Tuple[str, ...] = ("linux", "windows", "macos", "other")

_HOST_OS_ALIASES: Dict[str, str] = {
    "": "",
    "auto": "",
    "clear": "",
    "none": "",
    "default": "",
    "linux": "linux",
    "lin": "linux",
    "ubuntu": "linux",
    "debian": "linux",
    "rhel": "linux",
    "centos": "linux",
    "fedora": "linux",
    "alpine": "linux",
    "kali": "linux",
    "arch": "linux",
    "suse": "linux",
    "unix": "linux",
    "bsd": "linux",
    "freebsd": "linux",
    "windows": "windows",
    "win": "windows",
    "win32": "windows",
    "win64": "windows",
    "win10": "windows",
    "win11": "windows",
    "winserver": "windows",
    "nt": "windows",
    "macos": "macos",
    "mac": "macos",
    "osx": "macos",
    "darwin": "macos",
    "other": "other",
    "network": "other",
    "appliance": "other",
    "esxi": "other",
    "unknown": "other",
}


def normalize_host_os(raw: str) -> str:
    """Normalize an analyst-supplied host OS label (or '' to clear/auto-detect)."""
    key = (raw or "").strip().lower()
    if key in _HOST_OS_ALIASES:
        return _HOST_OS_ALIASES[key]
    raise ValueError(
        f"Unsupported host OS {raw!r}; choose from: linux, windows, macos, other, auto"
    )

_CATEGORY_META: Tuple[Tuple[str, str], ...] = (
    ("loop", "Programmatic Loops"),
    ("proto_ssh", "SSH / SFTP / SCP"),
    ("proto_winrm", "WinRM / PSRemote"),
    ("proto_ldap", "LDAP / LDAPS"),
    ("proto_kerberos", "Kerberos / Tickets"),
    ("proto_smb", "SMB / WMI / RPC"),
    ("proto_rdp", "RDP / VNC / Telnet"),
    ("proto_http_net", "HTTP / Netcat / DevTCP"),
    ("connection", "Other Connections"),
    ("network_sweep", "Network Sweeps"),
    ("network_enum", "Network Enumeration"),
    ("ad_domain_enum", "AD / Domain Enum"),
    ("host_sys_enum", "Host / System Enum"),
    ("user_priv_enum", "User / Priv Enum"),
    ("defense_enum", "Defense Enumeration"),
)
_CATEGORY_LABEL: Dict[str, str] = dict(_CATEGORY_META)

_PROTO_TO_CAT: Dict[str, str] = {
    "ssh": "proto_ssh",
    "winrm": "proto_winrm",
    "ldap": "proto_ldap",
    "kerberos": "proto_kerberos",
    "smb": "proto_smb",
    "rdp": "proto_rdp",
    "telnet": "proto_rdp",
    "http": "proto_http_net",
    "nc": "proto_http_net",
    "dev_tcp": "proto_http_net",
}

# ----------------------------------------------------------------------
# IP / Target scope helpers
# ----------------------------------------------------------------------

_RE_IPV4 = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_RE_IPV4_CIDR = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}/\d{1,2}$")
_RE_IPV4_RANGE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3})-\d{1,3}$")
_RE_IPV4_PREFIX_TMPL = re.compile(
    r"(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$_|\{[A-Za-z_]?[A-Za-z0-9_]*\})"
)
_RE_IPV4_TWO_OCT_TMPL = re.compile(
    r"(\d{1,3}\.\d{1,3}\.)(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$_|\{[A-Za-z_]?[A-Za-z0-9_]*\})\.(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$_|\{[A-Za-z_]?[A-Za-z0-9_]*\})"
)
_RE_IPV4_BRACE_RANGE = re.compile(
    r"\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.)\{(\d+)\.\.(\d+)(?:\.\.(\d+))?\}"
)
_RE_HOST_BRACE_RANGE = re.compile(
    r"\b([A-Za-z][A-Za-z0-9._-]*)\{(\d+)\.\.(\d+)(?:\.\.(\d+))?\}([A-Za-z0-9._-]*)"
)
_RE_IP_IN_TEXT = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?\b")
_RE_FQDN = re.compile(
    r"\b([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)\b"
)

_IGNORED_HOSTS: Set[str] = {
    "localhost",
    "localhost.localdomain",
    "127.0.0.1",
    "0.0.0.0",
    "::1",
}

_NON_TARGET_EXTS: Tuple[str, ...] = (
    ".sh", ".py", ".pl", ".rb", ".js", ".ts", ".json", ".yaml", ".yml",
    ".xml", ".txt", ".log", ".csv", ".md", ".conf", ".cfg", ".ini", ".pid",
    ".tmp", ".bak", ".tar", ".gz", ".zip", ".exe", ".dll", ".ps1", ".bat",
    ".so", ".out", ".err", ".pem", ".key", ".crt", ".db", ".sqlite",
)

# ----------------------------------------------------------------------
# Protocol / action detection inside loops and direct commands
# ----------------------------------------------------------------------

_PROTO_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("dev_tcp", re.compile(r"/dev/(?:tcp|udp)/", re.I)),
    ("kerberos", re.compile(r"\b(?:kinit|klist|kdestroy|kvno|KRB5CCNAME|kerbrute|rubeus|getTGT(?:\.py)?|getST(?:\.py)?|GetUserSPNs(?:\.py)?|GetNPUsers(?:\.py)?|ticketer(?:\.py)?|impacket-(?:getTGT|getST|GetUserSPNs|GetNPUsers|ticketer))\b|\.(?:ccache|kirbi)\b|--kerberos\b|\s-k\s+-no-pass\b", re.I)),
    ("ldap", re.compile(r"\b(?:ldapsearch|ldapwhoami|ldapmodify|ldapdomaindump|windapsearch|bloodhound-python|adidnsdump|DirectorySearcher)\b|ldaps?://|\b(?:nxc|netexec|crackmapexec)\s+ldap\b", re.I)),
    ("winrm", re.compile(r"\b(?:evil-winrm|Enter-PSSession|Invoke-Command|New-PSSession|winrs|pywinrm)\b|\b(?:nxc|netexec|crackmapexec)\s+winrm\b", re.I)),
    ("smb", re.compile(r"\b(?:smbclient|rpcclient|smbmap|enum4linux|crackmapexec|nxc|netexec|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|secretsdump\.py|impacket-(?:psexec|wmiexec|smbexec|atexec|dcomexec|secretsdump|smbclient))\b|\bmount\s+-t\s+cifs\b|\bnet\s+use\s+\\\\|smb://", re.I)),
    ("nmap", re.compile(r"\bnmap\b|\bmasscan\b", re.I)),
    ("ssh", re.compile(r"\b(?:ssh|scp|sftp|sshpass|ssh-keyscan)\b|\brsync\b[^\n;|&]*-e\s+['\"]?ssh\b|ssh://", re.I)),
    ("telnet", re.compile(r"\btelnet\b", re.I)),
    ("rdp", re.compile(r"\b(?:xfreerdp|rdesktop|mstsc|vncviewer)\b|rdp://", re.I)),
    ("nc", re.compile(r"\b(?:nc|ncat|netcat|socat)\b", re.I)),
    ("http", re.compile(r"\b(?:curl|wget|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b|https?://", re.I)),
    ("db", re.compile(r"\b(?:psql|mysql|mariadb|sqlcmd|redis-cli|mongosh|mongo)\b", re.I)),
    ("dns", re.compile(r"\b(?:dig|nslookup|host\s+-|Resolve-DnsName)\b", re.I)),
    ("ping", re.compile(r"\b(?:ping|fping|arping|arp-scan|nbtscan|Test-Connection)\b", re.I)),
    ("powershell", re.compile(r"\b(?:Test-NetConnection|tnc|Net\.Sockets\.TcpClient|TcpClient)\b", re.I)),
    ("python_socket", re.compile(r"\bsocket\.(?:create_connection|connect|socket)\b|\.connect\s*\(", re.I)),
)

# ----------------------------------------------------------------------
# Programmatic loop regexes (bounded, no nested quantifiers)
# ----------------------------------------------------------------------

_RE_BASH_FOR = re.compile(
    r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^;\n]{1,360}?)\s*(?:;|\n)\s*do\s+([^\n]{1,900}?)(?:\s*;?\s*done\b|$)",
    re.I,
)
_RE_BASH_WHILE_READ = re.compile(
    r"\bwhile\b[^;\n]{0,40}\bread\b(?:\s+-[A-Za-z]+)*\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:;|\n)\s*do\s+([^\n]{1,900}?)(?:\s*;?\s*done\s*(?:<\s*([^\s;&|]+))?|$)",
    re.I,
)
_RE_PIPE_TO_WHILE = re.compile(
    r"\b(?:cat|awk|cut|grep|sed|sort)\s+([^\s|;&<>]{1,120})[^|\n]{0,80}\|\s*while\b[^;\n]{0,40}\bread\b(?:\s+-[A-Za-z]+)*\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:;|\n)\s*do\s+([^\n]{1,900}?)(?:\s*;?\s*done\b|$)",
    re.I,
)
_RE_XARGS_SWEEP = re.compile(
    r"(?:(seq\s+[\d\s-]+|cat\s+[^\s|;&<>]+)|printf\s+[^\n|]{1,120})\s*\|\s*xargs\b([^|\n]{0,600})",
    re.I,
)
_RE_PS_RANGE_FOREACH = re.compile(
    r"(\d{1,5})\s*\.\.\s*(\d{1,5})\s*\|\s*(?:ForEach-Object|foreach|%)\s*\{([^}]{1,900})\}",
    re.I,
)
_RE_PS_FOREACH = re.compile(
    r"\bforeach\s*\(\s*\$([A-Za-z_][A-Za-z0-9_]*)\s+in\s+([^)]{1,320})\)\s*\{([^}]{1,900})\}",
    re.I,
)
_RE_PS_GET_CONTENT_FOREACH = re.compile(
    r"\b(?:Get-Content|gc|cat|type)\s+['\"]?([^\s|'\"};&]+)['\"]?[^|\n]{0,60}\|\s*(?:ForEach-Object|foreach|%)\s*\{([^}]{1,900})\}",
    re.I,
)
_RE_PY_FOR_RANGE = re.compile(
    r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+range\(\s*(\d{1,6})(?:\s*,\s*(\d{1,6}))?(?:\s*,\s*(\d{1,6}))?\s*\)\s*[:\]\)]?\s*([^\n]{0,700})",
    re.I,
)
_RE_PY_FOR_LIST = re.compile(
    r"\bfor\s+([A-Za-z_][A-Za-z0-9_]*)\s+in\s+\[([^\]]{1,360})\]\s*[:\]]?\s*([^\n]{0,700})",
    re.I,
)
_RE_SEQ_SPEC = re.compile(r"(?:\$\(|`)\s*seq\s+(?:-w\s+)?(\d+)(?:\s+(\d+))?(?:\s+(\d+))?\s*(?:\)|`)", re.I)
_RE_BRACE_NUM = re.compile(r"\{(\d+)\.\.(\d+)(?:\.\.(\d+))?\}")
_RE_BRACE_LIST = re.compile(r"\{([^{}\s]{1,200},[^{}\s]{1,200})\}")
_RE_CAT_SUB = re.compile(r"\$\(\s*(?:cat\s+|<\s*)([^\s\)]+)\s*\)", re.I)
_RE_PORT_IN_DEVTCP = re.compile(r"/dev/(?:tcp|udp)/([^\s/;&|'\">]+)/([^\s/;&|'\">]+)", re.I)
_RE_PORT_FLAG = re.compile(r"(?:-p|--port|-Port)\s+['\"]?([0-9,\-\$\{\}A-Za-z_]+)['\"]?")

# ----------------------------------------------------------------------
# Direct connection attempt regexes
# ----------------------------------------------------------------------

_RE_URL = re.compile(
    r"\b(https?|ftp|sftp|ssh|ldap|ldaps|smb|rdp|postgres(?:ql)?|mysql|redis|mongodb)://(?:[^/@\s]+@)?([A-Za-z0-9._\-\[\]:]+)(?::(\d{1,5}))?",
    re.I,
)
_RE_SSH_CMD = re.compile(
    r"\b(?:ssh|scp|sftp|telnet)\b(?:\s+-[A-Za-z0-9]+(?:\s+[^\s]+)?){0,6}\s+(?:[A-Za-z0-9._-]+@)?([A-Za-z0-9._-]+)(?:\s+(\d{1,5}))?(?=\s|$|;|'|\"|\|)",
    re.I,
)
_RE_SSH_PORT = re.compile(r"\bssh\b[^;&|\n]{0,120}\s-p\s*(\d{1,5})\b", re.I)
_RE_NC_CMD = re.compile(
    r"\b(?:nc|ncat|netcat)\b(?:\s+-[A-Za-z0-9]+(?:\s+\d+)?){0,6}\s+([A-Za-z0-9._-]+)\s+(\d{1,5}(?:-\d{1,5})?)(?=\s|$|;|'|\"|\|)",
    re.I,
)
_RE_DB_CMD = re.compile(
    r"\b(?:psql|mysql|mariadb|sqlcmd|redis-cli|mongosh|mongo)\b[^;&|\n]{0,160}(?:-h|--host|-S)\s*=?['\"]?([A-Za-z0-9._-]+)['\"]?",
    re.I,
)
_RE_DB_PORT = re.compile(r"(?:-p|-P|--port)\s*=?(\d{1,5})\b")
_RE_SMB_WINRM_RDP = re.compile(
    r"\b(?:smbclient|rpcclient|smbmap|enum4linux|crackmapexec|nxc|netexec|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|secretsdump\.py|impacket-[A-Za-z0-9_]+|evil-winrm|xfreerdp|rdesktop|vncviewer|mstsc|winrs|mount\s+-t\s+cifs|net\s+use)\b[^;&|\n]{0,180}?(?://|\\\\|-H\s+|-i\s+|-dc-ip\s+|/v:|@)([A-Za-z0-9._-]+(?:/\d{1,2})?)",
    re.I,
)
_RE_SMB_WINRM_BARE = re.compile(
    r"\b(?:smbclient|rpcclient|smbmap|enum4linux|crackmapexec|nxc|netexec|evil-winrm|xfreerdp|rdesktop|vncviewer|mstsc|winrs)\b([^;&|\n]{1,160})",
    re.I,
)
_RE_KERBEROS_ACT = re.compile(
    r"\b(?:kinit|klist|kdestroy|kvno|KRB5CCNAME|kerbrute|rubeus|getTGT(?:\.py)?|getST(?:\.py)?|GetUserSPNs(?:\.py)?|GetNPUsers(?:\.py)?|ticketer(?:\.py)?|impacket-(?:getTGT|getST|GetUserSPNs|GetNPUsers|ticketer))\b|\.(?:ccache|kirbi)\b|\b(?:nxc|netexec|crackmapexec)\b[^\n;&|]*(?:\s-k\b|--kerberos\b)",
    re.I,
)
_RE_KERBEROS_OFFENSIVE = re.compile(
    r"\b(?:GetUserSPNs|GetNPUsers|getTGT|getST|ticketer|kerbrute|rubeus|KRB5CCNAME)\b|\.ccache\b|\.kirbi\b|-k\s+-no-pass\b",
    re.I,
)
_RE_LDAP_ACT = re.compile(
    r"\b(?:ldapsearch|ldapwhoami|ldapmodify|ldapdomaindump|windapsearch|bloodhound-python|adidnsdump|DirectorySearcher)\b|ldaps?://|\b(?:nxc|netexec|crackmapexec)\s+ldap\b",
    re.I,
)
_RE_DC_IP_FLAG = re.compile(r"(?:-dc-ip|--dc-ip|-H|-i|-Server|-server|-ComputerName)\s+['\"]?(?:ldaps?://)?([A-Za-z0-9._-]+)", re.I)
_RE_AT_REALM = re.compile(r"@([A-Za-z0-9][A-Za-z0-9._-]*\.[A-Za-z]{2,})")
_RE_TICKET_FILE = re.compile(r"([A-Za-z0-9._/\-]+\.(?:ccache|kirbi))", re.I)
_RE_SSH_EXTRA = re.compile(r"\b(?:sshpass|ssh-keyscan)\b[^;&|\n]{0,160}?(?:@|\s)([A-Za-z0-9._-]+)(?=\s|$|;|'|\"|\|)", re.I)
_RE_LINUX_OS_CUE = re.compile(
    r"(?:/(?:bin|usr|etc|tmp|var|home|root|opt|proc|dev)/|\b(?:sudo|sshd|systemctl|bash|zsh|chmod|chown|apt|yum|dnf|uname|auth\.log|syslog|auditd|bash_history|journal|kinit|KRB5CCNAME|evil-winrm|ldapsearch|smbclient|impacket-|enum4linux|xfreerdp|bloodhound-python)\b|\.ccache\b)",
    re.I,
)
_RE_WIN_OS_CUE = re.compile(
    r"(?:\b[A-Za-z]:\\|\b(?:powershell(?:\.exe)?|pwsh\.exe|cmd\.exe|wmic\.exe|rundll32\.exe|reg\.exe|sc\.exe|Sysmon|Security\.evtx|HKLM\\|HKCU\\|NT\s+AUTHORITY\\|Invoke-Command|Enter-PSSession|Test-NetConnection|Get-AD(?:User|Computer|Group)|mstsc|rubeus\.exe)\b|EventID\s*=)",
    re.I,
)
_RE_NMAP_CMD = re.compile(
    r"\b(?:nmap|masscan|fping|arp-scan|nbtscan)\b([^;&|\n]{1,220})",
    re.I,
)
_RE_PING_CMD = re.compile(
    r"\bping\b(?:\s+-[A-Za-z0-9]+(?:\s+\d+)?){0,4}\s+([A-Za-z0-9._-]+)(?=\s|$|;|'|\"|\|)",
    re.I,
)
_RE_PS_CONN_CMD = re.compile(
    r"\b(?:Test-NetConnection|tnc|Test-Connection|Enter-PSSession)\b[^;&|\n]{0,160}(?:-ComputerName\s+)?['\"]?([A-Za-z0-9._-]+)['\"]?",
    re.I,
)
_RE_PS_PORT = re.compile(r"-Port\s+(\d{1,5})\b", re.I)

# ----------------------------------------------------------------------
# Enumeration regexes
# ----------------------------------------------------------------------

_ENUM_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "network_sweep",
        re.compile(
            r"\b(?:nmap|masscan|fping|arp-scan|nbtscan|zmap)\b|\bnc(?:at)?\s+-[a-z]*z[a-z]*v\b|/dev/(?:tcp|udp)/|\bTest-NetConnection\b",
            re.I,
        ),
    ),
    (
        "ad_domain_enum",
        re.compile(
            r"\b(?:ldapsearch|nltest|dsquery|dsget|bloodhound|sharphound|adidnsdump|enum4linux|rpcclient|smbclient\s+-L|smbmap|Get-AD(?:User|Computer|Group|Domain|Forest)|net\s+(?:user|group|localgroup|view|accounts)\b[^;\n]{0,40}/domain|crackmapexec|netexec|\bnxc\b)",
            re.I,
        ),
    ),
    (
        "network_enum",
        re.compile(
            r"\b(?:ip\s+(?:a|addr|address|r|route|n|neigh|link)\b|ifconfig|route\s+-n|arp\s+-(?:a|n)|ss\s+-[a-z]*[tulnp]|netstat\s+-[a-z]*[tulnp]|/etc/hosts|/etc/resolv\.conf|\bdig\s+|\bnslookup\s+|iptables\s+-L|nft\s+list|ufw\s+status|firewall-cmd\s+--list)",
            re.I,
        ),
    ),
    (
        "defense_enum",
        re.compile(
            r"\b(?:Get-MpPreference|Get-MpComputerStatus|sestatus|aa-status|auditctl\s+-l)\b|(?:systemctl\s+status|sc(?:\.exe)?\s+query|service\s+\S+\s+status)\s+[^\n;&|]*(?:falcon|crowdstrike|defender|windefend|sentinel|carbon|auditd|firewalld|ufw|apparmor|clam|ossec|wazuh|sysmon|edr|av|iptables)",
            re.I,
        ),
    ),
    (
        "user_priv_enum",
        re.compile(
            r"\b(?:whoami|id\b|sudo\s+-l|/etc/passwd|/etc/group|find\s+/[^\n;&|]{0,80}-perm\s+[-/]?[42]?[0-7]*[sS42]000|getcap\s+-r|linpeas|winpeas|net\s+(?:user|localgroup)\b|cat\s+/etc/sudoers)",
            re.I,
        ),
    ),
    (
        "host_sys_enum",
        re.compile(
            r"\b(?:uname\s+-[a-z]*|hostname\b|lsb_release|cat\s+/etc/os-release|systeminfo\b|ps\s+(?:aux|-ef)|tasklist\b|\benv\b|printenv|crontab\s+-l|lsblk|df\s+-h|mount\b|/proc/version|w\b(?=\s|$|;)|who\b(?=\s|$|;)|last\b(?=\s|$|;|\s+-))",
            re.I,
        ),
    ),
)


def _higher_sev(a: str, b: str) -> str:
    ra = SEVERITY_RANK.get((a or "info").lower(), 0)
    rb = SEVERITY_RANK.get((b or "info").lower(), 0)
    return b if rb > ra else a


def _is_valid_target_token(tok: str) -> bool:
    t = tok.strip().strip("'\"`(),;<>")
    if not t or t.startswith("-") or "$" in t or len(t) > 120:
        return False
    low = t.lower()
    if low in _IGNORED_HOSTS:
        return False
    if _RE_IPV4.match(t):
        try:
            ipaddress.IPv4Address(t)
            return True
        except ValueError:
            return False
    if _RE_IPV4_CIDR.match(t):
        try:
            ipaddress.IPv4Network(t, strict=False)
            return True
        except ValueError:
            return False
    if _RE_IPV4_RANGE.match(t):
        return True
    if any(low.endswith(ext) for ext in _NON_TARGET_EXTS):
        return False
    if "/" in t or "\\" in t or "=" in t or ":" in t:
        return False
    if _RE_FQDN.fullmatch(t):
        parts = low.split(".")
        if parts[-1].isdigit():
            return False
        return True
    return False


def classify_target_scope(target: str) -> str:
    """Classify target as internal, internet, cidr, file, or hostname."""
    t = (target or "").strip()
    if not t:
        return "hostname"
    if t.startswith("<file:") or t.startswith("file:"):
        return "file"
    m_range = _RE_IPV4_RANGE.match(t)
    if m_range:
        t = m_range.group(1)
    try:
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            if net.is_private or net.is_loopback or net.is_link_local or net.is_reserved:
                return "internal"
            if net.is_global:
                return "internet"
            return "cidr"
        addr = ipaddress.ip_address(t)
        if addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved:
            return "internal"
        if addr.is_global:
            return "internet"
        return "cidr"
    except ValueError:
        return "hostname"


def _detect_protocol(body: str) -> str:
    for name, pat in _PROTO_PATTERNS:
        if pat.search(body):
            return name
    return "enum"


def _parse_range_spec(spec: str) -> Optional[Tuple[int, int, int]]:
    """Return (start, end, step) for seq/brace numeric ranges, else None."""
    m = _RE_SEQ_SPEC.search(spec)
    if m:
        nums = [int(x) for x in m.groups() if x is not None]
        if len(nums) == 1:
            return (1, nums[0], 1)
        if len(nums) == 2:
            return (nums[0], nums[1], 1)
        if len(nums) == 3:
            return (nums[0], nums[2], max(1, nums[1]))
    mb = _RE_BRACE_NUM.search(spec)
    if mb:
        a, b = int(mb.group(1)), int(mb.group(2))
        step = int(mb.group(3)) if mb.group(3) else 1
        return (a, b, max(1, step))
    return None


def _count_range(rng: Tuple[int, int, int]) -> int:
    a, b, step = rng
    if step <= 0:
        step = 1
    if b >= a:
        return ((b - a) // step) + 1
    return ((a - b) // step) + 1


def _summarize_range(rng: Tuple[int, int, int]) -> str:
    a, b, step = rng
    if step > 1:
        return f"{a}-{b} (step {step})"
    return f"{a}-{b}"


def _extract_concrete_ports(text: str) -> str:
    ports: List[str] = []
    seen: Set[str] = set()
    for m in _RE_PORT_IN_DEVTCP.finditer(text):
        p = m.group(2)
        if p.isdigit() and p not in seen:
            seen.add(p)
            ports.append(p)
    for pat in (_RE_PORT_FLAG, _RE_PS_PORT, _RE_SSH_PORT, _RE_DB_PORT):
        for m in pat.finditer(text):
            p = m.group(1)
            if p and "$" not in p and p not in seen and re.match(r"^\d+(?:[,-]\d+)*$", p):
                seen.add(p)
                ports.append(p)
    return ",".join(ports[:8])


def _expand_loop_target(
    var_name: str,
    spec: str,
    body: str,
    rng: Optional[Tuple[int, int, int]],
    explicit_words: Sequence[str],
    file_src: str,
) -> Tuple[str, str, str, int, List[str]]:
    """Return (target_summary, ports, ip_scope, estimated_targets, concrete_targets)."""
    body_ports = _extract_concrete_ports(body)

    # 1. File-fed loop
    if file_src:
        clean_f = file_src.strip("'\"")
        return (f"<file:{clean_f}>", body_ports, "file", 0, [])

    # 2. IP prefix brace expansion right in spec (e.g. 10.0.2.{1..20})
    m_ip_br = _RE_IPV4_BRACE_RANGE.search(spec)
    if m_ip_br:
        pref = m_ip_br.group(1)
        a, b = int(m_ip_br.group(2)), int(m_ip_br.group(3))
        step = int(m_ip_br.group(4)) if m_ip_br.group(4) else 1
        cnt = _count_range((a, b, step))
        tgt = f"{pref}{a}-{b}"
        return (tgt, body_ports, classify_target_scope(f"{pref}{a}"), cnt, [tgt])

    # 3. Hostname prefix brace expansion (e.g. web{01..05}.corp.local)
    m_h_br = _RE_HOST_BRACE_RANGE.search(spec)
    if m_h_br:
        p1, a, b, step_s, p2 = m_h_br.groups()
        step = int(step_s) if step_s else 1
        cnt = _count_range((int(a), int(b), step))
        tgt = f"{p1}{{{a}..{b}}}{p2}"
        return (tgt, body_ports, "hostname", cnt, [tgt])

    # 4. Numeric range combined with IP template in body (e.g. 10.0.1.$i)
    if rng is not None:
        a, b, step = rng
        cnt = _count_range(rng)
        m_two = _RE_IPV4_TWO_OCT_TMPL.search(body)
        if m_two:
            pref = m_two.group(1)
            tgt = f"{pref}{a}-{b}.{a}-{b}"
            return (tgt, body_ports, classify_target_scope(f"{pref}{a}.{a}"), cnt, [tgt])
        m_pref = _RE_IPV4_PREFIX_TMPL.search(body)
        if m_pref:
            pref = m_pref.group(1)
            tgt = f"{pref}{a}-{b}"
            return (tgt, body_ports, classify_target_scope(f"{pref}{a}"), cnt, [tgt])
        # Range is probably ports against a concrete host/IP in the body
        body_hosts = _find_body_concrete_targets(body)
        if body_hosts:
            tgt = body_hosts[0]
            port_s = _summarize_range(rng)
            return (tgt, port_s, classify_target_scope(tgt), len(body_hosts), body_hosts)
        return (f"range({_summarize_range(rng)})", body_ports, "cidr", cnt, [])

    # 5. Explicit word list (ports vs hosts/IPs)
    words = [w.strip().strip("'\",") for w in explicit_words if w.strip().strip("'\",")]
    if words:
        if all(w.isdigit() and 1 <= int(w) <= 65535 for w in words):
            body_hosts = _find_body_concrete_targets(body)
            port_s = ",".join(words[:12])
            if body_hosts:
                tgt = body_hosts[0]
                return (tgt, port_s, classify_target_scope(tgt), len(body_hosts), body_hosts)
            return (f"ports({port_s})", port_s, "hostname", len(words), [])
        valid_targets = [w for w in words if _is_valid_target_token(w) or re.match(r"^[A-Za-z][A-Za-z0-9-]{1,24}$", w)]
        if valid_targets:
            shown = ", ".join(valid_targets[:5])
            if len(valid_targets) > 5:
                shown += f" (+{len(valid_targets) - 5})"
            scope = classify_target_scope(valid_targets[0])
            return (shown, body_ports, scope, len(valid_targets), valid_targets[:10])

    # Fallback: check concrete targets inside body
    body_hosts = _find_body_concrete_targets(body)
    if body_hosts:
        tgt = body_hosts[0]
        return (tgt, body_ports, classify_target_scope(tgt), len(body_hosts), body_hosts)
    return (f"${var_name}" if var_name else "(dynamic)", body_ports, "hostname", 0, [])


def _find_body_concrete_targets(body: str) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for m in _RE_PORT_IN_DEVTCP.finditer(body):
        h = m.group(1)
        if _is_valid_target_token(h) and h not in seen:
            seen.add(h)
            out.append(h)
    for m in _RE_IP_IN_TEXT.finditer(body):
        val = m.group(1) + (f"/{m.group(2)}" if m.group(2) else "")
        if _is_valid_target_token(val) and val not in seen:
            seen.add(val)
            out.append(val)
    if not out:
        for m in _RE_FQDN.finditer(body):
            val = m.group(1)
            if _is_valid_target_token(val) and val not in seen:
                seen.add(val)
                out.append(val)
    return out


def extract_programmatic_loops(text: str) -> List[Dict[str, object]]:
    """Detect and expand programmatic loops used for host/port sweeps or enumeration."""
    s = (text or "")[:_MAX_SCAN_CHARS]
    if not s:
        return []
    loops: List[Dict[str, object]] = []
    seen_sig: Set[Tuple[str, str, str]] = set()

    def _add(loop_kind: str, var_name: str, spec: str, body: str, rng: Optional[Tuple[int, int, int]], words: Sequence[str], file_src: str) -> None:
        proto = _detect_protocol(body)
        # Only keep loops that plausibly perform network/connection/enumeration actions
        if proto == "enum" and not any(pat.search(body) for _, pat in _ENUM_RULES):
            return
        tgt, ports, scope, est, concretes = _expand_loop_target(var_name, spec, body, rng, words, file_src)
        sig = (loop_kind, tgt, ports)
        if sig in seen_sig:
            return
        seen_sig.add(sig)
        detail = f"{loop_kind} over {tgt}"
        if ports:
            detail += f" port(s) {ports}"
        if est > 0:
            detail += f" (~{est} target(s))"
        loops.append(
            {
                "loop_kind": loop_kind,
                "protocol": proto,
                "target_summary": tgt,
                "ports": ports,
                "ip_scope": scope,
                "estimated_targets": est,
                "concrete_targets": concretes,
                "loop_detail": detail,
            }
        )

    # 1. Bash/POSIX `for VAR in <spec>; do <body>; done`
    for m in _RE_BASH_FOR.finditer(s):
        var_n, spec, body = m.group(1), m.group(2).strip(), m.group(3).strip()
        file_m = _RE_CAT_SUB.search(spec)
        file_src = file_m.group(1) if file_m else ""
        rng = _parse_range_spec(spec)
        words: List[str] = []
        if not file_src and rng is None:
            mb_l = _RE_BRACE_LIST.search(spec)
            if mb_l:
                words = [p.strip() for p in mb_l.group(1).split(",") if p.strip()]
            elif not _RE_IPV4_BRACE_RANGE.search(spec) and not _RE_HOST_BRACE_RANGE.search(spec):
                words = spec.split()
        _add("BASH FOR", var_n, spec, body, rng, words, file_src)

    # 2. `cat FILE | while read VAR; do <body>; done`
    for m in _RE_PIPE_TO_WHILE.finditer(s):
        file_src, var_n, body = m.group(1), m.group(2), m.group(3).strip()
        _add("WHILE READ", var_n, "", body, None, (), file_src)

    # 3. `while read VAR; do <body>; done < FILE`
    for m in _RE_BASH_WHILE_READ.finditer(s):
        var_n, body, file_src = m.group(1), m.group(2).strip(), (m.group(3) or "").strip()
        _add("WHILE READ", var_n, "", body, None, (), file_src)

    # 4. `seq/cat | xargs ...`
    for m in _RE_XARGS_SWEEP.finditer(s):
        src_part, cmd_part = (m.group(1) or "").strip(), m.group(2).strip()
        rng = None
        file_src = ""
        if src_part.lower().startswith("seq"):
            rng = _parse_range_spec(f"$({src_part})")
        elif src_part.lower().startswith("cat"):
            parts = src_part.split(None, 1)
            if len(parts) == 2:
                file_src = parts[1].strip()
        _add("XARGS SWEEP", "", src_part, cmd_part, rng, (), file_src)

    # 5. PowerShell `A..B | % { ... }`
    for m in _RE_PS_RANGE_FOREACH.finditer(s):
        a, b, body = int(m.group(1)), int(m.group(2)), m.group(3).strip()
        _add("PS FOREACH", "_", f"{a}..{b}", body, (a, b, 1), (), "")

    # 6. PowerShell `foreach ($v in @(...)) { ... }`
    for m in _RE_PS_FOREACH.finditer(s):
        var_n, spec, body = m.group(1), m.group(2).strip(), m.group(3).strip()
        rng = _parse_range_spec(f"{{{spec}}}") if ".." in spec else None
        words: List[str] = []
        if rng is None:
            clean_spec = re.sub(r"^@\((.*)\)$", r"\1", spec).strip()
            words = [w.strip().strip("'\"") for w in re.split(r"[,\s]+", clean_spec) if w.strip()]
        _add("PS FOREACH", var_n, spec, body, rng, words, "")

    # 7. PowerShell `Get-Content FILE | % { ... }`
    for m in _RE_PS_GET_CONTENT_FOREACH.finditer(s):
        file_src, body = m.group(1).strip(), m.group(2).strip()
        _add("PS FOREACH", "_", "", body, None, (), file_src)

    # 8. Python `for v in range(...)` (also supports list/generator comprehensions `[expr for v in range(...)]`)
    for m in _RE_PY_FOR_RANGE.finditer(s):
        var_n = m.group(1)
        g2, g3, g4 = m.group(2), m.group(3), m.group(4)
        body = m.group(5).strip()
        if not body.strip(" \t'\"]);"):
            # Extract preceding comprehension expression from its opening '[' (or '(' for generators)
            prefix = s[: m.start()]
            open_idx = prefix.rfind("[")
            if open_idx < 0:
                open_idx = prefix.rfind("(")
            if open_idx >= 0:
                body = prefix[open_idx + 1 :].strip()
        if g3 is None:
            rng = (0, max(0, int(g2) - 1), 1)
        else:
            step = int(g4) if g4 else 1
            rng = (int(g2), max(int(g2), int(g3) - 1), max(1, step))
        _add("PYTHON FOR", var_n, f"range({g2},{g3 or ''})", body, rng, (), "")

    # 9. Python `for v in [...]` (also supports comprehensions `[expr for v in [...]]`)
    for m in _RE_PY_FOR_LIST.finditer(s):
        var_n, raw_list, body = m.group(1), m.group(2), m.group(3).strip()
        if not body.strip(" \t'\"]);"):
            prefix = s[: m.start()]
            open_idx = prefix.rfind("[")
            if open_idx < 0:
                open_idx = prefix.rfind("(")
            if open_idx >= 0:
                body = prefix[open_idx + 1 :].strip()
        words = [w.strip().strip("'\"") for w in raw_list.split(",") if w.strip()]
        _add("PYTHON FOR", var_n, raw_list, body, None, words, "")

    return loops


def extract_connection_attempts(text: str) -> List[Dict[str, object]]:
    """Extract direct remote host connection attempts (target, port, protocol, ip_scope)."""
    s = (text or "")[:_MAX_SCAN_CHARS]
    if not s:
        return []
    out: List[Dict[str, object]] = []
    seen: Set[Tuple[str, str, str]] = set()

    def _add(proto: str, target: str, port: str = "") -> None:
        t = target.strip().strip("[]'\"`,;<>")
        if not _is_valid_target_token(t):
            return
        key = (proto, t.lower(), port)
        if key in seen:
            return
        seen.add(key)
        out.append(
            {
                "protocol": proto,
                "target": t,
                "port": port,
                "ip_scope": classify_target_scope(t),
            }
        )

    for m in _RE_PORT_IN_DEVTCP.finditer(s):
        _add("dev_tcp", m.group(1), m.group(2) if m.group(2).isdigit() else "")

    for m in _RE_URL.finditer(s):
        scheme = m.group(1).lower()
        if scheme in ("ldap", "ldaps"):
            proto = "ldap"
        elif scheme == "smb":
            proto = "smb"
        elif scheme in ("ssh", "sftp"):
            proto = "ssh"
        elif scheme in ("postgres", "postgresql", "mysql", "redis", "mongodb"):
            proto = "db"
        elif scheme == "rdp":
            proto = "rdp"
        else:
            proto = "http"
        host = m.group(2)
        port = m.group(3) or ""
        if ":" in host and not host.startswith("["):
            parts = host.rsplit(":", 1)
            if parts[1].isdigit():
                host, port = parts[0], parts[1]
        _add(proto, host, port)

    for m in _RE_SSH_CMD.finditer(s):
        pm = _RE_SSH_PORT.search(s)
        port = pm.group(1) if pm else (m.group(2) or "")
        _add("ssh" if "telnet" not in m.group(0).lower() else "telnet", m.group(1), port)

    for m in _RE_SSH_EXTRA.finditer(s):
        _add("ssh", m.group(1), "")

    for m in _RE_NC_CMD.finditer(s):
        _add("nc", m.group(1), m.group(2))

    for m in _RE_DB_CMD.finditer(s):
        pm = _RE_DB_PORT.search(s)
        _add("db", m.group(1), pm.group(1) if pm else "")

    smb_matched = False
    for m in _RE_SMB_WINRM_RDP.finditer(s):
        smb_matched = True
        low = m.group(0).lower()
        if any(k in low for k in ("gettgt", "getst", "getuserspns", "getnpusers", "ticketer")):
            proto = "kerberos"
        elif "winrm" in low or "winrs" in low:
            proto = "winrm"
        elif "rdp" in low or "rdesktop" in low or "mstsc" in low or "vncviewer" in low:
            proto = "rdp"
        elif " ldap" in low:
            proto = "ldap"
        else:
            proto = "smb"
        _add(proto, m.group(1), "")

    if not smb_matched:
        for m in _RE_SMB_WINRM_BARE.finditer(s):
            low = m.group(0).lower()
            if "winrm" in low or "winrs" in low:
                proto = "winrm"
            elif "rdp" in low or "rdesktop" in low or "mstsc" in low or "vncviewer" in low:
                proto = "rdp"
            elif " ldap" in low:
                proto = "ldap"
            else:
                proto = "smb"
            for tok in m.group(1).split():
                if _is_valid_target_token(tok):
                    _add(proto, tok, "")
                    break

    if _RE_KERBEROS_ACT.search(s):
        k_tgt = ""
        dm = _RE_DC_IP_FLAG.search(s)
        if dm and _is_valid_target_token(dm.group(1)):
            k_tgt = dm.group(1)
        if not k_tgt:
            rm = _RE_AT_REALM.search(s)
            if rm and _is_valid_target_token(rm.group(1)):
                k_tgt = rm.group(1)
        if not k_tgt:
            tm = _RE_TICKET_FILE.search(s)
            if tm:
                k_tgt = f"<file:{tm.group(1)}>"
        if k_tgt:
            key = ("kerberos", k_tgt.lower(), "")
            if key not in seen:
                seen.add(key)
                out.append(
                    {
                        "protocol": "kerberos",
                        "target": k_tgt,
                        "port": "88" if not k_tgt.startswith("<file:") else "",
                        "ip_scope": classify_target_scope(k_tgt),
                    }
                )
        elif not any(x["protocol"] == "kerberos" for x in out):
            out.append({"protocol": "kerberos", "target": "", "port": "", "ip_scope": ""})

    if _RE_LDAP_ACT.search(s) and not any(x["protocol"] == "ldap" for x in out):
        l_tgt = ""
        dm = _RE_DC_IP_FLAG.search(s)
        if dm and _is_valid_target_token(dm.group(1)):
            l_tgt = dm.group(1)
        if l_tgt:
            _add("ldap", l_tgt, "389")
        else:
            out.append({"protocol": "ldap", "target": "", "port": "", "ip_scope": ""})

    for m in _RE_NMAP_CMD.finditer(s):
        args = m.group(1)
        pm = _RE_PORT_FLAG.search(args)
        port = pm.group(1) if (pm and "$" not in pm.group(1)) else ""
        for tok in args.split():
            if _is_valid_target_token(tok):
                _add("nmap", tok, port)

    for m in _RE_PING_CMD.finditer(s):
        _add("ping", m.group(1), "")

    for m in _RE_PS_CONN_CMD.finditer(s):
        pm = _RE_PS_PORT.search(s)
        proto = "winrm" if "enter-pssession" in m.group(0).lower() else "powershell"
        _add(proto, m.group(1), pm.group(1) if pm else "")

    return out


def _score_os_cues(text: str, source: str = "", file_p: str = "", user: str = "") -> Tuple[int, int]:
    fname = os.path.basename((file_p or "").replace("\\", "/"))
    blob = f"{source} {fname} {text[:2000]}"
    lx = len(_RE_LINUX_OS_CUE.findall(blob))
    wn = len(_RE_WIN_OS_CUE.findall(blob))
    u = (user or "").strip()
    if u and "\\" in u and not u.startswith("/"):
        wn += 1
    return lx, wn


def _infer_host_os_map(events: Sequence[Dict[str, object]]) -> Dict[str, str]:
    scores: Dict[str, List[int]] = {}
    for ev in events:
        h = str(ev.get("host") or "").strip().lower()
        if not h:
            continue
        lx, wn = _score_os_cues(
            str(ev.get("text") or ""),
            str(ev.get("source") or ""),
            str(ev.get("file") or ""),
            str(ev.get("user") or ""),
        )
        if lx or wn:
            sc = scores.setdefault(h, [0, 0])
            sc[0] += lx
            sc[1] += wn
    out: Dict[str, str] = {}
    for h, (lx, wn) in scores.items():
        if lx > wn:
            out[h] = "linux"
        elif wn > lx:
            out[h] = "windows"
    return out


def _resolve_origin_os(
    ev: Dict[str, object],
    host_os: Dict[str, str],
    explicit_host_os: Optional[Dict[str, str]] = None,
) -> Tuple[str, str]:
    h = str(ev.get("host") or "").strip().lower()
    if explicit_host_os and h in explicit_host_os and explicit_host_os[h]:
        return explicit_host_os[h], "manual"
    lx, wn = _score_os_cues(
        str(ev.get("text") or ""),
        str(ev.get("source") or ""),
        str(ev.get("file") or ""),
        str(ev.get("user") or ""),
    )
    if wn > lx:
        return "windows", "auto"
    if lx > wn:
        return "linux", "auto"
    inferred = host_os.get(h, "")
    if inferred:
        return inferred, "auto"
    return "", ""


def _eval_linux_ad_alert(proto: str, origin_os: str, txt: str, base_sev: str) -> Tuple[bool, str, str]:
    if origin_os != "linux" or proto not in ("kerberos", "winrm", "ldap", "smb"):
        return False, "", base_sev
    tag = f"LINUX->{proto.upper()}"
    if proto == "kerberos":
        sev = "critical" if _RE_KERBEROS_OFFENSIVE.search(txt) else _higher_sev(base_sev, "high")
        return True, tag, sev
    return True, tag, _higher_sev(base_sev, "high")


def classify_enumeration(
    text: str,
    *,
    finding_categories: Sequence[str] = (),
    mitre_tactics: Sequence[str] = (),
) -> List[str]:
    """Return matching DFIR enumeration category keys for an event."""
    s = (text or "")[:_MAX_SCAN_CHARS]
    cats: List[str] = []
    for key, pat in _ENUM_RULES:
        if pat.search(s):
            cats.append(key)
    if not cats:
        t_low = {str(t).lower() for t in mitre_tactics if t}
        c_low = {str(c).lower() for c in finding_categories if c}
        if "discovery" in t_low or "reconnaissance" in t_low or "enumeration" in c_low or "discovery" in c_low:
            cats.append("host_sys_enum")
    return cats


def analyze_connections_and_enum(
    events: Sequence[Dict[str, object]],
    *,
    explicit_host_os: Optional[Dict[str, str]] = None,
) -> Dict[str, object]:
    """Analyze enriched event dicts into categories, unique targets rollup, and chronological items."""
    host_os = _infer_host_os_map(events)
    explicit_map: Dict[str, str] = {}
    if explicit_host_os:
        for k, v in explicit_host_os.items():
            hk = str(k or "").strip().lower()
            if not hk:
                continue
            norm = normalize_host_os(str(v or ""))
            if norm:
                explicit_map[hk] = norm
    items: List[Dict[str, object]] = []
    cat_stats: Dict[str, Dict[str, object]] = {}
    target_acc: Dict[str, Dict[str, object]] = {}
    total_loops = 0
    total_conns = 0
    total_enum = 0
    linux_kerberos_cnt = 0
    linux_ad_alert_cnt = 0

    def _bump_cat(cat_key: str, sev: str, is_loop: bool = False) -> None:
        st = cat_stats.get(cat_key)
        if st is None:
            st = {
                "key": cat_key,
                "label": _CATEGORY_LABEL.get(cat_key, cat_key),
                "count": 0,
                "loop_count": 0,
                "max_severity": sev,
            }
            cat_stats[cat_key] = st
        st["count"] = int(st["count"]) + 1
        if is_loop:
            st["loop_count"] = int(st["loop_count"]) + 1
        st["max_severity"] = _higher_sev(str(st["max_severity"]), sev)

    def _acc_target(
        tgt: str,
        scope: str,
        proto: str,
        ports: str,
        src_host: str,
        ts: str,
        sev: str,
        via_loop: bool,
        event_id: int,
    ) -> None:
        key = tgt.strip().lower()
        if not key or key.startswith("$"):
            return
        ta = target_acc.get(key)
        if ta is None:
            ta = {
                "target": tgt.strip(),
                "ip_scope": scope,
                "protocols": set(),
                "ports": set(),
                "source_hosts": set(),
                "hit_count": 0,
                "via_loop": False,
                "max_severity": sev,
                "first_seen": ts,
                "last_seen": ts,
                "event_ids": [],
                "_seen_eids": set(),
            }
            target_acc[key] = ta
        ta["hit_count"] = int(ta["hit_count"]) + 1
        if via_loop:
            ta["via_loop"] = True
        if proto:
            ta["protocols"].add(proto)  # type: ignore[union-attr]
        if ports:
            for p_part in ports.split(","):
                pp = p_part.strip()
                if pp:
                    ta["ports"].add(pp)  # type: ignore[union-attr]
        if src_host:
            ta["source_hosts"].add(src_host)  # type: ignore[union-attr]
        ta["max_severity"] = _higher_sev(str(ta["max_severity"]), sev)
        if ts:
            if not ta["first_seen"] or ts < str(ta["first_seen"]):
                ta["first_seen"] = ts
            if not ta["last_seen"] or ts > str(ta["last_seen"]):
                ta["last_seen"] = ts
        seen_eids: Set[int] = ta["_seen_eids"]  # type: ignore[assignment]
        if event_id and event_id not in seen_eids:
            seen_eids.add(event_id)
            if len(ta["event_ids"]) < 25:  # type: ignore[arg-type]
                ta["event_ids"].append(event_id)  # type: ignore[union-attr]

    for ev in events:
        eid = int(ev.get("id") or 0)
        ts = str(ev.get("ts") or "")
        src_host = str(ev.get("host") or "")
        ev_user = str(ev.get("user") or "")
        sev = str(ev.get("severity") or "info")
        verified = bool(ev.get("verified"))
        mitre_techs = str(ev.get("mitre_techniques") or "")
        raw_tactics = ev.get("mitre_tactics_list") or ()
        raw_fcats = ev.get("finding_categories") or ()
        raw_text = str(ev.get("text") or "")
        dec_text = str(ev.get("decoded_text") or "")
        origin_os, origin_os_source = _resolve_origin_os(ev, host_os, explicit_map)

        # Scan raw text first; also scan decoded Base64 payload when distinct.
        variants: List[Tuple[str, bool]] = [(raw_text, False)]
        if dec_text.strip() and dec_text.strip() != raw_text.strip():
            variants.append((dec_text, True))

        # 1. Programmatic loops
        loop_seen_for_ev: Set[Tuple[str, str, str]] = set()
        ev_has_loop = False
        for txt, is_dec in variants:
            for lp in extract_programmatic_loops(txt):
                sig = (str(lp["loop_kind"]), str(lp["target_summary"]), str(lp["ports"]))
                if sig in loop_seen_for_ev:
                    continue
                loop_seen_for_ev.add(sig)
                ev_has_loop = True
                total_loops += 1
                lp_proto = str(lp["protocol"])
                is_lnx_ad, alert_tag, item_sev = _eval_linux_ad_alert(lp_proto, origin_os, txt, sev)
                if is_lnx_ad:
                    linux_ad_alert_cnt += 1
                    if lp_proto == "kerberos":
                        linux_kerberos_cnt += 1
                _bump_cat("loop", item_sev, is_loop=True)
                pcat = _PROTO_TO_CAT.get(lp_proto)
                if pcat:
                    _bump_cat(pcat, item_sev, is_loop=True)
                _acc_target(
                    str(lp["target_summary"]),
                    str(lp["ip_scope"]),
                    lp_proto,
                    str(lp["ports"]),
                    src_host,
                    ts,
                    item_sev,
                    True,
                    eid,
                )
                items.append(
                    {
                        "event_id": eid,
                        "ts": ts,
                        "source_host": src_host,
                        "user": ev_user,
                        "origin_os": origin_os,
                        "origin_os_source": origin_os_source,
                        "linux_ad_alert": is_lnx_ad,
                        "alert_tag": alert_tag,
                        "kind": "loop",
                        "category": "loop",
                        "protocol": lp_proto,
                        "is_loop": True,
                        "loop_kind": str(lp["loop_kind"]),
                        "target_summary": str(lp["target_summary"]),
                        "ports": str(lp["ports"]),
                        "ip_scope": str(lp["ip_scope"]),
                        "estimated_targets": int(lp["estimated_targets"]),
                        "severity": item_sev,
                        "verified": verified,
                        "from_decoded": is_dec,
                        "mitre_techniques": mitre_techs,
                        "snippet": (txt if is_dec else raw_text)[:400],
                        "loop_detail": str(lp["loop_detail"]),
                    }
                )

        # 2. Direct connection / protocol attempts (skip duplicate concrete hits already summarized by a loop)
        if not ev_has_loop:
            conn_seen_for_ev: Set[Tuple[str, str, str]] = set()
            for txt, is_dec in variants:
                for cn in extract_connection_attempts(txt):
                    c_proto = str(cn["protocol"])
                    c_tgt = str(cn["target"])
                    c_port = str(cn["port"])
                    sig = (c_proto, c_tgt.lower(), c_port)
                    if sig in conn_seen_for_ev:
                        continue
                    conn_seen_for_ev.add(sig)
                    total_conns += 1
                    cat_key = _PROTO_TO_CAT.get(c_proto, "connection")
                    is_lnx_ad, alert_tag, item_sev = _eval_linux_ad_alert(c_proto, origin_os, txt, sev)
                    if is_lnx_ad:
                        linux_ad_alert_cnt += 1
                        if c_proto == "kerberos":
                            linux_kerberos_cnt += 1
                    _bump_cat(cat_key, item_sev, is_loop=False)
                    if c_tgt:
                        _acc_target(
                            c_tgt,
                            str(cn["ip_scope"]),
                            c_proto,
                            c_port,
                            src_host,
                            ts,
                            item_sev,
                            False,
                            eid,
                        )
                    items.append(
                        {
                            "event_id": eid,
                            "ts": ts,
                            "source_host": src_host,
                            "user": ev_user,
                            "origin_os": origin_os,
                            "origin_os_source": origin_os_source,
                            "linux_ad_alert": is_lnx_ad,
                            "alert_tag": alert_tag,
                            "kind": "connection",
                            "category": cat_key,
                            "protocol": c_proto,
                            "is_loop": False,
                            "loop_kind": "",
                            "target_summary": c_tgt,
                            "ports": c_port,
                            "ip_scope": str(cn["ip_scope"]),
                            "estimated_targets": 1 if c_tgt else 0,
                            "severity": item_sev,
                            "verified": verified,
                            "from_decoded": is_dec,
                            "mitre_techniques": mitre_techs,
                            "snippet": (txt if is_dec else raw_text)[:400],
                            "loop_detail": "",
                        }
                    )

        # 3. Enumeration classification
        enum_seen: Set[str] = set()
        for txt, is_dec in variants:
            ecats = classify_enumeration(
                txt,
                finding_categories=raw_fcats if not is_dec else (),
                mitre_tactics=raw_tactics if not is_dec else (),
            )
            for ek in ecats:
                if ek in enum_seen:
                    continue
                enum_seen.add(ek)
                total_enum += 1
                e_proto = _detect_protocol(txt)
                is_lnx_ad, alert_tag, item_sev = _eval_linux_ad_alert(e_proto, origin_os, txt, sev)
                _bump_cat(ek, item_sev, is_loop=ev_has_loop)
                items.append(
                    {
                        "event_id": eid,
                        "ts": ts,
                        "source_host": src_host,
                        "user": ev_user,
                        "origin_os": origin_os,
                        "origin_os_source": origin_os_source,
                        "linux_ad_alert": is_lnx_ad,
                        "alert_tag": alert_tag,
                        "kind": "enum",
                        "category": ek,
                        "protocol": e_proto,
                        "is_loop": ev_has_loop,
                        "loop_kind": "",
                        "target_summary": "",
                        "ports": "",
                        "ip_scope": "",
                        "estimated_targets": 0,
                        "severity": item_sev,
                        "verified": verified,
                        "from_decoded": is_dec,
                        "mitre_techniques": mitre_techs,
                        "snippet": (txt if is_dec else raw_text)[:400],
                        "loop_detail": "",
                    }
                )

    ordered_cats = [cat_stats[k] for k, _ in _CATEGORY_META if k in cat_stats]
    targets_out: List[Dict[str, object]] = []
    internal_cnt = 0
    internet_cnt = 0
    for ta in target_acc.values():
        sc = str(ta["ip_scope"])
        if sc == "internal":
            internal_cnt += 1
        elif sc == "internet":
            internet_cnt += 1
        targets_out.append(
            {
                "target": str(ta["target"]),
                "ip_scope": sc,
                "protocols": sorted(ta["protocols"]),  # type: ignore[arg-type]
                "ports": sorted(ta["ports"]),  # type: ignore[arg-type]
                "source_hosts": sorted(ta["source_hosts"]),  # type: ignore[arg-type]
                "hit_count": int(ta["hit_count"]),
                "via_loop": bool(ta["via_loop"]),
                "max_severity": str(ta["max_severity"]),
                "first_seen": str(ta["first_seen"]),
                "last_seen": str(ta["last_seen"]),
                "event_ids": list(ta["event_ids"]),  # type: ignore[arg-type]
            }
        )
    targets_out.sort(
        key=lambda t: (
            -int(bool(t["via_loop"])),
            -int(t["hit_count"]),  # type: ignore[arg-type]
            -SEVERITY_RANK.get(str(t["max_severity"]), 0),
            str(t["target"]).lower(),
        )
    )

    return {
        "summary": {
            "total_items": len(items),
            "total_loops": total_loops,
            "total_connections": total_conns,
            "total_enum": total_enum,
            "unique_targets": len(targets_out),
            "internal_targets": internal_cnt,
            "internet_targets": internet_cnt,
            "linux_kerberos": linux_kerberos_cnt,
            "linux_ad_alerts": linux_ad_alert_cnt,
        },
        "categories": ordered_cats,
        "targets": targets_out,
        "items": items,
    }
