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

from . import trace_creds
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
_RE_IMPACKET_TARGET = re.compile(
    r"\b(?:impacket-[A-Za-z0-9_]+|mssqlclient\.py|smbclient\.py|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|secretsdump\.py|GetUserSPNs\.py|GetNPUsers\.py|getTGT\.py|getST\.py)\b[^;&|\n]{0,180}?\s['\"]?[^\s'\"]+@([A-Za-z0-9._-]+)['\"]?",
    re.I,
)
_RE_SMB_WINRM_RDP = re.compile(
    r"\b(?:smbclient|rpcclient|smbmap|enum4linux|crackmapexec|nxc|netexec|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|secretsdump\.py|mssqlclient\.py|smbclient\.py|impacket-[A-Za-z0-9_]+|evil-winrm|xfreerdp|rdesktop|vncviewer|mstsc|winrs|mount\s+-t\s+cifs|net\s+use)\b[^;&|\n]{0,180}?(?://|\\\\|-H\s+|-i\s+|-dc-ip\s+|/v:|@)([A-Za-z0-9._-]+(?:/\d{1,2})?)",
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
_RE_NC_TELNET_PORT = re.compile(
    r"\b(?:nc|ncat|netcat|telnet)\b(?:\s+-[A-Za-z0-9]+(?:\s+\d+)?){0,6}\s+(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$_|\{\}|[A-Za-z0-9._-]+)\s+(\d{1,5}(?:-\d{1,5})?)(?=\s|$|;|'|\"|\|)",
    re.I,
)
_RE_URL_ANY_PORT = re.compile(
    r"\b(?:https?|ftp|sftp|ssh|ldap|ldaps|smb|rdp|postgres(?:ql)?|mysql|redis|mongodb)://(?:[^/@\s]+@)?(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|\$_|\{\}|[A-Za-z0-9._\-\[\]]+):(\d{1,5})\b",
    re.I,
)
_RE_SOCKET_PY_CONN = re.compile(
    r"\b(?:socket\.)?(?:create_connection|connect)\s*\(\s*\(\s*['\"]?([A-Za-z0-9._\-\$]+)['\"]?\s*,\s*(\d{1,5})\s*\)",
    re.I,
)
_RE_PS_TCPCLIENT = re.compile(
    r"\bTcpClient(?:\s*\(|::new\()\s*['\"]?([A-Za-z0-9._\-\$]+)['\"]?\s*,\s*(\d{1,5})\s*\)",
    re.I,
)
_RE_SQLCMD_HOST_PORT = re.compile(
    r"\b(?:sqlcmd|osql|bcp)\b[^;&|\n]{0,160}(?<!\S)-S\s*=?\s*['\"]?([A-Za-z0-9._-]+)(?:\\[A-Za-z0-9._-]+)?,(\d{1,5})['\"]?",
    re.I,
)
_RE_RDP_PORT = re.compile(r"\b(?:xfreerdp|rdesktop|mstsc)\b[^;&|\n]{0,120}/v:[A-Za-z0-9._\-]+:(\d{1,5})\b", re.I)
_RE_WINRM_PORT = re.compile(r"\bevil-winrm\b[^;&|\n]{0,160}(?<!\S)-P\s+(\d{1,5})\b", re.I)
_RE_SMB_PORT = re.compile(r"\bsmbclient\b[^;&|\n]{0,160}(?<!\S)-p\s+(\d{1,5})\b", re.I)
_RE_IPV4_LAST_RANGE = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})-(\d{1,3})$")
_RE_IPV4_TWO_OCT_RANGE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}-\d{1,3}\.\d{1,3}-\d{1,3}$")

_RE_NESTED_LOOP = re.compile(r"\b(?:for|while|foreach|ForEach-Object)\b", re.I)
_RE_CMD_SUB = re.compile(r"\$\(([^)]+)\)|`([^`]+)`")
_RE_WRAPPER_CMD = re.compile(
    r"^(?:(?:[A-Za-z_][A-Za-z0-9_]*=(?:'[^']*'|\"[^\"]*\"|\S+)\s+)|"
    r"(?:sudo(?:\s+-[A-Za-z]+(?:\s+\S+)?)*\s+)|"
    r"(?:timeout(?:\s+-[A-Za-z]+(?:\s+\S+)?)*\s+\d+[smhd]?\s+)|"
    r"(?:env(?:\s+-[A-Za-z]+)*\s+)|"
    r"(?:nohup\s+)|"
    r"(?:nice(?:\s+-n\s+\S+)?\s+)|"
    r"(?:setsid\s+)|"
    r"(?:stdbuf(?:\s+-[A-Za-z]\S*)*\s+)|"
    r"(?:sshpass\s+(?:-p\s*(?:'[^']*'|\"[^\"]*\"|\S+)|-f\s+\S+|-e)\s+))+",
    re.I,
)
_RE_KNOWN_NET_TOOL = re.compile(
    r"\b(curl|wget|ssh|scp|sftp|telnet|nc|ncat|netcat|socat|nmap|masscan|fping|arp-scan|nbtscan|"
    r"ping|dig|nslookup|psql|pg_dump|mysql|mariadb|sqlcmd|osql|redis-cli|mongosh|mongo|"
    r"smbclient|smbmap|rpcclient|enum4linux|ldapsearch|ldapwhoami|ldapmodify|ldapdomaindump|"
    r"windapsearch|bloodhound-python|adidnsdump|evil-winrm|xfreerdp|rdesktop|vncviewer|mstsc|"
    r"winrs|crackmapexec|netexec|nxc|kinit|klist|kerbrute|rubeus|impacket-[A-Za-z0-9_]+|"
    r"psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|secretsdump\.py|mssqlclient\.py|"
    r"GetUserSPNs\.py|GetNPUsers\.py|getTGT\.py|getST\.py|ticketer\.py|"
    r"Invoke-WebRequest|Invoke-RestMethod|Test-NetConnection|Test-Connection|"
    r"Enter-PSSession|Invoke-Command|New-PSSession|python3?|powershell(?:\.exe)?|pwsh(?:\.exe)?)\b",
    re.I,
)


def extract_main_network_command(text: str, protocol: str = "") -> str:
    """Return just the main network/tool command name (e.g. 'curl', 'ssh', 'bash (/dev/tcp)')."""
    s = (text or "").strip()
    if not s:
        return protocol or ""
    if protocol == "dev_tcp" or "/dev/tcp/" in s.lower() or "/dev/udp/" in s.lower():
        if re.search(r"\b(?:bash|sh|zsh)\b", s, re.I):
            return "bash (/dev/tcp)"
        return "/dev/tcp"
    # Strip leading env vars / wrappers like sudo, timeout, env, sshpass.
    cleaned = _RE_WRAPPER_CMD.sub("", s).strip()
    # Unwrap shell -c "..." only when it invokes a known tool directly.
    m_tool = _RE_KNOWN_NET_TOOL.search(cleaned)
    if m_tool:
        tok = m_tool.group(1)
        if tok.lower() in ("bash", "sh"):
            return tok.lower()
        return tok
    # Fallback: first non-empty token basename (stripping path).
    head = cleaned.split(None, 1)[0] if cleaned else ""
    head = head.strip("'\"();|&")
    if head and not head.startswith("-"):
        base = os.path.basename(head.replace("\\", "/"))
        if base and base.lower() not in ("for", "while", "if", "do", "echo", "printf", "cat"):
            return base
    return protocol or ""


def _is_deep_loop(spec: str, body: str, target_summary: str) -> bool:
    """Return True when a loop is too complex/dynamic to cleanly expand into hosts."""
    if _RE_NESTED_LOOP.search(body or ""):
        return True
    if _RE_IPV4_TWO_OCT_TMPL.search(body or "") or _RE_IPV4_TWO_OCT_RANGE.match(target_summary or ""):
        return True
    for m in _RE_CMD_SUB.finditer(spec or ""):
        sub = (m.group(1) or m.group(2) or "").strip().lower()
        if not sub:
            continue
        first = sub.split(None, 1)[0]
        if first not in ("cat", "seq"):
            return True
    ts = (target_summary or "").strip()
    if ts.startswith("$") or ts.startswith("(") or ts.startswith("range(") or ts.startswith("ports("):
        return True
    return False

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
    if t.startswith("<file:") or t.startswith("file:") or t.lower().startswith("in file:"):
        return "file"
    if t.lower().startswith("loop:"):
        return ""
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

    def _push(raw_p: str) -> None:
        p = (raw_p or "").strip()
        if not p or "$" in p or p in seen:
            return
        if re.match(r"^\d+(?:[,-]\d+)*$", p):
            seen.add(p)
            ports.append(p)

    for m in _RE_PORT_IN_DEVTCP.finditer(text):
        if m.group(2).isdigit():
            _push(m.group(2))
    for pat in (
        _RE_PORT_FLAG,
        _RE_PS_PORT,
        _RE_SSH_PORT,
        _RE_DB_PORT,
        _RE_NC_TELNET_PORT,
        _RE_URL_ANY_PORT,
        _RE_RDP_PORT,
        _RE_WINRM_PORT,
        _RE_SMB_PORT,
    ):
        for m in pat.finditer(text):
            _push(m.group(1))
    for pat2 in (_RE_SOCKET_PY_CONN, _RE_PS_TCPCLIENT, _RE_SQLCMD_HOST_PORT):
        for m in pat2.finditer(text):
            _push(m.group(2))
    return ",".join(ports[:8])


def classify_endpoint_type(target: str) -> str:
    """Classify a contacted endpoint string into a concise scope type."""
    t = (target or "").strip()
    if not t:
        return ""
    if t.startswith("<file:") or t.lower().startswith("in file:"):
        return "file_list"
    if t.lower().startswith("loop:"):
        return "loop_logic"
    if t.startswith("$") or t.startswith("("):
        return "dynamic"
    if _RE_IPV4.match(t):
        return "ip"
    if _RE_IPV4_CIDR.match(t):
        return "cidr"
    if _RE_IPV4_RANGE.match(t) or _RE_IPV4_TWO_OCT_RANGE.match(t):
        return "ip_range"
    if "{" in t or "." not in t:
        return "hostname"
    return "fqdn"


def expand_endpoint_range(target: str, *, max_expand: int = 256) -> List[str]:
    """Expand bounded IP/hostname ranges or CIDRs into individual endpoint strings."""
    t = (target or "").strip()
    if not t or max_expand <= 0:
        return [t] if t else []
    m_lr = _RE_IPV4_LAST_RANGE.match(t)
    if m_lr:
        pref = m_lr.group(1)
        a, b = int(m_lr.group(2)), int(m_lr.group(3))
        lo, hi = (a, b) if a <= b else (b, a)
        if 0 <= lo and hi <= 255 and (hi - lo + 1) <= max_expand:
            return [f"{pref}{i}" for i in range(lo, hi + 1)]
        return [t]
    m_hb = _RE_HOST_BRACE_RANGE.match(t)
    if m_hb:
        p1, a_s, b_s, step_s, p2 = m_hb.groups()
        a, b = int(a_s), int(b_s)
        step = max(1, int(step_s)) if step_s else 1
        pad_w = len(a_s) if (a_s.startswith("0") and len(a_s) > 1) or (b_s.startswith("0") and len(b_s) > 1) else 0
        seq = range(a, b + 1, step) if a <= b else range(a, b - 1, -step)
        if len(seq) <= max_expand:
            return [f"{p1}{i:0{pad_w}d}{p2}" if pad_w else f"{p1}{i}{p2}" for i in seq]
        return [t]
    if _RE_IPV4_CIDR.match(t):
        try:
            net = ipaddress.ip_network(t, strict=False)
            if net.num_addresses <= max_expand:
                hosts = list(net.hosts())
                if not hosts:
                    return [str(net.network_address)]
                return [str(h) for h in hosts]
        except ValueError:
            return [t]
    return [t]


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
            return (shown, body_ports, scope, len(valid_targets), valid_targets[:256])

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

    def _add(loop_kind: str, var_name: str, spec: str, body: str, rng: Optional[Tuple[int, int, int]], words: Sequence[str], file_src: str, raw_snippet: str = "") -> None:
        proto = _detect_protocol(body)
        # Only keep loops that plausibly perform network/connection/enumeration actions
        if proto == "enum" and not any(pat.search(body) for _, pat in _ENUM_RULES):
            return
        tgt, ports, scope, est, concretes = _expand_loop_target(var_name, spec, body, rng, words, file_src)
        is_deep = (not file_src) and _is_deep_loop(spec, body, tgt)
        loop_logic = _clean_cmd_one_line(raw_snippet or body, 360)
        cmd_used = extract_main_network_command(body, proto)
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
                "is_deep_loop": is_deep,
                "loop_logic": loop_logic,
                "command_used": cmd_used,
                "file_source": file_src.strip("'\"") if file_src else "",
            }
        )

    def _capture_full_bash_loop(text_src: str, start_idx: int, match_end: int, body_str: str) -> Tuple[str, str]:
        if _RE_NESTED_LOOP.search(body_str):
            tail = text_src[start_idx:]
            done_matches = list(re.finditer(r"\bdone\b", tail, re.I))
            if done_matches:
                full = tail[: done_matches[-1].end()].strip()
            else:
                full = tail.split("\n", 1)[0].strip()
            # Expand body as well so nested command tool extraction sees inner body
            inner = full.split("do", 1)[1].strip() if re.search(r"\bdo\b", full, re.I) else body_str
            return full, inner
        return text_src[start_idx:match_end].strip(), body_str

    # 1. Bash/POSIX `for VAR in <spec>; do <body>; done`
    for m in _RE_BASH_FOR.finditer(s):
        var_n, spec, body = m.group(1), m.group(2).strip(), m.group(3).strip()
        full_snip, body_full = _capture_full_bash_loop(s, m.start(), m.end(), body)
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
        _add("BASH FOR", var_n, spec, body_full, rng, words, file_src, raw_snippet=full_snip)

    # 2. `cat FILE | while read VAR; do <body>; done`
    for m in _RE_PIPE_TO_WHILE.finditer(s):
        file_src, var_n, body = m.group(1), m.group(2), m.group(3).strip()
        full_snip, body_full = _capture_full_bash_loop(s, m.start(), m.end(), body)
        _add("WHILE READ", var_n, "", body_full, None, (), file_src, raw_snippet=full_snip)

    # 3. `while read VAR; do <body>; done < FILE`
    for m in _RE_BASH_WHILE_READ.finditer(s):
        var_n, body, file_src = m.group(1), m.group(2).strip(), (m.group(3) or "").strip()
        full_snip, body_full = _capture_full_bash_loop(s, m.start(), m.end(), body)
        _add("WHILE READ", var_n, "", body_full, None, (), file_src, raw_snippet=full_snip)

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
        _add("XARGS SWEEP", "", src_part, cmd_part, rng, (), file_src, raw_snippet=m.group(0).strip())

    # 5. PowerShell `A..B | % { ... }`
    for m in _RE_PS_RANGE_FOREACH.finditer(s):
        a, b, body = int(m.group(1)), int(m.group(2)), m.group(3).strip()
        _add("PS FOREACH", "_", f"{a}..{b}", body, (a, b, 1), (), "", raw_snippet=m.group(0).strip())

    # 6. PowerShell `foreach ($v in @(...)) { ... }`
    for m in _RE_PS_FOREACH.finditer(s):
        var_n, spec, body = m.group(1), m.group(2).strip(), m.group(3).strip()
        rng = _parse_range_spec(f"{{{spec}}}") if ".." in spec else None
        words: List[str] = []
        if rng is None:
            clean_spec = re.sub(r"^@\((.*)\)$", r"\1", spec).strip()
            words = [w.strip().strip("'\"") for w in re.split(r"[,\s]+", clean_spec) if w.strip()]
        _add("PS FOREACH", var_n, spec, body, rng, words, "", raw_snippet=m.group(0).strip())

    # 7. PowerShell `Get-Content FILE | % { ... }`
    for m in _RE_PS_GET_CONTENT_FOREACH.finditer(s):
        file_src, body = m.group(1).strip(), m.group(2).strip()
        _add("PS FOREACH", "_", "", body, None, (), file_src, raw_snippet=m.group(0).strip())

    # 8. Python `for v in range(...)` (also supports list/generator comprehensions `[expr for v in range(...)]`)
    for m in _RE_PY_FOR_RANGE.finditer(s):
        var_n = m.group(1)
        g2, g3, g4 = m.group(2), m.group(3), m.group(4)
        body = m.group(5).strip()
        raw_snip = m.group(0).strip()
        if not body.strip(" \t'\"]);"):
            # Extract preceding comprehension expression from its opening '[' (or '(' for generators)
            prefix = s[: m.start()]
            open_idx = prefix.rfind("[")
            if open_idx < 0:
                open_idx = prefix.rfind("(")
            if open_idx >= 0:
                body = prefix[open_idx + 1 :].strip()
                raw_snip = s[open_idx : m.end()].strip()
        if g3 is None:
            rng = (0, max(0, int(g2) - 1), 1)
        else:
            step = int(g4) if g4 else 1
            rng = (int(g2), max(int(g2), int(g3) - 1), max(1, step))
        _add("PYTHON FOR", var_n, f"range({g2},{g3 or ''})", body, rng, (), "", raw_snippet=raw_snip)

    # 9. Python `for v in [...]` (also supports comprehensions `[expr for v in [...]]`)
    for m in _RE_PY_FOR_LIST.finditer(s):
        var_n, raw_list, body = m.group(1), m.group(2), m.group(3).strip()
        raw_snip = m.group(0).strip()
        if not body.strip(" \t'\"]);"):
            prefix = s[: m.start()]
            open_idx = prefix.rfind("[")
            if open_idx < 0:
                open_idx = prefix.rfind("(")
            if open_idx >= 0:
                body = prefix[open_idx + 1 :].strip()
                raw_snip = s[open_idx : m.end()].strip()
        words = [w.strip().strip("'\"") for w in raw_list.split(",") if w.strip()]
        _add("PYTHON FOR", var_n, raw_list, body, None, words, "", raw_snippet=raw_snip)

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

    sql_matched_hosts: Set[str] = set()
    for m in _RE_SQLCMD_HOST_PORT.finditer(s):
        host_s, port_s = m.group(1), m.group(2)
        sql_matched_hosts.add(host_s.lower())
        _add("db", host_s, port_s)

    for m in _RE_DB_CMD.finditer(s):
        host_s = m.group(1)
        if host_s.lower() in sql_matched_hosts:
            continue
        pm = _RE_DB_PORT.search(s)
        _add("db", host_s, pm.group(1) if pm else "")

    for m in _RE_SOCKET_PY_CONN.finditer(s):
        _add("python_socket", m.group(1), m.group(2))

    for m in _RE_PS_TCPCLIENT.finditer(s):
        _add("powershell", m.group(1), m.group(2))

    imp_matched = False
    for m in _RE_IMPACKET_TARGET.finditer(s):
        low = m.group(0).lower()
        if any(k in low for k in ("gettgt", "getst", "getuserspns", "getnpusers", "ticketer")):
            proto = "kerberos"
        elif "mssqlclient" in low:
            proto = "db"
        else:
            proto = "smb"
        imp_matched = True
        _add(proto, m.group(1), "")

    smb_matched = imp_matched
    if not imp_matched:
        for m in _RE_SMB_WINRM_RDP.finditer(s):
            smb_matched = True
            low = m.group(0).lower()
            port_s = ""
            if any(k in low for k in ("gettgt", "getst", "getuserspns", "getnpusers", "ticketer")):
                proto = "kerberos"
            elif "mssqlclient" in low:
                proto = "db"
            elif "winrm" in low or "winrs" in low:
                proto = "winrm"
                wm = _RE_WINRM_PORT.search(s)
                if wm:
                    port_s = wm.group(1)
            elif "rdp" in low or "rdesktop" in low or "mstsc" in low or "vncviewer" in low:
                proto = "rdp"
                rm = _RE_RDP_PORT.search(s)
                if rm:
                    port_s = rm.group(1)
            elif " ldap" in low:
                proto = "ldap"
            else:
                proto = "smb"
                sm = _RE_SMB_PORT.search(s)
                if sm:
                    port_s = sm.group(1)
            _add(proto, m.group(1), port_s)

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
        sample_cmd: str = "",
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
                "sample_command": sample_cmd[:400] if sample_cmd else "",
                "_seen_eids": set(),
            }
            target_acc[key] = ta
        elif not ta.get("sample_command") and sample_cmd:
            ta["sample_command"] = sample_cmd[:400]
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
                full_cmd = txt if is_dec else raw_text
                ep_list = list(lp.get("concrete_targets") or ())  # type: ignore[arg-type]
                if not ep_list and lp.get("target_summary"):
                    ep_list = [str(lp["target_summary"])]
                for ep_val in ep_list:
                    _acc_target(
                        str(ep_val),
                        classify_target_scope(str(ep_val)) or str(lp["ip_scope"]),
                        lp_proto,
                        str(lp["ports"]),
                        src_host,
                        ts,
                        item_sev,
                        True,
                        eid,
                        sample_cmd=full_cmd,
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
                        "contacted_endpoints": ep_list,
                        "ports": str(lp["ports"]),
                        "ip_scope": str(lp["ip_scope"]),
                        "estimated_targets": int(lp["estimated_targets"]),
                        "severity": item_sev,
                        "verified": verified,
                        "from_decoded": is_dec,
                        "mitre_techniques": mitre_techs,
                        "snippet": full_cmd[:400],
                        "full_command": full_cmd,
                        "loop_detail": str(lp["loop_detail"]),
                        "command_used": str(lp.get("command_used") or extract_main_network_command(full_cmd, lp_proto)),
                        "credentials": trace_creds.extract_connection_credentials(full_cmd, "" if is_dec else dec_text, obfuscate=True),
                        "is_deep_loop": bool(lp.get("is_deep_loop")),
                        "loop_logic": str(lp.get("loop_logic") or ""),
                        "file_source": str(lp.get("file_source") or ""),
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
                    full_cmd = txt if is_dec else raw_text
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
                            sample_cmd=full_cmd,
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
                            "contacted_endpoints": [c_tgt] if c_tgt else [],
                            "ports": c_port,
                            "ip_scope": str(cn["ip_scope"]),
                            "estimated_targets": 1 if c_tgt else 0,
                            "severity": item_sev,
                            "verified": verified,
                            "from_decoded": is_dec,
                            "mitre_techniques": mitre_techs,
                            "snippet": full_cmd[:400],
                            "full_command": full_cmd,
                            "loop_detail": "",
                            "command_used": extract_main_network_command(full_cmd, c_proto),
                            "credentials": trace_creds.extract_connection_credentials(full_cmd, "" if is_dec else dec_text, obfuscate=True),
                            "is_deep_loop": False,
                            "loop_logic": "",
                            "file_source": "",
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
                        "contacted_endpoints": [],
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
                "sample_command": str(ta.get("sample_command") or ""),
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


def _clean_cmd_one_line(cmd: str, max_len: int = 2000) -> str:
    s = " ".join((cmd or "").replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    if max_len > 3 and len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def extract_contacted_endpoints(
    events: Sequence[Dict[str, object]],
    *,
    explicit_host_os: Optional[Dict[str, str]] = None,
    unique: bool = False,
    expand_ranges: bool = False,
    max_expand: int = 256,
) -> List[Dict[str, object]]:
    """Extract contacted network endpoints (direct connections + programmatic loops) for scope building."""
    meta_by_id: Dict[int, Tuple[str, str, object]] = {}
    for ev in events:
        eid = int(ev.get("id") or 0)
        if eid > 0:
            meta_by_id[eid] = (
                str(ev.get("source") or ""),
                str(ev.get("file") or ""),
                ev.get("line_no", ""),
            )

    res = analyze_connections_and_enum(events, explicit_host_os=explicit_host_os)
    rows: List[Dict[str, object]] = []
    seen_occ: Set[Tuple[int, str, str, str]] = set()

    for it in res.get("items") or ():  # type: ignore[attr-defined]
        kind = str(it.get("kind") or "")
        if kind not in ("connection", "loop"):
            continue
        raw_eps = [str(e).strip() for e in (it.get("contacted_endpoints") or ()) if str(e).strip()]  # type: ignore[attr-defined]
        if not raw_eps:
            continue
        eid = int(it.get("event_id") or 0)
        src_name, file_p, line_no = meta_by_id.get(eid, ("", "", ""))
        is_loop = bool(it.get("is_loop"))
        ports_s = str(it.get("ports") or "")
        proto_s = str(it.get("protocol") or "")
        cmd_s = _clean_cmd_one_line(str(it.get("full_command") or it.get("snippet") or ""))
        cmd_used_s = str(it.get("command_used") or extract_main_network_command(cmd_s, proto_s))
        creds_s = str(it.get("credentials") or "")
        is_deep = bool(it.get("is_deep_loop"))
        loop_logic_s = str(it.get("loop_logic") or cmd_s)
        file_src_s = str(it.get("file_source") or "")
        full_cmd_raw = str(it.get("full_command") or "")
        cmd_s = trace_creds.redact_command_secrets(cmd_s, extra_source=full_cmd_raw)
        loop_logic_s = trace_creds.redact_command_secrets(loop_logic_s, extra_source=full_cmd_raw)
        est_orig = int(it.get("estimated_targets") or 0)
        attrib = "analyst_verified" if it.get("verified") else "automated"

        for raw_ep in raw_eps:
            if file_src_s or raw_ep.startswith("<file:"):
                fname_raw = file_src_s or raw_ep[6:].rstrip(">")
                fname_lbl = os.path.basename(fname_raw.replace("\\", "/")) or fname_raw
                expanded = [f"in file: {fname_lbl}"]
                was_expanded = False
            elif is_deep and not _RE_IPV4_CIDR.match(raw_ep):
                expanded = [f"loop: {_clean_cmd_one_line(loop_logic_s, 300)}"]
                was_expanded = False
            else:
                expanded = expand_endpoint_range(raw_ep, max_expand=max_expand) if expand_ranges else [raw_ep]
                was_expanded = len(expanded) > 1 or (expand_ranges and expanded[0] != raw_ep)
            for ep in expanded:
                ep_clean = ep.strip()
                if not ep_clean:
                    continue
                sig = (eid, ep_clean.lower(), ports_s, proto_s)
                if sig in seen_occ:
                    continue
                seen_occ.add(sig)
                ep_type = classify_endpoint_type(ep_clean)
                if ep_type == "file_list":
                    ep_scope = "file"
                elif ep_type == "loop_logic":
                    ep_scope = ""
                elif ep_type in ("ip", "cidr", "ip_range", "fqdn"):
                    ep_scope = classify_target_scope(ep_clean)
                else:
                    ep_scope = str(it.get("ip_scope") or "")
                if was_expanded or ep_type in ("ip", "fqdn", "hostname"):
                    est_val: object = 1
                elif est_orig > 0:
                    est_val = est_orig
                else:
                    est_val = ""
                rows.append(
                    {
                        "ts": str(it.get("ts") or ""),
                        "source_host": str(it.get("source_host") or ""),
                        "source_os": str(it.get("origin_os") or ""),
                        "user": str(it.get("user") or ""),
                        "endpoint": ep_clean,
                        "endpoint_type": ep_type,
                        "ip_scope": ep_scope,
                        "ports": ports_s,
                        "protocol": proto_s,
                        "command_used": cmd_used_s,
                        "credentials": creds_s,
                        "via_loop": "yes" if is_loop else "no",
                        "loop_kind": str(it.get("loop_kind") or ""),
                        "estimated_targets": est_val,
                        "severity": str(it.get("severity") or "info"),
                        "alert_tag": str(it.get("alert_tag") or ""),
                        "attribution": attrib,
                        "mitre_techniques": str(it.get("mitre_techniques") or ""),
                        "command": cmd_s,
                        "source": src_name,
                        "file": file_p,
                        "line_no": line_no,
                    }
                )

    rows.sort(key=lambda r: (str(r["ts"] or "9999"), str(r["source_host"]).lower(), str(r["endpoint"]).lower()))
    if not unique:
        return rows

    agg: Dict[Tuple[str, str], Dict[str, object]] = {}
    for r in rows:
        key = (str(r["source_host"]).lower(), str(r["endpoint"]).lower())
        rec = agg.get(key)
        if rec is None:
            rec = {
                "source_host": r["source_host"],
                "source_os": r["source_os"],
                "endpoint": r["endpoint"],
                "endpoint_type": r["endpoint_type"],
                "ip_scope": r["ip_scope"],
                "first_seen": r["ts"],
                "last_seen": r["ts"],
                "hit_count": 0,
                "_ports": set(),
                "_protocols": set(),
                "_commands_used": set(),
                "_credentials": set(),
                "via_loop": False,
                "_users": set(),
                "max_severity": str(r["severity"] or "info"),
                "_alert_tags": set(),
                "_verified": False,
                "_mitre": set(),
                "sample_command": r["command"],
                "sample_file": r["file"],
                "sample_line_no": r["line_no"],
            }
            agg[key] = rec
        rec["hit_count"] = int(rec["hit_count"]) + 1  # type: ignore[arg-type]
        if not rec["source_os"] and r["source_os"]:
            rec["source_os"] = r["source_os"]
        ts_s = str(r["ts"] or "")
        if ts_s:
            if not rec["first_seen"] or ts_s < str(rec["first_seen"]):
                rec["first_seen"] = ts_s
            if not rec["last_seen"] or ts_s > str(rec["last_seen"]):
                rec["last_seen"] = ts_s
        for p_part in str(r["ports"] or "").split(","):
            if p_part.strip():
                rec["_ports"].add(p_part.strip())  # type: ignore[union-attr]
        if r["protocol"]:
            rec["_protocols"].add(str(r["protocol"]))  # type: ignore[union-attr]
        if r["command_used"]:
            rec["_commands_used"].add(str(r["command_used"]))  # type: ignore[union-attr]
        for c_part in str(r["credentials"] or "").split(";"):
            if c_part.strip():
                rec["_credentials"].add(c_part.strip())  # type: ignore[union-attr]
        if r["via_loop"] == "yes":
            rec["via_loop"] = True
        if r["user"]:
            rec["_users"].add(str(r["user"]))  # type: ignore[union-attr]
        rec["max_severity"] = _higher_sev(str(rec["max_severity"]), str(r["severity"] or "info"))
        if r["alert_tag"]:
            rec["_alert_tags"].add(str(r["alert_tag"]))  # type: ignore[union-attr]
        if r["attribution"] == "analyst_verified":
            rec["_verified"] = True
        for mt in str(r["mitre_techniques"] or "").split(","):
            if mt.strip():
                rec["_mitre"].add(mt.strip())  # type: ignore[union-attr]
        if not rec["sample_command"] and r["command"]:
            rec["sample_command"] = r["command"]
            rec["sample_file"] = r["file"]
            rec["sample_line_no"] = r["line_no"]

    def _port_sort_key(p: str) -> Tuple[int, int, str]:
        if p.isdigit():
            return (0, int(p), p)
        head = p.split("-", 1)[0]
        if head.isdigit():
            return (1, int(head), p)
        return (2, 0, p)

    out_u: List[Dict[str, object]] = []
    for rec in agg.values():
        out_u.append(
            {
                "source_host": str(rec["source_host"]),
                "source_os": str(rec["source_os"]),
                "endpoint": str(rec["endpoint"]),
                "endpoint_type": str(rec["endpoint_type"]),
                "ip_scope": str(rec["ip_scope"]),
                "first_seen": str(rec["first_seen"]),
                "last_seen": str(rec["last_seen"]),
                "hit_count": int(rec["hit_count"]),  # type: ignore[arg-type]
                "ports": ",".join(sorted(rec["_ports"], key=_port_sort_key)),  # type: ignore[arg-type]
                "protocols": ", ".join(sorted(rec["_protocols"])),  # type: ignore[arg-type]
                "commands_used": ", ".join(sorted(rec["_commands_used"])),  # type: ignore[arg-type]
                "credentials": "; ".join(sorted(rec["_credentials"])),  # type: ignore[arg-type]
                "via_loop": "yes" if rec["via_loop"] else "no",
                "users": "; ".join(sorted(rec["_users"])),  # type: ignore[arg-type]
                "max_severity": str(rec["max_severity"]),
                "alert_tags": "; ".join(sorted(rec["_alert_tags"])),  # type: ignore[arg-type]
                "attribution": "analyst_verified" if rec["_verified"] else "automated",
                "mitre_techniques": ", ".join(sorted(rec["_mitre"])),  # type: ignore[arg-type]
                "sample_command": str(rec["sample_command"]),
                "sample_file": str(rec["sample_file"]),
                "sample_line_no": rec["sample_line_no"],
            }
        )
    out_u.sort(
        key=lambda r: (
            -SEVERITY_RANK.get(str(r["max_severity"]), 0),
            -int(r["hit_count"]),  # type: ignore[arg-type]
            str(r["source_host"]).lower(),
            str(r["endpoint"]).lower(),
        )
    )
    return out_u
