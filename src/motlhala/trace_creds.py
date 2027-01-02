"""Structured credential extraction, secret obfuscation, and scope reporting helpers.

Zero-dependency stdlib-only module used by both ``trace_enum`` (to enrich
network enumeration rows with obfuscated credentials) and ``trace_db`` /
``trace_hunt`` (to export dedicated credentials scope reports).
"""

from __future__ import annotations

import base64
import os
import re
from typing import Dict, List, Sequence, Set, Tuple

_MAX_SCAN_CHARS = 16_000

_RE_NTLM_PAIR = re.compile(r"^[0-9a-fA-F]{32}:[0-9a-fA-F]{32}$")
_RE_NTLM_SINGLE = re.compile(r"^[0-9a-fA-F]{32}$")

_RE_URI_CRED = re.compile(
    r"\b(?:https?|ftp|sftp|ssh|ldaps?|smb|postgres(?:ql)?|mysql|mariadb|redis|mongodb|amqp|rdp|mssql)://"
    r"([^/\s'\"<>]+@[^\s'\"<>;&|]+)",
    re.I,
)
_RE_IMPACKET_INLINE = re.compile(
    r"\b(?:impacket-[A-Za-z0-9_]+|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|"
    r"secretsdump\.py|mssqlclient\.py|smbclient\.py|GetUserSPNs\.py|GetNPUsers\.py|getTGT\.py|getST\.py)"
    r"[^;&|\n]{0,180}?['\"]?([A-Za-z0-9._-]+[\\/][A-Za-z0-9._-]+:[^\s'\"]+@[^\s'\"<>;&|]+)['\"]?",
    re.I,
)
_RE_IMPACKET_PLAIN = re.compile(
    r"\b(?:impacket-[A-Za-z0-9_]+|psexec\.py|wmiexec\.py|smbexec\.py|atexec\.py|dcomexec\.py|"
    r"secretsdump\.py|mssqlclient\.py|smbclient\.py|GetUserSPNs\.py|GetNPUsers\.py|getTGT\.py|getST\.py)"
    r"[^;&|\n]{0,180}?\s['\"]?([A-Za-z0-9._-]+:[^\s'\"]+@[^\s'\"<>;&|]+)['\"]?",
    re.I,
)
_RE_DOMAIN_SLASH_CRED = re.compile(
    r"(?<![A-Za-z0-9:/\\])([A-Za-z0-9._-]+[\\/][A-Za-z0-9._-]+:[^\s'\"<>;&|]+@[A-Za-z0-9._-]+)"
)
_RE_SMBCLIENT_U = re.compile(
    r"\bsmbclient\b[^;&|\n]{0,180}(?:-U|--user)[=\s]+['\"]?([^'\"\s%]+)%([^'\"\s]+)['\"]?",
    re.I,
)
_RE_EVIL_WINRM = re.compile(r"\bevil-winrm\b([^;&|\n]{1,260})", re.I)
_RE_NXC = re.compile(r"\b(?:nxc|netexec|crackmapexec)\b([^;&|\n]{1,260})", re.I)
_RE_SQLCMD = re.compile(r"\b(?:sqlcmd|osql|bcp)\b([^;&|\n]{1,260})", re.I)
_RE_MYSQL = re.compile(r"\b(?:mysql|mariadb|mysqldump)\b([^;&|\n]{1,260})", re.I)
_RE_PSQL = re.compile(r"\b(?:psql|pg_dump|pg_restore)\b([^;&|\n]{1,260})", re.I)
_RE_LDAPSEARCH = re.compile(r"\b(?:ldapsearch|ldapwhoami|ldapmodify)\b([^;&|\n]{1,260})", re.I)
_RE_RDP = re.compile(r"\b(?:xfreerdp|rdesktop|wlfreerdp)\b([^;&|\n]{1,260})", re.I)
_RE_SSHPASS = re.compile(r"\bsshp?ass\b([^;&|\n]{1,260})", re.I)
_RE_CURL = re.compile(r"\bcurl\b([^;&|\n]{1,300})", re.I)
_RE_REDIS = re.compile(r"\bredis-cli\b([^;&|\n]{1,260})", re.I)

_RE_FLAG_U_LOWER = re.compile(r"(?<!\S)-u\s+['\"]?([^'\"\s]+)['\"]?")
_RE_FLAG_U_UPPER = re.compile(r"(?<!\S)-U\s+['\"]?([^'\"\s]+)['\"]?")
_RE_FLAG_U_LONG = re.compile(r"(?:--user|--username)[=\s]+['\"]?([^'\"\s]+)['\"]?", re.I)
_RE_FLAG_P_LOWER = re.compile(r"(?<!\S)-p\s+['\"]?([^'\"\s]+)['\"]?")
_RE_FLAG_P_UPPER = re.compile(r"(?<!\S)-P\s+['\"]?([^'\"\s]+)['\"]?")
_RE_FLAG_P_ATTACHED = re.compile(r"(?<!\S)-p(?:'([^']+)'|\"([^\"]+)\"|([^\s'\"-]+))")
_RE_FLAG_P_LONG = re.compile(r"(?:--password|--pass)[=\s]+['\"]?([^'\"\s]+)['\"]?", re.I)
_RE_FLAG_H_UPPER = re.compile(r"(?<!\S)-H\s+['\"]?([0-9a-fA-F]{32}(?::[0-9a-fA-F]{32})?)['\"]?")
_RE_FLAG_D_UPPER = re.compile(r"(?<!\S)-D\s+['\"]?([^'\"\s]+)['\"]?")
_RE_FLAG_W_LOWER = re.compile(r"(?<!\S)-w\s+['\"]?([^'\"\s]+)['\"]?")
_RE_FLAG_L_LOWER = re.compile(r"(?<!\S)-l\s+['\"]?([^'\"\s]+)['\"]?")
_RE_FLAG_A_LOWER = re.compile(r"(?<!\S)-a\s+['\"]?([^'\"\s]+)['\"]?")
_RE_USER_AT_HOST = re.compile(r"(?<![A-Za-z0-9._:/])([A-Za-z0-9._-]+)@[A-Za-z0-9._-]+")
_RE_RDP_U = re.compile(r"/u:([^\s'\"]+)", re.I)
_RE_RDP_P = re.compile(r"/p:([^\s'\"]+)", re.I)
_RE_RDP_PTH = re.compile(r"/pth:([0-9a-fA-F]{32}(?::[0-9a-fA-F]{32})?)", re.I)
_RE_CURL_U = re.compile(r"(?:(?<!\S)-u|--user)(?:=|\s+)['\"]?([^'\"\s:]+):([^'\"\s]+)['\"]?", re.I)

_RE_ENV_SECRET = re.compile(
    r"\b(PGPASSWORD|MYSQL_PWD|SQLCMDPASSWORD|REDISCLI_AUTH|AWS_SECRET_ACCESS_KEY|"
    r"GITHUB_TOKEN|API_KEY|API_TOKEN|AUTH_TOKEN|SECRET_KEY|PASSWD|PASSWORD|TOKEN)"
    r"=(['\"]?)([^\s'\";|&]+)\2"
)
_RE_ENV_USER = re.compile(r"\b(PGUSER|MYSQL_USER|SQLCMDUSER|AWS_ACCESS_KEY_ID|USERNAME|USER)=(['\"]?)([^\s'\";|&]+)\2")
_RE_CONN_STR_USER = re.compile(r"\b(?:User\s*ID|UID)\s*=\s*([^;'\"]+)", re.I)
_RE_CONN_STR_PWD = re.compile(r"\b(?:Password|PWD)\s*=\s*([^;'\"]+)", re.I)
_RE_AUTH_BEARER = re.compile(r"\bAuthorization:\s*Bearer\s+([A-Za-z0-9._~+/=-]{8,})", re.I)
_RE_AUTH_BASIC = re.compile(r"\bAuthorization:\s*Basic\s+([A-Za-z0-9+/=]{6,})", re.I)
_RE_API_KEY_HDR = re.compile(r"\b(X-API-Key|Api-Key|X-Auth-Token):\s*([^\s'\";|&]+)", re.I)
_RE_AWS_KEY_ID = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")

_RE_SSH_KEY_FLAG = re.compile(r"\b(?:ssh|scp|sftp)\b[^;&|\n]{0,180}(?<!\S)-i\s+['\"]?([^\s'\";|&]+)['\"]?", re.I)
_RE_KRB5CCNAME = re.compile(r"\bKRB5CCNAME=['\"]?([^\s'\";|&]+)['\"]?", re.I)
_RE_TICKET_FILE = re.compile(r"([A-Za-z0-9_./\\-]+\.(?:ccache|kirbi))\b", re.I)

_CRED_FILE_PATTERNS: Tuple[re.Pattern[str], ...] = (
    re.compile(r"(/etc/(?:shadow|gshadow|sudoers|security/opasswd|krb5\.keytab))\b", re.I),
    re.compile(r"([A-Za-z0-9_./\\~-]*?(?:id_rsa|id_ed25519|id_ecdsa|id_dsa))(?![A-Za-z0-9_.-]|\.pub\b)"),
    re.compile(r"([A-Za-z0-9_./\\~-]+\.(?:keytab|pem|ppk|key|pfx|p12|kdbx|ccache|kirbi))\b", re.I),
    re.compile(r"([A-Za-z0-9_./\\~-]*?(?:\.aws[/\\]credentials|\.kube[/\\]config|\.docker[/\\]config\.json))", re.I),
    re.compile(r"((?:[A-Za-z0-9_./\\~-]+[/\\])?(?:\.env|\.pgpass|\.my\.cnf|\.netrc|\.git-credentials))(?=$|[\s'\";|&,)])"),
    re.compile(
        r"((?:[A-Za-z0-9_./\\~-]+[/\\])?(?:wp-config\.php|web\.config|appsettings\.json|"
        r"secrets\.ya?ml|credentials\.json|unattend\.xml|sysprep\.xml|NTDS\.dit))(?=$|[\s'\";|&,)])",
        re.I,
    ),
    re.compile(r"\b(HKLM\\(?:SAM|SECURITY|SYSTEM))\b", re.I),
)

_IGNORED_SECRET_PLACEHOLDERS: Set[str] = {
    "",
    "<redacted>",
    "<ntlm_hash_redacted>",
    "none",
    "null",
}


def obfuscate_secret(secret: str) -> str:
    """Return a masked representation of a password, hash, or token (never raw)."""
    s = (secret or "").strip()
    if not s:
        return ""
    low = s.lower()
    if low in _IGNORED_SECRET_PLACEHOLDERS or "****" in s:
        return s
    if low.startswith("bearer "):
        tok = s.split(" ", 1)[1].strip()
        return f"Bearer {obfuscate_secret(tok)}" if tok else "Bearer ****"
    if low.startswith("basic "):
        tok = s.split(" ", 1)[1].strip()
        return f"Basic {obfuscate_secret(tok)}" if tok else "Basic ****"
    if _RE_NTLM_PAIR.match(s):
        _, nt = s.split(":", 1)
        return f"ntlm:{nt[:4]}****{nt[-4:]}"
    if _RE_NTLM_SINGLE.match(s):
        return f"ntlm:{s[:4]}****{s[-4:]}"
    n = len(s)
    if n == 1:
        return "*"
    if n == 2:
        return "**"
    if n <= 4:
        return f"{s[0]}***"
    if n <= 8:
        return f"{s[:2]}{'*' * (n - 3)}{s[-1]}"
    return f"{s[:2]}{'*' * min(8, n - 4)}{s[-2:]}"


def _clean_cmd_one_line(cmd: str, max_len: int = 2000) -> str:
    s = " ".join((cmd or "").replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    if max_len > 3 and len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def _cred_file_label(path_str: str) -> str:
    p = (path_str or "").strip().strip("'\"")
    if not p:
        return ""
    if p.upper().startswith("HKLM\\"):
        return p
    norm = p.replace("\\", "/").rstrip("/")
    return os.path.basename(norm) or p


def _split_user_pass_at_host(raw: str) -> Tuple[str, str]:
    """Split '[DOMAIN/]user:pass@host' handling '@' inside passwords via rsplit('@', 1)."""
    s = (raw or "").strip().strip("'\"")
    if "@" not in s:
        return "", ""
    creds_part, host_part = s.rsplit("@", 1)
    if not host_part or ":" not in creds_part:
        return "", ""
    user, pw = creds_part.split(":", 1)
    user = user.strip()
    pw = pw.strip()
    if not user or not pw:
        return "", ""
    # Skip URL scheme leftovers or pure numeric user:port strings
    if user.isdigit() and pw.isdigit():
        return "", ""
    return user, pw


def _infer_cred_kind(secret: str, explicit: str = "") -> str:
    if explicit:
        return explicit
    if _RE_NTLM_PAIR.match(secret) or _RE_NTLM_SINGLE.match(secret):
        return "ntlm_hash"
    return "password"


def _is_env_var_ref(val: str) -> bool:
    v = (val or "").strip()
    return v.startswith("$") and len(v) > 1


def extract_pairs_from_text(text: str) -> List[Dict[str, str]]:
    """Extract structured credential items ({username, secret, cred_kind}) from text."""
    s = (text or "")[:_MAX_SCAN_CHARS]
    if not s:
        return []
    out: List[Dict[str, str]] = []
    seen: Set[Tuple[str, str, str]] = set()

    def _add(username: str, secret: str, cred_kind: str = "") -> None:
        u = (username or "").strip().strip("'\"")
        sec = (secret or "").strip().strip("'\"")
        if not u and not sec:
            return
        if _is_env_var_ref(sec):
            return
        kind = _infer_cred_kind(sec, cred_kind)
        if not sec and kind not in ("key_file", "ticket_file", "cred_file", "api_key"):
            return
        key = (u.lower(), sec, kind)
        if key in seen:
            return
        seen.add(key)
        out.append({"username": u, "secret": sec, "cred_kind": kind})

    # 1. URI credentials scheme://user:pass@host
    for m in _RE_URI_CRED.finditer(s):
        u, pw = _split_user_pass_at_host(m.group(1))
        if u and pw:
            _add(u, pw, "password")

    # 2. Impacket / DOMAIN/user:pass@host (handles '@' inside password)
    for pat in (_RE_IMPACKET_INLINE, _RE_IMPACKET_PLAIN, _RE_DOMAIN_SLASH_CRED):
        for m in pat.finditer(s):
            u, pw = _split_user_pass_at_host(m.group(1))
            if u and pw:
                _add(u, pw, "password")

    # 3. smbclient -U user%pass
    for m in _RE_SMBCLIENT_U.finditer(s):
        _add(m.group(1), m.group(2), "password")

    # 4. evil-winrm -u/-p/-H
    for m in _RE_EVIL_WINRM.finditer(s):
        args = m.group(1)
        mu = _RE_FLAG_U_LOWER.search(args) or _RE_FLAG_U_LONG.search(args)
        u = mu.group(1) if mu else ""
        mh = _RE_FLAG_H_UPPER.search(args)
        mp = _RE_FLAG_P_LOWER.search(args) or _RE_FLAG_P_LONG.search(args)
        if mh:
            _add(u, mh.group(1), "ntlm_hash")
        elif mp:
            _add(u, mp.group(1), "password")

    # 5. nxc / netexec / crackmapexec -u/-p/-H
    for m in _RE_NXC.finditer(s):
        args = m.group(1)
        mu = _RE_FLAG_U_LOWER.search(args) or _RE_FLAG_U_LONG.search(args)
        u = mu.group(1) if mu else ""
        mh = _RE_FLAG_H_UPPER.search(args)
        mp = _RE_FLAG_P_LOWER.search(args) or _RE_FLAG_P_LONG.search(args)
        if mh:
            _add(u, mh.group(1), "ntlm_hash")
        elif mp:
            _add(u, mp.group(1), "password")

    # 6. sqlcmd / osql / bcp -U/-P (and SQLCMDPASSWORD= below)
    for m in _RE_SQLCMD.finditer(s):
        args = m.group(1)
        mu = _RE_FLAG_U_UPPER.search(args)
        mp = _RE_FLAG_P_UPPER.search(args)
        if mp:
            _add(mu.group(1) if mu else "", mp.group(1), "password")

    # 7. mysql / mariadb -u/-p<pw> or --password (ignore capital -P port and space-separated `-p <db>` interactive prompt!)
    for m in _RE_MYSQL.finditer(s):
        args = m.group(1)
        mu = _RE_FLAG_U_LOWER.search(args) or _RE_FLAG_U_LONG.search(args)
        u = mu.group(1) if mu else ""
        mp_long = _RE_FLAG_P_LONG.search(args)
        mp_att = _RE_FLAG_P_ATTACHED.search(args)
        if mp_long:
            _add(u, mp_long.group(1), "password")
        elif mp_att:
            pw_att = next(g for g in mp_att.groups() if g is not None)
            _add(u, pw_att, "password")

    # 8. psql PGPASSWORD=... -U ...
    for m in _RE_PSQL.finditer(s):
        args = m.group(1)
        mu = _RE_FLAG_U_UPPER.search(args) or _RE_FLAG_U_LONG.search(args)
        mp_env = re.search(r"\bPGPASSWORD=(['\"]?)([^\s'\";|&]+)\1", s)
        if mp_env:
            _add(mu.group(1) if mu else "", mp_env.group(2), "password")

    # 9. ldapsearch -D bind_dn -w pass
    for m in _RE_LDAPSEARCH.finditer(s):
        args = m.group(1)
        md = _RE_FLAG_D_UPPER.search(args)
        mw = _RE_FLAG_W_LOWER.search(args)
        if mw:
            _add(md.group(1) if md else "", mw.group(1), "password")

    # 10. xfreerdp / rdesktop /u: /p: /pth:
    for m in _RE_RDP.finditer(s):
        args = m.group(1)
        mu = _RE_RDP_U.search(args)
        u = mu.group(1) if mu else ""
        mpth = _RE_RDP_PTH.search(args)
        mp = _RE_RDP_P.search(args)
        if mpth:
            _add(u, mpth.group(1), "ntlm_hash")
        elif mp:
            _add(u, mp.group(1), "password")

    # 11. sshpass -p PASS ... user@host or -l user
    for m in _RE_SSHPASS.finditer(s):
        args = m.group(1)
        mp = _RE_FLAG_P_LOWER.search(args)
        pw_val = mp.group(1) if mp else ""
        if not pw_val:
            mp_att = _RE_FLAG_P_ATTACHED.search(args)
            if mp_att:
                pw_val = next(g for g in mp_att.groups() if g is not None)
        if pw_val:
            ml = _RE_FLAG_L_LOWER.search(args)
            mu_at = _RE_USER_AT_HOST.search(args)
            u = ml.group(1) if ml else (mu_at.group(1) if mu_at else "")
            _add(u, pw_val, "password")

    # 12. curl -u user:pass
    for m in _RE_CURL.finditer(s):
        for cm in _RE_CURL_U.finditer(m.group(1)):
            _add(cm.group(1), cm.group(2), "password")

    # 13. redis-cli -a PASS
    for m in _RE_REDIS.finditer(s):
        args = m.group(1)
        ma = _RE_FLAG_A_LOWER.search(args)
        if ma:
            mu = _RE_FLAG_U_LONG.search(args)
            _add(mu.group(1) if mu else "", ma.group(1), "password")

    # 14. Connection strings User ID=...;Password=...
    m_cpwd = _RE_CONN_STR_PWD.search(s)
    if m_cpwd:
        m_cusr = _RE_CONN_STR_USER.search(s)
        _add(m_cusr.group(1) if m_cusr else "", m_cpwd.group(1), "password")

    # 15. Env vars (PGPASSWORD, MYSQL_PWD, SQLCMDPASSWORD, API_KEY, ...)
    env_user = ""
    mu_env = _RE_ENV_USER.search(s)
    if mu_env:
        env_user = mu_env.group(3)
    for m in _RE_ENV_SECRET.finditer(s):
        env_name = m.group(1).upper()
        val = m.group(3)
        u_for_env = ""
        if env_name == "PGPASSWORD":
            mu_psql = _RE_FLAG_U_UPPER.search(s)
            u_for_env = mu_psql.group(1) if mu_psql else env_user
        elif env_name == "MYSQL_PWD":
            mu_my = _RE_FLAG_U_LOWER.search(s)
            u_for_env = mu_my.group(1) if mu_my else env_user
        elif env_name == "SQLCMDPASSWORD":
            mu_sql = _RE_FLAG_U_UPPER.search(s)
            u_for_env = mu_sql.group(1) if mu_sql else env_user
        elif env_name in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "API_KEY", "API_TOKEN", "AUTH_TOKEN", "SECRET_KEY", "TOKEN"):
            u_for_env = env_user if env_name == "AWS_SECRET_ACCESS_KEY" else env_name
        else:
            u_for_env = env_user
        kind = "api_key" if env_name in ("AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "API_KEY", "API_TOKEN", "AUTH_TOKEN", "SECRET_KEY", "TOKEN") else "password"
        _add(u_for_env, val, kind)

    # 16. Authorization headers (Bearer / Basic)
    for m in _RE_AUTH_BEARER.finditer(s):
        _add("Bearer", f"Bearer {m.group(1)}", "bearer_token")
    for m in _RE_AUTH_BASIC.finditer(s):
        b64_val = m.group(1)
        decoded_ok = False
        try:
            raw_b = base64.b64decode(b64_val + "=" * (-len(b64_val) % 4))
            dec_s = raw_b.decode("utf-8")
            if ":" in dec_s and all(32 <= ord(ch) < 127 for ch in dec_s):
                bu, bp = dec_s.split(":", 1)
                if bu or bp:
                    _add(bu, bp, "basic_auth")
                    decoded_ok = True
        except Exception:
            decoded_ok = False
        if not decoded_ok:
            _add("Basic", f"Basic {b64_val}", "basic_auth")

    # 17. API Key headers & AWS access key IDs (skip blank-secret dup if already paired above)
    for m in _RE_API_KEY_HDR.finditer(s):
        _add(m.group(1), m.group(2), "api_key")
    existing_users = {item["username"].lower() for item in out if item.get("username")}
    for m in _RE_AWS_KEY_ID.finditer(s):
        if m.group(1).lower() not in existing_users:
            _add(m.group(1), "", "api_key")

    # 18. Generic --password when no tool-specific rule caught it
    if not out:
        mp_gen = _RE_FLAG_P_LONG.search(s)
        if mp_gen:
            mu_gen = _RE_FLAG_U_LOWER.search(s) or _RE_FLAG_U_UPPER.search(s) or _RE_FLAG_U_LONG.search(s)
            _add(mu_gen.group(1) if mu_gen else "", mp_gen.group(1), "password")

    # 19. SSH identity key files (-i <keyfile>)
    for m in _RE_SSH_KEY_FLAG.finditer(s):
        kf = _cred_file_label(m.group(1))
        if kf:
            _add(kf, "", "key_file")

    # 20. Kerberos ticket files (KRB5CCNAME= / *.ccache / *.kirbi)
    for m in _RE_KRB5CCNAME.finditer(s):
        tf = _cred_file_label(m.group(1))
        if tf:
            _add(tf, "", "ticket_file")
    for m in _RE_TICKET_FILE.finditer(s):
        tf = _cred_file_label(m.group(1))
        if tf:
            _add(tf, "", "ticket_file")

    return out


def extract_cred_files_from_text(text: str) -> List[str]:
    """Extract notable credential/secret file paths referenced in event text."""
    s = (text or "")[:_MAX_SCAN_CHARS]
    if not s:
        return []
    hits: List[str] = []
    seen: Set[str] = set()
    for pat in _CRED_FILE_PATTERNS:
        for m in pat.finditer(s):
            val = m.group(1).strip().strip("'\"`(),;<>")
            if not val:
                continue
            low = val.lower()
            # Skip obvious non-file substrings (e.g. URL scheme or lone dot)
            if low in (".", "..") or low.endswith(".pub"):
                continue
            if low not in seen:
                seen.add(low)
                hits.append(val)
    return hits


def _redact_secrets_in_text(text: str, raw_secrets: Sequence[str]) -> str:
    """Replace extracted raw secrets inside command snippets with obfuscated versions."""
    if not text or not raw_secrets:
        return text
    out = text
    # Longest first so partial secrets don't shadow full values.
    uniq = sorted({s for s in raw_secrets if s and len(s) >= 2}, key=len, reverse=True)
    for sec in uniq:
        if sec in out:
            obf = obfuscate_secret(sec)
            out = out.replace(sec, obf)
        # Also handle raw token without "Bearer "/"Basic " prefix
        for pfx in ("Bearer ", "Basic "):
            if sec.lower().startswith(pfx.lower()):
                inner = sec.split(" ", 1)[1].strip()
                if len(inner) >= 4 and inner in out:
                    out = out.replace(inner, obfuscate_secret(inner))
    return out


def collect_raw_secrets(text: str) -> List[str]:
    """Collect raw secrets and reversible Authorization: Basic tokens from text for redaction."""
    s = (text or "")[:_MAX_SCAN_CHARS]
    if not s:
        return []
    secrets = [bm.group(1) for bm in _RE_AUTH_BASIC.finditer(s)]
    for item in extract_pairs_from_text(s):
        sec = item.get("secret")
        if sec:
            secrets.append(sec)
    return secrets


def redact_command_secrets(text: str, *, extra_source: str = "") -> str:
    """Redact all extracted secrets (including raw Authorization: Basic base64) in text."""
    if not text:
        return text
    secrets = collect_raw_secrets(text)
    if extra_source and extra_source != text:
        secrets.extend(collect_raw_secrets(extra_source))
    return _redact_secrets_in_text(text, secrets)


def extract_connection_credentials(
    text: str,
    decoded_text: str = "",
    *,
    obfuscate: bool = True,
) -> str:
    """Return a concise semicolon-joined summary of credentials seen on a connection."""
    variants = [text or ""]
    if (decoded_text or "").strip() and (decoded_text or "").strip() != (text or "").strip():
        variants.append(decoded_text)

    parts: List[str] = []
    seen: Set[str] = set()
    has_explicit = False
    for v in variants:
        for item in extract_pairs_from_text(v):
            u = item["username"]
            sec = item["secret"]
            kind = item["cred_kind"]
            disp_sec = obfuscate_secret(sec) if (obfuscate and sec) else sec
            if kind == "key_file":
                tok = f"key:{u}"
            elif kind == "ticket_file":
                tok = f"ticket:{u}"
            elif kind == "api_key" and not sec:
                tok = u
            elif u and disp_sec:
                tok = f"{u}:{disp_sec}"
            elif disp_sec:
                tok = disp_sec
            else:
                tok = u
            if tok and tok not in seen:
                seen.add(tok)
                parts.append(tok)
                has_explicit = True
    if not has_explicit:
        for v in variants:
            for fp in extract_cred_files_from_text(v):
                lbl = _cred_file_label(fp)
                tok = f"file:{lbl}" if lbl else ""
                if tok and tok not in seen:
                    seen.add(tok)
                    parts.append(tok)
    return "; ".join(parts)


def extract_credential_records(
    events: Sequence[Dict[str, object]],
    *,
    unique: bool = False,
) -> List[Dict[str, object]]:
    """Build credential scope rows (file-only accesses place filename in username)."""
    rows: List[Dict[str, object]] = []
    seen_occ: Set[Tuple[int, str, str, str]] = set()

    for ev in events:
        eid = int(ev.get("id") or 0)
        ts = str(ev.get("ts") or "")
        src_host = str(ev.get("host") or "")
        src_name = str(ev.get("source") or "")
        file_p = str(ev.get("file") or "")
        line_no = ev.get("line_no", "")
        raw_text = str(ev.get("text") or "")
        dec_text = str(ev.get("decoded_text") or "")

        variants = [raw_text]
        if dec_text.strip() and dec_text.strip() != raw_text.strip():
            variants.append(dec_text)

        ev_pairs: List[Tuple[str, str, str, str]] = []
        raw_secrets: List[str] = []
        pair_file_labels: Set[str] = set()
        decoded_basic_users: Set[str] = set()
        for v in variants:
            # Redact raw reversible Authorization: Basic <b64> tokens in command snippets.
            for bm in _RE_AUTH_BASIC.finditer(v):
                raw_secrets.append(bm.group(1))
            for it in extract_pairs_from_text(v):
                u = it["username"]
                sec = it["secret"]
                kind = it["cred_kind"]
                if kind == "basic_auth" and u == "Basic" and sec.lower().startswith("basic ") and decoded_basic_users:
                    continue
                if kind == "basic_auth" and u and u != "Basic":
                    decoded_basic_users.add(u.lower())
                if sec:
                    raw_secrets.append(sec)
                if kind in ("key_file", "ticket_file") and u:
                    pair_file_labels.add(u.lower())
                ev_pairs.append((u, obfuscate_secret(sec) if sec else "", kind, v))

        # File-only rule: emit filename in `username` with blank `obfuscated_password`.
        if not any(kind not in ("key_file", "ticket_file") for _, _, kind, _ in ev_pairs):
            for v in variants:
                for fp in extract_cred_files_from_text(v):
                    lbl = _cred_file_label(fp)
                    if not lbl or lbl.lower() in pair_file_labels:
                        continue
                    pair_file_labels.add(lbl.lower())
                    ev_pairs.append((lbl, "", "cred_file", v))

        if not ev_pairs:
            continue

        file_base = os.path.basename(file_p.replace("\\", "/")) if file_p else ""
        if file_base and str(line_no) != "":
            loc_part = f"{file_base}:{line_no}"
        elif file_base:
            loc_part = file_base
        else:
            loc_part = src_name

        for u, obf_pw, kind, v_txt in ev_pairs:
            sig = (eid, u.lower(), obf_pw, kind)
            if sig in seen_occ:
                continue
            seen_occ.add(sig)
            safe_cmd = _redact_secrets_in_text(_clean_cmd_one_line(v_txt, 2000), raw_secrets)
            safe_sum = _clean_cmd_one_line(safe_cmd, 140)
            where_parts = [p for p in (src_host, loc_part, safe_sum) if p]
            where_seen = " | ".join(where_parts)
            rows.append(
                {
                    "ts": ts,
                    "username": u,
                    "obfuscated_password": obf_pw,
                    "where_seen": where_seen,
                    "cred_kind": kind,
                    "source_host": src_host,
                    "source": src_name,
                    "file": file_p,
                    "line_no": line_no,
                    "command": safe_cmd,
                }
            )

    rows.sort(key=lambda r: (str(r["ts"] or "9999"), str(r["source_host"]).lower(), str(r["username"]).lower()))
    if not unique:
        return rows

    agg: Dict[Tuple[str, str, str], Dict[str, object]] = {}
    for r in rows:
        key = (str(r["username"]).lower(), str(r["obfuscated_password"]), str(r["source_host"]).lower())
        rec = agg.get(key)
        if rec is None:
            rec = {
                "first_seen": str(r["ts"] or ""),
                "last_seen": str(r["ts"] or ""),
                "hit_count": 0,
                "username": str(r["username"]),
                "obfuscated_password": str(r["obfuscated_password"]),
                "where_seen": str(r["where_seen"]),
                "cred_kind": str(r["cred_kind"]),
                "source_host": str(r["source_host"]),
                "sample_command": str(r["command"]),
            }
            agg[key] = rec
        rec["hit_count"] = int(rec["hit_count"]) + 1  # type: ignore[arg-type]
        ts_s = str(r["ts"] or "")
        if ts_s:
            if not rec["first_seen"] or ts_s < str(rec["first_seen"]):
                rec["first_seen"] = ts_s
            if not rec["last_seen"] or ts_s > str(rec["last_seen"]):
                rec["last_seen"] = ts_s
        if not rec["where_seen"] and r["where_seen"]:
            rec["where_seen"] = str(r["where_seen"])
        if not rec["sample_command"] and r["command"]:
            rec["sample_command"] = str(r["command"])

    out_u = list(agg.values())
    out_u.sort(
        key=lambda r: (
            -int(r["hit_count"]),  # type: ignore[arg-type]
            str(r["source_host"]).lower(),
            str(r["username"]).lower(),
        )
    )
    return out_u
