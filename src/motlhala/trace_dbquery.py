"""Database query, interpreter, and SQL de-concatenation analyzer.

Extracts:
1. CLI DB interpreters and scripting/driver APIs (``psql``, ``mysql``,
   ``mariadb``, ``sqlcmd``, ``sqlite3``, ``sqlplus``, ``mongosh``, ``redis-cli``,
   ``Invoke-Sqlcmd``, ``SqlCommand``, ``cursor.execute``, ``mysqli_query``, etc.).
2. SQL syntax matches across DFIR categories (OS exec / file R/W, account &
   privileges, schema/DB recon, data read/exfil, data modify/DDL, DB client).
3. Concatenated & obfuscated queries — both intra-event (string ``+``/``.``/
   ``||``/adjacent literals, ``CONCAT(...)``, ``CHAR()``/``CHR()``/hex ``0x...``,
   inline shell/PS/T-SQL variable assembly, PowerShell backticks) and cross-event
   (multi-event variable accumulation, staged ``.sql`` files, consecutive
   multi-line SQL fragments), scanning both raw and Base64-decoded text.
"""

from __future__ import annotations

import re
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .trace_rules import SEVERITY_RANK

_MAX_SCAN_CHARS = 16_000
_CROSS_EVENT_WINDOW_SEC = 1800.0
_MULTILINE_WINDOW_SEC = 10.0
_MAX_MULTILINE_SPAN = 8

_CATEGORY_META: Tuple[Tuple[str, str], ...] = (
    ("rce_os", "OS Exec / File R/W"),
    ("priv_account", "Account & Privs"),
    ("schema_recon", "Schema / DB Recon"),
    ("data_extract", "Data Read / Exfil"),
    ("data_modify", "Data Modify / DDL"),
    ("db_client", "DB Client / CLI"),
)
_CATEGORY_LABEL: Dict[str, str] = dict(_CATEGORY_META)

# ----------------------------------------------------------------------
# Interpreter / driver / engine detection
# ----------------------------------------------------------------------

_CLI_INTERPRETERS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("mssqlclient.py", "mssql", re.compile(r"\bmssqlclient\.py\b", re.I)),
    ("mysqldump", "mysql", re.compile(r"\bmysqldump\b", re.I)),
    ("pg_dump", "postgres", re.compile(r"\bpg_dump(?:all)?\b", re.I)),
    ("psql", "postgres", re.compile(r"\bpsql\b", re.I)),
    ("mariadb", "mysql", re.compile(r"\bmariadb\b", re.I)),
    ("mysql", "mysql", re.compile(r"\bmysql\b", re.I)),
    ("sqlcmd", "mssql", re.compile(r"(?<![A-Za-z0-9_-])sqlcmd\b", re.I)),
    ("sqlite3", "sqlite", re.compile(r"\bsqlite3\b", re.I)),
    ("sqlplus", "oracle", re.compile(r"\bsqlplus\b", re.I)),
    ("osql", "mssql", re.compile(r"\bosql\b", re.I)),
    ("tsql", "mssql", re.compile(r"\btsql\b", re.I)),
    ("isql", "sql", re.compile(r"\bisql\b", re.I)),
    ("bcp", "mssql", re.compile(r"\bbcp\b", re.I)),
    ("mongosh", "mongodb", re.compile(r"\bmongosh\b", re.I)),
    ("mongo", "mongodb", re.compile(r"\bmongo\b", re.I)),
    ("redis-cli", "redis", re.compile(r"\bredis-cli\b", re.I)),
    ("cqlsh", "sql", re.compile(r"\bcqlsh\b", re.I)),
    ("clickhouse-client", "sql", re.compile(r"\bclickhouse-client\b", re.I)),
    ("duckdb", "sql", re.compile(r"\bduckdb\b", re.I)),
    ("snowsql", "sql", re.compile(r"\bsnowsql\b", re.I)),
)

_API_INTERPRETERS: Tuple[Tuple[str, str, re.Pattern[str]], ...] = (
    ("Invoke-Sqlcmd", "mssql", re.compile(r"\bInvoke-Sqlcmd\b", re.I)),
    ("SqlCommand", "mssql", re.compile(r"\bSqlCommand\b", re.I)),
    ("SqlConnection", "mssql", re.compile(r"\bSqlConnection\b", re.I)),
    ("MySqlCommand", "mysql", re.compile(r"\bMySqlCommand\b", re.I)),
    ("NpgsqlCommand", "postgres", re.compile(r"\bNpgsqlCommand\b", re.I)),
    ("OdbcCommand", "sql", re.compile(r"\bOdbcCommand\b", re.I)),
    ("OleDbCommand", "sql", re.compile(r"\bOleDbCommand\b", re.I)),
    ("psycopg2", "postgres", re.compile(r"\bpsycopg2?\b", re.I)),
    ("pymysql", "mysql", re.compile(r"\bpymysql\b", re.I)),
    ("pyodbc", "sql", re.compile(r"\bpyodbc\b", re.I)),
    ("pymssql", "mssql", re.compile(r"\bpymssql\b", re.I)),
    ("sqlite3.connect", "sqlite", re.compile(r"\bsqlite3\.connect\b", re.I)),
    ("mysqli_query", "mysql", re.compile(r"\bmysqli?_query\b", re.I)),
    ("pg_query", "postgres", re.compile(r"\bpg_query(?:_params)?\b", re.I)),
    ("PDO", "sql", re.compile(r"\bnew\s+PDO\s*\(", re.I)),
    ("executescript", "sql", re.compile(r"\.executescript\s*\(", re.I)),
    ("executemany", "sql", re.compile(r"\.executemany\s*\(", re.I)),
    ("cursor.execute", "sql", re.compile(r"\b(?:cur|cursor)\d*\.execute\s*\(", re.I)),
    ("conn.execute", "sql", re.compile(r"\b(?:conn|cnx|db|dbh)\.execute\s*\(", re.I)),
    ("pool.query", "sql", re.compile(r"\b(?:pool|client|connection)\.query\s*\(", re.I)),
    ("executeQuery", "sql", re.compile(r"\b(?:Statement\.)?executeQuery\s*\(", re.I)),
    ("prepareStatement", "sql", re.compile(r"\bprepareStatement\s*\(", re.I)),
)

# ----------------------------------------------------------------------
# SQL keyword / dialect / metadata regexes
# ----------------------------------------------------------------------

_RE_SQL_KW_HINT = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|UNION|DROP|ALTER|CREATE|GRANT|TRUNCATE|"
    r"BACKUP|COPY|LOAD_FILE|OUTFILE|DUMPFILE|XP_CMDSHELL|SP_OACREATE|"
    r"SP_ADDSRVROLEMEMBER|INFORMATION_SCHEMA|PG_CATALOG|PG_SHADOW|PG_AUTHID|"
    r"SQLITE_MASTER|SYS\.DATABASES|SYS\.TABLES|MYSQL\.USER|PRAGMA|SHOW\s+DATABASES|"
    r"SHOW\s+TABLES|SHOW\s+GRANTS|SHOW\s+USERS|SHOW\s+COLUMNS|FROM|WHERE|EXEC)\b",
    re.I,
)

_RE_RCE_OS = re.compile(
    r"\bxp_cmdshell\b"
    r"|\bsp_oacreate\b"
    r"|\bcopy\b[^\n;]{1,180}\b(?:from|to)\s+program\b"
    r"|\binto\s+(?:outfile|dumpfile)\b"
    r"|\bload_file\s*\("
    r"|\bpg_(?:read_file|read_binary_file|ls_dir|execute_server_program)\s*\("
    r"|\bload\s+data\s+(?:local\s+)?infile\b"
    r"|\bsqlite3\b[^\n;]{0,80}\s\.shell\b",
    re.I,
)

_RE_PRIV_ACCOUNT = re.compile(
    r"\b(?:create|alter|drop)\s+(?:user|role|login)\b"
    r"|\bgrant\s+(?:all|select|insert|update|delete|execute|super|sysadmin|dba|usage|[a-z_,\s]{1,60})\s+(?:on\b|to\b)"
    r"|\bsp_addsrvrolemember\b"
    r"|\bsp_addlogin\b"
    r"|\b(?:mysql\.user|pg_shadow|pg_authid|sys\.sql_logins|sys\.server_principals)\b"
    r"|\bidentified\s+by\b",
    re.I,
)

_RE_SCHEMA_RECON = re.compile(
    r"\binformation_schema\b"
    r"|\bpg_catalog\b"
    r"|\bsys\.(?:databases|tables|columns|objects|schemas|users)\b"
    r"|\bsqlite_master\b"
    r"|\bshow\s+(?:full\s+)?(?:databases|tables|grants|users|columns|schemas|processlist|variables)\b"
    r"|@@version\b"
    r"|\bversion\s*\(\s*\)"
    r"|\bcurrent_user\b"
    r"|\bcurrent_database\s*\(\s*\)"
    r"|\buser\s*\(\s*\)"
    r"|\bsession_user\b"
    r"|\bsystem_user\b"
    r"|\bpragma\s+[a-z_]+"
    r"|(?:\s|^)(?:\\dt|\\du|\\dn|\\l|\\df)(?:\s|$|\"|')"
    r"|\bsqlite3\b[^\n;]{0,80}\s\.(?:tables|schema|databases|dump)\b",
    re.I,
)

_RE_UNION_SELECT = re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I)

_RE_SELECT_FROM = re.compile(
    r"\bselect\s+(?:distinct\s+)?(?:top\s+\d+\s+)?"
    r"(\*|count\s*\([^)]{0,40}\)|[A-Za-z0-9_.*`\"\[\],()\s:=']{1,160}?)"
    r"\s+from\s+"
    r"([`\"\[\]]?[A-Za-z_][A-Za-z0-9_$.`\"\[\]]*)",
    re.I,
)
_RE_SELECT_FUNC = re.compile(
    r"\bselect\s+(?:@@[a-z_]+|[a-z_][a-z0-9_]*\s*\([^)]{0,80}\))",
    re.I,
)
_RE_COPY_TO = re.compile(r"\bcopy\s+[A-Za-z0-9_.\"`\[\]() ,]{1,120}\s+(?:to|from)\s+", re.I)
_RE_BACKUP_DB = re.compile(r"\bbackup\s+(?:database|log)\s+[A-Za-z0-9_.\"`\[\]]+", re.I)
_RE_INSERT = re.compile(r"\binsert\s+(?:ignore\s+|or\s+replace\s+)?into\s+[`\"\[\]]?[A-Za-z_][A-Za-z0-9_$.`\"\[\]]*", re.I)
_RE_UPDATE_SET = re.compile(
    r"\bupdate\s+(?:low_priority\s+|ignore\s+)?([`\"\[\]]?[A-Za-z_][A-Za-z0-9_$.`\"\[\]]*)\s+set\s+([A-Za-z_][A-Za-z0-9_.]*)\s*=",
    re.I,
)
_RE_DELETE_FROM = re.compile(
    r"\bdelete\s+from\s+([`\"\[\]]?[A-Za-z_][A-Za-z0-9_$.`\"\[\]]*)",
    re.I,
)
_RE_DDL = re.compile(
    r"\b(?:drop|truncate)\s+(?:table|database|schema|view|trigger|procedure|function)\s+(?:if\s+exists\s+)?[`\"\[\]]?[A-Za-z_][A-Za-z0-9_$.`\"\[\]]*"
    r"|\b(?:create|alter)\s+(?:temp(?:orary)?\s+)?(?:table|database|schema|view|trigger|procedure|function)\s+(?:if\s+not\s+exists\s+)?[`\"\[\]]?[A-Za-z_][A-Za-z0-9_$.`\"\[\]]*",
    re.I,
)
_RE_CRED_TABLE = re.compile(
    r"\b(?:users?|admin_users|accounts?|credentials?|creds?|passwords?|secrets?|tokens?|api_keys?|sessions?|shadow|pg_shadow|pg_authid|mysql\.user|sql_logins|customers?|payments?|cards?|ssn)\b",
    re.I,
)
_RE_SQL_CLIENT_HINT = re.compile(
    r"(?:\b-c\b|\b-e\b|\b-Q\b|\b-Query\b|\b-f\b|\b-i\b|\b-h\b|\b--host\b|\b-U\b|\b-u\b|\b--user\b|\b-d\b|\b--dbname\b|\b-D\b|\b-Database\b|\b-S\b|\b-ServerInstance\b|\.sql\b|\.db\b|\.sqlite\b|postgres(?:ql)?://|mysql://|mssql://)",
    re.I,
)

# Prose false-positive guards
_PROSE_SELECT_OBJ = re.compile(r"^(?:the|a|an|this|that|your|our|any|some|all\s+of|item|option|file|config|row|rows|entry|entries|one|button|menu)\b", re.I)
_PROSE_DELETE_TAIL = {"cache", "disk", "memory", "queue", "buffer", "history", "inbox", "folder", "directory", "screen", "list", "clipboard", "temp", "tmp"}
_RE_STRONG_SQL_TAIL = re.compile(
    r"\bwhere\s+(?:not\s+)?[`\"\[\]]?[A-Za-z_][A-Za-z0-9_.`\"\[\]]*\s*(?:=|!=|<>|<=?|>=?|\blike\b|\bilike\b|\bin\s*\(|\bis\s+(?:not\s+)?null\b|\bbetween\b)"
    r"|\b(?:inner|left|right|full|cross)?\s*join\s+[`\"\[\]]?[A-Za-z_]"
    r"|\b(?:group|order)\s+by\b"
    r"|\blimit\s+\d+\b"
    r"|\bunion\s+(?:all\s+)?select\b"
    r"|\bhaving\b"
    r"|\binto\s+(?:outfile|dumpfile)\b"
    r"|;",
    re.I,
)

# Table extraction
_SQL_TABLE_STOP: Set[str] = {
    "select", "from", "where", "and", "or", "not", "in", "is", "null", "as",
    "on", "by", "set", "into", "values", "table", "database", "schema", "view",
    "temp", "temporary", "exists", "if", "dual", "disk", "memory", "cache",
    "queue", "buffer", "file", "stdin", "stdout", "program", "local", "the",
    "a", "an", "this", "that", "your", "our", "all", "distinct", "top", "limit",
}
_RE_TABLE_REF = re.compile(
    r"\b(?:from|join|into|update|table)\s+(?:if\s+(?:not\s+)?exists\s+)?([`\"\[\]]?[A-Za-z_][A-Za-z0-9_$.`\"\[\]]*)",
    re.I,
)

# Connection target metadata extraction
_RE_DB_URI = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mariadb|mssql|sqlserver|mongodb(?:\+srv)?|redis|rediss)://(?:([^:/@\s]+)(?::([^@\s]*))?@)?([A-Za-z0-9._\-\[\]]+)(?::(\d{1,5}))?(?:/([A-Za-z0-9_.-]+))?",
    re.I,
)
_RE_DB_HOST_FLAG = re.compile(
    r"(?:(?<!\S)(?:-h|-S)|--host|--server|-ServerInstance)(?:=|\s+)['\"]?([A-Za-z0-9._\-\\]+(?:[,:]\d{1,5})?)['\"]?"
    r"|\b(?:Server|Data\s+Source|Host)\s*=\s*['\"]?([A-Za-z0-9._\-\\]+(?:[,:]\d{1,5})?)",
    re.I,
)
_RE_DB_NAME_FLAG = re.compile(
    r"(?:(?<!\S)(?:-d|-D)|--dbname|-Database)(?:=|\s+)['\"]?([A-Za-z0-9_.-]+)['\"]?"
    r"|\b(?:Database|Initial\s+Catalog)\s*=\s*['\"]?([A-Za-z0-9_.-]+)"
    r"|\bUSE\s+[`\"\[\]]?([A-Za-z_][A-Za-z0-9_-]*)[`\"\[\]]?\s*(?:;|$)",
    re.I,
)
_RE_DB_USER_FLAG = re.compile(
    r"(?:(?<!\S)(?:-U|-u)|--user|-Username)(?:=|\s+)['\"]?([A-Za-z0-9_.\\-]+)['\"]?"
    r"|\b(?:User\s+ID|UID|Username)\s*=\s*['\"]?([A-Za-z0-9_.\\-]+)",
    re.I,
)
_RE_DB_ENV_CRED = re.compile(r"\b((?:PGPASSWORD|MYSQL_PWD|SQLCMDPASSWORD|REDISCLI_AUTH)\s*=\s*(?:'[^']*'|\"[^\"]*\"|[^\s;&|]+))", re.I)
_RE_MYSQL_SHORT_PASS = re.compile(r"(?<!\S)(-p[^\s'\";&|]{1,})")
_RE_SQLCMD_PASS = re.compile(r"(?<!\S)(-P\s+(?:'[^']+'|\"[^\"]+\"|[^\s;&|]+))")
_RE_REDIS_PASS = re.compile(r"(?<!\S)((?:-a|--pass)\s+(?:'[^']+'|\"[^\"]+\"|[^\s;&|]+))", re.I)
_RE_GENERIC_PASS_FLAG = re.compile(r"(--password(?:=|\s+)(?:'[^']+'|\"[^\"]+\"|[^\s;&|]+))", re.I)
_RE_CONNSTR_PWD = re.compile(r"\b((?:Password|Pwd|Passwd)\s*=\s*(?:'[^']+'|\"[^\"]+\"|[^\s;,\"'&|]+))", re.I)
_RE_GENERIC_PORT_FLAG = re.compile(r"(?:--port(?:=|\s+)|\bPort\s*=\s*)['\"]?(\d{1,5})['\"]?", re.I)
_RE_LOWER_P_PORT = re.compile(r"(?<!\S)-p\s*(\d{1,5})\b")
_RE_UPPER_P_PORT = re.compile(r"(?<!\S)-P\s*(\d{1,5})\b")
_RE_MSSQLCLIENT_ARG = re.compile(r"\bmssqlclient\.py\b\s+([^\n;|&]+)", re.I)

# ----------------------------------------------------------------------
# Intra-event de-concatenation & obfuscation patterns
# ----------------------------------------------------------------------

# Chain of 2+ quoted string literals joined by +, ., ||, or adjacent whitespace
_Q_LIT = r"(?:\"[^\"\\]*(?:\\.[^\"\\]*)*\"|'[^'\\]*(?:\\.[^'\\]*)*')"
_RE_CONCAT_OP_CHAIN = re.compile(rf"({_Q_LIT}(?:\s*(?:\+|\|\||\.)\s*{_Q_LIT})+)")
_RE_CONCAT_ADJ_CHAIN = re.compile(rf"({_Q_LIT}(?:[ \t]+{_Q_LIT})+)")
_RE_SINGLE_LIT = re.compile(r"\"([^\"\\]*(?:\\.[^\"\\]*)*)\"|'([^'\\]*(?:\\.[^'\\]*)*)'")

# SQL CONCAT('a','b',...)
_RE_SQL_CONCAT_FN = re.compile(
    rf"\bCONCAT(?:_WS)?\s*\(\s*({_Q_LIT}(?:\s*,\s*{_Q_LIT})+)\s*\)",
    re.I,
)

# CHAR(83,69,...) / CHR(83)||CHR(69)... / 0x53454c454354...
_RE_SQL_CHAR_FN = re.compile(r"\b(?:CHAR|NCHAR|CHR)\s*\(\s*(\d{1,3}(?:\s*,\s*\d{1,3}){3,})\s*\)", re.I)
_RE_SQL_CHR_CHAIN = re.compile(r"(\b(?:CHAR|CHR)\s*\(\s*\d{1,3}\s*\)(?:\s*(?:\+|\|\|)\s*(?:CHAR|CHR)\s*\(\s*\d{1,3}\s*\)){3,})", re.I)
_RE_SINGLE_CHR = re.compile(r"\b(?:CHAR|CHR)\s*\(\s*(\d{1,3})\s*\)", re.I)
_RE_HEX_SQL = re.compile(r"\b0x([0-9a-fA-F]{12,})\b")

# PowerShell intra-word backtick obfuscation (e.g. S`EL`EC`T, x`p_cmd`shell)
_RE_PS_BACKTICK_WORD = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*(?:`[A-Za-z0-9_]+)+)\b")

# Inline / cross-event variable assignment patterns
_RE_SH_VAR_ASSIGN = re.compile(
    r"(?:^|[;&\n\s])(?:export\s+|local\s+)?([A-Za-z_][A-Za-z0-9_]{0,24})(\+?=)\s*(?:\"([^\"\r\n]{1,500})\"|'([^'\r\n]{1,500})')"
)
_RE_PS_VAR_ASSIGN = re.compile(
    r"(?:^|[;\n\s])\$([A-Za-z_][A-Za-z0-9_]{0,24})\s*(\+?=)\s*(?:\"([^\"\r\n]{1,500})\"|'([^'\r\n]{1,500})')"
)
_RE_TSQL_VAR_ASSIGN = re.compile(
    r"\b(?:SET|SELECT)\s+(@[A-Za-z_][A-Za-z0-9_]{0,24})\s*(\+?=)\s*([^\n;]{1,500})",
    re.I,
)
_RE_VAR_REF_SH = re.compile(r"\$\{?([A-Za-z_][A-Za-z0-9_]{0,24})\}?")
_RE_VAR_REF_PY = re.compile(r"\bexecute(?:many|script)?\s*\(\s*([A-Za-z_][A-Za-z0-9_]{0,24})\b|\bEXEC\s*\(\s*(@[A-Za-z_][A-Za-z0-9_]{0,24})\s*\)", re.I)
_RE_EXEC_ARG = re.compile(r"(?:(?<!\S)(?:-c|-e|-Q)|-Query)(?:=|\s+)(?:\"([^\"]*)\"|'([^']*)')", re.I)

# Staged .sql file writes / reads
_RE_SQL_FILE_WRITE = re.compile(
    r"\b(?:echo|printf)(?:\s+-[neE]+)*\s+(?:\"([^\"\r\n]{1,500})\"|'([^'\r\n]{1,500})'|([^\s;&|>]{1,200}))\s*(>>|>)\s*['\"]?([^\s'\";&|]+\.sql)['\"]?",
    re.I,
)
_RE_SQL_FILE_READ = re.compile(
    r"(?:-f|-i|<)\s*['\"]?([^\s'\";&|]+\.sql)['\"]?",
    re.I,
)

# printf "%s%s" "part1" "part2" | psql
_RE_PRINTF_PIPE_DB = re.compile(
    rf"\bprintf\s+['\"]?(?:%[a-z]|\s)+['\"]?\s+({_Q_LIT}(?:\s+{_Q_LIT})+)\s*\|\s*(?:psql|mysql|mariadb|sqlcmd|sqlite3|sqlplus)\b",
    re.I,
)

# Incomplete SQL line detection for multi-line stitching
_RE_SQL_START_INCOMPLETE = re.compile(
    r"^\s*(?:SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|COPY|WITH|UNION)\b",
    re.I,
)
_RE_SQL_CONT_START = re.compile(
    r"^\s*(?:FROM|WHERE|JOIN|LEFT\s+JOIN|RIGHT\s+JOIN|INNER\s+JOIN|OUTER\s+JOIN|GROUP\s+BY|ORDER\s+BY|HAVING|LIMIT|OFFSET|UNION(?:\s+ALL)?|SET|VALUES|INTO|AND|OR|RETURNING)\b",
    re.I,
)


def _strip_quotes(raw_lit: str) -> str:
    if len(raw_lit) >= 2 and raw_lit[0] == raw_lit[-1] and raw_lit[0] in ('"', "'"):
        return raw_lit[1:-1].replace('\\"', '"').replace("\\'", "'")
    return raw_lit


def _join_literal_chain(chain: str) -> Tuple[str, int]:
    lits = [m.group(1) if m.group(1) is not None else m.group(2) for m in _RE_SINGLE_LIT.finditer(chain)]
    if len(lits) < 2:
        return chain, 1
    return "".join(lits), len(lits)


def _decode_char_nums(nums: Sequence[int]) -> str:
    if not nums:
        return ""
    chars: List[str] = []
    for n in nums:
        if 32 <= n <= 126 or n in (9, 10, 13):
            chars.append(chr(n))
        else:
            return ""
    return "".join(chars)


def _is_sql_fragment(s: str) -> bool:
    return bool(s and _RE_SQL_KW_HINT.search(s))


def _resolve_inline_vars(text: str) -> Tuple[str, int]:
    """Resolve inline variable assignments (shell, PS, Python, T-SQL) inside a single event."""
    env: Dict[str, Tuple[str, int]] = {}  # var_key -> (value, fragment_count)
    # 1. Shell & Python assignments (e.g. q="SELECT "; q+="FROM users")
    for m in _RE_SH_VAR_ASSIGN.finditer(text):
        name, op = m.group(1), m.group(2)
        val = m.group(3) if m.group(3) is not None else (m.group(4) or "")
        key = name.lower()
        # Handle var="${var}suffix" self-append
        self_re = re.compile(rf"^\$\{{?{re.escape(name)}\}}?", re.I)
        if op == "+=" and key in env:
            prev_v, prev_c = env[key]
            env[key] = (prev_v + val, prev_c + 1)
        elif self_re.match(val) and key in env:
            tail = self_re.sub("", val, count=1)
            prev_v, prev_c = env[key]
            env[key] = (prev_v + tail, prev_c + 1)
        else:
            env[key] = (val, 1)

    # 2. PowerShell $q = "part1"; $q += "part2"
    for m in _RE_PS_VAR_ASSIGN.finditer(text):
        name, op = m.group(1), m.group(2)
        val = m.group(3) if m.group(3) is not None else (m.group(4) or "")
        key = name.lower()
        if op == "+=" and key in env:
            prev_v, prev_c = env[key]
            env[key] = (prev_v + val, prev_c + 1)
        else:
            env[key] = (val, 1)

    # 3. T-SQL SET @q = 'part1' + 'part2'
    for m in _RE_TSQL_VAR_ASSIGN.finditer(text):
        name, op, rhs = m.group(1), m.group(2), m.group(3)
        lits = [lm.group(1) if lm.group(1) is not None else lm.group(2) for lm in _RE_SINGLE_LIT.finditer(rhs)]
        if not lits:
            continue
        joined = "".join(lits)
        key = name.lower()
        if op == "+=" and key in env:
            prev_v, prev_c = env[key]
            env[key] = (prev_v + joined, prev_c + len(lits))
        else:
            env[key] = (joined, len(lits))

    # Substitute multiple inline variables referenced together (e.g. q1="SELECT "; q2="FROM users"; psql -c "$q1$q2")
    ref_vars: List[str] = []
    seen_refs: Set[str] = set()
    for vm in _RE_VAR_REF_SH.finditer(text):
        vk = vm.group(1).lower()
        if vk in env and vk not in seen_refs:
            seen_refs.add(vk)
            ref_vars.append(vk)
    for vm in _RE_VAR_REF_PY.finditer(text):
        vk = (vm.group(1) or vm.group(2) or "").lower()
        if vk in env and vk not in seen_refs:
            seen_refs.add(vk)
            ref_vars.append(vk)
    if len(ref_vars) >= 2:
        joined_val = "".join(env[k][0] for k in ref_vars)
        expanded_val = joined_val
        am = _RE_EXEC_ARG.search(text)
        if am:
            arg_txt = am.group(1) if am.group(1) is not None else (am.group(2) or "")
            if any(re.search(rf"\$\{{?{re.escape(k)}\}}?", arg_txt, re.I) for k in ref_vars):
                cand = arg_txt
                for k in sorted(ref_vars, key=len, reverse=True):
                    if k.startswith("@"):
                        cand = re.sub(rf"{re.escape(k)}\b", lambda _m, v=env[k][0]: v, cand, flags=re.I)
                    else:
                        cand = re.sub(rf"\$\{{?{re.escape(k)}\}}?", lambda _m, v=env[k][0]: v, cand, flags=re.I)
                expanded_val = cand
        if _is_sql_fragment(expanded_val) and _classify_sql(expanded_val)[0]:
            total_cnt = sum(env[k][1] for k in ref_vars)
            return expanded_val.strip(), max(2, total_cnt)

    # Substitute any single variable whose assembled value contains SQL keywords
    best_val = ""
    best_cnt = 0
    for key, (val, cnt) in env.items():
        if cnt >= 1 and _is_sql_fragment(val) and len(val) > len(best_val):
            best_val = val
            best_cnt = cnt
    if not best_val:
        return "", 0
    # Only report var_concat if multi-fragment or referenced by an interpreter/EXEC
    has_ref = False
    for key in env:
        if env[key][0] == best_val:
            if key.startswith("@"):
                if re.search(rf"\bEXEC(?:UTE)?\s*(?:\(\s*)?{re.escape(key)}\b", text, re.I):
                    has_ref = True
            elif re.search(rf"\$\{{?{re.escape(key)}\}}?|\bexecute(?:many|script)?\s*\(\s*{re.escape(key)}\b", text, re.I):
                has_ref = True
    if best_cnt >= 2 or has_ref:
        return best_val.strip(), max(2, best_cnt) if has_ref and best_cnt == 1 else best_cnt
    return "", 0


def _deconcatenate_text(text: str) -> Tuple[str, str, int]:
    """Reconstruct concatenated/obfuscated SQL inside a single event.

    Returns ``(reconstructed_text, concat_method, fragment_count)``.
    """
    src = (text or "")[:_MAX_SCAN_CHARS]
    if not src:
        return "", "", 1

    # 1. Strip PowerShell intra-word backtick obfuscation inside keywords only
    # (never touches MySQL backtick identifiers like `mysql`.`user`)
    ps_hit = False
    def _unbacktick(m: re.Match[str]) -> str:
        nonlocal ps_hit
        cand = m.group(1).replace("`", "")
        if _RE_SQL_KW_HINT.fullmatch(cand) or cand.lower() in (
            "select", "insert", "update", "delete", "union", "from", "where",
            "xp_cmdshell", "sp_oacreate", "information_schema", "outfile",
            "dumpfile", "load_file", "grant", "drop", "truncate", "exec",
            "execute", "sqlcmd", "invoke-sqlcmd",
        ):
            ps_hit = True
            return cand
        return m.group(1)

    work = _RE_PS_BACKTICK_WORD.sub(_unbacktick, src)

    method = "ps_backtick" if ps_hit else ""
    max_frags = 2 if ps_hit else 1

    # 2. Inline printf "%s%s" "p1" "p2" | psql
    pm = _RE_PRINTF_PIPE_DB.search(work)
    if pm:
        joined, cnt = _join_literal_chain(pm.group(1))
        if cnt >= 2 and _is_sql_fragment(joined):
            work = work[: pm.start(1)] + joined + work[pm.end(1) :]
            method = method or "string_concat"
            max_frags = max(max_frags, cnt)

    # 3. SQL CONCAT('a', 'b', ...)
    def _rep_concat_fn(m: re.Match[str]) -> str:
        nonlocal method, max_frags
        joined, cnt = _join_literal_chain(m.group(1))
        if cnt >= 2:
            method = method or "sql_concat_fn"
            max_frags = max(max_frags, cnt)
            return joined
        return m.group(0)

    work = _RE_SQL_CONCAT_FN.sub(_rep_concat_fn, work)

    # 4. Quoted literal concat with +, ., ||
    def _rep_op_chain(m: re.Match[str]) -> str:
        nonlocal method, max_frags
        joined, cnt = _join_literal_chain(m.group(1))
        if cnt >= 2 and (len(joined) >= 4):
            # Avoid rewriting trivial non-SQL strings unless they help build SQL
            if _is_sql_fragment(joined) or any(tok in m.group(1) for tok in ("+", "||")):
                method = "string_concat"
                max_frags = max(max_frags, cnt)
                return joined
            if "." in m.group(1) and _is_sql_fragment(work):
                method = "string_concat"
                max_frags = max(max_frags, cnt)
                return joined
        return m.group(0)

    work = _RE_CONCAT_OP_CHAIN.sub(_rep_op_chain, work)

    # 5. Adjacent whitespace quoted literals ("SEL" "ECT") only when result forms SQL
    def _rep_adj_chain(m: re.Match[str]) -> str:
        nonlocal method, max_frags
        joined, cnt = _join_literal_chain(m.group(1))
        if cnt >= 2 and _is_sql_fragment(joined):
            method = method or "string_concat"
            max_frags = max(max_frags, cnt)
            return joined
        return m.group(0)

    work = _RE_CONCAT_ADJ_CHAIN.sub(_rep_adj_chain, work)

    # 6. CHAR(...) / CHR(...) chains / hex 0x...
    def _rep_char_fn(m: re.Match[str]) -> str:
        nonlocal method, max_frags
        try:
            nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip()]
        except ValueError:
            return m.group(0)
        dec = _decode_char_nums(nums)
        if dec and _is_sql_fragment(dec):
            method = "char_hex_decode"
            max_frags = max(max_frags, len(nums))
            return dec
        return m.group(0)

    work = _RE_SQL_CHAR_FN.sub(_rep_char_fn, work)

    def _rep_chr_chain(m: re.Match[str]) -> str:
        nonlocal method, max_frags
        nums = [int(x) for x in _RE_SINGLE_CHR.findall(m.group(1))]
        dec = _decode_char_nums(nums)
        if dec and _is_sql_fragment(dec):
            method = "char_hex_decode"
            max_frags = max(max_frags, len(nums))
            return dec
        return m.group(0)

    work = _RE_SQL_CHR_CHAIN.sub(_rep_chr_chain, work)

    def _rep_hex(m: re.Match[str]) -> str:
        nonlocal method, max_frags
        hx = m.group(1)
        if len(hx) % 2 != 0 or len(hx) > 1024:
            return m.group(0)
        try:
            raw = bytes.fromhex(hx)
        except ValueError:
            return m.group(0)
        if any(b < 9 or (13 < b < 32) or b > 126 for b in raw):
            return m.group(0)
        dec = raw.decode("ascii", errors="ignore")
        if _is_sql_fragment(dec):
            method = "char_hex_decode"
            max_frags = max(max_frags, 2)
            return dec
        return m.group(0)

    work = _RE_HEX_SQL.sub(_rep_hex, work)

    # 7. Inline variable assembly (within this same event)
    inline_sql, inline_cnt = _resolve_inline_vars(work)
    if inline_sql and (inline_cnt >= 2 or not _is_sql_fragment(work)):
        if not method:
            method = "var_concat"
        max_frags = max(max_frags, inline_cnt)
        # Keep original interpreter context while appending reconstructed SQL if not already present
        if inline_sql not in work:
            work = f"{inline_sql}  [via] {work}"

    if not method:
        return src, "", 1
    return work, method, max(2, max_frags)


# ----------------------------------------------------------------------
# Classification, metadata extraction & helpers
# ----------------------------------------------------------------------

def _detect_interpreter(text: str) -> Tuple[str, str]:
    """Return ``(interpreter_name, inferred_engine)`` or ``('', '')``."""
    for name, eng, pat in _CLI_INTERPRETERS:
        if pat.search(text):
            return name, eng
    for name, eng, pat in _API_INTERPRETERS:
        if pat.search(text):
            return name, eng
    return "", ""


def _infer_engine_from_sql(text: str, current: str = "") -> str:
    if current and current != "sql":
        return current
    low = text.lower()
    if any(k in low for k in ("xp_cmdshell", "sp_oacreate", "sp_addsrvrolemember", "sp_addlogin", "sys.databases", "sys.tables", "sys.sql_logins", "invoke-sqlcmd", "sqlcmd", "mssql://")):
        return "mssql"
    if any(k in low for k in ("pg_catalog", "pg_shadow", "pg_authid", "pg_read_file", "from program", "to program", "postgres://", "postgresql://", "\\dt", "\\du")):
        return "postgres"
    if any(k in low for k in ("into outfile", "into dumpfile", "load_file(", "mysql.user", "mysqldump", "mysql://", "show databases", "show tables", "show grants", "load data infile")):
        return "mysql"
    if any(k in low for k in ("sqlite_master", "sqlite3", "pragma ")):
        return "sqlite"
    if any(k in low for k in ("v$version", "all_tables", "dba_users", "sqlplus")):
        return "oracle"
    if any(k in low for k in ("mongosh", "mongodb://")):
        return "mongodb"
    if any(k in low for k in ("redis-cli", "redis://")):
        return "redis"
    return current or "sql"


def _extract_tables(text: str) -> List[str]:
    out: List[str] = []
    seen: Set[str] = set()
    for m in _RE_TABLE_REF.finditer(text):
        raw = m.group(1).strip().strip('`"\'[];,()')
        if not raw or len(raw) < 2:
            continue
        low = raw.lower()
        if low in _SQL_TABLE_STOP or low.isdigit():
            continue
        # Skip URL-like or path-like tokens
        if "/" in raw or "\\" in raw or raw.startswith("-"):
            continue
        if low not in seen:
            seen.add(low)
            out.append(raw)
        if len(out) >= 10:
            break
    return out


def _split_host_port(raw_host: str) -> Tuple[str, str]:
    s = (raw_host or "").strip().strip("'\"")
    if not s:
        return "", ""
    for sep in (",", ":"):
        if sep in s and not s.startswith("["):
            head, tail = s.rsplit(sep, 1)
            if tail.isdigit() and 1 <= int(tail) <= 65535 and head:
                return head.strip(), tail
    return s, ""


def _add_cred(creds: List[str], seen: Set[str], val: str) -> None:
    clean = (val or "").strip().strip(";,")
    if not clean or len(clean) < 2:
        return
    low = clean.lower()
    if low in seen:
        return
    if len(creds) < 8:
        seen.add(low)
        creds.append(clean)


def _extract_conn_meta(text: str, engine: str = "", interpreter: str = "") -> Tuple[str, str, str, str, List[str]]:
    """Extract ``(db_host, db_port, db_name, db_user, db_creds)`` dialect-aware."""
    db_host = db_port = db_name = db_user = ""
    creds: List[str] = []
    seen_creds: Set[str] = set()
    eng_low = (engine or "").strip().lower()
    interp_low = (interpreter or "").strip().lower()
    if not eng_low:
        if interp_low in ("mysql", "mariadb", "mysqldump"):
            eng_low = "mysql"
        elif interp_low in ("psql", "pg_dump"):
            eng_low = "postgres"
        elif interp_low in ("sqlcmd", "osql", "bcp", "mssqlclient.py", "invoke-sqlcmd"):
            eng_low = "mssql"
        elif interp_low == "redis-cli":
            eng_low = "redis"

    # 1. DB URI (postgres://user:pass@host:5432/db, mysql://..., mssql://..., etc.)
    um = _RE_DB_URI.search(text)
    if um:
        u_part = (um.group(1) or "").strip()
        p_part = (um.group(2) or "").strip()
        h_part = (um.group(3) or "").strip()
        pt_part = (um.group(4) or "").strip()
        d_part = (um.group(5) or "").strip()
        db_user = u_part
        db_host = h_part
        db_port = pt_part
        db_name = d_part
        if u_part and p_part:
            _add_cred(creds, seen_creds, f"{u_part}:{p_part}@{h_part}")

    # 2. Impacket mssqlclient.py [DOMAIN/]user[:pass]@host[:port] (handles '@' inside password)
    mm = _RE_MSSQLCLIENT_ARG.search(text)
    if mm:
        for tok in mm.group(1).split():
            tok_c = tok.strip("'\"")
            if not tok_c or tok_c.startswith("-"):
                continue
            if "@" in tok_c:
                left, right = tok_c.rsplit("@", 1)
                rh, rp = _split_host_port(right)
                if rh and not db_host:
                    db_host = rh
                if rp and not db_port:
                    db_port = rp
                if ":" in left:
                    usr_p, pwd_p = left.split(":", 1)
                    if usr_p and not db_user:
                        db_user = usr_p
                    if pwd_p:
                        _add_cred(creds, seen_creds, tok_c)
                elif left and not db_user:
                    db_user = left
                break

    # 3. Host / port flags (including SQL Server -S host,1433)
    if not db_host:
        hm = _RE_DB_HOST_FLAG.search(text)
        if hm:
            cand = (hm.group(1) or hm.group(2) or "").strip().strip("'\"")
            if cand and not cand.startswith("-"):
                h_only, p_only = _split_host_port(cand)
                db_host = h_only
                if p_only and not db_port:
                    db_port = p_only

    if not db_name:
        dm = _RE_DB_NAME_FLAG.search(text)
        if dm:
            cand = (dm.group(1) or dm.group(2) or dm.group(3) or "").strip().strip("'\"")
            if cand and not cand.startswith("-") and cand.lower() not in _SQL_TABLE_STOP:
                db_name = cand

    if not db_user:
        urm = _RE_DB_USER_FLAG.search(text)
        if urm:
            cand = (urm.group(1) or urm.group(2) or "").strip().strip("'\"")
            if cand and not cand.startswith("-"):
                db_user = cand

    # 4. Dialect-aware port vs password flag handling
    is_mysql = eng_low == "mysql" or interp_low in ("mysql", "mariadb", "mysqldump") or bool(re.search(r"\b(?:mysql|mariadb|mysqldump)\b", text, re.I))
    is_mssql = eng_low == "mssql" or interp_low in ("sqlcmd", "osql", "bcp") or bool(re.search(r"\b(?:sqlcmd|osql|bcp)\b", text, re.I))
    is_redis = eng_low == "redis" or interp_low == "redis-cli" or bool(re.search(r"\bredis-cli\b", text, re.I))
    is_pg = eng_low == "postgres" or interp_low in ("psql", "pg_dump") or bool(re.search(r"\b(?:psql|pg_dump)\b", text, re.I))

    if not db_port:
        gp = _RE_GENERIC_PORT_FLAG.search(text)
        if gp and 1 <= int(gp.group(1)) <= 65535:
            db_port = gp.group(1)
    if is_mysql:
        if not db_port:
            mp = _RE_UPPER_P_PORT.search(text)
            if mp and 1 <= int(mp.group(1)) <= 65535:
                db_port = mp.group(1)
        for m in _RE_MYSQL_SHORT_PASS.finditer(text):
            val = m.group(1)
            if val not in ("-p",):
                _add_cred(creds, seen_creds, val)
    elif is_mssql:
        for m in _RE_SQLCMD_PASS.finditer(text):
            _add_cred(creds, seen_creds, m.group(1))
    elif is_redis:
        if not db_port:
            rp = _RE_LOWER_P_PORT.search(text)
            if rp and 1 <= int(rp.group(1)) <= 65535:
                db_port = rp.group(1)
        for m in _RE_REDIS_PASS.finditer(text):
            _add_cred(creds, seen_creds, m.group(1))
    elif is_pg and not db_port:
        pp = _RE_LOWER_P_PORT.search(text)
        if pp and 1 <= int(pp.group(1)) <= 65535:
            db_port = pp.group(1)

    # 5. DB env vars, generic --password, connection-string Password=/Pwd=, driver kwargs
    for pat in (_RE_DB_ENV_CRED, _RE_GENERIC_PASS_FLAG, _RE_CONNSTR_PWD):
        for m in pat.finditer(text):
            _add_cred(creds, seen_creds, m.group(1))

    # 6. Merge non-duplicate hits from shared trace_hunt credential extractor
    try:
        from . import trace_hunt

        for ch in trace_hunt.extract_creds_from_text(text, redact=False):
            # Avoid adding duplicate bare substring when a full flag/env hit already holds it
            clow = ch.lower()
            if any(clow in existing for existing in seen_creds):
                continue
            _add_cred(creds, seen_creds, ch)
    except Exception:
        pass

    return db_host, db_port, db_name, db_user, creds


def _classify_sql(text: str) -> Tuple[str, str, str]:
    """Return ``(category, operation, base_severity)`` or ``('', '', '')``."""
    if _RE_RCE_OS.search(text):
        low = text.lower()
        if "xp_cmdshell" in low:
            op = "EXEC xp_cmdshell"
        elif "from program" in low or "to program" in low:
            op = "COPY PROGRAM"
        elif "outfile" in low:
            op = "INTO OUTFILE"
        elif "dumpfile" in low:
            op = "INTO DUMPFILE"
        elif "load_file" in low:
            op = "LOAD_FILE"
        elif "pg_read_file" in low or "pg_ls_dir" in low:
            op = "pg_read_file"
        elif "sp_oacreate" in low:
            op = "sp_OACreate"
        elif "load data" in low:
            op = "LOAD DATA INFILE"
        else:
            op = "SQL OS EXEC"
        return "rce_os", op, "critical"

    if _RE_PRIV_ACCOUNT.search(text):
        low = text.lower()
        if "grant " in low:
            op = "GRANT"
        elif "create user" in low or "create login" in low or "create role" in low:
            op = "CREATE USER"
        elif "alter user" in low or "alter login" in low or "alter role" in low:
            op = "ALTER USER"
        elif "drop user" in low or "drop login" in low or "drop role" in low:
            op = "DROP USER"
        elif "sp_addsrvrolemember" in low:
            op = "sp_addsrvrolemember"
        else:
            op = "PRIV / ACCT"
        return "priv_account", op, "high"

    if _RE_SCHEMA_RECON.search(text):
        low = text.lower()
        if "show " in low:
            op = "SHOW"
        elif "pragma " in low:
            op = "PRAGMA"
        elif "information_schema" in low or "pg_catalog" in low or "sqlite_master" in low or "sys." in low:
            op = "SCHEMA SELECT"
        elif "@@version" in low or "version(" in low:
            op = "VERSION"
        else:
            op = "SCHEMA RECON"
        return "schema_recon", op, "medium"

    if _RE_UNION_SELECT.search(text):
        return "data_extract", "UNION SELECT", "high"

    if _RE_COPY_TO.search(text):
        return "data_extract", "COPY", "medium"

    if _RE_BACKUP_DB.search(text):
        return "data_extract", "BACKUP", "high"

    sm = _RE_SELECT_FROM.search(text)
    if sm:
        sel_expr = sm.group(1).strip()
        raw_tbl = sm.group(2).strip()
        quoted_tbl = len(raw_tbl) >= 2 and raw_tbl[0] in '`"['
        tbl = raw_tbl.strip('`"\'[];')
        if not (not quoted_tbl and tbl.lower() in _SQL_TABLE_STOP and tbl.lower() != "dual"):
            # Guard against English prose like "please select the config file from disk"
            is_prose = bool(_PROSE_SELECT_OBJ.match(sel_expr))
            # Allow if query has strong SQL tokens or valid column/star expression
            if not is_prose or _RE_STRONG_SQL_TAIL.search(text) or sel_expr == "*":
                sev = "high" if _RE_CRED_TABLE.search(tbl) else "medium"
                return "data_extract", "SELECT", sev

    if _RE_SELECT_FUNC.search(text):
        return "data_extract", "SELECT", "medium"

    if _RE_INSERT.search(text):
        return "data_modify", "INSERT", "medium"

    um = _RE_UPDATE_SET.search(text)
    if um:
        tbl = um.group(1).strip().strip('`"\'[];').lower()
        col = um.group(2).strip().lower()
        if tbl not in _SQL_TABLE_STOP and col not in ("to", "true", "false"):
            return "data_modify", "UPDATE", "medium"

    dm = _RE_DELETE_FROM.search(text)
    if dm:
        tbl = dm.group(1).strip().strip('`"\'[];').lower()
        if tbl not in _PROSE_DELETE_TAIL and tbl not in _SQL_TABLE_STOP:
            return "data_modify", "DELETE", "medium"

    ddlm = _RE_DDL.search(text)
    if ddlm:
        op = ddlm.group(0).split()[0].upper()
        return "data_modify", op, "medium"

    return "", "", ""


def _one_line(text: str, limit: int = 240) -> str:
    s = " ".join((text or "").replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    if len(s) > limit:
        return s[: limit - 3] + "..."
    return s


def _higher_sev(a: str, b: str) -> str:
    ra = SEVERITY_RANK.get((a or "").lower(), 0)
    rb = SEVERITY_RANK.get((b or "").lower(), 0)
    return a.lower() if ra >= rb else b.lower()


def _within_window(prev_ep: Optional[float], cur_ep: Optional[float], limit: float) -> bool:
    if prev_ep is None or cur_ep is None:
        return True
    return abs(cur_ep - prev_ep) <= limit


def _build_item(
    ev: Dict[str, object],
    *,
    category: str,
    operation: str,
    engine: str,
    interpreter: str,
    detect_via: str,
    base_sev: str,
    reconstructed: str,
    tables: List[str],
    db_host: str,
    db_port: str,
    db_name: str,
    db_user: str,
    db_creds: List[str],
    is_concat: bool,
    concat_method: str,
    fragment_count: int,
    from_decoded: bool,
    event_ids: List[int],
) -> Dict[str, object]:
    ev_sev = str(ev.get("severity") or "info").lower()
    sev = _higher_sev(base_sev, ev_sev)
    if is_concat and SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK["high"] and category != "db_client":
        sev = "high"
    if db_creds and SEVERITY_RANK.get(sev, 0) < SEVERITY_RANK["high"]:
        sev = "high"
    # Extract clean query display (strip trailing [via] suffix for snippet brevity if present)
    recon_clean = _one_line(reconstructed, 1200)
    if not tables:
        tables = _extract_tables(reconstructed)
    if not (db_host or db_port or db_name or db_user or db_creds):
        db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(reconstructed, engine, interpreter)
    raw_snip = _one_line(recon_clean.split("  [via] ", 1)[0], 180)
    return {
        "event_id": int(ev.get("id") or 0),
        "event_ids": sorted({int(x) for x in event_ids if int(x) > 0}),
        "ts": str(ev.get("ts") or ""),
        "host": str(ev.get("host") or ""),
        "user": str(ev.get("user") or ""),
        "engine": _infer_engine_from_sql(reconstructed, engine),
        "interpreter": interpreter,
        "category": category,
        "operation": operation,
        "detect_via": detect_via,
        "db_host": db_host,
        "db_port": db_port,
        "db_name": db_name,
        "db_user": db_user,
        "db_creds": list(db_creds),
        "tables": tables,
        "is_concatenated": bool(is_concat),
        "concat_method": concat_method if is_concat else "",
        "fragment_count": max(1, int(fragment_count)) if is_concat else 1,
        "from_decoded": bool(from_decoded),
        "severity": sev if sev in SEVERITY_RANK else "low",
        "verified": bool(ev.get("verified")),
        "mitre_techniques": str(ev.get("mitre_techniques") or ""),
        "snippet": raw_snip,
        "reconstructed_query": recon_clean,
    }


def _extract_var_assignment_fragment(text: str) -> Optional[Tuple[str, str, str]]:
    """Return ``(var_key, op, fragment_val)`` for shell/PS/T-SQL single-line assignment."""
    s = (text or "").strip()
    m = _RE_SH_VAR_ASSIGN.search(s)
    if m:
        name, op = m.group(1), m.group(2)
        val = m.group(3) if m.group(3) is not None else (m.group(4) or "")
        if val:
            # Normalize self-append q="${q}..."
            self_re = re.compile(rf"^\$\{{?{re.escape(name)}\}}?", re.I)
            if self_re.match(val):
                return name.lower(), "+=", self_re.sub("", val, count=1)
            return name.lower(), op, val
    m = _RE_PS_VAR_ASSIGN.search(s)
    if m:
        name, op = m.group(1), m.group(2)
        val = m.group(3) if m.group(3) is not None else (m.group(4) or "")
        if val:
            return name.lower(), op, val
    m = _RE_TSQL_VAR_ASSIGN.search(s)
    if m:
        name, op, rhs = m.group(1), m.group(2), m.group(3)
        lits = [lm.group(1) if lm.group(1) is not None else lm.group(2) for lm in _RE_SINGLE_LIT.finditer(rhs)]
        if lits:
            return name.lower(), op, "".join(lits)
    return None


def analyze_db_queries(events: Sequence[Dict[str, object]]) -> Dict[str, object]:
    """Analyze chronologically ordered event dicts for DB queries & concatenation."""
    items: List[Dict[str, object]] = []
    consumed_event_ids: Set[int] = set()

    # Cross-event accumulation buffers scoped by host_lower
    # var_bufs[host_low][var_key] = {"val": str, "ids": [int], "ts_epoch": float|None, "ev": dict}
    var_bufs: Dict[str, Dict[str, Dict[str, object]]] = {}
    # sql_file_bufs[(host_low, path_low)] = {"val": str, "ids": [int], "ts_epoch": float|None, "ev": dict, "path": str}
    sql_file_bufs: Dict[Tuple[str, str], Dict[str, object]] = {}

    def _emit_var_buf(buf: Dict[str, object], exec_ev: Optional[Dict[str, object]] = None, interpreter: str = "", engine: str = "") -> bool:
        val = str(buf.get("val") or "").strip()
        ids = list(buf.get("ids") or ())  # type: ignore[arg-type]
        if not val or not _is_sql_fragment(val):
            return False
        cat, op, sev = _classify_sql(val)
        if not cat:
            return False
        ev_ref = exec_ev if exec_ev is not None else buf["ev"]  # type: ignore[assignment]
        if exec_ev is not None:
            ids.append(int(exec_ev.get("id") or 0))
            exec_txt = str(exec_ev.get("text") or "")
            db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(f"{exec_txt} {val}", engine, interpreter)
            detect_via = "interpreter+sql" if interpreter else "concat_sql"
        else:
            db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(val, engine, interpreter)
            detect_via = "concat_sql"
        recon = f"{val}  [via] {str(exec_ev.get('text') or '')}" if exec_ev is not None else val
        if not interpreter and exec_ev is None:
            interpreter = ""
        items.append(
            _build_item(
                ev_ref,  # type: ignore[arg-type]
                category=cat,
                operation=op,
                engine=engine,
                interpreter=interpreter,
                detect_via=detect_via,
                base_sev=sev,
                reconstructed=recon,
                tables=_extract_tables(val),
                db_host=db_host,
                db_port=db_port,
                db_name=db_name,
                db_user=db_user,
                db_creds=db_creds,
                is_concat=len(ids) >= 2,
                concat_method="multi_event_var" if len(ids) >= 2 else "",
                fragment_count=len(ids),
                from_decoded=False,
                event_ids=ids,
            )
        )
        for eid_c in ids:
            consumed_event_ids.add(int(eid_c))
        return True

    def _emit_file_buf(buf: Dict[str, object], exec_ev: Optional[Dict[str, object]] = None, interpreter: str = "", engine: str = "") -> bool:
        val = str(buf.get("val") or "").strip()
        ids = list(buf.get("ids") or ())  # type: ignore[arg-type]
        if not val or not _is_sql_fragment(val):
            return False
        cat, op, sev = _classify_sql(val)
        if not cat:
            return False
        ev_ref = exec_ev if exec_ev is not None else buf["ev"]  # type: ignore[assignment]
        if exec_ev is not None:
            ids.append(int(exec_ev.get("id") or 0))
            exec_txt = str(exec_ev.get("text") or "")
            db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(f"{exec_txt} {val}", engine, interpreter)
            detect_via = "interpreter+sql" if interpreter else "concat_sql"
            recon = f"{val}  [file: {buf.get('path')}]  [via] {exec_txt}"
        else:
            db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(val, engine, interpreter)
            detect_via = "concat_sql"
            recon = f"{val}  [file: {buf.get('path')}]"
        items.append(
            _build_item(
                ev_ref,  # type: ignore[arg-type]
                category=cat,
                operation=op,
                engine=engine,
                interpreter=interpreter,
                detect_via=detect_via,
                base_sev=sev,
                reconstructed=recon,
                tables=_extract_tables(val),
                db_host=db_host,
                db_port=db_port,
                db_name=db_name,
                db_user=db_user,
                db_creds=db_creds,
                is_concat=len(ids) >= 2,
                concat_method="sql_file_staged" if len(ids) >= 2 else "",
                fragment_count=len(ids),
                from_decoded=False,
                event_ids=ids,
            )
        )
        for eid_c in ids:
            consumed_event_ids.add(int(eid_c))
        return True

    n_ev = len(events)
    idx = 0
    while idx < n_ev:
        ev = events[idx]
        eid = int(ev.get("id") or 0)
        host_low = str(ev.get("host") or "").strip().lower()
        ts_ep_raw = ev.get("ts_epoch")
        ts_ep = float(ts_ep_raw) if ts_ep_raw is not None else None
        raw_text = str(ev.get("text") or "")[:_MAX_SCAN_CHARS]
        dec_text = str(ev.get("decoded_text") or "")[:_MAX_SCAN_CHARS]

        # 1. Track staged .sql file writes (echo/printf ... > foo.sql / >> foo.sql)
        fm = _RE_SQL_FILE_WRITE.search(raw_text)
        if fm:
            frag = fm.group(1) if fm.group(1) is not None else (fm.group(2) if fm.group(2) is not None else (fm.group(3) or ""))
            redir = fm.group(4)
            sql_path = fm.group(5)
            fkey = (host_low, sql_path.lower())
            existing = sql_file_bufs.get(fkey)
            if redir == ">>" and existing is not None and _within_window(existing.get("ts_epoch"), ts_ep, _CROSS_EVENT_WINDOW_SEC):  # type: ignore[arg-type]
                existing["val"] = f"{existing['val']} {frag}"
                existing["ids"].append(eid)  # type: ignore[union-attr]
                existing["ts_epoch"] = ts_ep
                existing["ev"] = ev
            else:
                if existing is not None and len(existing["ids"]) >= 2:  # type: ignore[arg-type]
                    _emit_file_buf(existing)
                sql_file_bufs[fkey] = {"val": frag, "ids": [eid], "ts_epoch": ts_ep, "ev": ev, "path": sql_path}
            idx += 1
            continue

        # 2. Check if this event reads a staged .sql file with a DB interpreter
        interp, engine = _detect_interpreter(raw_text)
        if interp:
            rm = _RE_SQL_FILE_READ.search(raw_text)
            if rm:
                fkey = (host_low, rm.group(1).lower())
                buf = sql_file_bufs.pop(fkey, None)
                if buf is not None and _within_window(buf.get("ts_epoch"), ts_ep, _CROSS_EVENT_WINDOW_SEC):  # type: ignore[arg-type]
                    if _emit_file_buf(buf, exec_ev=ev, interpreter=interp, engine=engine):
                        idx += 1
                        continue

        # 3. Check if this event executes one or more previously accumulated multi-event variables
        if interp and host_low in var_bufs:
            matched_vars: List[str] = []
            seen_vars: Set[str] = set()
            for vm in _RE_VAR_REF_SH.finditer(raw_text):
                vk = vm.group(1).lower()
                if vk in var_bufs[host_low] and vk not in seen_vars and _within_window(var_bufs[host_low][vk].get("ts_epoch"), ts_ep, _CROSS_EVENT_WINDOW_SEC):  # type: ignore[arg-type]
                    seen_vars.add(vk)
                    matched_vars.append(vk)
            for vm in _RE_VAR_REF_PY.finditer(raw_text):
                vk = (vm.group(1) or vm.group(2) or "").lower()
                if vk in var_bufs[host_low] and vk not in seen_vars and _within_window(var_bufs[host_low][vk].get("ts_epoch"), ts_ep, _CROSS_EVENT_WINDOW_SEC):  # type: ignore[arg-type]
                    seen_vars.add(vk)
                    matched_vars.append(vk)
            if matched_vars:
                if len(matched_vars) == 1:
                    single_buf = var_bufs[host_low][matched_vars[0]]
                    combined_buf: Dict[str, object] = {
                        "val": single_buf.get("val"),
                        "ids": list(single_buf.get("ids") or ()),  # type: ignore[arg-type]
                        "ev": single_buf.get("ev"),
                    }
                else:
                    combined_ids: List[int] = []
                    seen_ids: Set[int] = set()
                    for vk in matched_vars:
                        for eid_v in var_bufs[host_low][vk].get("ids") or ():  # type: ignore[attr-defined]
                            eid_vi = int(eid_v)
                            if eid_vi not in seen_ids:
                                seen_ids.add(eid_vi)
                                combined_ids.append(eid_vi)
                    joined_val = "".join(str(var_bufs[host_low][vk].get("val") or "") for vk in matched_vars)
                    combined_val = joined_val
                    am = _RE_EXEC_ARG.search(raw_text)
                    if am:
                        arg_txt = am.group(1) if am.group(1) is not None else (am.group(2) or "")
                        if any(
                            (re.search(rf"{re.escape(vk)}\b", arg_txt, re.I) if vk.startswith("@") else re.search(rf"\$\{{?{re.escape(vk)}\}}?", arg_txt, re.I))
                            for vk in matched_vars
                        ):
                            cand = arg_txt
                            for vk in sorted(matched_vars, key=len, reverse=True):
                                vstr = str(var_bufs[host_low][vk].get("val") or "")
                                if vk.startswith("@"):
                                    cand = re.sub(rf"{re.escape(vk)}\b", lambda _m, v=vstr: v, cand, flags=re.I)
                                else:
                                    cand = re.sub(rf"\$\{{?{re.escape(vk)}\}}?", lambda _m, v=vstr: v, cand, flags=re.I)
                            combined_val = cand
                    combined_buf = {
                        "val": combined_val,
                        "ids": combined_ids,
                        "ev": var_bufs[host_low][matched_vars[-1]].get("ev"),
                    }
                if _emit_var_buf(combined_buf, exec_ev=ev, interpreter=interp, engine=engine):
                    for vk in matched_vars:
                        var_bufs[host_low].pop(vk, None)
                    idx += 1
                    continue

        # 4. Track standalone single-line variable assignment for multi-event stitching
        # (only when this event does NOT itself run a DB interpreter with inline execution)
        if not interp:
            va = _extract_var_assignment_fragment(raw_text)
            if va is not None:
                vkey, vop, vfrag = va
                # Only buffer if it looks like SQL fragment or continues an existing SQL buffer
                hbufs = var_bufs.setdefault(host_low, {})
                prev = hbufs.get(vkey)
                if vop == "+=" and prev is not None and _within_window(prev.get("ts_epoch"), ts_ep, _CROSS_EVENT_WINDOW_SEC):  # type: ignore[arg-type]
                    prev["val"] = f"{prev['val']}{vfrag}"
                    prev["ids"].append(eid)  # type: ignore[union-attr]
                    prev["ts_epoch"] = ts_ep
                    prev["ev"] = ev
                    idx += 1
                    continue
                if vop == "=" and (_is_sql_fragment(vfrag) or "SELECT" in vfrag.upper() or "INSERT" in vfrag.upper() or "UPDATE" in vfrag.upper() or "DELETE" in vfrag.upper() or "UNION" in vfrag.upper()):
                    if prev is not None and len(prev["ids"]) >= 2:  # type: ignore[arg-type]
                        _emit_var_buf(prev)
                    hbufs[vkey] = {"val": vfrag, "ids": [eid], "ts_epoch": ts_ep, "ev": ev}
                    idx += 1
                    continue

        # 5. Intra-event scan (raw first, then decoded Base64)
        matched_here = False
        for src_txt, is_dec in ((raw_text, False), (dec_text, True)):
            if not src_txt:
                continue
            recon, concat_method, frag_cnt = _deconcatenate_text(src_txt)
            i_name, i_eng = _detect_interpreter(recon)
            if not i_name and is_dec:
                # Preserve outer interpreter from raw line (e.g. `echo <b64> | base64 -d | psql`)
                i_name, i_eng = _detect_interpreter(raw_text)
            cat, op, base_sev = _classify_sql(recon)
            is_concat = bool(concat_method)
            if cat:
                if i_name:
                    detect_via = "interpreter+sql"
                elif is_concat:
                    detect_via = "concat_sql"
                else:
                    detect_via = "sql_syntax"
                meta_src = f"{raw_text} {recon}" if is_dec else recon
                db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(meta_src, i_eng, i_name)
                items.append(
                    _build_item(
                        ev,
                        category=cat,
                        operation=op,
                        engine=i_eng,
                        interpreter=i_name,
                        detect_via=detect_via,
                        base_sev=base_sev,
                        reconstructed=recon,
                        tables=_extract_tables(recon),
                        db_host=db_host,
                        db_port=db_port,
                        db_name=db_name,
                        db_user=db_user,
                        db_creds=db_creds,
                        is_concat=is_concat,
                        concat_method=concat_method,
                        fragment_count=frag_cnt,
                        from_decoded=is_dec,
                        event_ids=[eid],
                    )
                )
                consumed_event_ids.add(eid)
                matched_here = True
                break

        if matched_here:
            idx += 1
            continue

        # 6. Consecutive multi-line SQL fragments on same host/source within 10s
        if _RE_SQL_START_INCOMPLETE.match(raw_text.strip()) or raw_text.rstrip().endswith(("\\", "+", "||", ",")):
            if _is_sql_fragment(raw_text):
                src_name = str(ev.get("source") or "")
                parts = [raw_text.strip().rstrip("\\").strip()]
                stitch_ids = [eid]
                last_ep = ts_ep
                j = idx + 1
                while j < n_ev and (j - idx) <= _MAX_MULTILINE_SPAN:
                    nxt = events[j]
                    if str(nxt.get("host") or "").strip().lower() != host_low:
                        break
                    if src_name and str(nxt.get("source") or "") != src_name:
                        break
                    nxt_ep_raw = nxt.get("ts_epoch")
                    nxt_ep = float(nxt_ep_raw) if nxt_ep_raw is not None else None
                    if not _within_window(last_ep, nxt_ep, _MULTILINE_WINDOW_SEC):
                        break
                    ntxt = str(nxt.get("text") or "").strip()
                    if not ntxt:
                        break
                    if _RE_SQL_CONT_START.match(ntxt) or parts[-1].endswith((",", "+", "||")):
                        parts.append(ntxt.rstrip("\\").strip())
                        stitch_ids.append(int(nxt.get("id") or 0))
                        last_ep = nxt_ep
                        j += 1
                        if ntxt.endswith(";"):
                            break
                    else:
                        break
                if len(stitch_ids) >= 2:
                    joined = " ".join(parts)
                    cat, op, base_sev = _classify_sql(joined)
                    if cat:
                        i_name, i_eng = _detect_interpreter(joined)
                        db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(joined, i_eng, i_name)
                        items.append(
                            _build_item(
                                ev,
                                category=cat,
                                operation=op,
                                engine=i_eng,
                                interpreter=i_name,
                                detect_via="interpreter+sql" if i_name else "concat_sql",
                                base_sev=base_sev,
                                reconstructed=joined,
                                tables=_extract_tables(joined),
                                db_host=db_host,
                                db_port=db_port,
                                db_name=db_name,
                                db_user=db_user,
                                db_creds=db_creds,
                                is_concat=True,
                                concat_method="multiline_sql",
                                fragment_count=len(stitch_ids),
                                from_decoded=False,
                                event_ids=stitch_ids,
                            )
                        )
                        for sid in stitch_ids:
                            consumed_event_ids.add(sid)
                        idx = j
                        continue

        # 7. Bare DB client / CLI invocation (no inline SQL parsed)
        if interp:
            db_host, db_port, db_name, db_user, db_creds = _extract_conn_meta(raw_text, engine, interp)
            if _RE_SQL_CLIENT_HINT.search(raw_text) or db_host or db_creds or any(ch in raw_text for ch in ("-c", "-e", "-Q", "-f", "-i", "<")):
                items.append(
                    _build_item(
                        ev,
                        category="db_client",
                        operation="CLIENT",
                        engine=engine,
                        interpreter=interp,
                        detect_via="interpreter",
                        base_sev="low",
                        reconstructed=raw_text,
                        tables=[],
                        db_host=db_host,
                        db_port=db_port,
                        db_name=db_name,
                        db_user=db_user,
                        db_creds=db_creds,
                        is_concat=False,
                        concat_method="",
                        fragment_count=1,
                        from_decoded=False,
                        event_ids=[eid],
                    )
                )
                consumed_event_ids.add(eid)

        idx += 1

    # Flush unexecuted multi-fragment variable & staged .sql buffers
    for hbufs in var_bufs.values():
        for buf in hbufs.values():
            if len(buf["ids"]) >= 2:  # type: ignore[arg-type]
                _emit_var_buf(buf)
    for buf in sql_file_bufs.values():
        if len(buf["ids"]) >= 2:  # type: ignore[arg-type]
            _emit_file_buf(buf)

    # Sort items chronologically
    items.sort(key=lambda it: (str(it.get("ts") or "9999"), int(it.get("event_id") or 0)))

    # Aggregate categories
    cat_stats: Dict[str, Dict[str, object]] = {}
    for it in items:
        ck = str(it["category"])
        st = cat_stats.get(ck)
        if st is None:
            st = {"key": ck, "label": _CATEGORY_LABEL.get(ck, ck), "count": 0, "concat_count": 0, "max_severity": "low"}
            cat_stats[ck] = st
        st["count"] = int(st["count"]) + 1  # type: ignore[arg-type]
        if it["is_concatenated"]:
            st["concat_count"] = int(st["concat_count"]) + 1  # type: ignore[arg-type]
        st["max_severity"] = _higher_sev(str(st["max_severity"]), str(it["severity"]))

    categories = [cat_stats[k] for k, _ in _CATEGORY_META if k in cat_stats]

    # Aggregate targets / tables rollup
    tgt_map: Dict[Tuple[str, str], Dict[str, object]] = {}

    def _add_target(kind: str, val: str, it: Dict[str, object]) -> None:
        clean = (val or "").strip()
        if not clean:
            return
        tkey = (kind, clean.lower())
        tg = tgt_map.get(tkey)
        if tg is None:
            tg = {
                "target": clean,
                "kind": kind,
                "engines": [],
                "operations": [],
                "source_hosts": [],
                "db_users": [],
                "creds": [],
                "hit_count": 0,
                "via_concat": False,
                "max_severity": "low",
                "first_seen": str(it.get("ts") or ""),
                "last_seen": str(it.get("ts") or ""),
                "event_ids": [],
            }
            tgt_map[tkey] = tg
        tg["hit_count"] = int(tg["hit_count"]) + 1  # type: ignore[arg-type]
        if it["is_concatenated"]:
            tg["via_concat"] = True
        tg["max_severity"] = _higher_sev(str(tg["max_severity"]), str(it["severity"]))
        ts_s = str(it.get("ts") or "")
        if ts_s:
            if not tg["first_seen"] or ts_s < str(tg["first_seen"]):
                tg["first_seen"] = ts_s
            if not tg["last_seen"] or ts_s > str(tg["last_seen"]):
                tg["last_seen"] = ts_s
        for field_k, val_k in (("engines", it.get("engine")), ("operations", it.get("operation")), ("source_hosts", it.get("host")), ("db_users", it.get("db_user"))):
            sval = str(val_k or "").strip()
            lst = tg[field_k]  # type: ignore[assignment]
            if sval and sval not in lst:  # type: ignore[operator]
                lst.append(sval)  # type: ignore[union-attr]
        for cv in it.get("db_creds") or ():  # type: ignore[attr-defined]
            cs = str(cv or "").strip()
            clst = tg["creds"]  # type: ignore[assignment]
            if cs and cs not in clst and len(clst) < 8:  # type: ignore[operator,arg-type]
                clst.append(cs)  # type: ignore[union-attr]
        eid_i = int(it.get("event_id") or 0)
        if eid_i > 0 and eid_i not in tg["event_ids"]:  # type: ignore[operator]
            tg["event_ids"].append(eid_i)  # type: ignore[union-attr]

    for it in items:
        for tbl in it.get("tables") or ():  # type: ignore[attr-defined]
            _add_target("table", str(tbl), it)
        if it.get("db_name"):
            _add_target("database", str(it["db_name"]), it)
        if it.get("db_host"):
            host_lbl = str(it["db_host"])
            if it.get("db_port"):
                host_lbl = f"{host_lbl}:{it['db_port']}"
            _add_target("db_host", host_lbl, it)

    targets = sorted(
        tgt_map.values(),
        key=lambda t: (-SEVERITY_RANK.get(str(t["max_severity"]), 0), -int(t["hit_count"]), str(t["target"]).lower()),
    )

    total_concat = sum(1 for it in items if it["is_concatenated"])
    total_interp = sum(1 for it in items if it["interpreter"])
    total_sql = sum(1 for it in items if it["category"] != "db_client")
    total_rce = sum(1 for it in items if it["category"] == "rce_os")
    total_with_creds = sum(1 for it in items if it.get("db_creds"))
    unique_tables = sum(1 for t in targets if t["kind"] == "table")
    unique_dbs = sum(1 for t in targets if t["kind"] == "database")
    unique_db_hosts = sum(1 for t in targets if t["kind"] == "db_host")

    return {
        "summary": {
            "total_queries": len(items),
            "total_concat": total_concat,
            "total_interpreter": total_interp,
            "total_sql_syntax": total_sql,
            "total_rce": total_rce,
            "total_with_creds": total_with_creds,
            "unique_tables": unique_tables,
            "unique_dbs": unique_dbs,
            "unique_db_hosts": unique_db_hosts,
        },
        "categories": categories,
        "targets": targets,
        "items": items,
    }
