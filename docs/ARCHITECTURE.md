# Architecture & Contributor Guide

This document maps how `motlhala` works end-to-end—connecting CLI usage to internal modules, functions, data structures, invariants, and extension points so you can modify or extend it safely.

---

## 1. Repository Layout

```text
motlhala/
├── pyproject.toml                       # PEP 639 metadata, console scripts (motlhala, log-hunt, binlog-hunt)
├── LICENSE                              # MIT License
├── README.md                            # Quickstart & install
├── CONTRIBUTING.md                      # Local dev setup, test & PR checklist
├── docs/
│   ├── USAGE.md                         # Task-oriented CLI & query cookbook
│   └── ARCHITECTURE.md                  # You are here
├── src/motlhala/
│   ├── __init__.py                      # Public library API exports
│   ├── __main__.py                      # `python -m motlhala` entrypoint
│   ├── cli.py                           # Unified `motlhala {log,binlog,excel}` command dispatcher
│   ├── log_hunt.py                      # Heterogeneous log hunter, SQLite/FTS5 store, merge/load, FZF/curses UI
│   ├── excel_export.py                  # Pure-stdlib OOXML (.xlsx) writer + resilient CSV parser (`iter_csv_*_resilient`)
│   ├── payloads.py                      # Base64 decoder, magic-byte classifier, custom Python/shell parsers, wrapping, export
│   ├── binlog_hunt.py                   # MySQL/MariaDB binary log analyzer & auth correlation engine
│   └── binlog_schema.py                 # Binlog schema & content discovery (`--list-tables`)
└── tests/
    ├── test_cli_and_api.py              # Public exports, `-m motlhala`, CLI smoke tests
    ├── test_log_hunt.py                 # Log discovery, timestamps, timezones, SQLite, hostnames, filtering, TUI/UI
    ├── test_payloads_and_browser.py     # Base64, GZIP/ZIP/Java magic, py/sh parsers, ANSI wrap, Ctrl-E/batch export
    ├── test_excel_export.py             # Stdlib OOXML (.xlsx) generation, host color fills, XML sanitization, CLI
    ├── test_binlog_hunt.py              # Binlog event parsing, auth alerts, BLOB spill, query_b64 & thread_id
    └── test_binlog_schema.py            # `--list-tables` discovery, DDL/schema parsing, MariaDB fallback
```

---

## 2. High-Level Data Flows

### 2.1 `log-hunt` (`motlhala log`)

```mermaid
flowchart TD
    A["CLI Args (build_arg_parser -> main)"] --> B{"Mode"}
    B -->|"Live Hunt (-f / paths)"| C["discover_log_files (text, .gz/.bz2/.xz, .journal)"]
    C --> D["Workers (_worker_loop -> search_one_file)"]
    D -->|"Per-worker disk spill (> spill_threshold)"| E["ExternalMatchStore (RAM + temp JSONL merge-sort)"]
    B -->|"--merge FILES..."| F["iter_records_from_file (CSV, JSON, JSONL, SQLite, .journal)"]
    F --> E
    B -->|"--load / --browse FILE"| G["iter_records_from_file + SQL WHERE pushdown"]
    G --> E
    E --> H{"Outputs & Views"}
    H -->|"CSV / JSON / JSONL / MD"| I["Streaming writers + render_markdown_summary"]
    H -->|"--decode-csv"| K2["_write_decoded_csv -> payloads.decode_text_recursively"]
    H -->|"--sqlite / --sqlite-append"| J["_write_sqlite_db (runs, matches, errors, matches_fts)"]
    H -->|"--export-payloads"| K["_batch_export_payloads -> payloads.export_payloads"]
    H -->|"--browse / --load"| L["launch_browser -> launch_fzf_browser / launch_curses_browser"]
    L -->|"FZF subprocess callbacks"| M["--_preview / --_preview-pager / --_export"]
    M --> N["format_expanded_record -> payloads.py"]
```

### 2.2 `binlog-hunt` (`motlhala binlog`)

```mermaid
flowchart TD
    A["CLI Args (build_arg_parser -> main)"] --> B["discover_binlogs (BINLOG_MAGIC / gzip)"]
    B --> C{"Mode"}
    C -->|"Default Hunt"| D["Workers (_worker_loop -> process_one_file)"]
    D -->|"Streams mysqlbinlog -v / -vv"| E["parse_hunt_stream -> HuntEvent (+ thread_id, query_b64)"]
    E --> F["analyze_auth_correlations (Brute-Force, Spray, Multi-IP)"]
    E --> G["JSON / JSONL / CSV + _auth_ips.csv + _alerts.csv + _stats.json"]
    C -->|"--list-tables"| H["binlog_schema.run_schema_discovery"]
    H -->|"mysqlbinlog -vv --print-table-metadata"| I["profile_binlog_stream + parse_schema_sql"]
    I --> J["Terminal / Markdown / CSV / JSON schema report"]
```

---

## 3. Usage-to-Implementation Cross-Reference

Use this map to jump from any CLI feature straight to the implementation.

### 3.1 Input Discovery, Hostname Attribution & Filtering ([log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py))

| CLI Feature / Flag | Symbol(s) | Implementation Notes |
|---|---|---|
| `[HOST:][ALIAS][@TZ]=PATH` | `_parse_source_spec` | Strips valid `@TZ` from the right first (preserving `:` in offsets like `@+02:00`), then splits `HOST:ALIAS`. |
| `-f`, folders, archives, `.journal` | `discover_log_files`, `classify_log_file` | Returns 6-tuples `(path, compression, size, alias, tz, host)`. Recognizes systemd `LPKSHHRH` magic for `.journal`/`.journal~`. |
| `--host` / `--hostname` | `SearchConfig.default_hostname`, `iter_records_from_file`, `search_one_file` | Row-level `_HOSTNAME` (journals) and `DeviceName`/`Computer`/`hostname` (CSV/Defender KQL) act as fallback when `--host` / `HOST:` is omitted; `HOST:` on `--merge` overrides existing row hostnames. |
| `--filter-source`, `--exclude-source`, `--filter-host`, `--exclude-host` | `_parse_filter_set`, `_match_passes_filters`, `iter_records_from_file`, `search_one_file` | Case-insensitive, comma-splitting filter sets. Applied during live hunts, `--load`, and `--merge`. |

### 3.2 Timestamps, Timezones & Memory-Bounded Scanning ([log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py))

| CLI Feature / Flag | Symbol(s) | Implementation Notes |
|---|---|---|
| Timestamp extraction | `extract_line_timestamp`, `RE_TS_*` regexes | Handles ISO, Apache, syslog (rollover year logic), auditd, CEF `rt=`, systemd `__REALTIME_TIMESTAMP`, compact digit runs (`RE_TS_COMPACT_DIGITS`), JSON string/epoch keys, and nested `"line"` fields. |
| `--ts-col`, `--fix-ts`, `--in-place` | `_extract_field_from_line`, `_parse_ts_cell_value`, `fix_file_timestamps` | Overrides auto-detected timestamp column across CSV headers, JSON keys, and embedded pipe/JSON/KV fields inside `line` (strictly without leaking unrelated dates), and atomically repairs/re-sorts already-generated CSV, JSON, JSONL, and SQLite (+ FTS5 rebuild) files. |
| `--cut-after`, `--cut-col`, `--cut-regex`, `--cut-out-col` | `cut_csv_column` | Streams any CSV row-by-row into an atomic temp file, removing the earliest literal/regex match and everything after it into `trimmed_line` (when targeting `line`) or `<col>_trimmed` (preserving all original columns). Defaults to `line` when present; requires `--cut-col` if `line` is absent. |
| `--input-tz`, `--output-tz`, `--utc`, `ALIAS@TZ=PATH` | `resolve_timezone`, `_local_tz`, `parse_user_datetime` | Uses stdlib `zoneinfo.ZoneInfo` plus fixed offsets (`UTC±HH:MM`) and common abbreviations (`SAST`, `EST`, `PST`, etc.). Default naive assumption and output display stay local system time unless overridden. |
| Multi-core regex & keyword scan | `_build_matchers`, `_bytes_match_any`, `search_one_file`, `_worker_loop` | Batches byte prefilters into groups of 64 patterns (`BYTE_PREFILTER_BATCH_SIZE`) to avoid regex engine bloat/exhaustion on large IOC files. |
| `--spill-threshold`, `--cache-dir` | `ExternalMatchStore`, `_flush_completed_matches` | Both workers and the coordinator k-way merge-sort spill JSONL chunks to disk (`NamedTemporaryFile` / `TemporaryDirectory`) once buffer size hits threshold, deleting temp files in `finally` blocks. |

### 3.3 SQLite + FTS5 Storage & Querying ([log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py))

| CLI Feature / Flag | Symbol(s) | Implementation Notes |
|---|---|---|
| `--sqlite`, `-o *.db`, `--sqlite-append` | `_write_sqlite_db` | Creates `runs`, `matches` (with B-tree indexes on `run_id`, `ts_epoch`, `ts`, `hostname`, `source`, `keyword`, `file`), `errors`, and external-content `matches_fts` (`fts5`). Inspects `PRAGMA table_info` on `--sqlite-append` to auto-migrate older DBs (`ALTER TABLE` + FTS5 rebuild). |
| `--load FILE.db`, `--merge FILE.db` | `iter_records_from_file` (SQLite branch) | Inspects `PRAGMA table_info(matches)` for `hostname`/`host` backwards compatibility. Pushes `ts_epoch` bounds and ASCII `source`/`hostname` `IN`/`NOT IN` filters down to SQL `WHERE`, while keeping Python post-filtering for non-ASCII strings (because SQLite `LOWER()` only folds ASCII). |

### 3.4 Pretty-Printing, Syntax Highlighting & Interactive UI ([log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py), [payloads.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/payloads.py))

| Feature | Symbol(s) | Implementation Notes |
|---|---|---|
| Multi-format pretty printer | `prettify_log_payload`, `_prettify_log_payload_inner`, `_syntax_highlight_line` | Detects Systemd Journal JSON, nested JSON, XML, CEF, StackTrace, KV/HTTP, or plain Text. Wraps errors cleanly and falls back to raw `"Text"` so malformed records never break previews. |
| FZF browser & preview callbacks | `launch_fzf_browser`, `_read_preview_record`, `format_expanded_record` | Writes records to a JSONL index with byte offsets; `fzf` receives `<idx>\t<offset>\t<display_line>` with `--multi --delimiter=\t --with-nth=3..`, `-i` (or `+i` under `--case-sensitive`), and `--exact` by default (`--fuzzy` opts out). List rows keep up to 64 KiB and automatically append `[DECODED: ...]` text (including pre-decoded CSV columns `decoded_line`/`b64_decoded`/`parsed_output`, Base64, compressed streams, ZIP/JAR, URL-encoded, and JSON-escaped `\/`/`\u00XX`) unless `--no-decode-b64` is set. Preview (`--_preview`), pager (`--_preview-pager`), and export (`--_export`) read a single line via `fh.seek(offset)`. |
| `--focus-col` / `--browse-col` / `--display-col` | `LogMatch.focus_text`, `iter_records_from_file`, `launch_fzf_browser`, `format_expanded_record` | Extracts any CSV column, JSON key, or embedded `line` field into `LogMatch.focus_text` (persisted across `ExternalMatchStore` disk spills), omits earlier metadata clutter in list rows so the focused column starts immediately on the left, highlights `── Focused Column (NAME) ──` at the top of the preview pane, and also decodes Base64 inside `focus_text`. |
| Browse-mode CSV cleanup (`Ctrl-D`/`Alt-K`/`Ctrl-Z`/`Ctrl-S`/`Alt-D`/`--save-cleaned`) | `_triage_mutate`, `_write_cleaned_records`, `_write_decoded_records`, `_write_matches_to_path`, `_default_cleaned_path` | Maintains removed byte offsets and an undo history stack atomically in `triage_state.json`. `reload-sync(--_triage remove/keep-only/undo ...)` filters `fzf_input.txt` live without losing record identity; `Ctrl-S` writes kept `LogMatch` rows safely to a cleaned CSV/JSON/JSONL/SQLite file, and `Alt-D` (`--_triage save-decoded`) writes a recursively decoded Base64 CSV from kept rows. |
| Analyst notes (`Ctrl-N`, `LogMatch.notes`) | `_resolve_note_editor`, `_edit_note_in_editor`, `_strip_note_comments`, `_annotate_fzf_line_with_note`, `--_triage note`, `--_triage refresh`, `--_triage-state` | Opens a temporary editor buffer (`MOTLHALA_EDITOR` > `VISUAL` > `EDITOR` > `vim`/`vi`/`nano`, pre-populated with existing note + `#` context lines; `:wq` saves, deleting text + `:wq` clears, unchanged `:q` or `:cq` cancels). Stores live per-offset multi-line notes in `triage_state.json` without mutating `fzf_input.txt`, overlays compact `[NOTE: ...]` badges dynamically on reload (and multi-line `Note    : ...` in preview/pager via `--_triage-state`), and persists notes into CSV (`notes`), decoded CSV, JSON/JSONL, SQLite (+ FTS5 auto-migration), and Excel exports. |
| Live search-term highlighting | `_parse_fzf_query_terms`, `_highlight_match_and_query_ansi` | Parses `{q}` extended-search terms, ignores negations (`!term`), highlights IOC matches in red underline and live `{q}` terms in bold yellow highlight (`\x1b[1;4;30;43m`). |
| `curses` fallback browser | `launch_curses_browser`, `build_curses_list_rows` | Used automatically when `fzf` is missing or `--ui curses` is set. Supports `Ctrl-E` export (`ch == 5`), `Ctrl-D` remove (`ch == 4`), `Ctrl-Z` undo (`ch == 26`), `Ctrl-S` save (`ch == 19`), and `Ctrl-B` decoded CSV (`ch == 2`). |

### 3.5 Base64 Decoding, Wrapping, Custom Parsers & Export ([payloads.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/payloads.py))

| CLI Feature / Flag | Symbol(s) | Implementation Notes |
|---|---|---|
| Auto recursive Base64 & magic detection | `decode_text_recursively`, `extract_base64_payloads`, `classify_bytes`, `_safe_decompress` | Recursively decodes nested Base64 (up to `--b64-depth`, default `5`) and nested compressed streams (up to 3 layers) with cycle & ops-budget guards, skips hex hashes and noise, classifies magic headers (`GZIP`, `BZIP2`, `XZ`, `ZLIB`, `ZIP/JAR`, Java `.ser`, `ELF`, `PE`, `PDF`, `PNG`, `JPEG`, `SQLite`, `JSON`, `XML`, `UTF-8`, `UTF-16LE`), and enforces a strict 2 MB preview decompression cap (`MAX_PREVIEW_DECOMPRESS_BYTES`). |
| Search inside embedded payloads (`--search-payloads`) | `has_encoded_payload_hint_bytes`, `extract_searchable_payload_text`, `summarize_decoded_payloads`, `_record_matches_keywords` | Fast byte/string hint gate avoids decoding plain log lines, then extracts recursive Base64/UTF-16LE/GZIP/BZIP2/XZ/ZLIB, bounded ZIP/JAR member names+text, and URL-encoded (`%XX`) payloads. Wired into `log_hunt.search_one_file`, `--load`/`--merge` keyword filtering, `fzf`/`curses` `[DECODED: ...]` list search, and `binlog_hunt` SQL/row/BLOB scanning (bypassing raw-only prefilters when enabled). |
| `--decode-csv`, `--decoded-only`, `--b64-depth` | `_write_decoded_csv`, `decode_text_recursively` | Exports a new CSV across `--load`, `--merge`, or live hunts containing `decoded_line`, `b64_count`, `b64_max_depth`, `b64_kinds`, `b64_decoded`, and `b64_sha256` (plus optional `parsed_output` when combined with `--py-parser`/`--sh-parser`). |
| `--py-parser` | `run_line_parser` (`kind="python"`) | Accepts an inline expression (`eval`), multi-line snippet (`exec` defining `parse`/`result`/`out`/stdout), or `.py` file (`parse(line, record)` function via `importlib` or subprocess fallback). Pre-populates `base64`, `gzip`, `zlib`, `json`, `re`, `urllib`, `line`, `record`. Raw `bytes` return values are auto-classified via `classify_bytes`. |
| `--sh-parser`, `--shell` | `run_line_parser` (`kind="shell"`), `_resolve_shell` | Resolves explicit `--shell`, else `$SHELL`, else `bash`/`sh`. Feeds `line` on stdin and `$1` (when `<= 32 KiB`, non-`fish`) plus `MOTLHALA_*` metadata env vars. Binary stdout is auto-classified & decompressed if compressed. |
| Line wrapping (`--wrap` / `Ctrl-W`) | `wrap_ansi_line`, `wrap_ansi_text` | Uses `FZF_PREVIEW_COLUMNS` in `--_preview` to wrap wide text and close/re-open ANSI SGR styles cleanly across wrapped rows. |
| `Ctrl-E` / `--export-payloads` / `--export-dir` | `export_payloads`, `_batch_export_payloads` | Writes raw decoded bytes (`event_00001_p1_<sha12>.<ext>`), `_decompressed.<ext>` when applicable, and appends provenance records to `manifest.jsonl`. |
| `motlhala excel` / `--xlsx` / `--host-color` | [excel_export.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/excel_export.py) (`csv_to_excel`, `rows_to_excel`, `iter_csv_rows_resilient`, `iter_csv_dicts_resilient`, `_export_matches_to_xlsx`) | Streams CSV rows with multi-stage quote/escape/NUL/overflow recovery (preserving bounded multi-line RFC-4180 cells) in two O(unique-hosts) passes into a pure-stdlib ZIP/OOXML `.xlsx` workbook with frozen headers, auto-filters, wrapped log/command columns, distinct per-host pastel fills, XML control-byte/formula sanitization, and a `Host Legend` summary tab. |

### 3.6 MySQL/MariaDB Binlog Analysis & Schema Discovery ([binlog_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/binlog_hunt.py), [binlog_schema.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/binlog_schema.py))

| CLI Feature / Flag | Symbol(s) | Implementation Notes |
|---|---|---|
| Binlog hunt stream | `process_one_file`, `parse_hunt_stream`, `HuntEvent` | Streams `mysqlbinlog --base64-output=DECODE-ROWS -v` (or `-vv` with `--rows-query`), tracks CEF `audit_log` rows, watched tables (`USER_TABLES`, `CREDENTIAL_TABLES`, `FILE_TABLES`), SQL DDL/DML, and all-table keyword matches (windowed chunking for multi-MB BLOBs). |
| `thread_id` & `query_b64` | `RE_THREAD_ID`, `RE_PSEUDO_THREAD_ID`, `_encode_query_b64` | Captures MySQL connection ID from event headers (`thread_id=`) cleared on `Xid`/`COMMIT`. Stores Base64 UTF-8 of the SQL statement (or `-vv` `Rows_query` / pseudo-SQL row block), capped at `MAX_QUERY_B64_RAW_BYTES` (64 KB raw). |
| Auth correlations | `analyze_auth_correlations` | Aggregates `AuthRecord` streams per source IP & user to flag brute force, password spray (including unknown usernames), and multi-IP logins. |
| `--list-tables` discovery | `run_schema_discovery`, `profile_binlog_stream`, `parse_schema_sql`, `detect_hints` | Runs `mysqlbinlog -vv --print-table-metadata` (with automatic fallback for MariaDB), combines `binlog_metadata > ddl_in_binlog > schema_file` column names, tracks per-column value/NULL/max-len stats, content hints, and bounded samples. |

---

## 4. Contributor Extension Recipes

### 4.1 Add a new binary magic signature or archive handler ([payloads.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/payloads.py))
1. In `classify_bytes`, add your magic-byte check (and optional archive member inspection).
2. Add the human-readable `kind` string to `_KNOWN_BINARY_KINDS` so `extract_base64_payloads` keeps it without requiring printable UTF-8 text.
3. Add a unit test in [test_payloads_and_browser.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/tests/test_payloads_and_browser.py).

### 4.2 Add a new log pretty-printer or syntax highlighter ([log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py))
1. Add detection and formatting inside `_prettify_log_payload_inner` (return a short format label and `List[str]` lines; remember huge payloads are capped safely at 1 MB).
2. Handle that format label inside `_syntax_highlight_line_inner` (never assume `prettify` and `highlight` cannot raise — outer wrappers catch exceptions and fall back to `"Text"`).
3. Test both clean and malformed inputs in [test_log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/tests/test_log_hunt.py).

### 4.3 Add a new timestamp format ([log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py))
1. Compile a module-level `RE_TS_*` pattern in [log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py).
2. Wire it inside `extract_line_timestamp` using `_build_dt(...)` so `input_tz` / `output_tz` normalization applies automatically (avoid assuming UTC unless the format itself carries an explicit `Z`/`+00:00` offset).
3. Add positive and timezone-shift test cases in `test_timestamp_parsing_and_sorting` / `test_timezones_and_defender_kql_csv`.

### 4.4 Add a new column to SQLite exports ([log_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/log_hunt.py))
1. Update `CREATE TABLE IF NOT EXISTS matches` and `INSERT INTO matches` in `_write_sqlite_db` (and `matches_fts` if full-text searchable).
2. On `existing_append`, check `PRAGMA table_info(matches)` and run `ALTER TABLE matches ADD COLUMN ...` (and recreate `matches_fts` if its columns changed) so old `.db` files migrate cleanly.
3. Update `iter_records_from_file`'s SQLite reader to inspect `PRAGMA table_info(matches)` before selecting the column so reading legacy DBs remains backwards-compatible.

### 4.5 Add a new watched MySQL table or detector ([binlog_hunt.py](file:///home/gladwin/Documents/Dev/Threat%20Hunting/motlhala/src/motlhala/binlog_hunt.py))
1. Add the table name (lowercase) to `USER_TABLES`, `CREDENTIAL_TABLES`, `FILE_TABLES`, or `AUDIT_TABLES`.
2. Handle row extraction in `flush_row()` inside `parse_hunt_stream` (noting `row_op == "UPDATE"` gives before-image in `where_cols` and after-image in `set_cols`).
3. Ensure `HuntEvent` receives `thread_id=row_thread_id` and `query_b64=_get_row_query_b64()`, and obey `MAX_STORED_COL_BYTES` so multi-MB BLOBs do not bloat worker RAM.

---

## 5. Key Design Invariants & Pitfalls

1. **Zero external runtime dependencies**: `motlhala` targets restricted/air-gapped IR hosts and requires only Python 3.9+ stdlib (`_DC_SLOTS_KW` enables `slots=True` on dataclasses only on Python 3.10+).
2. **Direct script execution compatibility**: `launch_fzf_browser` spawns `sys.executable <path/to/log_hunt.py> --_preview ...` directly (not `-m`), so `log_hunt.py` imports `payloads` using an `if __package__:` guard and works in both modes.
3. **`fzf` field indexing**: `fzf_cmd` uses `--delimiter=\t --with-nth=3..` so users search only visible text (not index numbers or byte offsets). Do **not** add `--nth=3..` alongside `--with-nth=3..` — on `fzf` 0.75.0+, combining both disables matching.
4. **No extra `subprocess.run` before `fzf`**: unit tests mock `shutil.which` + `subprocess.run` and expect `captured_cmds[0]` to be the `fzf` invocation.
5. **SQLite `LOWER()` vs Unicode**: SQLite's built-in `LOWER()` only case-folds ASCII bytes; `iter_records_from_file` skips SQL pushdown for non-ASCII filter terms and relies on Python's `.lower()` post-filter instead.
6. **Memory caps on untrusted inputs**: Always bound decompression (`MAX_PREVIEW_DECOMPRESS_BYTES = 2 MiB`), stored binlog columns (`MAX_STORED_COL_BYTES = 64 KiB`), and `query_b64` raw size (`MAX_QUERY_B64_RAW_BYTES = 64 KiB`).
