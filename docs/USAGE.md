# Field Usage Guide

Practical command patterns for day-to-day incident response with `motlhala` (`log-hunt` / `motlhala log` and `binlog-hunt` / `motlhala binlog`).

---

## 1. Searching Heterogeneous Logs (`log-hunt`)

### Target & Source Specifier Syntax

Targets passed to `-f` (or positional args) and `--merge` support:

```text
[HOST:][ALIAS][@TZ]=PATH
```

- **`HOST:`** tags every match with `hostname` (overrides row-level host fields and global `--host`).
- **`ALIAS`** sets the `source` column/badge (on `--merge`, omitting `ALIAS` preserves each file's existing `source`, falling back to its filename stem).
- **`@TZ`** overrides `--input-tz` for naive timestamps from just that source (e.g., `UTC`, `+02:00`, `Africa/Johannesburg`).

Examples:

```bash
# Search multiple folders/files/journals on a single host
log-hunt --host web01 -f nginx=/mnt/web01/var/log/nginx -f jrn=/mnt/web01/var/log/journal \
  -K iocs.txt --from '2026-12-10 00:00' -o web01.csv

# Hunt across multiple mounted hosts in one run
log-hunt -f web01:nginx=/mnt/web01/nginx -f db01:mysql@UTC=/mnt/db01/mysql \
  -k 'GroovyShell' -e 'curl\s+http' --utc -o all_hosts.csv --sqlite case.db
```

---

## 2. Merging, Timezone Alignment & Filtering

### Merging Multiple Runs / Sources

Combine CSV, JSON, JSONL, SQLite DBs, Defender KQL CSVs, and systemd `.journal` / `journalctl -o json` exports into one chronologically sorted timeline:

```bash
# Merge CSVs from two hosts while keeping inner source values (nginx, auth, ...)
log-hunt --merge web01:=web01_hits.csv web02:=web02_hits.csv defender@UTC=kql.csv \
  --output-tz Africa/Johannesburg -o timeline.csv --browse

# Combine multiple SQLite case databases into a single timeline DB
log-hunt --merge web01_case.db db01_case.db --utc -o master_timeline.db
```

### Post-Generation Filtering (`source` & `hostname`)

Filter previously generated CSV/JSON/JSONL/SQLite files without re-scanning raw logs (all filters are case-insensitive, repeatable, and comma-separated):

```bash
# Browse only nginx hits from a merged file
log-hunt --load master_timeline.db --filter-source nginx

# Export a clean subset for one host, excluding healthcheck noise
log-hunt --load timeline.csv --filter-host web01 --exclude-source healthcheck -o web01_clean.csv
```

### Selecting a Specific Timestamp Column & Repairing Existing Files (`--ts-col`, `--fix-ts`)

Use `--ts-col` (alias `--timestamp-col`) when a CSV/JSON/JSONL/SQLite file has a non-standard timestamp column name or multiple timestamp columns (also works on `motlhala excel --ts-col`):

```bash
# Load or merge using a specific CSV timestamp column instead of auto-detection
log-hunt --load events.csv --ts-col EventCreated -o normalized.csv
motlhala excel events.csv --ts-col EventCreated -o events.xlsx

# Fix & re-sort already-generated CSV, JSON, JSONL, or SQLite files (writes <stem>_fixed.<ext> by default)
log-hunt --fix-ts hits.csv --ts-col EventCreated --input-tz UTC --output-tz +02:00

# Atomically overwrite existing files in place (and optionally export color-coded Excel)
log-hunt --fix-ts case.db --ts-col EventCreated --in-place
log-hunt --fix-ts hits.csv --ts-col EventCreated -o hits_fixed.csv --xlsx hits_fixed.xlsx
```

### Trimming Column Content (`--cut-after`, `--cut-col`)

Remove a matched string (or regex with `--cut-regex`) and everything following it in a CSV column, saving the result into a new column (`trimmed_line` when targeting `line`, or `<col>_trimmed` otherwise; override with `--cut-out-col`). Defaults to `line` if present — if a CSV has no `line` column, `--cut-col` is required:

```bash
# Trim a log-hunt CSV (defaults to 'line' -> writes new 'trimmed_line' column)
log-hunt hits.csv --cut-after "| something.java" -o hits_trimmed.csv

# Trim an arbitrary non-log-hunt CSV (must specify --cut-col when 'line' doesn't exist)
log-hunt defender.csv --cut-col CommandLine --cut-after "| something.java" -o defender_trimmed.csv

# Regex cut (repeatable; cuts at earliest match), custom output column, and color-coded Excel
log-hunt hits.csv --cut-regex --cut-after '\s*\|\s*\S+\.java' --cut-out-col clean_msg --xlsx clean.xlsx

# Combine with --decode-csv (trim the recursively decoded payload into 'decoded_line_trimmed')
log-hunt --load hits.csv --decode-csv decoded.csv --cut-col decoded_line --cut-after "| something.java"
```

---

## 3. Iterative SQLite + FTS5 Workflows

Write results to an indexed SQLite DB (`runs`, `matches`, `errors`, `matches_fts`) and append later runs iteratively:

```bash
# Run 1: create case.db
log-hunt -f web01:nginx=/mnt/web01/nginx -K iocs.txt --sqlite case.db

# Run 2 & 3: append additional hosts/sources into the same database
log-hunt -f db01:journal=/mnt/db01/journal -K iocs.txt --sqlite-append case.db
log-hunt --load defender_kql.csv --host win01 --sqlite-append case.db
```

Query `case.db` directly with `sqlite3` using full-text search:

```sql
SELECT m.ts, m.hostname, m.source, m.file, m.line_no, m.line
FROM matches_fts f
JOIN matches m ON m.id = f.rowid
WHERE matches_fts MATCH 'hostname:web01 AND GroovyShell'
ORDER BY m.ts_epoch ASC;
```

---

## 4. Interactive Browser (`fzf` & `curses`)

Launch the browser during a scan (`--browse`), after a merge (`--merge ... --browse`), or directly from saved results (`--load FILE`):

| Key / Control | Action |
|---|---|
| `Type text` | Exact case-insensitive substring filter by default (`-i`, up to 64 KiB per row) that automatically searches decoded embedded payloads (`--no-decode-b64` disables); use `--fuzzy` for fuzzy mode, `'term` for fuzzy-per-term, `!term` to exclude |
| `Tab` / `Shift-Tab` / `Ctrl-A` | Mark/unmark individual rows (`Tab`) or toggle all filtered matches (`Ctrl-A`) |
| `Ctrl-D` | Remove the current row (or all `Tab`-marked rows) from the session list |
| `Ctrl-N` | Open a temporary `vim`/`$VISUAL`/`$EDITOR` buffer to add, edit, or clear an analyst note on the current row or all `Tab`-marked rows (`:wq` saves, deleting text + `:wq` clears, unchanged `:q` or `:cq` cancels; multi-line notes supported and persisted in `notes` / SQLite + FTS5 / Excel) |
| `Alt-K` | Keep **only** the currently filtered matches and remove everything else |
| `Ctrl-Z` | Undo the last `Ctrl-D` or `Alt-K` removal batch |
| `Ctrl-S` | Save remaining kept rows to CSV/JSON/JSONL/SQLite (defaults to `<input>_cleaned.csv` or `--save-cleaned PATH`; exiting with unsaved removals also prompts) |
| `Alt-D` | Save remaining kept rows directly as a recursively decoded Base64 CSV (`<input>_decoded.csv`, prompting for path & `--decoded-only`) |
| `Up` / `Down` / Click | Select event and update live preview pane (search terms highlighted in yellow, IOC matches in red) |
| `Enter` / Double-Click | Open full-screen scrollable expanded view in `less -R` |
| `Ctrl-E` | Export decoded Base64 / binary / compressed payloads (plus `manifest.jsonl`) to `--export-dir` |
| `Ctrl-W` | Toggle line wrapping in both list and preview panes |
| `Ctrl-L` | Switch preview layout between bottom (60%) and right (55%) |
| `Ctrl-P` | Show / hide the preview pane |
| `Shift-Up` / `Shift-Down` | Scroll the preview pane without changing selection |

*(If `fzf` is not installed, `log-hunt` falls back automatically to the built-in `curses` browser, which also supports `Ctrl-N` notes, `Ctrl-D` remove, `Ctrl-Z` undo, `Ctrl-S` save, and `Ctrl-B` decoded CSV.)*

CSV inputs containing embedded/unescaped quotes (`"`), backslash-escaped quotes (`\"`), stray unclosed quotes, or NUL bytes are repaired automatically without swallowing subsequent rows, while legitimate multi-line RFC-4180 quoted cells are preserved.

Quick CSV triage workflow:
```bash
log-hunt --load hits.csv --save-cleaned hits_investigated.csv
```
Filter out false positives with `Tab`/`Ctrl-A` + `Ctrl-D` (or narrow to relevant hits with `Alt-K`), then press `Ctrl-S` to write the cleaned CSV without touching `hits.csv`.

Focus on a specific column when browsing wide CSVs (`--focus-col` / `--browse-col` / `--display-col`) so earlier columns don't bury the text you care about (also shows a `── Focused Column (NAME) ──` block at the top of the preview pane and still keeps full rows intact):
```bash
# Focus on CommandLine in a Defender KQL CSV
log-hunt --load defender.csv --focus-col CommandLine

# Focus on decoded or trimmed output from earlier runs
log-hunt --load decoded.csv --focus-col decoded_line
log-hunt --load hits_trimmed.csv --focus-col trimmed_line
```

---

## 5. De-obfuscating Payloads & Extracting Embedded Files

### Automatic Recursive Base64 & Magic Detection
When inspecting events in the browser preview (or exporting with `--decode-csv`), `log-hunt` automatically scans lines for Base64 blobs (ignoring MD5/SHA hex hashes) and recursively unwraps nested Base64, GZIP, BZIP2, XZ, and ZLIB layers (up to `--b64-depth N`, default `5`), substituting decoded payloads inline and classifying decoded bytes:
- **Text & structured payloads**: UTF-8, PowerShell UTF-16LE (`-EncodedCommand`), JSON, XML (automatically pretty-printed and syntax highlighted), including multi-line MIME/PEM Base64 blocks inside outer payloads.
- **Archives & binaries**: GZIP (including nested compression, auto-decompressed up to 2 MiB preview), BZIP2, XZ, ZLIB, ZIP/JAR (lists members), Java serialized streams (`.ser`), ELF, PE/EXE, PDF, PNG, JPEG, SQLite.
- Pass `--no-decode-b64` to turn off Base64 decoding in the browser, or `--b64-depth N` to change recursion depth.

### Searching Inside Embedded Payloads (`--search-payloads`)
Pass `--search-payloads` (aliases `--search-decoded`, `--deep-search`) to match `-k`/`-e`/`-K` keywords and interactive `fzf`/`curses` queries directly against decoded Base64, PowerShell UTF-16LE, compressed streams (GZIP/BZIP2/XZ/ZLIB), ZIP/JAR member names & text files, and URL-encoded (`%XX`) payloads:

```bash
# Live log hunt matching IOCs hidden inside Base64 / GZIP / ZIP / URL-encoded payloads
log-hunt -f /var/log/app -k 'GroovyShell' --search-payloads --b64-depth 8 -o hits.csv

# Filter an already-generated CSV / JSON / SQLite DB by words inside embedded payloads
log-hunt --load hits.csv -k 'curl http' --search-payloads
log-hunt --load case.db -k 'whoami' --search-payloads -o filtered.csv

# Also works in --merge and binlog-hunt (scanning SQL statements & row/BLOB columns)
log-hunt --merge web01.csv app01.csv -k 'stage2_c2' --search-payloads --browse
binlog-hunt /mnt/binlogs -k 'Runtime.getRuntime' --search-payloads --only keywords -o kw_hits.csv
```

When `--search-payloads` is combined with `--browse` / `--load`, decoded summaries are appended as `[DECODED: ...]` inside the `fzf`/`curses` list so live typing finds words inside encoded blobs immediately.

### Generating a Decoded CSV (`--decode-csv`)
Produce a new CSV with every detected Base64 layer recursively decoded inline (`decoded_line`) alongside metadata columns (`b64_count`, `b64_max_depth`, `b64_kinds`, `b64_decoded`, `b64_sha256`):

```bash
# Decode Base64 payloads recursively from an existing hits CSV into a new CSV
log-hunt --load hits.csv --decode-csv decoded_hits.csv

# Keep ONLY rows that contained at least one decodable Base64 payload
log-hunt --load hits.csv --decode-csv only_b64.csv --decoded-only

# Run during a live hunt (supports --b64-depth, --py-parser / --sh-parser, --merge)
log-hunt -f /var/log/app -K iocs.txt -o raw_hits.csv --decode-csv decoded_hits.csv --b64-depth 8
```

### Custom Inline Python Parsers (`--py-parser`)
Transform each `line` before previewing (`base64`, `gzip`, `bz2`, `lzma`, `zlib`, `json`, `re`, `urllib`, `html`, `hashlib`, `line`, and `record` are pre-loaded):

```bash
# Inline expression
log-hunt --load hits.csv --py-parser "urllib.unquote_plus(line)"

# Transform Base64 + GZIP into JSON/Groovy text inside BOTH the list and preview
log-hunt --load hits.csv --transform-list \
  --py-parser "gzip.decompress(base64.b64decode(line.split('payload=')[1])).decode('utf-8', 'replace')"
```

Or pass a Python script defining `parse(line, record)` (can return `str`, `dict`, `list`, or raw `bytes` — raw `bytes` are auto-classified and decompressed if needed):

```python
# decoders/unpack.py
import base64, gzip

def parse(line, record):
    token = line.split("payload=", 1)[1].split()[0]
    return gzip.decompress(base64.b64decode(token))
```
```bash
log-hunt --load hits.csv --py-parser ./decoders/unpack.py --export-dir ./unpacked
```

### Custom Shell Parsers (`--sh-parser`)
Pass any shell pipeline or executable script; it receives `line` on **stdin** and as **`$1`** (using `--shell` or your `$SHELL` with fallback to `bash`/`sh`), plus `MOTLHALA_FILE`, `MOTLHALA_LINE_NO`, `MOTLHALA_TS`, `MOTLHALA_SOURCE`, `MOTLHALA_HOST`, and `MOTLHALA_KEYWORD`:

```bash
# Decode a gzipped payload via shell pipeline (motlhala auto-detects GZIP stdout bytes!)
log-hunt --load hits.csv --sh-parser "sed 's/.*payload=//' | cut -d' ' -f1 | base64 -d"

# Force a specific shell
log-hunt --load hits.csv --shell /bin/zsh --sh-parser "jq -r '.message' 2>/dev/null || cat"
```

### Batch Exporting Extracted Payloads
Dump all decoded payloads (raw `.gz`/`.zip`/`.ser`/etc. plus `_decompressed.<ext>`) and a `manifest.jsonl` index without opening the interactive UI:

```bash
log-hunt --load hits.csv --export-payloads --export-dir ./extracted_artifacts
```

---

## 5.1 Host-Color-Coded Excel Export (`motlhala excel` / `--xlsx`)

Convert any normal CSV (Defender KQL exports, `log-hunt` CSVs, decoded CSVs, etc.) into a formatted `.xlsx` workbook where every host is shaded in its own pastel color and summarized in a **`Host Legend`** worksheet (zero third-party dependencies):

```bash
# Standalone CSV -> Excel conversion (auto-detects hostname / host / DeviceName / Computer / etc.)
motlhala excel hits.csv -o hits.xlsx

# Color-code by a custom column and pin specific host colors
motlhala excel events.csv --host-col source --host-color nginx=#DCEEFF --host-color jboss=#FFF0D6 -o timeline.xlsx

# Directly from log-hunt (live hunt, --merge, or --load; combines cleanly with --decode-csv)
log-hunt --load hits.csv --xlsx report.xlsx
log-hunt --load hits.csv --decode-csv decoded.csv --xlsx decoded_report.xlsx
```

---

## 6. MySQL / MariaDB Binary Logs (`binlog-hunt`)

### Step 1: Discover Tables, Column Positions & Content Hints
Before querying opaque row events (`@1`, `@2`, ...), map what tables and data types exist in your binlogs:

```bash
# Auto-discovers column names from binlog_row_metadata=FULL or CREATE TABLE DDL in logs
binlog-hunt /mnt/binlogs --list-tables

# Supply schema from mysqldump --no-data if binlogs only have column positions
binlog-hunt /mnt/binlogs --list-tables --schema schema.sql --table '*script*' -o schema.md
```

### Step 2: Hunt Events & Decode `query_b64` / `thread_id`

```bash
# Full security hunt (users, creds, files, audit_log CEF auth + keyword/regex matches)
binlog-hunt /mnt/binlogs -K iocs.txt --rows-query --from 2026-12-01 -o binlog_hits.csv
```

Every output event includes:
- **`query_b64`**: UTF-8 Base64 encoding of the SQL statement (or original `Rows_query` under `--rows-query`, or decoded row change block). Decode with:
  ```bash
  echo "<query_b64>" | base64 -d
  ```
- **`thread_id`**: MySQL connection ID from event headers (`thread_id=N`). While standard MySQL binlogs do not store the MySQL login username, you can correlate `thread_id` + `ts` against `general_log`, MySQL audit plugin logs, or ProxySQL logs.
