# motlhala

Zero-dependency digital forensics & threat hunting library and CLI toolkit for heterogeneous logs and MySQL/MariaDB binary logs.

Built strictly on the Python 3 standard library (`>=3.9`) for fast incident response triage across messy host artifacts, rotated archives, systemd journals, Defender/Sentinel KQL exports, and MySQL/MariaDB binary logs.

## Tools Included

- **`log-hunt`** (`motlhala log`): Parallel IOC/regex hunter across plain text, `.gz`/`.bz2`/`.xz`, and systemd binary `.journal` logs with multi-source aliasing, timezone alignment (`--input-tz`, `--output-tz`, `--utc`, `ALIAS@TZ=PATH`), compact timestamp parsing, Defender KQL CSV support, multi-format pretty-printing & syntax highlighting, bounded-RAM external disk-spill sorting, interactive `fzf`/`curses` browser (`--browse` / `--load`), Markdown reports, and indexed SQLite + FTS5 export (`--sqlite`, `--sqlite-append`).
- **`binlog-hunt`** (`motlhala binlog`): Parallel analyzer for raw and `.gz`/`.bz2`/`.xz`/`.zst` MySQL/MariaDB binary logs (`mysqlbinlog`), detecting user creation, credential/privilege changes, file read/write activity (`INTO OUTFILE`, `LOAD_FILE`, plugins), `audit_log` CEF events, brute-force / password-spray / multi-IP authentication correlations, and arbitrary keyword/regex row matches.

## Installation

### Editable / Standard Install

```bash
cd motlhala
pip install .
# or for active development:
pip install -e .
```

### Isolated CLI Install with `pipx`

```bash
pipx install ./motlhala
```

### Run Directly Without Installing

```bash
PYTHONPATH=motlhala/src python3 -m motlhala --help
```

### Optional System Tools

All core parsing, sorting, timezone math, SQLite + FTS5 export, and CSV/JSON/JSONL reporting use only Python's standard library. Optional system binaries unlock extra capabilities when present in `PATH`:
- `fzf` — fast fuzzy interactive browser & preview pane for `--browse` / `--load` (falls back to built-in `curses` UI if absent)
- `journalctl` — streaming binary systemd `.journal` / `.journal~` files
- `mysqlbinlog` — decoding MySQL/MariaDB binary log files in `binlog-hunt`
- `lnav` — optional `--open-lnav` handoff with pre-highlighted IOCs

## CLI Quickstart

### `motlhala log` / `log-hunt`

```bash
# Search multiple sources (folders, compressed archives, systemd journals) with an IOC list
log-hunt -f web=/var/log/nginx -f jrn=/var/log/journal -K iocs.txt -o hits.csv

# Align Defender KQL CSV (UTC) with local host logs and export to SQLite + FTS5
log-hunt -f defender@UTC=kql_export.csv -f app@Africa/Johannesburg=/opt/app/logs \
  -K iocs.txt --utc --sqlite case.db

# Append a second host into the same SQLite case database
log-hunt -f host2=/mnt/host2/var/log -K iocs.txt --sqlite-append case.db

# Merge CSV/JSON/SQLite/journal outputs into a unified timeline & browse interactively
log-hunt --merge nginx=web_hits.csv db=case.db kql@UTC=defender.csv --utc -o timeline.csv --browse

# Reload a saved SQLite DB or CSV filtered to an incident window straight into FZF
log-hunt --load case.db --from '2026-09-11 04:00' --to '2026-09-11 06:00'
```

### `motlhala binlog` / `binlog-hunt`

```bash
# Full MySQL/MariaDB binary log hunt with date filtering
binlog-hunt /var/lib/mysql -o nov_hunt.json --from 2026-11-01 --to 2026-11-30

# Keyword & regex-only search across binlogs to CSV
binlog-hunt /var/lib/mysql -o hits.csv --keywords-only \
  -k admin -e '/etc/(passwd|shadow)' -e '198\.51\.100\.\d+'
```

## Library Usage

```python
from datetime import timezone
from motlhala import (
    SearchConfig,
    classify_log_file,
    extract_line_timestamp,
    iter_records_from_file,
    prettify_log_payload,
    search_one_file,
)

dt = extract_line_timestamp("20260911045721092009958622|GET|/c2", 2026, output_tz=timezone.utc)
fmt, lines = prettify_log_payload('{"@timestamp": "2026-11-15T08:00:00Z", "msg": "alert"}')

for match in iter_records_from_file("case.db", utc=True):
    print(match.ts, match.source, match.keyword, match.line)
```

## Running Tests

```bash
PYTHONPATH=motlhala/src python3 -B -m unittest discover -s motlhala/tests -v
```

## License

Released under the [MIT License](LICENSE).
