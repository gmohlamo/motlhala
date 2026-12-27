# Contributing to `motlhala`

Thanks for contributing to `motlhala`. Read [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for a module-by-module map before making larger changes.

## Development Setup

`motlhala` has zero third-party runtime or test dependencies—just Python `>= 3.9`.

```bash
git clone <repo-url>
cd motlhala
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
```

## Running the Test Suite

Run all tests without creating `__pycache__` bytecode files:

```bash
PYTHONPATH=src python3 -B -m unittest discover -s tests -v
```

Targeted module runs:

```bash
PYTHONPATH=src python3 -B -m unittest tests.test_log_hunt -v
PYTHONPATH=src python3 -B -m unittest tests.test_payloads_and_browser -v
PYTHONPATH=src python3 -B -m unittest tests.test_binlog_hunt tests.test_binlog_schema -v
PYTHONPATH=src python3 -B -m unittest tests.test_cli_and_api -v
```

## Coding & Testing Guidelines

1. **Stdlib only**: Do not add third-party PyPI dependencies. Keep Python 3.9+ compatibility intact (check `_DC_SLOTS_KW` before using `slots=True` directly on dataclasses).
2. **External binaries must stay optional**: Wrap subprocess integrations (`fzf`, `journalctl`, `mysqlbinlog`, `lnav`, `$SHELL`) with clear error messages when absent and mock them cleanly in unit tests:
   - `fzf`: mock `shutil.which` + `subprocess.run`.
   - `journalctl` / `mysqlbinlog`: create an executable temporary helper script and point `PATH` or `--mysqlbinlog` at it.
3. **Standalone script execution**: Remember `launch_fzf_browser` spawns `log_hunt.py` directly via file path (`--_preview`, `--_preview-pager`, `--_export`). Keep sibling imports inside `log_hunt.py` guarded with `if __package__:`.
4. **Memory hygiene**: Keep hot-path allocations bounded (`ExternalMatchStore`, worker spill thresholds, `MAX_STORED_COL_BYTES`, `MAX_PREVIEW_DECOMPRESS_BYTES`). Ensure temp files/dirs are cleaned up in `finally` blocks or context managers.
5. **Preserve existing outputs & backwards compatibility**: Existing CLI flags, CSV columns (when optional features are unused), and legacy SQLite DBs should continue working without breaking upgrades.

## Pull Request Checklist

- [ ] New behavior is covered by tests in `tests/`.
- [ ] All unit tests pass (`PYTHONPATH=src python3 -B -m unittest discover -s tests -v`).
- [ ] `README.md`, [docs/USAGE.md](docs/USAGE.md), or [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) updated if CLI flags, schemas, or internals changed.
- [ ] Workspace is free of temporary test artifacts or `__pycache__` directories.
