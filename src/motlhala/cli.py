"""Unified CLI entrypoint for motlhala."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__, binlog_hunt, excel_export, log_hunt


def _build_top_parser() -> argparse.ArgumentParser:
    epilog = (
        "Subcommands:\n"
        "  log       Hunt heterogeneous logs (text, .gz/.bz2/.xz, systemd .journal, CSV/JSON/SQLite)\n"
        "  binlog    Analyze MySQL/MariaDB binary logs via mysqlbinlog\n"
        "  excel     Convert any CSV into a host-color-coded Excel (.xlsx) workbook\n\n"
        "Direct entrypoints are also installed as `log-hunt` and `binlog-hunt`.\n\n"
        "Examples:\n"
        "  motlhala log -f web=/var/log/nginx -f jrn=/var/log/journal -K iocs.txt --sqlite case.db\n"
        "  motlhala log --load case.db --from '2026-09-11 04:00' --to '2026-09-11 06:00'\n"
        "  motlhala binlog /var/lib/mysql -o binlog_hits.json --from 2026-11-01\n"
        "  motlhala excel hits.csv -o hits_colorized.xlsx\n"
    )
    parser = argparse.ArgumentParser(
        prog="motlhala",
        description="motlhala — Zero-dependency digital forensics & threat hunting toolkit.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "-V",
        "--version",
        action="store_true",
        help="Show package version and exit.",
    )
    parser.add_argument(
        "command",
        nargs="?",
        choices=("log", "binlog", "excel"),
        help="Subcommand to run ('log', 'binlog', or 'excel').",
    )
    parser.add_argument(
        "args",
        nargs=argparse.REMAINDER,
        help="Arguments forwarded to the selected subcommand.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw:
        _build_top_parser().print_help()
        return 0

    first = raw[0]
    if first in ("-V", "--version"):
        print(f"motlhala {__version__}")
        return 0
    if first in ("-h", "--help"):
        _build_top_parser().print_help()
        return 0
    if first == "log":
        return log_hunt.main(raw[1:])
    if first == "binlog":
        return binlog_hunt.main(raw[1:])
    if first == "excel":
        return excel_export.main(raw[1:])

    print(
        f"motlhala: unknown command {first!r}. Choose 'log', 'binlog', or 'excel' (run 'motlhala --help').",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
