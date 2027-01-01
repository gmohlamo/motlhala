"""Unified CLI entrypoint for motlhala."""

from __future__ import annotations

import argparse
import sys
from typing import List, Optional

from . import __version__, binlog_hunt, completion, log_hunt, trace_hunt


def _build_top_parser() -> argparse.ArgumentParser:
    epilog = (
        "Subcommands:\n"
        "  log         Hunt heterogeneous logs (text, .gz/.bz2/.xz, systemd .journal, CSV/JSON/JSONL)\n"
        "  binlog      Analyze MySQL/MariaDB binary logs via mysqlbinlog\n"
        "  trace       Extract IOCs, correlate sequences, trace artifact origins, and explore Case Graph DB\n"
        "  enable      Install and enable persistent Bash tab-completion in one command\n"
        "  completion  Generate shell completion scripts (bash)\n\n"
        "Direct entrypoints are also installed as `log-hunt`, `binlog-hunt`, and `trace-hunt`.\n\n"
        "Examples:\n"
        "  motlhala log -f web=/var/log/nginx -f jrn=/var/log/journal -K iocs.txt -o hits.csv\n"
        "  motlhala log --load hits.csv --from '2026-09-11 04:00' --to '2026-09-11 06:00'\n"
        "  motlhala binlog /var/lib/mysql -o binlog_hits.json --from 2026-11-01\n"
        "  motlhala trace --db case.db logs/ -k ldap.py --tui\n"
        "  motlhala enable\n"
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
        choices=("log", "binlog", "trace", "enable", "completion"),
        help="Subcommand to run ('log', 'binlog', 'trace', 'enable', or 'completion').",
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
    if first == "trace":
        return trace_hunt.main(raw[1:])
    if first == "enable":
        return completion.main_enable(raw[1:])
    if first == "completion":
        return completion.main(raw[1:])

    print(
        f"motlhala: unknown command {first!r}. Choose 'log', 'binlog', 'trace', 'enable', or 'completion' (run 'motlhala --help').",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    sys.exit(main())
