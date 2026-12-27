"""CLI subcommands, public library exports, and package hygiene tests for motlhala."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import motlhala


class TestCliAndApi(unittest.TestCase):
    def test_public_exports(self) -> None:
        self.assertEqual(motlhala.__version__, "0.1.0")
        for sym in (
            "log_hunt",
            "binlog_hunt",
            "excel_export",
            "payloads",
            "ExcelExportSummary",
            "csv_to_excel",
            "rows_to_excel",
            "LogMatch",
            "SearchConfig",
            "ExternalMatchStore",
            "discover_log_files",
            "cut_csv_column",
            "search_one_file",
            "extract_line_timestamp",
            "fix_file_timestamps",
            "iter_records_from_file",
            "HuntEvent",
            "HuntConfig",
            "parse_hunt_stream",
            "analyze_auth_correlations",
        ):
            self.assertTrue(hasattr(motlhala, sym), f"Missing export: {sym}")

    def test_module_cli_help_version_and_log_run(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR

        p_ver = subprocess.run(
            [sys.executable, "-B", "-m", "motlhala", "--version"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(p_ver.returncode, 0, p_ver.stderr)
        self.assertEqual(p_ver.stdout.strip(), f"motlhala {motlhala.__version__}")

        for sub in ([], ["--help"], ["log", "--help"], ["binlog", "--help"], ["excel", "--help"]):
            p_h = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", *sub],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(p_h.returncode, 0, (sub, p_h.stderr))
            if sub in ([], ["--help"]):
                self.assertIn("usage: motlhala", p_h.stdout)

        p_bad = subprocess.run(
            [sys.executable, "-B", "-m", "motlhala", "unknown_cmd"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(p_bad.returncode, 2)

        with tempfile.TemporaryDirectory(prefix="mh_cli_") as tmp:
            log_f = os.path.join(tmp, "events.log")
            with open(log_f, "w", encoding="utf-8") as fh:
                fh.write("2026-11-15T08:00:00Z WARN ioc_hit_cli payload\n")
            out_j = os.path.join(tmp, "out.json")
            p_run = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "log", log_f, "-k", "ioc_hit_cli", "--utc", "-o", out_j, "--no-tui"],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(p_run.returncode, 0, p_run.stderr)
            with open(out_j, encoding="utf-8") as fh:
                res = json.load(fh)
            self.assertEqual(len(res["matches"]), 1)
            self.assertEqual(res["matches"][0]["ts"], "2026-11-15 08:00:00")


if __name__ == "__main__":
    unittest.main()
