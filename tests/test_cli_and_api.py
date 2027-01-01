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
            "csv_utils",
            "completion",
            "payloads",
            "trace_hunt",
            "trace_rebuild",
            "trace_rules",
            "trace_report",
            "RebuiltFile",
            "reconstruct_files",
            "export_rebuilt_files",
            "TraceEvent",
            "FindingRule",
            "SequenceStep",
            "SequenceRule",
            "Finding",
            "ChainNode",
            "EventChain",
            "TraceReport",
            "RuleRegistry",
            "build_default_registry",
            "run_trace",
            "write_trace_csv",
            "render_typst_diagram",
            "render_markdown_report",
            "CsvBreakReport",
            "iter_csv_rows_resilient",
            "iter_csv_dicts_resilient",
            "inspect_csv_breaks",
            "clean_csv_file",
            "maybe_clean_broken_csv",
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

        for sub in ([], ["--help"], ["log", "--help"], ["binlog", "--help"], ["trace", "--help"], ["enable", "--help"], ["completion", "--help"]):
            p_h = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", *sub],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertEqual(p_h.returncode, 0, (sub, p_h.stderr))
            if sub in ([], ["--help"]):
                self.assertIn("usage: motlhala", p_h.stdout)

        p_comp = subprocess.run(
            [sys.executable, "-B", "-m", "motlhala", "completion", "bash"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(p_comp.returncode, 0, p_comp.stderr)
        for token in ("log binlog trace enable completion", "--clean-csv", "--ts-col", "--event-col", "--tui", "complete -o default -o bashdefault -F _motlhala_complete motlhala"):
            self.assertIn(token, p_comp.stdout)
        self.assertNotIn("--xlsx", p_comp.stdout)
        self.assertNotIn("--_rpc", p_comp.stdout)
        self.assertNotIn("--_preview", p_comp.stdout)
        p_bash = subprocess.run(["bash", "-n"], input=p_comp.stdout, capture_output=True, text=True)
        self.assertEqual(p_bash.returncode, 0, p_bash.stderr)

        p_excel_gone = subprocess.run(
            [sys.executable, "-B", "-m", "motlhala", "excel"],
            capture_output=True,
            text=True,
            env=env,
        )
        self.assertEqual(p_excel_gone.returncode, 2)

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

    def test_enable_and_disable_bash_completion(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_enable_") as tmp:
            comp_file = os.path.join(tmp, "completions", "motlhala")
            rc_file = os.path.join(tmp, ".bashrc")
            with open(rc_file, "w", encoding="utf-8") as fh:
                fh.write("# existing user config\nexport FOO=bar\n")

            p1 = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "enable", "--path", comp_file, "--bashrc", rc_file],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            self.assertTrue(os.path.isfile(comp_file))
            p_bash = subprocess.run(["bash", "-n", comp_file], capture_output=True, text=True)
            self.assertEqual(p_bash.returncode, 0, p_bash.stderr)
            with open(rc_file, encoding="utf-8") as fh:
                rc1 = fh.read()
            self.assertIn("export FOO=bar", rc1)
            self.assertEqual(rc1.count("# >>> motlhala bash completion >>>"), 1)

            # Re-running enable is idempotent
            p2 = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "enable", "--path", comp_file, "--bashrc", rc_file],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            with open(rc_file, encoding="utf-8") as fh:
                rc2 = fh.read()
            self.assertEqual(rc2.count("# >>> motlhala bash completion >>>"), 1)

            # --disable removes both file and marker block cleanly
            p_dis = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "enable", "--disable", "--path", comp_file, "--bashrc", rc_file],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_dis.returncode, 0, p_dis.stderr)
            self.assertFalse(os.path.exists(comp_file))
            with open(rc_file, encoding="utf-8") as fh:
                rc3 = fh.read()
            self.assertIn("export FOO=bar", rc3)
            self.assertNotIn("motlhala bash completion", rc3)


if __name__ == "__main__":
    unittest.main()
