"""Tests for pure-stdlib resilient CSV parsing, break inspection, cleaning, and interactive prompts."""

from __future__ import annotations

import csv
import os
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import motlhala.csv_utils as cu  # noqa: E402
import motlhala.log_hunt as lh  # noqa: E402


class TestCsvUtils(unittest.TestCase):
    def test_resilient_csv_parsing_quotes_escapes_nul_and_multiline(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_resilient_csv_") as tmp:
            csv_path = os.path.join(tmp, "messy.csv")
            raw_content = (
                "hostname,source,ts,line\n"
                'web01,nginx,2026-12-27 08:00:00,"GET /a?q="foo, bar" HTTP/1.1"\n'
                'app01,jboss,2026-12-27 08:01:00,"error=\\"bad token\\", retrying"\n'
                'db01,mysql,2026-12-27 08:02:00,"unclosed quote value | drop.java -x\n'
                "web02,auth,2026-12-27 08:03:00,login\x00ok for alice\n"
                'app02,jboss,2026-12-27 08:04:00,"line one\n'
                'line two with detail"\n'
            )
            with open(csv_path, "w", encoding="utf-8", newline="") as fh:
                fh.write(raw_content)

            headers, dict_iter = cu.iter_csv_dicts_resilient(csv_path)
            self.assertEqual(headers, ["hostname", "source", "ts", "line"])
            dicts = list(dict_iter)
            self.assertEqual(len(dicts), 5, dicts)
            self.assertEqual(dicts[0]["hostname"], "web01")
            self.assertIn("foo, bar", dicts[0]["line"])
            self.assertEqual(dicts[1]["hostname"], "app01")
            self.assertIn("bad token", dicts[1]["line"])
            self.assertEqual(dicts[2]["hostname"], "db01")
            self.assertIn("unclosed quote value", dicts[2]["line"])
            self.assertEqual(dicts[3]["hostname"], "web02")
            self.assertNotIn("\x00", dicts[3]["line"])
            self.assertIn("loginok for alice", dicts[3]["line"])
            self.assertEqual(dicts[4]["hostname"], "app02")
            self.assertIn("line one\nline two with detail", dicts[4]["line"])

            recs = lh.load_records_from_file(csv_path)
            self.assertEqual(len(recs), 5)
            self.assertEqual([r.hostname for r in recs], ["web01", "app01", "db01", "web02", "app02"])

            cut_out = os.path.join(tmp, "messy_cut.csv")
            cut_res = lh.cut_csv_column(csv_path, patterns=["| drop.java"], out_path=cut_out)
            self.assertEqual(cut_res["total"], 5)
            self.assertEqual(cut_res["trimmed"], 1)

            fixed_out = os.path.join(tmp, "messy_fixed.csv")
            fix_res = lh.fix_file_timestamps(csv_path, ts_col="ts", out_path=fixed_out)
            self.assertEqual(fix_res["total"], 5)
            self.assertEqual(fix_res["dated"], 5)

    def test_broken_csv_inspect_clean_prompt_and_cli_flags(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_clean_csv_") as tmp:
            broken = os.path.join(tmp, "broken.csv")
            raw = (
                "hostname,ts,line\n"
                'web01,2026-12-27 08:00:00,"GET /a?q="foo, bar" HTTP/1.1"\n'
                'app01,2026-12-27 08:01:00,"error=\\"bad token\\", retrying"\n'
                'db01,2026-12-27 08:02:00,"unclosed quote ssh admin@10.0.0.5\n'
                "web02,2026-12-27 08:03:00,login\x00ok\n"
                "web03,2026-12-27 08:04:00,extra,comma,here\n"
                "web04,2026-12-27 08:05:00\n"
            )
            with open(broken, "w", encoding="utf-8", newline="") as fh:
                fh.write(raw)

            rep = cu.inspect_csv_breaks(broken)
            self.assertTrue(rep.is_broken)
            self.assertEqual(rep.total_rows, 6)
            self.assertEqual(rep.unescaped_quote_rows, 1)
            self.assertEqual(rep.backslash_quote_rows, 1)
            self.assertEqual(rep.unclosed_quote_rows, 1)
            self.assertEqual(rep.nul_byte_rows, 1)
            self.assertEqual(rep.overflow_rows, 1)
            self.assertEqual(rep.short_rows, 1)
            # Row 3 rollback must NOT inherit row 4's nul-byte reason
            sample_map = dict(rep.sample_breaks)
            self.assertEqual(sample_map[3], "unclosed-quote")
            self.assertEqual(sample_map[4], "nul-byte")

            cleaned = os.path.join(tmp, "repaired.csv")
            out_p, _ = cu.clean_csv_file(broken, cleaned)
            self.assertEqual(out_p, cleaned)
            with open(cleaned, "r", encoding="utf-8", newline="") as fh:
                strict_rows = list(csv.reader(fh, strict=True))
            self.assertEqual(len(strict_rows), 7)
            self.assertTrue(all(len(r) == 3 for r in strict_rows))
            self.assertFalse(cu.inspect_csv_breaks(cleaned).is_broken)

            with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value="n"):
                p_no, _ = cu.maybe_clean_broken_csv(broken, interactive=True)
                self.assertEqual(p_no, broken)
            with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value="y"):
                p_yes, _ = cu.maybe_clean_broken_csv(broken, interactive=True)
                self.assertEqual(p_yes, cu.default_cleaned_csv_path(broken))
                self.assertTrue(os.path.isfile(p_yes))
            custom_p = os.path.join(tmp, "custom_fix.csv")
            with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("builtins.input", return_value=custom_p):
                p_cust, _ = cu.maybe_clean_broken_csv(broken, interactive=True)
                self.assertEqual(p_cust, custom_p)
                self.assertTrue(os.path.isfile(custom_p))

            log_clean = os.path.join(tmp, "log_clean.csv")
            log_out = os.path.join(tmp, "log_out.csv")
            p_log = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "log", "--merge", broken,
                    "--clean-csv", log_clean, "-o", log_out, "--no-tui",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_log.returncode, 0, p_log.stderr)
            self.assertTrue(os.path.isfile(log_clean))

            trace_clean = os.path.join(tmp, "trace_clean.csv")
            trace_out = os.path.join(tmp, "trace_out.csv")
            p_tr = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", broken,
                    "--ts-col", "ts", "--host-col", "hostname", "--event-col", "line",
                    "--clean-csv", trace_clean, "-o", trace_out,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_tr.returncode, 0, p_tr.stderr)
            self.assertTrue(os.path.isfile(trace_clean))
            with open(trace_out, encoding="utf-8", newline="") as fh:
                tr_rows = list(csv.DictReader(fh))
            self.assertTrue(any(r["rule_id"] == "cmd_ssh" for r in tr_rows))


if __name__ == "__main__":
    unittest.main()
