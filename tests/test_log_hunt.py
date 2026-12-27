#!/usr/bin/env python3
import bz2
import csv
from datetime import datetime, timezone
import gzip
import io
import json
import lzma
import os
import pickle
import re
import shutil
import sqlite3
import stat
import subprocess
import sys
import tempfile
import unittest
import unittest.mock as mock

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)
import motlhala.log_hunt as lh


def build_fixtures(root: str) -> dict:
    sub = os.path.join(root, "nested")
    os.makedirs(sub, exist_ok=True)

    # 1. Plain ISO + Syslog + Apache + CEF rt= + mixed case + undated
    p_plain = os.path.join(root, "app.log")
    with open(p_plain, "w", encoding="utf-8") as fh:
        fh.write(
            "2026-11-10 08:00:00 INFO startup ok\n"
            "2026-11-15 10:15:30 WARN Tsela connection opened\n"
            "2026-11-15 10:15:31 INFO normal line after tsela\n"
            "ERROR: TSELA payload detected\n"
            "Nov 18 14:22:00 host sshd[12]: tsela login attempt\n"
            '10.0.0.1 - - [20/Nov/2026:09:05:00 +0000] "GET /tsela.sh HTTP/1.1" 200 123\n'
            "CEF:0|Vendor|Prod|1|id|name|0| rt=1794737730000 msg=tsela_cef\n"
        )

    # 2. Compressed .gz, .bz2, .xz text logs
    p_gz = os.path.join(root, "app.log.1.gz")
    with gzip.open(p_gz, "wb") as fh:
        fh.write(b"2026-11-16 01:02:03 INFO gzipped tsela hit\n2026-11-16 01:02:04 INFO ok\n")

    p_bz2 = os.path.join(root, "app.log.2.bz2")
    with bz2.open(p_bz2, "wb") as fh:
        fh.write(b"2026-11-17 02:03:04 INFO bzip2 Tsela hit\n")

    p_xz = os.path.join(root, "app.log.3.xz")
    with lzma.open(p_xz, "wb") as fh:
        fh.write(b"2026-11-18 03:04:05 INFO xz tsela hit\n")

    # 3. Nested file (tests recursive vs --no-recursive)
    p_nested = os.path.join(sub, "deep.log")
    with open(p_nested, "w", encoding="utf-8") as fh:
        fh.write("2026-11-19 11:22:33 INFO nested tsela hit\n")

    # 4. Clean non-matching log file
    p_clean = os.path.join(root, "clean.log")
    with open(p_clean, "w", encoding="utf-8") as fh:
        fh.write("2026-11-15 12:00:00 INFO nothing suspicious here\n")

    # 5. Binary files that MUST be skipped (even though they contain the word "tsela")
    p_binlog = os.path.join(root, "mysql-bin.000001")
    with open(p_binlog, "wb") as fh:
        fh.write(b"\xfe\x62\x69\x6e\x00\x00tsela\x00binary")

    p_elf = os.path.join(root, "agent.bin")
    with open(p_elf, "wb") as fh:
        fh.write(b"\x7fELF\x02\x01\x01\x00tsela\x00\x00")

    p_gz_bin = os.path.join(root, "dump.bin.gz")
    with gzip.open(p_gz_bin, "wb") as fh:
        fh.write(b"\xfe\x62\x69\x6e\x00tsela\x00")

    return {
        "plain": p_plain,
        "gz": p_gz,
        "bz2": p_bz2,
        "xz": p_xz,
        "nested": p_nested,
        "clean": p_clean,
    }


def test_search_formats_and_filters() -> None:
    with tempfile.TemporaryDirectory() as tmpdir:
        logs_dir = os.path.join(tmpdir, "logs")
        paths = build_fixtures(logs_dir)
        script = os.path.abspath(lh.__file__)

        # 1. JSON output + recursive + plain/gz/bz2/xz + binary skipping + lnav tip
        out_json = os.path.join(tmpdir, "out.json")
        p1 = subprocess.run(
            [sys.executable, script, logs_dir, "-k", "tsela", "-o", out_json, "-w", "2"],
            capture_output=True,
            text=True,
        )
        assert p1.returncode == 0, p1.stderr
        assert "Tip (open matched files in lnav):" in p1.stderr, p1.stderr
        with open(out_json, encoding="utf-8") as fh:
            rep = json.load(fh)
        summ = rep["summary"]
        assert summ["files_skipped_binary"] == 3, summ
        assert summ["files_matched"] == 5, summ  # plain, gz, bz2, xz, nested
        assert summ["total_matches"] == 10, summ  # 6 in plain + 1 gz + 1 bz2 + 1 xz + 1 nested
        assert summ["counts_by_keyword"]["tsela"] == 10, summ

        out_json_md = os.path.join(tmpdir, "out_summary.md")
        assert os.path.isfile(out_json_md), "Expected automatic out_summary.md"
        with open(out_json_md, encoding="utf-8") as fh:
            md_txt = fh.read()
        for heading in (
            "# Log IOC Hunt Summary",
            "## Overview",
            "## Matches by Keyword",
            "## Top Matching Files",
            "## Sample Matching Events",
            "## Inspect in `lnav`",
        ):
            assert heading in md_txt, (heading, md_txt)
        assert re.search(r"\|\s*tsela\s*\|\s*keyword\s*\|\s*10\s*\|\s*5\s*\|", md_txt), md_txt
        assert "**Total Matches:** 10" in md_txt, md_txt
        _assert_md_tables_aligned(md_txt)

        # 2. --no-recursive excludes nested/deep.log
        out_nr = os.path.join(tmpdir, "nr.json")
        p_nr = subprocess.run(
            [sys.executable, script, logs_dir, "-k", "tsela", "--no-recursive", "-o", out_nr],
            capture_output=True,
            text=True,
        )
        assert p_nr.returncode == 0, p_nr.stderr
        with open(out_nr, encoding="utf-8") as fh:
            nr = json.load(fh)
        assert nr["summary"]["files_matched"] == 4, nr["summary"]
        assert nr["summary"]["total_matches"] == 9, nr["summary"]

        # 3. Context lines (-C 1) + CSV + companion _stats.json + anchored regex (^ERROR) + mixed -k / --keywords-file
        kw_file = os.path.join(tmpdir, "iocs.txt")
        with open(kw_file, "w", encoding="utf-8") as fh:
            fh.write("# comment\ntsela_cef\nre:^ERROR:.*TSELA\n")
        out_csv = os.path.join(tmpdir, "hits.csv")
        p_csv = subprocess.run(
            [
                sys.executable,
                script,
                logs_dir,
                "-k",
                "connection opened",
                "-e",
                r"/tsela\.sh",
                "--keywords-file",
                kw_file,
                "-C",
                "1",
                "-o",
                out_csv,
            ],
            capture_output=True,
            text=True,
        )
        assert p_csv.returncode == 0, p_csv.stderr
        with open(out_csv, encoding="utf-8", newline="") as fh:
            csv_rows = list(csv.DictReader(fh))
        assert len(csv_rows) == 4, csv_rows
        conn_row = [r for r in csv_rows if r["keyword"] == "connection opened"][0]
        assert "startup ok" in conn_row["context_before"], conn_row
        assert "normal line after tsela" in conn_row["context_after"], conn_row
        assert os.path.isfile(os.path.join(tmpdir, "hits_stats.json"))
        with open(os.path.join(tmpdir, "hits_stats.json"), encoding="utf-8") as fh:
            st = json.load(fh)["summary"]
        assert st["counts_by_keyword"][r"^ERROR:.*TSELA"] == 1, st
        out_csv_md = os.path.join(tmpdir, "hits_summary.md")
        assert os.path.isfile(out_csv_md), "Expected automatic hits_summary.md"
        with open(out_csv_md, encoding="utf-8") as fh:
            csv_md_txt = fh.read()
        assert re.search(r"\|\s*\^ERROR:\.\*TSELA\s*\|\s*regex\s*\|\s*1\s*\|", csv_md_txt), csv_md_txt
        assert re.search(r"\|\s*connection opened\s*\|\s*keyword\s*\|\s*1\s*\|", csv_md_txt), csv_md_txt
        _assert_md_tables_aligned(csv_md_txt)

        # 4. Date range (--from / --to) + --include-undated + --ts-format iso
        out_dt = os.path.join(tmpdir, "dated.jsonl")
        p_dt = subprocess.run(
            [
                sys.executable,
                script,
                logs_dir,
                "-k",
                "tsela",
                "--from",
                "2026-11-16",
                "--to",
                "2026-11-18",
                "--ts-format",
                "iso",
                "-o",
                out_dt,
            ],
            capture_output=True,
            text=True,
        )
        assert p_dt.returncode == 0, p_dt.stderr
        with open(out_dt, encoding="utf-8") as fh:
            jlines = [json.loads(line) for line in fh if line.strip()]
        matches_dt = [x for x in jlines if x["type"] == "match"]
        # 2026-11-16 (gz), 2026-11-17 (bz2), 2026-11-18 (xz + syslog Nov 18 using current/mtime year 2026) -> 4 matches!
        assert len(matches_dt) == 4, matches_dt
        assert all("T" in m["ts"] for m in matches_dt), matches_dt

        # Same range WITH --include-undated adds the undated "ERROR: TSELA payload detected" line
        out_dt_u = os.path.join(tmpdir, "dated_undated.json")
        p_dt_u = subprocess.run(
            [
                sys.executable,
                script,
                logs_dir,
                "-k",
                "tsela",
                "--from",
                "2026-11-16",
                "--to",
                "2026-11-18",
                "--include-undated",
                "-o",
                out_dt_u,
            ],
            capture_output=True,
            text=True,
        )
        assert p_dt_u.returncode == 0, p_dt_u.stderr
        with open(out_dt_u, encoding="utf-8") as fh:
            rep_u = json.load(fh)
        assert rep_u["summary"]["total_matches"] == 5, rep_u["summary"]

        # 5. Stdout text mode (default pretty blocks vs --compact)
        p_txt = subprocess.run(
            [sys.executable, script, paths["plain"], "-k", "tsela"],
            capture_output=True,
            text=True,
        )
        assert p_txt.returncode == 0, p_txt.stderr
        for idx_tag in ("#1  [", "#6  [undated]"):
            assert idx_tag in p_txt.stdout, (idx_tag, p_txt.stdout)
        assert "File:" in p_txt.stdout and "      > " in p_txt.stdout, p_txt.stdout
        assert "\x1b[" not in p_txt.stdout

        p_cmp = subprocess.run(
            [sys.executable, script, paths["plain"], "-k", "tsela", "--compact"],
            capture_output=True,
            text=True,
        )
        assert p_cmp.returncode == 0, p_cmp.stderr
        assert len([l for l in p_cmp.stdout.splitlines() if l.strip()]) == 6

        # 6. --open-lnav & --lnav-filter with mock lnav in PATH
        bin_dir = os.path.join(tmpdir, "mockbin")
        os.makedirs(bin_dir)
        lnav_args_file = os.path.join(tmpdir, "lnav_called.json")
        mock_lnav = os.path.join(bin_dir, "lnav")
        with open(mock_lnav, "w", encoding="utf-8") as fh:
            fh.write(
                f"""#!/usr/bin/env python3
import json, sys
with open({lnav_args_file!r}, "w") as out:
    json.dump(sys.argv[1:], out)
"""
            )
        os.chmod(mock_lnav, os.stat(mock_lnav).st_mode | stat.S_IXUSR)
        env = dict(os.environ)
        env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")

        p_lnav = subprocess.run(
            [
                sys.executable,
                script,
                logs_dir,
                "-k",
                "tsela",
                "-e",
                r"10\.0\.0\.\d+",
                "--open-lnav",
                "--lnav-filter",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        assert p_lnav.returncode == 0, p_lnav.stderr
        with open(lnav_args_file, encoding="utf-8") as fh:
            largs = json.load(fh)
        assert largs[0] == "-c" and largs[1].startswith(":highlight (?i)tsela|(?:10\\.0\\.0\\.\\d+)"), largs
        assert largs[2] == "-c" and largs[3].startswith(":filter-in (?i)tsela|(?:10\\.0\\.0\\.\\d+)"), largs
        passed_files = largs[4:]
        assert set(passed_files) == {paths["plain"], paths["gz"], paths["bz2"], paths["xz"], paths["nested"]}, passed_files
        assert paths["clean"] not in passed_files

        # 7. --regex-help standalone
        p_rh = subprocess.run([sys.executable, script, "--regex-help"], capture_output=True, text=True)
        assert p_rh.returncode == 0
        assert "LNAV INTEGRATION" in p_rh.stdout

        # 8. --no-summary suppresses auto Markdown summary
        out_nosum = os.path.join(tmpdir, "nosum.json")
        p_ns = subprocess.run(
            [sys.executable, script, logs_dir, "-k", "tsela", "-o", out_nosum, "--no-summary"],
            capture_output=True,
            text=True,
        )
        assert p_ns.returncode == 0, p_ns.stderr
        assert os.path.isfile(out_nosum)
        assert not os.path.exists(os.path.join(tmpdir, "nosum_summary.md"))

        # 9. --summary-md works in stdout mode without -o
        custom_md = os.path.join(tmpdir, "reports", "custom_summary.md")
        p_sm = subprocess.run(
            [sys.executable, script, paths["plain"], "-k", "tsela", "--compact", "--summary-md", custom_md],
            capture_output=True,
            text=True,
        )
        assert p_sm.returncode == 0, p_sm.stderr
        assert len([l for l in p_sm.stdout.splitlines() if l.strip()]) == 6
        assert os.path.isfile(custom_md)
        with open(custom_md, encoding="utf-8") as fh:
            sm_txt = fh.read()
        assert "# Log IOC Hunt Summary" in sm_txt
        assert re.search(r"\|\s*tsela\s*\|\s*keyword\s*\|\s*6\s*\|\s*1\s*\|", sm_txt), sm_txt
        _assert_md_tables_aligned(sm_txt)

        # 10. Zero-match run creates summary with _No matches found._ and omits lnav block
        out_zero = os.path.join(tmpdir, "empty.json")
        p_z = subprocess.run(
            [sys.executable, script, logs_dir, "-k", "nonexistent_ioc_xyz", "-o", out_zero],
            capture_output=True,
            text=True,
        )
        assert p_z.returncode == 0, p_z.stderr
        zero_md = os.path.join(tmpdir, "empty_summary.md")
        assert os.path.isfile(zero_md)
        with open(zero_md, encoding="utf-8") as fh:
            z_txt = fh.read()
        assert "_No matches found._" in z_txt, z_txt
        assert "_No matching files._" in z_txt, z_txt
        assert "## Inspect in `lnav`" not in z_txt, z_txt

    print("[PASS] test_search_formats_and_filters")


def _assert_md_tables_aligned(md_text: str) -> None:
    block: list[str] = []
    blocks: list[list[str]] = []
    for line in md_text.splitlines():
        if line.startswith("|") and line.endswith("|"):
            block.append(line)
        else:
            if block:
                blocks.append(block)
                block = []
    if block:
        blocks.append(block)
    assert blocks, f"No Markdown tables found in:\n{md_text}"
    for tbl in blocks:
        assert len(tbl) >= 2, tbl
        col_positions = [
            tuple(i for i, ch in enumerate(row) if ch == "|" and (i == 0 or row[i - 1] != "\\"))
            for row in tbl
        ]
        assert len(set(col_positions)) == 1, f"Misaligned table columns: {tbl}"


def test_timestamp_parsing_and_sorting() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory() as tmpdir:
        logs_dir = os.path.join(tmpdir, "mixed")
        os.makedirs(logs_dir)

        # Spread out-of-order heterogeneous timestamps across two files + one undated line.
        # Chronological UTC sequence (with explicit sub-second & timezone offsets):
        # 1. id=e01  2026-11-15 08:00:00.123456 UTC  (10:00:00.123456+02:00)
        # 2. id=e02  2026-11-15 08:00:00.456000 UTC  (ISO comma fractional Z)
        # 3. id=e03  2026-11-15 08:01:00.000000 UTC  (ISO Z, strictly after +02:00)
        # 4. id=e04  2026-11-15 09:10:00.000000 UTC  (Apache 04:10:00 -0500)
        # 5. id=e05  2026-11-15 10:00:00.000000 UTC  (RFC2822 GMT)
        # 6. id=e06  2026-11-15 12:00:00.000000 UTC  (Tomcat DD-Mon-YYYY) -> naive, parsed in target TZ
        # 7. id=e07  2026-11-15 13:30:00.000000 UTC  (JSON numeric epoch ms: 1763213400000? wait calculate exact!)
        # Wait: let's compute exact epoch seconds in Python from datetime!
        from datetime import datetime, timezone

        def ep_ms(y, m, d, H, M, S):
            return int(datetime(y, m, d, H, M, S, tzinfo=timezone.utc).timestamp() * 1000)

        def ep_s(y, m, d, H, M, S):
            return int(datetime(y, m, d, H, M, S, tzinfo=timezone.utc).timestamp())

        # Note: for naive formats (Tomcat, Slash, US 12h, EU dot, ctime, syslog), --utc treats them as UTC!
        f1 = os.path.join(logs_dir, "z_file.log")
        with open(f1, "w", encoding="utf-8") as fh:
            fh.write(
                f"unstructured line ioc_hit id=u99\n"
                f"15/Nov/2026:04:10:00 -0500 GET /ioc_hit id=e04\n"
                f"{ep_s(2026, 11, 15, 20, 0, 0)}.250 10.0.0.5 ioc_hit id=e12\n"
                f"2026-11-15T08:01:00Z INFO ioc_hit id=e03\n"
                f"2026/11/15 13:00:00 WARN ioc_hit id=e07\n"
                f"type=EXECVE msg=audit({ep_s(2026, 11, 15, 19, 0, 0)}.100:42): ioc_hit id=e11\n"
                f'<34>Nov 15 21:00:00 host app: ioc_hit id=e13\n'
            )

        f2 = os.path.join(logs_dir, "a_file.log")
        with open(f2, "w", encoding="utf-8") as fh:
            fh.write(
                f"15.11.2026 17:00:00 ERROR ioc_hit id=e10\n"
                f"2026-11-15T10:00:00.123456+02:00 INFO ioc_hit id=e01\n"
                f"Sun Nov 15 15:00:00 UTC 2026 cron ioc_hit id=e08\n"
                f"15-Nov-2026 12:00:00.000 INFO ioc_hit id=e06\n"
                f"11/15/2026 04:00:00 PM WARN ioc_hit id=e09\n"
                f"2026-11-15 08:00:00,456Z INFO ioc_hit id=e02\n"
                f"Sun, 15 Nov 2026 10:00:00 GMT INFO ioc_hit id=e05\n"
                f'{{"level": "WARN", "msg": "ioc_hit id=e14", "@timestamp": "2026-11-15T22:00:00Z"}}\n'
                f'{{"ts": {ep_ms(2026, 11, 15, 22, 30, 0)}, "event": "ioc_hit id=e15"}}\n'
                f"CEF:0|V|P|1|1|n|5| rt={ep_ms(2026, 11, 15, 23, 0, 0)} msg=ioc_hit id=e16\n"
            )
        # Ensure mtime year is 2026 for syslog test
        ts_2026 = datetime(2026, 11, 20, 0, 0, 0, tzinfo=timezone.utc).timestamp()
        os.utime(f1, (ts_2026, ts_2026))
        os.utime(f2, (ts_2026, ts_2026))

        expected_asc = [f"id=e{i:02d}" for i in range(1, 17)] + ["id=u99"]

        out_asc = os.path.join(tmpdir, "asc.json")
        p_asc = subprocess.run(
            [sys.executable, script, logs_dir, "-k", "ioc_hit", "--input-tz", "UTC", "--utc", "--ts-format", "iso", "-o", out_asc],
            capture_output=True,
            text=True,
        )
        assert p_asc.returncode == 0, p_asc.stderr
        with open(out_asc, encoding="utf-8") as fh:
            data_asc = json.load(fh)
        assert data_asc["summary"]["sort"] == "asc"
        assert data_asc["summary"]["utc"] is True
        ids_asc = [re.search(r"id=[eu]\d+", m["line"]).group(0) for m in data_asc["matches"]]
        assert ids_asc == expected_asc, ids_asc
        assert data_asc["matches"][0]["ts"] == "2026-11-15T08:00:00"
        assert data_asc["matches"][-1]["ts"] == ""

        # Verify Markdown summary samples respect chronological order too
        with open(os.path.join(tmpdir, "asc_summary.md"), encoding="utf-8") as fh:
            asc_md = fh.read()
        _assert_md_tables_aligned(asc_md)
        assert "timestamps normalized to UTC" in asc_md
        pos_md_1 = asc_md.find("id=e01")
        pos_md_2 = asc_md.find("id=e02")
        pos_md_3 = asc_md.find("id=e03")
        assert 0 <= pos_md_1 < pos_md_2 < pos_md_3, asc_md

        # Verify --sort desc puts newest dated hits first, undated STILL last
        out_desc = os.path.join(tmpdir, "desc.json")
        p_desc = subprocess.run(
            [sys.executable, script, logs_dir, "-k", "ioc_hit", "--input-tz", "UTC", "--utc", "--sort", "desc", "-o", out_desc],
            capture_output=True,
            text=True,
        )
        assert p_desc.returncode == 0, p_desc.stderr
        with open(out_desc, encoding="utf-8") as fh:
            data_desc = json.load(fh)
        ids_desc = [re.search(r"id=[eu]\d+", m["line"]).group(0) for m in data_desc["matches"]]
        expected_desc = [f"id=e{i:02d}" for i in range(16, 0, -1)] + ["id=u99"]
        assert ids_desc == expected_desc, ids_desc

    print("[PASS] test_timestamp_parsing_and_sorting")


def test_pretty_printing() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory() as tmpdir:
        log_path = os.path.join(tmpdir, "events.log")
        with open(log_path, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-11-15 10:00:00 INFO before_line\n"
                '2026-11-15 10:00:02 WARN app: {"user": "alice", "action": "ioc_exec", "nested": {"ok": false}}\n'
                "2026-11-15 10:00:03 INFO after_line\n"
                '{"@timestamp": "2026-11-15T10:00:01Z", "event": "ioc_exec", "host": "web-01"}\n'
            )

        out_md = os.path.join(tmpdir, "pretty_summary.md")
        p_pretty = subprocess.run(
            [sys.executable, script, log_path, "-k", "ioc_exec", "-C", "1", "--input-tz", "UTC", "--utc", "--summary-md", out_md],
            capture_output=True,
            text=True,
        )
        assert p_pretty.returncode == 0, p_pretty.stderr
        txt = p_pretty.stdout
        assert "\x1b[" not in txt, "Piped stdout must not emit ANSI color codes"
        # Sorted chronologically: 10:00:01Z (#1) comes before 10:00:02 (#2)
        pos_1 = txt.find("#1  [2026-11-15 10:00:01]")
        pos_2 = txt.find("#2  [2026-11-15 10:00:02]")
        assert 0 <= pos_1 < pos_2, txt
        # Standalone JSON pretty printed across lines
        assert '          "@timestamp": "2026-11-15T10:00:01Z",' in txt, txt
        # Prefix + JSON pretty printed + context lines rendered
        assert "      - 2026-11-15 10:00:00 INFO before_line" in txt, txt
        assert "      > 2026-11-15 10:00:02 WARN app:" in txt, txt
        assert '          "action": "ioc_exec",' in txt, txt
        assert "      + 2026-11-15 10:00:03 INFO after_line" in txt, txt

        with open(out_md, encoding="utf-8") as fh:
            md_txt = fh.read()
        _assert_md_tables_aligned(md_txt)
        assert "### Pretty-Printed JSON Samples" in md_txt
        assert "```json" in md_txt

    print("[PASS] test_pretty_printing")


def test_multiformat_pretty_printers() -> None:
    # 1. Mid-line JSON with trailing text
    lbl, j_lines = lh.prettify_log_payload('2026-11-15 10:00:00 INFO {"user": "bob", "ioc": "hit"} [worker-1]')
    assert lbl == "JSON", (lbl, j_lines)
    j_txt = "\n".join(j_lines)
    assert "Prefix: 2026-11-15 10:00:00 INFO" in j_txt
    assert '"user": "bob"' in j_txt
    assert "Suffix: [worker-1]" in j_txt

    # 2. Standalone XML
    lbl, x_lines = lh.prettify_log_payload('<?xml version="1.0"?><Envelope><Body><Login user="alice"/></Body></Envelope>')
    assert lbl == "XML", (lbl, x_lines)
    x_txt = "\n".join(x_lines)
    assert "<Envelope>" in x_txt and "  <Body>" in x_txt and '<Login user="alice"' in x_txt, x_txt

    # 3. JBoss + XML
    lbl, jx_lines = lh.prettify_log_payload(
        '2026-11-18 10:15:30,123 ERROR [org.jboss.ws] (default task-2) SOAP fault <Fault><Code>500</Code><Msg>bad_ioc</Msg></Fault> end'
    )
    assert lbl == "JBoss + XML", (lbl, jx_lines)
    jx_txt = "\n".join(jx_lines)
    assert "Logger    : [org.jboss.ws]  Thread: (default task-2)" in jx_txt
    assert "<Fault>" in jx_txt and "  <Code>500</Code>" in jx_txt and "Trailing  : end" in jx_txt, jx_txt

    # 4. JBoss inline & escaped Java stack traces
    lbl, js_lines = lh.prettify_log_payload(
        "2026-11-18 10:15:31,000 ERROR [org.jboss.as] (MSC-1) java.lang.RuntimeException: boom at com.acme.App.run(App.java:42) Caused by: java.io.IOException: ioc_io at com.acme.IO.read(IO.java:9)"
    )
    assert lbl == "JBoss / Java Stack", (lbl, js_lines)
    js_txt = "\n".join(js_lines)
    assert "      at com.acme.App.run(App.java:42)" in js_txt, js_txt
    assert "    Caused by: java.io.IOException: ioc_io" in js_txt, js_txt

    lbl, esc_lines = lh.prettify_log_payload(
        r"java.lang.IllegalStateException: ioc_fail\n\tat com.acme.Svc.go(Svc.java:10)\n\t... 3 more"
    )
    assert lbl == "Java Stack Trace", (lbl, esc_lines)
    esc_txt = "\n".join(esc_lines)
    assert "    at com.acme.Svc.go(Svc.java:10)" in esc_txt and "    ... 3 more" in esc_txt, esc_txt

    # 5. Nginx combined access & error logs
    lbl, na_lines = lh.prettify_log_payload(
        '198.51.100.7 - admin [15/Nov/2026:10:00:00 +0000] "GET /login?user=ioc&try=1 HTTP/1.1" 401 512 "https://ref" "Mozilla/5.0"'
    )
    assert lbl == "Nginx / HTTP Access", (lbl, na_lines)
    na_txt = "\n".join(na_lines)
    assert "Client IP : 198.51.100.7" in na_txt
    assert "Query     : user=ioc, try=1" in na_txt
    assert "Status    : 401  (Bytes: 512)" in na_txt

    lbl, ne_lines = lh.prettify_log_payload(
        '2026/11/15 10:00:05 [error] 1234#56: *99 upstream timed out (110: ioc), client: 198.51.100.7, server: app.local, request: "POST /api HTTP/1.1", upstream: "http://127.0.0.1:8080/api", host: "app.local"'
    )
    assert lbl == "Nginx Error", (lbl, ne_lines)
    ne_txt = "\n".join(ne_lines)
    assert "Level     : ERROR" in ne_txt and "Client    : 198.51.100.7" in ne_txt and "Upstream  : http://127.0.0.1:8080/api" in ne_txt

    # 6. CEF formatting
    lbl, cef_lines = lh.prettify_log_payload("CEF:0|Acme|FW|1.0|100|Threat Hit|8|src=198.51.100.7 msg=ioc_cef")
    assert lbl == "CEF", (lbl, cef_lines)
    assert any("Event     : [100] Threat Hit  (Severity: 8)" in l for l in cef_lines)

    # Guard: log level brackets [INFO] must NOT parse as JSON
    lbl_txt, _ = lh.prettify_log_payload("2026-11-15 10:00:00 [INFO] [1234] regular text line")
    assert lbl_txt == "Text", lbl_txt

    print("[PASS] test_multiformat_pretty_printers")


def test_browse_ui_and_loaders() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory() as tmpdir:
        logs_dir = os.path.join(tmpdir, "mixed_logs")
        os.makedirs(logs_dir)
        log_f = os.path.join(logs_dir, "all.log")
        with open(log_f, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-11-15 10:00:00 INFO ctx_before_xml — multi-byte ✓\n"
                '2026-11-15 10:00:01 INFO <Event><Action>ioc_xml</Action></Event>\n'
                '2026-11-15 10:00:02 INFO {"event": "ioc_json", "k": 1}\n'
                "2026-11-15 10:00:03 ERROR [org.jboss.as] (main) java.lang.Exception: ioc_jboss at a.B.c(B.java:1)\n"
                '198.51.100.9 - - [15/Nov/2026:10:00:04 +0000] "GET /ioc_nginx?a=1 HTTP/1.1" 200 42 "-" "curl/8.0"\n'
            )

        out_csv = os.path.join(tmpdir, "hits.csv")
        out_json = os.path.join(tmpdir, "hits.json")
        out_jsonl = os.path.join(tmpdir, "hits.jsonl")
        for out_p in (out_csv, out_json, out_jsonl):
            pr = subprocess.run(
                [sys.executable, script, logs_dir, "-k", "ioc_", "-C", "1", "-o", out_p],
                capture_output=True,
                text=True,
            )
            assert pr.returncode == 0, pr.stderr

        for path_loaded in (out_csv, out_json, out_jsonl):
            recs = lh.load_records_from_file(path_loaded)
            assert len(recs) == 4, (path_loaded, len(recs))
            assert recs[0].context_before and "multi-byte" in recs[0].context_before[0], recs[0]
            assert all(r.ts_epoch is not None for r in recs), recs

        # Test curses live filtering helper
        recs_csv = lh.load_records_from_file(out_csv)
        assert lh.build_curses_list_rows(recs_csv, "ioc_jboss org.jboss") == [2]
        assert lh.build_curses_list_rows(recs_csv, "") == [0, 1, 2, 3]

        # Test --_preview with exact byte offsets on UTF-8 JSONL index
        idx_file = os.path.join(tmpdir, "idx.jsonl")
        offsets: list[int] = []
        with open(idx_file, "wb") as ifh:
            for idx, m in enumerate(recs_csv, 1):
                offsets.append(ifh.tell())
                rec = {
                    "idx": idx,
                    "total": len(recs_csv),
                    "file": m.file,
                    "line_no": m.line_no,
                    "ts": m.ts,
                    "keyword": m.keyword,
                    "match": m.match_text,
                    "line": m.line,
                    "context_before": m.context_before,
                    "context_after": m.context_after,
                    "case_sensitive": False,
                }
                ifh.write((json.dumps(rec, ensure_ascii=False) + "\n").encode("utf-8"))

        for pos, expected_fmt, expected_snippet in (
            (offsets[0], "Format: XML", "<Action>ioc_xml</Action>"),
            (offsets[1], "Format: JSON", '"event": "ioc_json"'),
            (offsets[2], "Format: JBoss / Java Stack", "at a.B.c(B.java:1)"),
            (offsets[3], "Format: Nginx / HTTP Access", "Query     : a=1"),
        ):
            pp = subprocess.run(
                [sys.executable, script, "--_preview", idx_file, str(pos), "--no-color"],
                capture_output=True,
                text=True,
            )
            assert pp.returncode == 0, pp.stderr
            assert expected_fmt in pp.stdout, pp.stdout
            assert expected_snippet in pp.stdout, pp.stdout
            assert "── Raw Line ──" in pp.stdout, pp.stdout

        # Test --browse with mock fzf in PATH (both existing CSV and live hunt --browse)
        bin_dir = os.path.join(tmpdir, "mockbin")
        os.makedirs(bin_dir)
        fzf_args_file = os.path.join(tmpdir, "fzf_args.json")
        fzf_stdin_file = os.path.join(tmpdir, "fzf_stdin.txt")
        mock_fzf = os.path.join(bin_dir, "fzf")
        with open(mock_fzf, "w", encoding="utf-8") as fh:
            fh.write(
                f"""#!/usr/bin/env python3
import json, sys
data = sys.stdin.read()
with open({fzf_args_file!r}, "w") as f1:
    json.dump(sys.argv[1:], f1)
with open({fzf_stdin_file!r}, "w") as f2:
    f2.write(data)
"""
            )
        os.chmod(mock_fzf, os.stat(mock_fzf).st_mode | stat.S_IXUSR)
        env = dict(os.environ)
        env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")

        pb1 = subprocess.run(
            [sys.executable, script, "--browse", out_csv, "--no-color"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert pb1.returncode == 0, pb1.stderr
        with open(fzf_args_file, encoding="utf-8") as fh:
            fargs = json.load(fh)
        with open(fzf_stdin_file, encoding="utf-8") as fh:
            fstdin = fh.read().splitlines()
        assert len(fstdin) == 4, fstdin
        assert "--delimiter=\t" in fargs and "--nth=3.." not in fargs and "--with-nth=3.." in fargs, fargs
        assert any(a.startswith("--preview=") and "--_preview" in a for a in fargs), fargs
        assert any(a.startswith("--bind=enter:execute(") and "--_preview-pager" in a for a in fargs), fargs
        assert any(a.startswith("--bind=double-click:execute(") for a in fargs), fargs

        pb2 = subprocess.run(
            [sys.executable, script, logs_dir, "-k", "ioc_", "--browse"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert pb2.returncode == 0, pb2.stderr
        assert pb2.stdout == "", f"Expected suppressed stdout text dump before browser, got: {pb2.stdout!r}"
        with open(fzf_stdin_file, encoding="utf-8") as fh:
            fstdin2 = fh.read().splitlines()
        assert len(fstdin2) == 4, fstdin2

    print("[PASS] test_browse_ui_and_loaders")


def test_keyword_file_and_multi_source_f_flag() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory() as tmpdir:
        web_dir = os.path.join(tmpdir, "web_logs")
        os.makedirs(web_dir)
        app_file = os.path.join(tmpdir, "jboss.log")

        with open(os.path.join(web_dir, "access.log"), "w", encoding="utf-8") as fh:
            fh.write(
                '198.51.100.5 - - [15/Nov/2026:10:00:01 +0000] "GET /login?u=actor1 HTTP/1.1" 401 120 "-" "curl"\n'
                '198.51.100.5 - - [15/Nov/2026:10:00:05 +0000] "POST /admin/shell_cmd HTTP/1.1" 200 50 "-" "curl"\n'
            )
        with open(app_file, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-11-15T10:00:03Z ERROR [org.jboss.security] (task-1) Failed auth for actor1\n"
                "2026-11-15T10:00:04Z WARN [com.app.Auth] (task-1) Backdoor check ip=198.51.100.99\n"
            )

        kw1 = os.path.join(tmpdir, "kw1.txt")
        kw2 = os.path.join(tmpdir, "kw2.txt")
        with open(kw1, "w", encoding="utf-8") as fh:
            fh.write("# first keyword list\nactor1\n")
        with open(kw2, "w", encoding="utf-8") as fh:
            fh.write("shell_cmd\nre:198\\.51\\.100\\.99\n")

        # Mix -K and --keyword-file with -f directory + -f single file (with aliases) and --utc
        out_csv = os.path.join(tmpdir, "multi.csv")
        pr = subprocess.run(
            [
                sys.executable,
                script,
                "-f",
                f"nginx={web_dir}",
                "-f",
                f"jboss={app_file}",
                "-K",
                kw1,
                "--keyword-file",
                kw2,
                "--utc",
                "-F",
                "csv",
                "-o",
                out_csv,
            ],
            capture_output=True,
            text=True,
        )
        assert pr.returncode == 0, pr.stderr
        with open(out_csv, encoding="utf-8", newline="") as fh:
            rows = list(csv.DictReader(fh))
        assert len(rows) == 4, rows
        assert [r["source"] for r in rows] == ["nginx", "jboss", "jboss", "nginx"], rows
        assert [r["ts"] for r in rows] == [
            "2026-11-15 10:00:01",
            "2026-11-15 10:00:03",
            "2026-11-15 10:00:04",
            "2026-11-15 10:00:05",
        ], rows

        with open(os.path.join(tmpdir, "multi_summary.md"), encoding="utf-8") as fh:
            md_txt = fh.read()
        _assert_md_tables_aligned(md_txt)
        assert "## Matches by Source" in md_txt
        assert re.search(r"\|\s*nginx\s*\|\s*2\s*\|\s*1\s*\|", md_txt), md_txt
        assert re.search(r"\|\s*jboss\s*\|\s*2\s*\|\s*1\s*\|", md_txt), md_txt

        # Also verify unaliased -f <dir> -f <single_file> works cleanly
        out_json = os.path.join(tmpdir, "unaliased.json")
        pr2 = subprocess.run(
            [sys.executable, script, "-f", web_dir, "-f", app_file, "-K", kw1, "-o", out_json],
            capture_output=True,
            text=True,
        )
        assert pr2.returncode == 0, pr2.stderr
        with open(out_json, encoding="utf-8") as fh:
            jdata = json.load(fh)
        assert jdata["summary"]["total_matches"] == 2, jdata["summary"]

    print("[PASS] test_keyword_file_and_multi_source_f_flag")


def test_merge_outputs_with_aliases() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory() as tmpdir:
        src1 = os.path.join(tmpdir, "web.log")
        src2 = os.path.join(tmpdir, "app.log")
        with open(src1, "w", encoding="utf-8") as fh:
            fh.write(
                '198.51.100.1 - - [15/Nov/2026:10:00:01 +0000] "GET /ioc_one HTTP/1.1" 200 10 "-" "curl"\n'
                '198.51.100.1 - - [15/Nov/2026:10:00:05 +0000] "GET /ioc_two HTTP/1.1" 200 10 "-" "curl"\n'
            )
        with open(src2, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-11-15T12:00:03.500+02:00 INFO [org.jboss.as] ioc_mid_1\n"
                "2026-11-15T05:00:04.250-05:00 WARN [org.jboss.as] ioc_mid_2\n"
            )

        out1 = os.path.join(tmpdir, "nginx_run.csv")
        out2 = os.path.join(tmpdir, "jboss_run.json")
        assert subprocess.run(
            [sys.executable, script, "-f", src1, "-k", "ioc_", "-o", out1], capture_output=True
        ).returncode == 0
        assert subprocess.run(
            [sys.executable, script, "-f", src2, "-k", "ioc_", "-o", out2], capture_output=True
        ).returncode == 0

        # Merge with aliases + UTC normalization + ISO ts format
        merged_csv = os.path.join(tmpdir, "timeline.csv")
        pm = subprocess.run(
            [
                sys.executable,
                script,
                "--merge",
                f"web={out1}",
                f"app={out2}",
                "--utc",
                "--ts-format",
                "iso",
                "-o",
                merged_csv,
            ],
            capture_output=True,
            text=True,
        )
        assert pm.returncode == 0, pm.stderr
        with open(merged_csv, encoding="utf-8", newline="") as fh:
            mrows = list(csv.DictReader(fh))
        assert len(mrows) == 4, mrows
        assert [r["source"] for r in mrows] == ["web", "app", "app", "web"], mrows
        assert [r["ts"] for r in mrows] == [
            "2026-11-15T10:00:01",
            "2026-11-15T10:00:03",
            "2026-11-15T10:00:04",
            "2026-11-15T10:00:05",
        ], mrows

        with open(os.path.join(tmpdir, "timeline_summary.md"), encoding="utf-8") as fh:
            t_md = fh.read()
        _assert_md_tables_aligned(t_md)
        assert "## Matches by Source" in t_md
        assert "Source" in t_md

        # Date slice + default stem aliases + mock fzf browse
        bin_dir = os.path.join(tmpdir, "mockbin")
        os.makedirs(bin_dir)
        fzf_stdin_file = os.path.join(tmpdir, "fzf_merge_stdin.txt")
        mock_fzf = os.path.join(bin_dir, "fzf")
        with open(mock_fzf, "w", encoding="utf-8") as fh:
            fh.write(
                f"""#!/usr/bin/env python3
import sys
with open({fzf_stdin_file!r}, "w") as out:
    out.write(sys.stdin.read())
"""
            )
        os.chmod(mock_fzf, os.stat(mock_fzf).st_mode | stat.S_IXUSR)
        env = dict(os.environ)
        env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")

        pm_b = subprocess.run(
            [
                sys.executable,
                script,
                "--merge",
                out1,
                out2,
                "--utc",
                "--from",
                "2026-11-15 10:00:02",
                "--to",
                "2026-11-15 10:00:04",
                "--browse",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        assert pm_b.returncode == 0, pm_b.stderr
        assert pm_b.stdout == "", pm_b.stdout
        with open(fzf_stdin_file, encoding="utf-8") as fh:
            f_lines = fh.read().splitlines()
        assert len(f_lines) == 2, f_lines
        assert all("[jboss_run]" in ln for ln in f_lines), f_lines

    print("[PASS] test_merge_outputs_with_aliases")


def test_syntax_highlighting() -> None:
    # 1. XML highlighting + ANSI-safe IOC highlight + span parser
    xml_hl = lh._syntax_highlight_line('  <Login user="alice" role="admin">', "XML")
    assert "\x1b[1;36mLogin\x1b[0m" in xml_hl
    assert "\x1b[33muser\x1b[0m" in xml_hl
    assert '\x1b[32m"alice"\x1b[0m' in xml_hl

    # Matching substring inside an already highlighted XML token must not break escapes
    xml_ioc = lh._highlight_match_ansi(xml_hl, "alice", False, style="\x1b[1;4;31m")
    assert "\x1b[1;4;31malice\x1b[0m" in xml_ioc
    # Reassemble plain text from _parse_ansi_spans == original line
    spans = lh._parse_ansi_spans(xml_ioc)
    reconstructed = "".join(chunk for chunk, *_ in spans)
    assert reconstructed == '  <Login user="alice" role="admin">', reconstructed
    assert any(fg == 31 and bold and underline and chunk == "alice" for chunk, fg, bold, _, underline in spans), spans
    assert any(fg == 36 and bold and chunk == "Login" for chunk, fg, bold, _, _ in spans), spans

    # 2. JSON highlighting
    js_hl = lh._syntax_highlight_line('  "count": 42, "ok": true, "user": "bob"', "JSON")
    assert '\x1b[36m"count"\x1b[0m' in js_hl
    assert "\x1b[33m42\x1b[0m" in js_hl
    assert "\x1b[35mtrue\x1b[0m" in js_hl
    assert '\x1b[32m"bob"\x1b[0m' in js_hl

    # 3. JBoss / Java stack highlighting
    jb_lvl = lh._syntax_highlight_line("Level     : ERROR", "JBoss / Java Stack")
    assert "\x1b[1;31mERROR\x1b[0m" in jb_lvl
    jb_at = lh._syntax_highlight_line("    at com.acme.App.run(App.java:42)", "JBoss / Java Stack")
    assert "\x1b[36mcom.acme.App.run\x1b[0m" in jb_at and "\x1b[32m(App.java:42)\x1b[0m" in jb_at

    # 4. Nginx / HTTP highlighting
    ng_st = lh._syntax_highlight_line("Status    : 502  (Bytes: 128)", "Nginx / HTTP Access")
    assert "\x1b[1;31m502\x1b[0m" in ng_st

    # 5. Expanded record toggles ANSI cleanly via use_color
    rec = lh.LogMatch(
        file="/var/log/app.log",
        line_no=10,
        ts="2026-11-15 10:00:00",
        keyword="alice",
        match_text="alice",
        line='<Event><User name="alice"/></Event>',
        source="web",
    )
    colored = lh.format_expanded_record(rec, index=1, total=1, use_color=True)
    plain = lh.format_expanded_record(rec, index=1, total=1, use_color=False)
    assert "Source  : \x1b[35mweb\x1b[0m" in colored
    assert "\x1b[1;4;31malice\x1b[0m" in colored
    assert "\x1b[" not in plain
    assert "Source  : web" in plain

    print("[PASS] test_syntax_highlighting")


def test_external_disk_spill_and_streaming() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory() as tmpdir:
        cache_dir = os.path.join(tmpdir, "cache")
        os.makedirs(cache_dir)

        # 1. Unit test ExternalMatchStore with small chunk_size=3 & max_open_runs=2 (forces multi-level compaction)
        raw_items = []
        # 22 dated entries in scrambled order + 3 undated entries
        epochs = list(range(100, 122))
        scrambled = epochs[10:] + list(reversed(epochs[:10]))
        for idx, ep in enumerate(scrambled, 1):
            raw_items.append(
                lh.LogMatch(
                    file="/var/log/a.log",
                    line_no=idx,
                    ts=f"2026-11-15 10:00:{ep - 100:02d}",
                    keyword="k1",
                    match_text="k1",
                    line=f"id={ep}",
                    context_before=[f"before_{ep}"],
                    context_after=[f"after_{ep}"],
                    ts_epoch=float(1794736800 + ep),
                    source="s1",
                )
            )
        for u_idx in range(3):
            raw_items.append(
                lh.LogMatch(
                    file="/var/log/b.log",
                    line_no=u_idx + 1,
                    ts="",
                    keyword="k1",
                    match_text="k1",
                    line=f"undated_{u_idx}",
                    ts_epoch=None,
                    source="s2",
                )
            )

        with lh.ExternalMatchStore(sort_order="asc", chunk_size=3, cache_dir=cache_dir, max_open_runs=2) as st_asc:
            st_asc.extend(raw_items)
            assert st_asc.spilled_runs >= 8, st_asc.spilled_runs
            assert len(os.listdir(cache_dir)) == 1
            out_asc = list(st_asc.iter_sorted())
        assert os.listdir(cache_dir) == [], "Expected temp cache dir cleaned up on exit"
        assert len(out_asc) == 25
        assert [m.line for m in out_asc[:22]] == [f"id={ep}" for ep in epochs], out_asc[:22]
        assert [m.line for m in out_asc[22:]] == ["undated_0", "undated_1", "undated_2"]
        assert out_asc[0].context_before == ["before_100"] and out_asc[0].source == "s1"

        with lh.ExternalMatchStore(sort_order="desc", chunk_size=3, cache_dir=cache_dir, max_open_runs=2) as st_desc:
            st_desc.extend(raw_items)
            out_desc = list(st_desc.iter_sorted())
        assert os.listdir(cache_dir) == []
        assert [m.line for m in out_desc[:22]] == [f"id={ep}" for ep in reversed(epochs)]
        assert [m.line for m in out_desc[22:]] == ["undated_0", "undated_1", "undated_2"]

        with lh.ExternalMatchStore(sort_order="none", chunk_size=3, cache_dir=cache_dir, max_open_runs=2) as st_none:
            st_none.extend(raw_items)
            out_none = list(st_none.iter_sorted())
        assert [m.line for m in out_none] == [m.line for m in raw_items]
        assert os.listdir(cache_dir) == []

        # 2. Live hunt CLI with --spill-threshold 2 writing JSON & CSV (tests _write_json_streaming + cleanup)
        log1 = os.path.join(tmpdir, "src1.log")
        log2 = os.path.join(tmpdir, "src2.log")
        with open(log1, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-11-15T10:00:05Z INFO hit_ev step=5\n"
                "2026-11-15T10:00:01Z INFO hit_ev step=1\n"
                "2026-11-15T10:00:03Z INFO hit_ev step=3\n"
            )
        with open(log2, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-11-15T10:00:04Z INFO hit_ev step=4\n"
                "2026-11-15T10:00:02Z INFO hit_ev step=2\n"
                "unstructured hit_ev undated\n"
            )

        spilled_json = os.path.join(tmpdir, "spilled.json")
        p_sj = subprocess.run(
            [
                sys.executable,
                script,
                "-f",
                f"a={log1}",
                "-f",
                f"b={log2}",
                "-k",
                "hit_ev",
                "--utc",
                "--spill-threshold",
                "2",
                "--cache-dir",
                cache_dir,
                "-o",
                spilled_json,
            ],
            capture_output=True,
            text=True,
        )
        assert p_sj.returncode == 0, p_sj.stderr
        assert os.listdir(cache_dir) == [], f"Leftover cache files: {os.listdir(cache_dir)}"
        with open(spilled_json, encoding="utf-8") as fh:
            sj_data = json.load(fh)
        assert sj_data["summary"]["spilled_runs"] >= 2, sj_data["summary"]
        assert [m["line"].split()[-1] for m in sj_data["matches"]] == [
            "step=1",
            "step=2",
            "step=3",
            "step=4",
            "step=5",
            "undated",
        ], sj_data["matches"]

        spilled_csv = os.path.join(tmpdir, "spilled.csv")
        p_sc = subprocess.run(
            [
                sys.executable,
                script,
                "-f",
                f"a={log1}",
                "-f",
                f"b={log2}",
                "-k",
                "hit_ev",
                "--utc",
                "--spill-threshold",
                "2",
                "--cache-dir",
                cache_dir,
                "-o",
                spilled_csv,
            ],
            capture_output=True,
            text=True,
        )
        assert p_sc.returncode == 0, p_sc.stderr
        assert os.listdir(cache_dir) == []
        with open(spilled_csv, encoding="utf-8", newline="") as fh:
            sc_rows = list(csv.DictReader(fh))
        assert len(sc_rows) == 6, sc_rows

        # 3. --merge with --spill-threshold 2 --cache-dir ... --browse using file-backed mock fzf stdin
        bin_dir = os.path.join(tmpdir, "mockbin")
        os.makedirs(bin_dir)
        fzf_stdin_file = os.path.join(tmpdir, "fzf_spilled.txt")
        mock_fzf = os.path.join(bin_dir, "fzf")
        with open(mock_fzf, "w", encoding="utf-8") as fh:
            fh.write(
                f"""#!/usr/bin/env python3
import sys
with open({fzf_stdin_file!r}, "w") as out:
    out.write(sys.stdin.read())
"""
            )
        os.chmod(mock_fzf, os.stat(mock_fzf).st_mode | stat.S_IXUSR)
        env = dict(os.environ)
        env["PATH"] = bin_dir + os.pathsep + env.get("PATH", "")

        merged_json = os.path.join(tmpdir, "merged_spilled.json")
        pm = subprocess.run(
            [
                sys.executable,
                script,
                "--merge",
                f"one={spilled_json}",
                f"two={spilled_csv}",
                "--utc",
                "--spill-threshold",
                "2",
                "--cache-dir",
                cache_dir,
                "-o",
                merged_json,
                "--browse",
            ],
            capture_output=True,
            text=True,
            env=env,
        )
        assert pm.returncode == 0, pm.stderr
        assert os.listdir(cache_dir) == [], f"Leftover cache files: {os.listdir(cache_dir)}"
        with open(merged_json, encoding="utf-8") as fh:
            mj = json.load(fh)
        assert mj["summary"]["total_matches"] == 12, mj["summary"]
        assert mj["summary"]["spilled_runs"] >= 4, mj["summary"]
        with open(fzf_stdin_file, encoding="utf-8") as fh:
            f_lines = fh.read().splitlines()
        assert len(f_lines) == 12, f_lines

    print("[PASS] test_external_disk_spill_and_streaming")


def test_timezones_and_defender_kql_csv() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory() as tmpdir:
        # 1. Verify --utc SHIFTS timestamps (does NOT assume naive input is UTC unless --input-tz UTC is passed)
        jboss_log = os.path.join(tmpdir, "jboss.log")
        with open(jboss_log, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-11-15 10:00:00 INFO [org.jboss.as] ioc_ev start_in_sast\n"
                "2026-11-15 10:03:00 WARN [org.jboss.as] ioc_ev end_in_sast\n"
            )

        shift_json = os.path.join(tmpdir, "shifted_utc.json")
        ps = subprocess.run(
            [sys.executable, script, jboss_log, "-k", "ioc_ev", "--input-tz", "+02:00", "--utc", "-o", shift_json],
            capture_output=True,
            text=True,
        )
        assert ps.returncode == 0, ps.stderr
        with open(shift_json, encoding="utf-8") as fh:
            sd = json.load(fh)
        assert [m["ts"] for m in sd["matches"]] == ["2026-11-15 08:00:00", "2026-11-15 08:03:00"], sd
        assert sd["summary"]["input_tz"] == "+02:00"
        assert sd["summary"]["output_tz"] == "UTC"

        # 2. Defender KQL CSV (with UTF-8 BOM + ISO Z + portal US comma 12h naive UTC) aligned to JBoss (+02:00 / IANA)
        kql_csv = os.path.join(tmpdir, "defender_kql.csv")
        with open(kql_csv, "w", encoding="utf-8-sig", newline="") as fh:
            fh.write(
                "Timestamp,DeviceName,AccountName,ActionType,ProcessCommandLine,AdditionalFields\n"
                '2026-11-15T08:01:00.1234567Z,ws-01,alice,ProcessCreated,powershell -enc AAA,"{""ParentProcess"":""cmd.exe"",""AlertLevel"":""High""}"\n'
                '"11/15/2026, 8:02:00 AM",ws-02,bob,NetworkConnection,curl http://evil.test,"{""Port"":443}"\n'
            )

        # Merge raw Defender KQL CSV (at UTC) with JBoss log CSV/hunt (at +02:00) into Africa/Johannesburg (+02:00)
        jboss_csv = os.path.join(tmpdir, "jboss_hits.csv")
        pj = subprocess.run(
            [sys.executable, script, jboss_log, "-k", "ioc_ev", "-o", jboss_csv],
            capture_output=True,
            text=True,
        )
        assert pj.returncode == 0, pj.stderr

        aligned_csv = os.path.join(tmpdir, "aligned_sast.csv")
        pm = subprocess.run(
            [
                sys.executable,
                script,
                "--merge",
                f"defender@UTC={kql_csv}",
                f"jboss@+02:00={jboss_csv}",
                "--output-tz",
                "Africa/Johannesburg",
                "-o",
                aligned_csv,
            ],
            capture_output=True,
            text=True,
        )
        assert pm.returncode == 0, pm.stderr
        with open(aligned_csv, encoding="utf-8", newline="") as fh:
            arows = list(csv.DictReader(fh))
        assert len(arows) == 4, arows
        assert [r["source"] for r in arows] == ["jboss", "defender", "defender", "jboss"], arows
        assert [r["ts"] for r in arows] == [
            "2026-11-15 10:00:00",
            "2026-11-15 10:01:00",
            "2026-11-15 10:02:00",
            "2026-11-15 10:03:00",
        ], arows
        assert arows[1]["file"] == "ws-01" and arows[1]["keyword"] == "ProcessCreated", arows[1]
        assert arows[2]["file"] == "ws-02" and arows[2]["keyword"] == "NetworkConnection", arows[2]

        # 3. Also test per-source @TZ on live `-f` search directly (Defender CSV + JBoss log -> --utc)
        live_aligned = os.path.join(tmpdir, "live_utc.json")
        pl = subprocess.run(
            [
                sys.executable,
                script,
                "-f",
                f"defender@UTC={kql_csv}",
                "-f",
                f"jboss@Africa/Johannesburg={jboss_log}",
                "-k",
                "powershell",
                "-k",
                "NetworkConnection",
                "-k",
                "ioc_ev",
                "--utc",
                "-o",
                live_aligned,
            ],
            capture_output=True,
            text=True,
        )
        assert pl.returncode == 0, pl.stderr
        with open(live_aligned, encoding="utf-8") as fh:
            ld = json.load(fh)
        assert [(m["source"], m["ts"]) for m in ld["matches"]] == [
            ("jboss", "2026-11-15 08:00:00"),
            ("defender", "2026-11-15 08:01:00"),
            ("defender", "2026-11-15 08:02:00"),
            ("jboss", "2026-11-15 08:03:00"),
        ], ld["matches"]

        # 4. Defender KQL CSV pretty-printing & syntax highlighting
        kql_recs = lh.load_records_from_file(aligned_csv)
        def_rec = [r for r in kql_recs if r.source == "defender"][0]
        lbl, p_lines = lh.prettify_log_payload(def_rec.line)
        assert lbl == "Defender / CSV", (lbl, p_lines)
        p_txt = "\n".join(p_lines)
        assert '"ParentProcess": "cmd.exe"' in p_txt, p_txt
        exp_colored = lh.format_expanded_record(def_rec, index=1, total=1, use_color=True)
        assert "Format: \x1b[32mDefender / CSV\x1b[0m" in exp_colored
        assert '\x1b[36m"ParentProcess"\x1b[0m' in exp_colored

        # 5. Conflicting --utc + --output-tz returns exit code 2 cleanly
        p_err = subprocess.run(
            [sys.executable, script, jboss_log, "-k", "ioc_ev", "--utc", "--output-tz", "+02:00"],
            capture_output=True,
            text=True,
        )
        assert p_err.returncode == 2

    print("[PASS] test_timezones_and_defender_kql_csv")


def test_systemd_journal_parsing() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory(prefix="lh_journal_") as tmp:
        bin_dir = os.path.join(tmp, "bin")
        jrn_dir = os.path.join(tmp, "journal_dir", "abc123")
        os.makedirs(bin_dir, exist_ok=True)
        os.makedirs(jrn_dir, exist_ok=True)

        journal_path = os.path.join(jrn_dir, "system.journal")
        with open(journal_path, "wb") as jfh:
            jfh.write(b"LPKSHHRH\x00\x00\x00\x00binarypayload_with_nul\x00bytes")

        # 1. Classification recognizes systemd binary journal magic despite NUL bytes
        kind, err = lh.classify_log_file(journal_path)
        assert kind == "journal" and err is None, (kind, err)

        rt1_us = "1763200000123456"  # 2025-11-15 09:46:40.123456 UTC
        rt2_us = "1763200060000000"  # 2025-11-15 09:47:40.000000 UTC
        expected_local_1 = (
            datetime.fromtimestamp(int(rt1_us) / 1_000_000.0, tz=timezone.utc)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M:%S")
        )
        expected_local_2 = (
            datetime.fromtimestamp(int(rt2_us) / 1_000_000.0, tz=timezone.utc)
            .astimezone()
            .strftime("%Y-%m-%d %H:%M:%S")
        )

        entry1 = {
            "__REALTIME_TIMESTAMP": rt1_us,
            "_HOSTNAME": "web01",
            "_SYSTEMD_UNIT": "sshd.service",
            "SYSLOG_IDENTIFIER": "sshd",
            "PRIORITY": "3",
            "_PID": "4242",
            "_UID": "0",
            "_COMM": "sshd",
            "_CMDLINE": "/usr/sbin/sshd -D",
            # Embedded date inside MESSAGE must NOT override __REALTIME_TIMESTAMP
            "MESSAGE": "2025-01-01 00:00:00 Failed password for root from 198.51.100.77",
        }
        entry2_bytes = list(b"Hello from 198.51.100.77 byte payload")
        entry2 = {
            "__REALTIME_TIMESTAMP": rt2_us,
            "_HOSTNAME": "web01",
            "_SYSTEMD_UNIT": "app.service",
            "PRIORITY": "6",
            "MESSAGE": entry2_bytes,
            "CUSTOM_TAG": "lateral_move",
        }

        mock_jctl = os.path.join(bin_dir, "journalctl")
        with open(mock_jctl, "w", encoding="utf-8") as mfh:
            mfh.write(
                f"#!{sys.executable}\n"
                "import json, sys\n"
                "args = sys.argv[1:]\n"
                "assert '--file' in args and '--no-pager' in args and '--output=json' in args, args\n"
                "fpath = args[args.index('--file') + 1]\n"
                "with open(fpath, 'rb') as fh:\n"
                "    assert fh.read(8) == b'LPKSHHRH'\n"
                f"print(json.dumps({json.dumps(entry1)}))\n"
                f"print(json.dumps({json.dumps(entry2)}))\n"
            )
        os.chmod(mock_jctl, os.stat(mock_jctl).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

        env = os.environ.copy()
        env["PATH"] = f"{bin_dir}:{env.get('PATH', '')}"

        # 2. Default live hunt uses system local time
        out_local = os.path.join(tmp, "out_local.csv")
        p_loc = subprocess.run(
            [sys.executable, script, "-f", f"jrn={os.path.join(tmp, 'journal_dir')}", "-k", "198.51.100.77", "-o", out_local, "--no-tui"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert p_loc.returncode == 0, p_loc.stderr
        with open(out_local, encoding="utf-8") as fh:
            rows_loc = list(csv.DictReader(fh))
        assert len(rows_loc) == 1, rows_loc
        assert rows_loc[0]["source"] == "jrn"
        assert rows_loc[0]["ts"] == expected_local_1, (rows_loc[0]["ts"], expected_local_1)

        # 3. --utc and --output-tz America/New_York shift journal timestamps accurately
        out_utc = os.path.join(tmp, "out_utc.csv")
        p_utc = subprocess.run(
            [sys.executable, script, "-f", f"jrn={journal_path}", "-k", "198.51.100.77", "-k", "app.service", "--utc", "-o", out_utc, "--no-tui"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert p_utc.returncode == 0, p_utc.stderr
        with open(out_utc, encoding="utf-8") as fh:
            rows_utc = list(csv.DictReader(fh))
        assert [r["ts"] for r in rows_utc] == ["2025-11-15 09:46:40", "2025-11-15 09:47:40"], rows_utc

        out_ny = os.path.join(tmp, "out_ny.csv")
        p_ny = subprocess.run(
            [sys.executable, script, "-f", journal_path, "-k", "198.51.100.77", "--output-tz", "America/New_York", "-o", out_ny, "--no-tui"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert p_ny.returncode == 0, p_ny.stderr
        with open(out_ny, encoding="utf-8") as fh:
            rows_ny = list(csv.DictReader(fh))
        assert rows_ny[0]["ts"] == "2025-11-15 04:46:40", rows_ny

        # 4. --merge supports binary .journal directly (default local time & --output-tz UTC)
        merged_local = os.path.join(tmp, "merged_local.csv")
        p_mloc = subprocess.run(
            [sys.executable, script, "--merge", f"jrn={journal_path}", "-o", merged_local, "--no-tui"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert p_mloc.returncode == 0, p_mloc.stderr
        with open(merged_local, encoding="utf-8") as fh:
            m_loc_rows = list(csv.DictReader(fh))
        assert [r["ts"] for r in m_loc_rows] == [expected_local_1, expected_local_2], m_loc_rows

        merged_utc = os.path.join(tmp, "merged_utc.csv")
        p_mutc = subprocess.run(
            [sys.executable, script, "--merge", f"jrn={journal_path}", "--output-tz", "UTC", "-o", merged_utc, "--no-tui"],
            capture_output=True,
            text=True,
            env=env,
        )
        assert p_mutc.returncode == 0, p_mutc.stderr
        with open(merged_utc, encoding="utf-8") as fh:
            m_utc_rows = list(csv.DictReader(fh))
        assert [r["ts"] for r in m_utc_rows] == ["2025-11-15 09:46:40", "2025-11-15 09:47:40"], m_utc_rows

        # 5. Pre-exported journalctl -o json .jsonl file works in live hunt and --merge
        exported_jsonl = os.path.join(tmp, "exported_journal.jsonl")
        with open(exported_jsonl, "w", encoding="utf-8") as efh:
            efh.write(json.dumps(entry1) + "\n" + json.dumps(entry2) + "\n")

        exp_hunt_out = os.path.join(tmp, "exp_hunt.csv")
        p_eh = subprocess.run(
            [sys.executable, script, exported_jsonl, "-k", "app.service", "-o", exp_hunt_out, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p_eh.returncode == 0, p_eh.stderr
        with open(exp_hunt_out, encoding="utf-8") as fh:
            eh_rows = list(csv.DictReader(fh))
        assert eh_rows[0]["ts"] == expected_local_2, eh_rows

        exp_merge_out = os.path.join(tmp, "exp_merge.csv")
        p_em = subprocess.run(
            [sys.executable, script, "--merge", f"expj={exported_jsonl}", "--utc", "-o", exp_merge_out, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p_em.returncode == 0, p_em.stderr
        with open(exp_merge_out, encoding="utf-8") as fh:
            em_rows = list(csv.DictReader(fh))
        assert [r["ts"] for r in em_rows] == ["2025-11-15 09:46:40", "2025-11-15 09:47:40"], em_rows

        # 6. Pretty-printing, byte-array MESSAGE decoding, and syntax highlighting
        lbl1, plines1 = lh.prettify_log_payload(json.dumps(entry1))
        assert lbl1 == "Systemd Journal", (lbl1, plines1)
        assert any("Priority  : ERR (3)" in ln for ln in plines1), plines1
        assert any("sshd.service" in ln for ln in plines1), plines1

        lbl2, plines2 = lh.prettify_log_payload(json.dumps(entry2))
        assert lbl2 == "Systemd Journal", (lbl2, plines2)
        p2_txt = "\n".join(plines2)
        assert "Hello from 198.51.100.77 byte payload" in p2_txt, p2_txt
        assert "CUSTOM_TAG" in p2_txt and "lateral_move" in p2_txt, p2_txt

        rec1 = lh.LogMatch(
            file=journal_path,
            line_no=1,
            ts=expected_local_1,
            keyword="198.51.100.77",
            match_text="198.51.100.77",
            line=json.dumps(entry1),
            source="jrn",
        )
        exp_colored = lh.format_expanded_record(rec1, index=1, total=1, use_color=True)
        assert "Format: \x1b[32mSystemd Journal\x1b[0m" in exp_colored, exp_colored
        assert "\x1b[1;31mERR (3)\x1b[0m" in exp_colored, exp_colored

        # 7. Missing journalctl in PATH sets a clean error instead of crashing
        cfg = lh.SearchConfig(
            keywords=(("198.51.100.77", False),),
            case_sensitive=False,
            context=0,
            max_per_file=0,
            start_dt=None,
            end_dt=None,
            include_undated=False,
            ts_format="%Y-%m-%d %H:%M:%S",
        )
        with mock.patch.dict(os.environ, {"PATH": ""}, clear=False):
            res_missing = lh.search_one_file(journal_path, "journal", os.path.getsize(journal_path), cfg)
        assert res_missing.error and "journalctl" in res_missing.error, res_missing

    print("[PASS] test_systemd_journal_parsing")


def test_fzf_search_pretty_exceptions_compact_ts_and_load() -> None:
    # 1. Compact numeric timestamps (e.g., 20260911045721092009958622)
    dt1 = lh.extract_line_timestamp("20260911045721092009958622|EVENT|ioc_hit", 2026)
    assert dt1 is not None
    assert dt1.strftime("%Y-%m-%d %H:%M:%S") == "2026-09-11 04:57:21", dt1
    assert dt1.microsecond == 92000, dt1

    dt2 = lh.extract_line_timestamp("id=20260911045721 msg=ok", 2026)
    assert dt2 is not None and dt2.strftime("%Y-%m-%d %H:%M:%S") == "2026-09-11 04:57:21", dt2

    dt3 = lh.extract_line_timestamp("batch_20260911_045721.log hit", 2026)
    assert dt3 is not None and dt3.strftime("%Y-%m-%d %H:%M:%S") == "2026-09-11 04:57:21", dt3

    dt4 = lh.extract_line_timestamp("ts=20260911045721.092Z", 2026, output_tz=timezone.utc)
    assert dt4 is not None and dt4.strftime("%Y-%m-%d %H:%M:%S") == "2026-09-11 04:57:21", dt4
    assert dt4.microsecond == 92000, dt4

    # Hex hashes and invalid calendar dates must NOT false-match
    assert lh.extract_line_timestamp("hash=deadbeef20260911045721cafe", 2026) is None
    assert lh.extract_line_timestamp("bad=20260231045721", 2026) is None

    # 2. Pretty-print exception resilience & raw text fallback
    raw_bad_xml = "<root>\x00broken_tag</root>"
    lbl_x, lines_x = lh.prettify_log_payload(raw_bad_xml)
    assert lbl_x == "Text" and lines_x == [raw_bad_xml], (lbl_x, lines_x)

    raw_deep_json = "{" * 2000
    lbl_d, lines_d = lh.prettify_log_payload(raw_deep_json)
    assert lbl_d == "Text" and lines_d == [raw_deep_json], (lbl_d, lines_d)

    jboss_exc = "2026-11-15 10:00:00 ERROR [com.app] java.lang.IllegalStateException: Map {} empty at com.app.A.b(A.java:1)"
    lbl_jb, lines_jb = lh.prettify_log_payload(jboss_exc)
    assert lbl_jb == "JBoss / Java Stack", (lbl_jb, lines_jb)

    raw_fallback = '{"k": "v"} broken_after'
    with mock.patch.object(lh, "_prettify_log_payload_inner", side_effect=RuntimeError("boom")):
        lbl_f, lines_f = lh.prettify_log_payload(raw_fallback)
        assert lbl_f == "Text" and lines_f == [raw_fallback]

        m_exc = lh.LogMatch(
            file="app.log",
            line_no=7,
            ts="2026-09-11 04:57:21",
            keyword="broken",
            match_text="broken",
            line=raw_fallback,
        )
        exp_fb = lh.format_expanded_record(m_exc, index=1, total=1, use_color=False)
        assert raw_fallback in exp_fb and "Format: Text" in exp_fb, exp_fb
        txt_fb = lh.format_text_match(m_exc, index=1, use_color=False, use_unicode=False, case_sensitive=False)
        assert raw_fallback in txt_fb, txt_fb

    # Even if syntax highlighter raises during format_expanded_record, it renders raw line cleanly
    m_json = lh.LogMatch(
        file="app.json",
        line_no=1,
        ts="2026-09-11 04:57:21",
        keyword="v",
        match_text="v",
        line='{"k": "v"}',
    )
    with mock.patch.object(lh, "_syntax_highlight_line", side_effect=RuntimeError("syn fail")):
        exp_syn = lh.format_expanded_record(m_json, index=1, total=1, use_color=True)
        assert '{"k": "v"}' in lh.RE_ANSI.sub("", exp_syn) and "Format: \x1b[32mText\x1b[0m" in exp_syn, repr(exp_syn)

    # 3. fzf searching: ensure --nth=3.. is NOT passed alongside --with-nth=3.., --exact IS default, and verify real fzf matching
    sample_matches = [
        lh.LogMatch(file="a\tb.log", line_no=10, ts="2026-09-11 04:57:21", keyword="k1", match_text="alpha", line="20260911045721092009958622 alpha_needle payload"),
        lh.LogMatch(file="c.log", line_no=20, ts="2026-09-11 05:00:00", keyword="k2", match_text="beta", line="report config boot other_entry"),
    ]
    captured_cmds = []
    captured_stdin = []

    def fake_run(cmd, stdin=None, **kwargs):
        captured_cmds.append(list(cmd))
        captured_stdin.append(stdin.read() if stdin is not None else "")
        return subprocess.CompletedProcess(cmd, 0)

    with mock.patch("shutil.which", return_value="/usr/bin/fzf"), mock.patch("subprocess.run", side_effect=fake_run):
        rc = lh.launch_fzf_browser(sample_matches, source_label="test", case_sensitive=False, use_color=True)
        assert rc == 0
        rc_fz = lh.launch_fzf_browser(sample_matches, source_label="test", case_sensitive=False, use_color=True, exact=False)
        assert rc_fz == 0
    assert captured_cmds and "--nth=3.." not in captured_cmds[0], captured_cmds[0]
    assert "--delimiter=\t" in captured_cmds[0] and "--with-nth=3.." in captured_cmds[0], captured_cmds[0]
    assert "--exact" in captured_cmds[0], captured_cmds[0]
    assert "--exact" not in captured_cmds[1], captured_cmds[1]
    assert any(a.startswith("--preview=") and "--_query {q}" in a for a in captured_cmds[0]), captured_cmds[0]
    assert any(a.startswith("--bind=enter:execute(") and "--_query {q}" in a for a in captured_cmds[0]), captured_cmds[0]

    # Live query term parsing & dual-highlighting in expanded preview
    q_terms = lh._parse_fzf_query_terms("sshd !healthcheck 'root ^admin | .php$")
    assert q_terms == ["admin", "sshd", "root", ".php"], q_terms

    m_q = lh.LogMatch(
        file="app.log",
        line_no=10,
        ts="2026-09-11 04:57:21",
        keyword="alpha_needle",
        match_text="alpha_needle",
        line='{"msg": "alpha_needle payload ignored_check"}',
    )
    exp_q = lh.format_expanded_record(m_q, index=1, total=1, use_color=True, query="payload !ignored_check")
    assert "\x1b[1;4;30;43mpayload\x1b[0m" in exp_q, repr(exp_q)
    assert "\x1b[1;4;31malpha_needle\x1b[0m" in exp_q, repr(exp_q)
    assert '"msg": "alpha_needle payload ignored_check"' in lh.RE_ANSI.sub("", exp_q)

    with tempfile.TemporaryDirectory(prefix="lh_prev_") as ptmp:
        idx_p = os.path.join(ptmp, "records.jsonl")
        with open(idx_p, "wb") as ifh:
            rec_obj = {
                "idx": 1,
                "total": 1,
                "file": m_q.file,
                "line_no": m_q.line_no,
                "ts": m_q.ts,
                "keyword": m_q.keyword,
                "match": m_q.match_text,
                "line": m_q.line,
                "context_before": [],
                "context_after": [],
                "case_sensitive": False,
                "source": "",
            }
            ifh.write((json.dumps(rec_obj) + "\n").encode("utf-8"))
        p_prev = subprocess.run(
            [sys.executable, os.path.abspath(lh.__file__), "--_preview", idx_p, "0", "--_query", "payload"],
            capture_output=True,
            text=True,
        )
        assert p_prev.returncode == 0, p_prev.stderr
        assert "\x1b[1;4;30;43mpayload\x1b[0m" in p_prev.stdout, repr(p_prev.stdout)

    lines_written = captured_stdin[0].splitlines()
    assert len(lines_written) == 2
    assert len(lines_written[0].split("\t")) == 3, lines_written[0]

    real_fzf = shutil.which("fzf")
    if real_fzf:
        p_hit = subprocess.run(
            [real_fzf, "--exact", "--ansi", "--delimiter=\t", "--with-nth=3..", "--filter=alpha_needle"],
            input=captured_stdin[0],
            capture_output=True,
            text=True,
        )
        assert p_hit.returncode == 0 and "alpha_needle" in p_hit.stdout, (p_hit.returncode, p_hit.stdout)
        # "root" would fuzzy-match "report config boot", so --exact must reject it
        p_fuzzy = subprocess.run(
            [real_fzf, "--exact", "--ansi", "--delimiter=\t", "--with-nth=3..", "--filter=root"],
            input=captured_stdin[0],
            capture_output=True,
            text=True,
        )
        assert p_fuzzy.returncode == 1 and not p_fuzzy.stdout.strip(), p_fuzzy.stdout
        hidden_offset = lines_written[1].split("\t")[1]
        p_off = subprocess.run(
            [real_fzf, "--exact", "--ansi", "--delimiter=\t", "--with-nth=3..", f"--filter={hidden_offset}"],
            input=captured_stdin[0],
            capture_output=True,
            text=True,
        )
        assert p_off.returncode == 1 and not p_off.stdout.strip(), (hidden_offset, p_off.stdout)

    # 4. --load reloads CSV and JSON with optional --from / --to date ranges
    with tempfile.TemporaryDirectory(prefix="lh_load_") as tmp:
        csv_p = os.path.join(tmp, "hits.csv")
        with open(csv_p, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["file", "line_no", "ts", "keyword", "match", "line"])
            w.writerow(["a.log", "1", "2026-09-11 03:00:00", "k", "k", "2026-09-11 03:00:00 early k"])
            # Empty ts column forces compact timestamp extraction from raw line
            w.writerow(["b.log", "2", "", "k", "k", "20260911045721092009958622 target k"])
            w.writerow(["c.log", "3", "2026-09-11 09:00:00", "k", "k", "2026-09-11 09:00:00 late k"])
            w.writerow(["d.log", "4", "", "k", "k", "undated line k"])

        loaded_batches = []

        def fake_launch(matches_iter, ui_mode, **kwargs):
            loaded_batches.append((list(matches_iter), ui_mode, kwargs))
            return 0

        with mock.patch.object(lh, "launch_browser", side_effect=fake_launch):
            rc1 = lh.main(["--load", csv_p, "--from", "2026-09-11 04:00:00", "--to", "2026-09-11 06:00:00"])
            assert rc1 == 0
        assert len(loaded_batches) == 1
        recs1, _, kw1 = loaded_batches[0]
        assert len(recs1) == 1, recs1
        assert recs1[0].ts == "2026-09-11 04:57:21" and "target" in recs1[0].line, recs1[0]
        assert "2026-09-11 04:00:00 -> 2026-09-11 06:00:00" in kw1["source_label"], kw1

        json_p = os.path.join(tmp, "hits.json")
        with open(json_p, "w", encoding="utf-8") as fh:
            json.dump({
                "matches": [
                    {"file": "a.log", "line_no": 1, "ts": "2026-09-11 03:00:00", "keyword": "k", "match": "k", "line": "2026-09-11 03:00:00 early"},
                    {"file": "b.log", "line_no": 2, "ts": "", "keyword": "k", "match": "k", "line": "20260911045721092009958622 target"},
                    {"file": "d.log", "line_no": 4, "ts": "", "keyword": "k", "match": "k", "line": "undated line"},
                ]
            }, fh)

        loaded_batches.clear()
        with mock.patch.object(lh, "launch_browser", side_effect=fake_launch):
            rc2 = lh.main(["--load", json_p, "--start-date", "2026-09-11 04:00:00", "--end-date", "2026-09-11 06:00:00", "--include-undated", "--ui", "fzf"])
            assert rc2 == 0
        recs2, ui2, _ = loaded_batches[0]
        assert ui2 == "fzf"
        assert [r.file for r in recs2] == ["b.log", "d.log"], recs2

        # Missing file cleanly returns exit code 2
        err_buf = io.StringIO()
        with mock.patch("sys.stderr", err_buf):
            rc3 = lh.main(["--load", os.path.join(tmp, "missing.csv")])
        assert rc3 == 2 and "File not found" in err_buf.getvalue(), (rc3, err_buf.getvalue())

    print("[PASS] test_fzf_search_pretty_exceptions_compact_ts_and_load")


def test_sqlite_export_fts_load_and_merge() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory(prefix="lh_sqlite_") as tmp:
        web_log = os.path.join(tmp, "web.log")
        app_log = os.path.join(tmp, "app.log")
        with open(web_log, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-09-11T03:00:00Z INFO early_beacon 198.51.100.77\n"
                "20260911045721092009958622|GET|/c2_stage?k=198.51.100.77\n"
            )
        with open(app_log, "w", encoding="utf-8") as fh:
            fh.write(
                "2026-09-11T09:00:00Z ERROR auth_bypass 198.51.100.77 user=root\n"
            )

        # 1. Live hunt with --sqlite case.db (no -o): quiet stdout, DB + summary.md created, FTS5 + indexes present
        db_path = os.path.join(tmp, "case.db")
        p1 = subprocess.run(
            [
                sys.executable,
                script,
                "-f",
                f"web@UTC={web_log}",
                "-f",
                f"app@UTC={app_log}",
                "-k",
                "198.51.100.77",
                "--sqlite",
                db_path,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p1.returncode == 0, p1.stderr
        assert not p1.stdout.strip(), f"Expected quiet stdout with --sqlite, got: {p1.stdout!r}"
        assert os.path.isfile(db_path)
        assert os.path.isfile(os.path.join(tmp, "case_summary.md"))
        assert lh.classify_log_file(db_path) == ("binary", None)

        conn = sqlite3.connect(db_path)
        try:
            runs = conn.execute("SELECT total_matches, files_matched, summary_json FROM runs").fetchall()
            assert len(runs) == 1 and runs[0][0] == 3 and runs[0][1] == 2, runs
            s_obj = json.loads(runs[0][2])
            assert s_obj["counts_by_source"] == {"web": 2, "app": 1}, s_obj

            rows = conn.execute("SELECT id, source, ts_epoch, keyword, line FROM matches ORDER BY id").fetchall()
            assert len(rows) == 3, rows
            assert [r[1] for r in rows] == ["web", "web", "app"], rows
            assert rows[0][2] < rows[1][2] < rows[2][2], rows

            idxs = {
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='index' AND tbl_name='matches'"
                ).fetchall()
            }
            assert {
                "idx_matches_ts_epoch",
                "idx_matches_ts",
                "idx_matches_source",
                "idx_matches_keyword",
                "idx_matches_file",
            }.issubset(idxs), idxs

            fts_hits = conn.execute(
                "SELECT m.id, m.source FROM matches_fts f JOIN matches m ON m.id = f.rowid WHERE matches_fts MATCH 'c2_stage'"
            ).fetchall()
            assert fts_hits == [(2, "web")], fts_hits
        finally:
            conn.close()

        # 2. Auto-detected -o hits.sqlite and dual output -o hits.csv --sqlite dual.db
        auto_db = os.path.join(tmp, "hits.sqlite")
        p2 = subprocess.run(
            [sys.executable, script, app_log, "-k", "198.51.100.77", "--utc", "-o", auto_db, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p2.returncode == 0, p2.stderr
        assert os.path.isfile(auto_db)
        c2 = sqlite3.connect(auto_db)
        try:
            r2 = c2.execute("SELECT ts FROM matches").fetchall()
            assert r2 == [("2026-09-11 09:00:00",)], r2
        finally:
            c2.close()

        dual_csv = os.path.join(tmp, "dual.csv")
        dual_db = os.path.join(tmp, "dual.db")
        p3 = subprocess.run(
            [sys.executable, script, app_log, "-k", "198.51.100.77", "-o", dual_csv, "--sqlite", dual_db, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p3.returncode == 0, p3.stderr
        assert os.path.isfile(dual_csv) and os.path.isfile(dual_db)
        with open(dual_csv, encoding="utf-8") as fh:
            assert len(list(csv.DictReader(fh))) == 1
        c3 = sqlite3.connect(dual_db)
        try:
            assert c3.execute("SELECT COUNT(*) FROM matches").fetchone()[0] == 1
        finally:
            c3.close()

        # -F sqlite without -o or --sqlite exits 2 cleanly
        p_err = subprocess.run(
            [sys.executable, script, app_log, "-k", "198.51.100.77", "-F", "sqlite"],
            capture_output=True,
            text=True,
        )
        assert p_err.returncode == 2 and "--sqlite" in p_err.stderr, (p_err.returncode, p_err.stderr)

        # 3. --load case.db --from ... --to ... --utc (SQL WHERE pushdown + UTC conversion)
        loaded_batches = []

        def fake_launch(matches_iter, ui_mode, **kwargs):
            loaded_batches.append((list(matches_iter), ui_mode, kwargs))
            return 0

        with mock.patch.object(lh, "launch_browser", side_effect=fake_launch):
            rc_ld = lh.main(["--load", db_path, "--from", "2026-09-11 06:00:00", "--to", "2026-09-11 10:00:00", "--utc"])
            assert rc_ld == 0
        recs_ld = loaded_batches[0][0]
        assert len(recs_ld) == 1, recs_ld
        assert recs_ld[0].source == "app" and recs_ld[0].ts == "2026-09-11 09:00:00", recs_ld[0]

        # Also test local-time compact line stored in case.db when queried in local TZ
        expected_local_2 = (
            datetime.fromtimestamp(recs_ld[0].ts_epoch, tz=timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
        )
        loaded_batches.clear()
        with mock.patch.object(lh, "launch_browser", side_effect=fake_launch):
            rc_ld2 = lh.main(["--load", db_path, "--from", "2026-09-11 04:00:00"])
            assert rc_ld2 == 0
        assert len(loaded_batches[0][0]) >= 1
        assert any(r.source == "app" and r.ts == expected_local_2 for r in loaded_batches[0][0]), loaded_batches[0][0]

        # 4. --merge combining SQLite + CSV into a new combined.db
        extra_csv = os.path.join(tmp, "extra.csv")
        with open(extra_csv, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["file", "line_no", "ts", "keyword", "match", "line"])
            w.writerow(["edr.log", "9", "2026-09-11T05:30:00Z", "edr_hit", "edr_hit", "2026-09-11T05:30:00Z edr alert"])

        combined_db = os.path.join(tmp, "combined.db")
        p_mg = subprocess.run(
            [
                sys.executable,
                script,
                "--merge",
                db_path,
                f"defender={extra_csv}",
                "--utc",
                "-o",
                combined_db,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p_mg.returncode == 0, p_mg.stderr
        assert os.path.isfile(combined_db)
        c4 = sqlite3.connect(combined_db)
        try:
            merged_rows = c4.execute("SELECT source, ts, keyword FROM matches ORDER BY id").fetchall()
            assert any(r[0] == "defender" and r[1] == "2026-09-11 05:30:00" for r in merged_rows), merged_rows
            assert len(merged_rows) == 4, merged_rows
        finally:
            c4.close()

        # 5. Iterative --sqlite-append across multiple hunt runs
        iter_db = os.path.join(tmp, "iter.db")
        p_it1 = subprocess.run(
            [sys.executable, script, "-f", f"host1@UTC={web_log}", "-k", "198.51.100.77", "--sqlite", iter_db, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p_it1.returncode == 0, p_it1.stderr

        p_it2 = subprocess.run(
            [sys.executable, script, "-f", f"host2@UTC={app_log}", "-k", "198.51.100.77", "--sqlite-append", iter_db, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p_it2.returncode == 0, p_it2.stderr

        # Also test boolean --sqlite-append alongside --sqlite and positional log file
        p_it3 = subprocess.run(
            [sys.executable, script, app_log, "-k", "auth_bypass", "--utc", "--sqlite", iter_db, "--sqlite-append", "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p_it3.returncode == 0, p_it3.stderr

        c5 = sqlite3.connect(iter_db)
        try:
            runs_cnt = c5.execute("SELECT COUNT(*) FROM runs").fetchone()[0]
            assert runs_cnt == 3, runs_cnt
            rows5 = c5.execute("SELECT run_id, source, keyword FROM matches ORDER BY id").fetchall()
            assert rows5 == [
                (1, "host1", "198.51.100.77"),
                (1, "host1", "198.51.100.77"),
                (2, "host2", "198.51.100.77"),
                (3, "", "auth_bypass"),
            ], rows5
            # FTS5 covers rows from BOTH initial run and appended run
            fts1 = c5.execute("SELECT COUNT(*) FROM matches_fts WHERE matches_fts MATCH 'c2_stage'").fetchone()[0]
            fts2 = c5.execute("SELECT COUNT(*) FROM matches_fts WHERE matches_fts MATCH 'auth_bypass'").fetchone()[0]
            assert fts1 == 1 and fts2 == 2, (fts1, fts2)
        finally:
            c5.close()

        # --load on appended DB returns all accumulated rows sorted chronologically
        loaded_batches.clear()
        with mock.patch.object(lh, "launch_browser", side_effect=fake_launch):
            rc_it_ld = lh.main(["--load", iter_db, "--utc"])
            assert rc_it_ld == 0
        assert len(loaded_batches[0][0]) == 4
        assert [r.ts for r in loaded_batches[0][0]] == [
            "2026-09-11 03:00:00",
            "2026-09-11 04:57:21",
            "2026-09-11 09:00:00",
            "2026-09-11 09:00:00",
        ]

        # --sqlite-append creates a brand-new DB if target does not exist yet
        fresh_app = os.path.join(tmp, "fresh_append.db")
        p_fr = subprocess.run(
            [sys.executable, script, app_log, "-k", "auth_bypass", "--sqlite-append", fresh_app, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p_fr.returncode == 0, p_fr.stderr
        assert os.path.isfile(fresh_app)

        # --sqlite-append on a non-SQLite text file fails upfront with exit code 2
        bad_db = os.path.join(tmp, "not_a_db.txt")
        with open(bad_db, "w", encoding="utf-8") as bfh:
            bfh.write("plain text file\n")
        p_bad = subprocess.run(
            [sys.executable, script, app_log, "-k", "auth_bypass", "--sqlite-append", bad_db, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p_bad.returncode == 2 and "not a valid SQLite database" in p_bad.stderr, (p_bad.returncode, p_bad.stderr)

    print("[PASS] test_sqlite_export_fts_load_and_merge")


def test_worker_disk_spill_and_batched_regex() -> None:
    # 1. __slots__ LogMatch pickles/unpickles cleanly across multiprocessing queues
    lm_orig = lh.LogMatch(
        file="app.log",
        line_no=42,
        ts="2026-11-15 08:00:00",
        keyword="ioc",
        match_text="ioc",
        line="2026-11-15T08:00:00Z ioc hit",
        context_before=["before"],
        context_after=["after"],
        ts_epoch=1794729600.0,
        source="web",
    )
    assert pickle.loads(pickle.dumps(lm_orig)) == lm_orig

    # 2. Worker-side spill with -w 2 --spill-threshold 3 -C 1 preserves all hits & context, leaves clean cache_dir
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory(prefix="lh_wspill_") as tmp:
        logs_dir = os.path.join(tmp, "logs")
        cache_dir = os.path.join(tmp, "cache")
        os.makedirs(logs_dir)
        os.makedirs(cache_dir)

        for fidx in range(2):
            fp = os.path.join(logs_dir, f"host{fidx}.log")
            with open(fp, "w", encoding="utf-8") as fh:
                for line_i in range(10):
                    fh.write(f"2026-11-15T08:0{fidx}:{line_i:02d}Z pre_ctx_{fidx}_{line_i}\n")
                    fh.write(f"2026-11-15T08:0{fidx}:{line_i:02d}Z WARN ioc_spill_{fidx}_{line_i}\n")
                    fh.write(f"2026-11-15T08:0{fidx}:{line_i:02d}Z post_ctx_{fidx}_{line_i}\n")

        out_json = os.path.join(tmp, "spilled.json")
        p = subprocess.run(
            [
                sys.executable,
                script,
                logs_dir,
                "-k",
                "ioc_spill_",
                "-C",
                "1",
                "-w",
                "2",
                "--spill-threshold",
                "3",
                "--cache-dir",
                cache_dir,
                "-o",
                out_json,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p.returncode == 0, p.stderr
        with open(out_json, encoding="utf-8") as fh:
            data = json.load(fh)
        assert len(data["matches"]) == 20, len(data["matches"])
        assert all(len(m["context_before"]) == 1 and len(m["context_after"]) == 1 for m in data["matches"]), data["matches"][0]
        assert os.listdir(cache_dir) == [], f"Leaked worker spill files: {os.listdir(cache_dir)}"

        # 3. Batched byte prefilter > 64 keywords compiles cleanly and matches accurately
        many_kws = tuple((f"missing_pat_{i:03d}", i % 3 == 0) for i in range(74)) + (("ioc_spill_0_5", False),)
        str_m, bytes_m = lh._build_matchers(many_kws, case_sensitive=False)
        assert bytes_m is not None and len(bytes_m) == 2
        cfg = lh.SearchConfig(
            keywords=many_kws,
            case_sensitive=False,
            context=0,
            max_per_file=0,
            start_dt=None,
            end_dt=None,
            include_undated=False,
            ts_format="%Y-%m-%d %H:%M:%S",
        )
        res = lh.search_one_file(os.path.join(logs_dir, "host0.log"), "", 0, cfg)
        assert res.match_count == 1 and res.matches[0].keyword == "ioc_spill_0_5", res

    print("[PASS] test_worker_disk_spill_and_batched_regex")


def test_search_tui_widths() -> None:
    for use_unicode in (True, False):
        for cols in (50, 80, 110):
            tui = lh.SearchTUI(
                total_files=50,
                total_bytes=10 * 1024**3,
                skipped_binary=4,
                workers=4,
                keyword_count=3,
                output_desc="hits.csv (csv)",
                use_color=True,
                use_unicode=use_unicode,
                stream=io.StringIO(),
            )
            tui.completed_files = 20
            tui.completed_bytes = 4 * 1024**3
            tui.matched_files = 3
            tui.total_matches = 17
            tui.keyword_counts = {"tsela": 12, "shadow": 5}
            tui.worker_states[1] = lh.WorkerStatus(1, "tsela-ui.log.gz", 50 * 1024**2, "gz", 120 * 1024**2, 4, "scanning")
            tui.worker_states[2] = lh.WorkerStatus(2, "audit.log", 1024**3, "", 400 * 1024**2, 0, "scanning")
            tui.recent_hits.append("audit.log:42 (tsela) CEF:0|...")
            with mock.patch("shutil.get_terminal_size", return_value=os.terminal_size((cols, 24))):
                for final in (False, True):
                    lines = tui.build_lines(final=final)
                    expected = min(cols - 1, 118)
                    for idx, line in enumerate(lines):
                        assert lh.visible_len(line) == expected, (cols, use_unicode, idx, lh.visible_len(line), expected)
    print("[PASS] test_search_tui_widths")


def test_hostname_column_and_source_filtering() -> None:
    script = os.path.abspath(lh.__file__)
    with tempfile.TemporaryDirectory(prefix="lh_host_filter_") as tmp:
        nginx_log = os.path.join(tmp, "nginx.log")
        mysql_log = os.path.join(tmp, "mysql.log")
        nginx2_log = os.path.join(tmp, "nginx_w2.log")
        with open(nginx_log, "w", encoding="utf-8") as fh:
            fh.write("2026-11-15 08:00:00 WARN GET /admin ioc_host_alpha\n")
        with open(mysql_log, "w", encoding="utf-8") as fh:
            fh.write("2026-11-15 08:01:00 ERROR query failed ioc_host_alpha\n")
        with open(nginx2_log, "w", encoding="utf-8") as fh:
            fh.write("2026-11-15 08:02:00 WARN POST /login ioc_host_alpha\n")

        # 1. Live hunt with --host + -f ALIAS=PATH writes both hostname and source columns
        web01_csv = os.path.join(tmp, "web01.csv")
        p1 = subprocess.run(
            [
                sys.executable, "-B", script,
                "--host", "web01",
                "-f", f"nginx={nginx_log}",
                "-k", "ioc_host_alpha",
                "-o", web01_csv,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p1.returncode == 0, p1.stderr
        with open(web01_csv, encoding="utf-8", newline="") as fh:
            r1 = list(csv.DictReader(fh))
        assert len(r1) == 1, r1
        assert r1[0]["hostname"] == "web01" and r1[0]["source"] == "nginx", r1[0]

        # 2. Live hunt with per-source HOST:ALIAS=PATH tags and Markdown Matches by Host table
        multi_csv = os.path.join(tmp, "multi_host.csv")
        multi_md = os.path.join(tmp, "multi_host_summary.md")
        p2 = subprocess.run(
            [
                sys.executable, "-B", script,
                "-f", f"web01:nginx={nginx_log}",
                "-f", f"db01:mysql={mysql_log}",
                "-k", "ioc_host_alpha",
                "-o", multi_csv,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p2.returncode == 0, p2.stderr
        with open(multi_csv, encoding="utf-8", newline="") as fh:
            r2 = list(csv.DictReader(fh))
        assert [(x["hostname"], x["source"]) for x in r2] == [
            ("web01", "nginx"),
            ("db01", "mysql"),
        ], r2
        with open(multi_md, encoding="utf-8") as fh:
            md_txt = fh.read()
        assert "## Matches by Host" in md_txt, md_txt
        assert re.search(r"\|\s*web01\s*\|\s*1\s*\|", md_txt), md_txt
        assert re.search(r"\|\s*db01\s*\|\s*1\s*\|", md_txt), md_txt
        _assert_md_tables_aligned(md_txt)

        # 3. Post-generation --merge with HOST:=FILE preserves existing source while setting hostname in CSV + SQLite
        web02_no_host = os.path.join(tmp, "web02_raw.csv")
        p3a = subprocess.run(
            [sys.executable, "-B", script, "-f", f"nginx={nginx2_log}", "-k", "ioc_host_alpha", "-o", web02_no_host, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p3a.returncode == 0, p3a.stderr

        merged_csv = os.path.join(tmp, "merged.csv")
        merged_db = os.path.join(tmp, "merged.db")
        p3b = subprocess.run(
            [
                sys.executable, "-B", script,
                "--merge", multi_csv, f"web02:={web02_no_host}",
                "-o", merged_csv,
                "--sqlite", merged_db,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p3b.returncode == 0, p3b.stderr
        with open(merged_csv, encoding="utf-8", newline="") as fh:
            mr = list(csv.DictReader(fh))
        assert [(x["hostname"], x["source"]) for x in mr] == [
            ("web01", "nginx"),
            ("db01", "mysql"),
            ("web02", "nginx"),
        ], mr

        conn = sqlite3.connect(merged_db)
        try:
            idx_names = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='index'").fetchall()}
            assert "idx_matches_hostname" in idx_names, idx_names
            fts_rows = conn.execute(
                "SELECT m.hostname, m.source FROM matches_fts f JOIN matches m ON m.id = f.rowid "
                "WHERE matches_fts MATCH 'hostname:web02'"
            ).fetchall()
            assert fts_rows == [("web02", "nginx")], fts_rows
        finally:
            conn.close()

        # 4. Post-generation filtering on CSV and SQLite (--load/--merge + --filter-source/--exclude-source/--filter-host/--exclude-host)
        only_nginx = os.path.join(tmp, "only_nginx.csv")
        p4a = subprocess.run(
            [sys.executable, "-B", script, "--load", merged_csv, "--filter-source", "NGINX", "-o", only_nginx, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p4a.returncode == 0, p4a.stderr
        with open(only_nginx, encoding="utf-8", newline="") as fh:
            r4a = list(csv.DictReader(fh))
        assert [(x["hostname"], x["source"]) for x in r4a] == [("web01", "nginx"), ("web02", "nginx")], r4a

        no_nginx = os.path.join(tmp, "no_nginx.csv")
        p4b = subprocess.run(
            [sys.executable, "-B", script, "--load", merged_csv, "--exclude-source", "nginx", "-o", no_nginx, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p4b.returncode == 0, p4b.stderr
        with open(no_nginx, encoding="utf-8", newline="") as fh:
            r4b = list(csv.DictReader(fh))
        assert [(x["hostname"], x["source"]) for x in r4b] == [("db01", "mysql")], r4b

        web01_nginx = os.path.join(tmp, "web01_nginx.csv")
        p4c = subprocess.run(
            [
                sys.executable, "-B", script,
                "--load", merged_csv,
                "--filter-host", "web01",
                "--filter-source", "nginx",
                "-o", web01_nginx,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p4c.returncode == 0, p4c.stderr
        with open(web01_nginx, encoding="utf-8", newline="") as fh:
            r4c = list(csv.DictReader(fh))
        assert [(x["hostname"], x["source"]) for x in r4c] == [("web01", "nginx")], r4c

        from_db = os.path.join(tmp, "from_db.csv")
        p4d = subprocess.run(
            [
                sys.executable, "-B", script,
                "--merge", merged_db,
                "--filter-source", "mysql,nginx",
                "--exclude-host", "web01,web02",
                "-o", from_db,
                "--no-tui",
            ],
            capture_output=True,
            text=True,
        )
        assert p4d.returncode == 0, p4d.stderr
        with open(from_db, encoding="utf-8", newline="") as fh:
            r4d = list(csv.DictReader(fh))
        assert [(x["hostname"], x["source"]) for x in r4d] == [("db01", "mysql")], r4d

        # 5. Backwards compatibility: legacy SQLite DB without hostname column reads cleanly and migrates on --sqlite-append
        legacy_db = os.path.join(tmp, "legacy.db")
        lconn = sqlite3.connect(legacy_db)
        try:
            lconn.executescript(
                """
                CREATE TABLE runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    started_at TEXT,
                    finished_at TEXT,
                    elapsed_seconds REAL,
                    sort_order TEXT,
                    input_tz TEXT,
                    output_tz TEXT,
                    start_date TEXT,
                    end_date TEXT,
                    total_matches INTEGER,
                    files_total INTEGER,
                    files_matched INTEGER,
                    summary_json TEXT
                );
                CREATE TABLE matches (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id INTEGER,
                    ts TEXT NOT NULL,
                    ts_epoch REAL,
                    source TEXT NOT NULL,
                    file TEXT NOT NULL,
                    line_no INTEGER NOT NULL,
                    keyword TEXT NOT NULL,
                    match_text TEXT NOT NULL,
                    line TEXT NOT NULL,
                    context_before TEXT NOT NULL,
                    context_after TEXT NOT NULL
                );
                CREATE TABLE errors (id INTEGER PRIMARY KEY AUTOINCREMENT, run_id INTEGER, file TEXT NOT NULL, message TEXT NOT NULL);
                CREATE VIRTUAL TABLE matches_fts USING fts5(source, file, keyword, match_text, line, content='matches', content_rowid='id');
                """
            )
            lconn.execute(
                "INSERT INTO matches (run_id, ts, ts_epoch, source, file, line_no, keyword, match_text, line, context_before, context_after) "
                "VALUES (1, '2026-11-15 07:59:00', 1794729540.0, 'oldsrc', '/var/log/old.log', 1, 'ioc_host_alpha', 'ioc_host_alpha', 'legacy hit', '', '')"
            )
            lconn.commit()
        finally:
            lconn.close()

        legacy_recs = lh.load_records_from_file(legacy_db)
        assert len(legacy_recs) == 1 and legacy_recs[0].hostname == "" and legacy_recs[0].source == "oldsrc", legacy_recs

        p5 = subprocess.run(
            [sys.executable, "-B", script, "--merge", web01_csv, "--sqlite-append", legacy_db, "--no-tui"],
            capture_output=True,
            text=True,
        )
        assert p5.returncode == 0, p5.stderr
        migrated_recs = lh.load_records_from_file(legacy_db)
        assert [(r.hostname, r.source) for r in migrated_recs] == [("", "oldsrc"), ("web01", "nginx")], migrated_recs
        mconn = sqlite3.connect(legacy_db)
        try:
            fts_migrated = mconn.execute(
                "SELECT m.hostname FROM matches_fts f JOIN matches m ON m.id = f.rowid WHERE matches_fts MATCH 'hostname:web01'"
            ).fetchall()
            assert fts_migrated == [("web01",)], fts_migrated
        finally:
            mconn.close()

        # 6. Auto-extraction from Defender KQL DeviceName CSV and systemd journal _HOSTNAME
        kql_csv = os.path.join(tmp, "defender.csv")
        with open(kql_csv, "w", encoding="utf-8-sig", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["Timestamp", "DeviceName", "ActionType", "CommandLine"])
            w.writerow(["2026-11-15T09:00:00Z", "WIN-CORP-07", "ProcessCreated", "powershell ioc"])
        kql_recs = lh.load_records_from_file(kql_csv, default_source="defender")
        assert len(kql_recs) == 1 and kql_recs[0].hostname == "WIN-CORP-07" and kql_recs[0].source == "defender", kql_recs

        jrn_jsonl = os.path.join(tmp, "jrn.jsonl")
        with open(jrn_jsonl, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({
                "__REALTIME_TIMESTAMP": "1794733200000000",
                "_HOSTNAME": "linux-edge-01",
                "_SYSTEMD_UNIT": "sshd.service",
                "MESSAGE": "Accepted publickey for root ioc_host_alpha",
            }) + "\n")
        cfg = lh.SearchConfig(
            keywords=(("ioc_host_alpha", False),),
            case_sensitive=False,
            context=0,
            max_per_file=0,
            start_dt=None,
            end_dt=None,
            include_undated=False,
            ts_format="%Y-%m-%d %H:%M:%S",
        )
        jres = lh.search_one_file(jrn_jsonl, "", 0, cfg, source="journal")
        assert jres.match_count == 1 and jres.matches[0].hostname == "linux-edge-01", jres

        # 7. Display formatters, curses row search, and fzf badge / index JSON
        m_ui = lh.LogMatch(
            file="/var/log/nginx/access.log",
            line_no=42,
            ts="2026-11-15 08:00:00",
            keyword="ioc_host_alpha",
            match_text="ioc_host_alpha",
            line="GET /admin ioc_host_alpha",
            source="nginx",
            hostname="web01",
        )
        exp_ui = lh.RE_ANSI.sub("", lh.format_expanded_record(m_ui, index=1, total=1, use_color=True))
        assert "Host    : web01" in exp_ui and "Source  : nginx" in exp_ui, exp_ui
        assert lh.build_curses_list_rows([m_ui], "web01") == [0]
        assert lh.build_curses_list_rows([m_ui], "db01") == []

        seen_fzf_stdin: list = []

        def fake_fzf(cmd, stdin=None, **kwargs):
            seen_fzf_stdin.append(stdin.read() if stdin is not None else "")
            return subprocess.CompletedProcess(cmd, 0)

        with mock.patch("shutil.which", return_value="/usr/bin/fzf"), mock.patch("subprocess.run", side_effect=fake_fzf):
            assert lh.launch_fzf_browser([m_ui], source_label="merged", case_sensitive=False, use_color=False) == 0
        assert seen_fzf_stdin and "[web01:nginx]" in seen_fzf_stdin[0], seen_fzf_stdin

    print("[PASS] test_hostname_column_and_source_filtering")


class TestLogHunt(unittest.TestCase):
    def test_search_formats_and_filters(self) -> None:
        test_search_formats_and_filters()

    def test_timestamp_parsing_and_sorting(self) -> None:
        test_timestamp_parsing_and_sorting()

    def test_pretty_printing(self) -> None:
        test_pretty_printing()

    def test_multiformat_pretty_printers(self) -> None:
        test_multiformat_pretty_printers()

    def test_browse_ui_and_loaders(self) -> None:
        test_browse_ui_and_loaders()

    def test_keyword_file_and_multi_source_f_flag(self) -> None:
        test_keyword_file_and_multi_source_f_flag()

    def test_merge_outputs_with_aliases(self) -> None:
        test_merge_outputs_with_aliases()

    def test_syntax_highlighting(self) -> None:
        test_syntax_highlighting()

    def test_external_disk_spill_and_streaming(self) -> None:
        test_external_disk_spill_and_streaming()

    def test_timezones_and_defender_kql_csv(self) -> None:
        test_timezones_and_defender_kql_csv()

    def test_systemd_journal_parsing(self) -> None:
        test_systemd_journal_parsing()

    def test_fzf_search_pretty_exceptions_compact_ts_and_load(self) -> None:
        test_fzf_search_pretty_exceptions_compact_ts_and_load()

    def test_sqlite_export_fts_load_and_merge(self) -> None:
        test_sqlite_export_fts_load_and_merge()

    def test_search_tui_widths(self) -> None:
        test_search_tui_widths()

    def test_worker_disk_spill_and_batched_regex(self) -> None:
        test_worker_disk_spill_and_batched_regex()

    def test_hostname_column_and_source_filtering(self) -> None:
        test_hostname_column_and_source_filtering()

    def test_explicit_ts_col_and_fix_ts_all_formats(self) -> None:
        script = os.path.abspath(lh.__file__)
        with tempfile.TemporaryDirectory(prefix="mh_fixts_") as tmp:
            # 1. --load raw CSV with --ts-col EventCreated picks EventCreated over earlier Timestamp,
            #    leaves blank EventCreated undated, and fails cleanly when column is missing.
            raw_csv = os.path.join(tmp, "custom.csv")
            with open(raw_csv, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["Timestamp", "EventCreated", "DeviceName", "ActionType"])
                w.writerow(["2026-12-27 10:00:00", "2026-12-20 04:00:00Z", "web01", "ProcA"])
                w.writerow(["2026-12-27 10:05:00", "", "web01", "ProcB"])
                w.writerow(["2026-12-27 10:10:00", "2026-12-19 02:30:00Z", "db01", "ProcC"])

            recs = lh.load_records_from_file(raw_csv, ts_col="EventCreated", utc=True)
            self.assertEqual([r.ts for r in recs], ["2026-12-20 04:00:00", "", "2026-12-19 02:30:00"])
            self.assertIsNone(recs[1].ts_epoch)
            with self.assertRaises(ValueError):
                lh.load_records_from_file(raw_csv, ts_col="NonExistentCol")

            # 2. --fix-ts on already-generated log-hunt CSV (with decoded_line preserved!)
            #    extracting EventCreated embedded in pipe-delimited 'line' and re-sorting chronologically.
            gen_csv = os.path.join(tmp, "hits.csv")
            with open(gen_csv, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["hostname", "source", "file", "line_no", "ts", "keyword", "match", "line", "decoded_line", "b64_count"])
                w.writerow([
                    "web01", "kql", "raw.csv", "1", "2026-12-27 10:00:00", "ProcA", "ProcA",
                    "Timestamp=2026-12-27 10:00:00 | EventCreated=2026-12-20 04:00:00Z | ActionType=ProcA",
                    "decoded_a", "1",
                ])
                w.writerow([
                    "db01", "kql", "raw.csv", "2", "2026-12-27 09:00:00", "ProcC", "ProcC",
                    "Timestamp=2026-12-27 09:00:00 | EventCreated=2026-12-19 02:30:00Z | ActionType=ProcC",
                    "decoded_c", "0",
                ])

            fixed_xlsx = os.path.join(tmp, "hits_fixed.xlsx")
            p_fix_csv = subprocess.run(
                [
                    sys.executable, "-B", script,
                    "--fix-ts", gen_csv, "--ts-col", "EventCreated",
                    "--input-tz", "UTC", "--output-tz", "+02:00",
                    "--xlsx", fixed_xlsx, "--no-tui",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_fix_csv.returncode, 0, p_fix_csv.stderr)
            fixed_csv = os.path.join(tmp, "hits_fixed.csv")
            self.assertTrue(os.path.isfile(fixed_csv))
            self.assertTrue(os.path.isfile(fixed_xlsx))
            with open(fixed_csv, encoding="utf-8", newline="") as ffh:
                frows = list(csv.DictReader(ffh))
            self.assertEqual([r["hostname"] for r in frows], ["db01", "web01"])
            self.assertEqual([r["ts"] for r in frows], ["2026-12-19 04:30:00", "2026-12-20 06:00:00"])
            self.assertEqual([r["decoded_line"] for r in frows], ["decoded_c", "decoded_a"])
            self.assertEqual([r["b64_count"] for r in frows], ["0", "1"])

            # 3. --fix-ts --in-place on JSON, JSONL, and SQLite DB (+ FTS5 rebuild)
            gen_json = os.path.join(tmp, "hits.json")
            with open(gen_json, "w", encoding="utf-8") as jfh:
                json.dump({
                    "matches": [
                        {"hostname": "web01", "ts": "wrong", "ts_epoch": 1.0, "line": '{"EventCreated":"2026-12-20T05:00:00Z","msg":"second"}'},
                        {"hostname": "db01", "ts": "wrong", "ts_epoch": 2.0, "line": '{"EventCreated":"2026-12-18T01:00:00Z","msg":"first"}'},
                    ]
                }, jfh)
            p_j = subprocess.run(
                [sys.executable, "-B", script, "--fix-ts", gen_json, "--ts-col", "EventCreated", "--utc", "--in-place", "--no-tui"],
                capture_output=True, text=True,
            )
            self.assertEqual(p_j.returncode, 0, p_j.stderr)
            with open(gen_json, encoding="utf-8") as jfh:
                jdata = json.load(jfh)
            self.assertEqual([m["hostname"] for m in jdata["matches"]], ["db01", "web01"])
            self.assertEqual([m["ts"] for m in jdata["matches"]], ["2026-12-18 01:00:00", "2026-12-20 05:00:00"])

            gen_jsonl = os.path.join(tmp, "hits.jsonl")
            with open(gen_jsonl, "w", encoding="utf-8") as jlfh:
                jlfh.write(json.dumps({"hostname": "web01", "ts": "bad", "line": "EventCreated=2026-12-22 10:00:00Z foo=1"}) + "\n")
                jlfh.write(json.dumps({"hostname": "db01", "ts": "bad", "line": "EventCreated=2026-12-21 08:00:00Z foo=2"}) + "\n")
                jlfh.write(json.dumps({"type": "summary", "total_matches": 2}) + "\n")
            p_jl = subprocess.run(
                [sys.executable, "-B", script, "--fix-ts", gen_jsonl, "--ts-col", "EventCreated", "--utc", "--in-place", "--no-tui"],
                capture_output=True, text=True,
            )
            self.assertEqual(p_jl.returncode, 0, p_jl.stderr)
            with open(gen_jsonl, encoding="utf-8") as jlfh:
                jlines = [json.loads(ln) for ln in jlfh if ln.strip()]
            self.assertEqual([jlines[0]["hostname"], jlines[1]["hostname"]], ["db01", "web01"])
            self.assertEqual(jlines[0]["ts"], "2026-12-21 08:00:00")
            self.assertEqual(jlines[2]["type"], "summary")

            gen_db = os.path.join(tmp, "case.db")
            m_db = [
                lh.LogMatch(
                    file="raw.csv", line_no=1, ts="2026-12-27 12:00:00", keyword="k", match_text="k",
                    line="Timestamp=2026-12-27 12:00:00 | EventCreated=2026-12-15 03:00:00Z | msg=alpha_token",
                    ts_epoch=1798365600.0, source="kql", hostname="web01",
                ),
            ]
            lh._write_sqlite_db(gen_db, {"started_at": "x", "finished_at": "x", "total_matches": 1}, m_db, [], append=False)
            p_db = subprocess.run(
                [sys.executable, "-B", script, "--fix-ts", gen_db, "--ts-col", "EventCreated", "--utc", "--in-place", "--no-tui"],
                capture_output=True, text=True,
            )
            self.assertEqual(p_db.returncode, 0, p_db.stderr)
            conn = sqlite3.connect(gen_db)
            try:
                row = conn.execute("SELECT ts, ts_epoch FROM matches").fetchone()
                self.assertEqual(row[0], "2026-12-15 03:00:00")
                self.assertAlmostEqual(row[1], datetime(2026, 12, 15, 3, 0, 0, tzinfo=timezone.utc).timestamp(), places=2)
                fts_hit = conn.execute("SELECT rowid FROM matches_fts WHERE matches_fts MATCH 'alpha_token'").fetchall()
                self.assertEqual(len(fts_hit), 1)
            finally:
                conn.close()

    def test_cut_after_column_trimming(self) -> None:
        import base64
        import zipfile
        import xml.etree.ElementTree as ET

        script = os.path.abspath(lh.__file__)
        with tempfile.TemporaryDirectory(prefix="mh_cut_") as tmp:
            # 1. Arbitrary non-log-hunt CSV (no 'line' column)
            custom_csv = os.path.join(tmp, "defender.csv")
            with open(custom_csv, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["DeviceName", "Timestamp", "CommandLine", "Extra"])
                w.writerow(["web01", "2026-12-27 10:00:00", "java -jar app.jar | something.java -blah arg2", "keep1"])
                w.writerow(["web02", "2026-12-27 10:01:00", "java -jar app.jar | SOMETHING.JAVA -upper", "keep2"])
                w.writerow(["db01", "2026-12-27 10:02:00", "mysqld --defaults-file=/etc/my.cnf", "keep3"])

            # Guard: passing --cut-col without --cut-after fails cleanly
            p_guard = subprocess.run(
                [sys.executable, "-B", script, custom_csv, "--cut-col", "CommandLine", "--no-tui"],
                capture_output=True, text=True,
            )
            self.assertEqual(p_guard.returncode, 2)
            self.assertIn("--cut-after", p_guard.stderr)

            # Missing 'line' column without --cut-col fails cleanly and lists headers
            p_nocol = subprocess.run(
                [sys.executable, "-B", script, custom_csv, "--cut-after", "| something.java", "--no-tui"],
                capture_output=True, text=True,
            )
            self.assertEqual(p_nocol.returncode, 2)
            self.assertIn("--cut-col", p_nocol.stderr)
            self.assertIn("CommandLine", p_nocol.stderr)

            # Valid --cut-col preserves all original columns & appends CommandLine_trimmed (case-insensitive default)
            out_custom = os.path.join(tmp, "defender_trimmed.csv")
            p_cust = subprocess.run(
                [
                    sys.executable, "-B", script, "--load", custom_csv,
                    "--cut-col", "CommandLine", "--cut-after", "| something.java",
                    "-o", out_custom, "--no-tui",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_cust.returncode, 0, p_cust.stderr)
            with open(out_custom, encoding="utf-8", newline="") as cfh:
                crows = list(csv.DictReader(cfh))
                cfields = list(crows[0].keys())
            self.assertEqual(cfields, ["DeviceName", "Timestamp", "CommandLine", "Extra", "CommandLine_trimmed"])
            self.assertEqual(crows[0]["CommandLine_trimmed"], "java -jar app.jar")
            self.assertEqual(crows[1]["CommandLine_trimmed"], "java -jar app.jar")
            self.assertEqual(crows[2]["CommandLine_trimmed"], "mysqld --defaults-file=/etc/my.cnf")
            # Original CommandLine stays intact
            self.assertIn("| something.java -blah arg2", crows[0]["CommandLine"])

            # --case-sensitive skips SOMETHING.JAVA
            out_cs = os.path.join(tmp, "defender_cs.csv")
            p_cs = subprocess.run(
                [
                    sys.executable, "-B", script, custom_csv,
                    "--cut-col", "CommandLine", "--cut-after", "| something.java",
                    "--case-sensitive", "-o", out_cs, "--no-tui",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_cs.returncode, 0, p_cs.stderr)
            with open(out_cs, encoding="utf-8", newline="") as cfh:
                cs_rows = list(csv.DictReader(cfh))
            self.assertEqual(cs_rows[0]["CommandLine_trimmed"], "java -jar app.jar")
            self.assertIn("SOMETHING.JAVA", cs_rows[1]["CommandLine_trimmed"])

            # 2. log-hunt CSV (has 'line' column): defaults to 'line' -> 'trimmed_line',
            #    supports multiple patterns (cuts at earliest match), regex, custom out col, and --in-place.
            b64_msg = base64.b64encode(b"exec payload | secret.java -stacktrace").decode("ascii")
            hits_csv = os.path.join(tmp, "hits.csv")
            with open(hits_csv, "w", encoding="utf-8", newline="") as hfh:
                w = csv.writer(hfh)
                w.writerow(["hostname", "source", "file", "line_no", "ts", "keyword", "match", "line"])
                w.writerow(["app01", "jboss", "server.log", "10", "2026-12-27 11:00:00", "k", "k", "ERROR boot | alpha.java -x | beta.java -y"])
                w.writerow(["app02", "jboss", "server.log", "11", "2026-12-27 11:01:00", "k", "k", f"INFO enc={b64_msg}"])

            out_re = os.path.join(tmp, "hits_re.csv")
            p_re = subprocess.run(
                [
                    sys.executable, "-B", script, hits_csv,
                    "--cut-regex", "--cut-after", r"\|\s*beta\.java", "--cut-after", r"\|\s*alpha\.java",
                    "--cut-out-col", "clean_line", "-o", out_re, "--no-tui",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_re.returncode, 0, p_re.stderr)
            with open(out_re, encoding="utf-8", newline="") as rfh:
                rrows = list(csv.DictReader(rfh))
            self.assertEqual(rrows[0]["clean_line"], "ERROR boot")

            # 3. Combined --decode-csv + --cut-col decoded_line + --xlsx
            dec_csv = os.path.join(tmp, "decoded.csv")
            dec_xlsx = os.path.join(tmp, "decoded.xlsx")
            p_dec = subprocess.run(
                [
                    sys.executable, "-B", script, "--load", hits_csv,
                    "--decode-csv", dec_csv, "--cut-col", "decoded_line",
                    "--cut-after", "| secret.java", "--xlsx", dec_xlsx, "--no-tui",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_dec.returncode, 0, p_dec.stderr)
            with open(dec_csv, encoding="utf-8", newline="") as dfh:
                drows = list(csv.DictReader(dfh))
            self.assertEqual(drows[1]["decoded_line_trimmed"], "INFO enc=exec payload")
            self.assertTrue(os.path.isfile(dec_xlsx))
            with zipfile.ZipFile(dec_xlsx, "r") as zf:
                s1 = ET.fromstring(zf.read("xl/worksheets/sheet1.xml"))
            ns = {"ss": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
            hdrs = [
                el.text or ""
                for el in s1.findall("./ss:sheetData/ss:row[@r='1']/ss:c/ss:is/ss:t", ns)
            ]
            self.assertIn("decoded_line_trimmed", hdrs)

            # Default column 'line' -> 'trimmed_line' with --in-place
            p_ip = subprocess.run(
                [
                    sys.executable, "-B", script, hits_csv,
                    "--cut-after", "| alpha.java", "--in-place", "--no-tui",
                ],
                capture_output=True, text=True,
            )
            self.assertEqual(p_ip.returncode, 0, p_ip.stderr)
            with open(hits_csv, encoding="utf-8", newline="") as hfh:
                ip_rows = list(csv.DictReader(hfh))
            self.assertEqual(ip_rows[0]["trimmed_line"], "ERROR boot")


if __name__ == "__main__":
    unittest.main()
