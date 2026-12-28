"""Unit and integration tests for motlhala.binlog_hunt."""

from __future__ import annotations

import base64
import csv
import gzip
import io
import json
import os
import pickle
import stat
import subprocess
import sys
import tempfile
import unittest

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

import motlhala.binlog_hunt as bh


SAMPLE_MYSQLBINLOG_STREAM = b"""# at 100
#261115  8:00:00 server id 1  end_log_pos 150
use `appdb`/*!*/;
CREATE USER 'backdoor'@'%' IDENTIFIED BY 'Secret123!'/*!*/;
# at 200
#261115  8:01:00 server id 1  end_log_pos 260
ALTER USER 'root'@'localhost' IDENTIFIED BY 'NewPass!'/*!*/;
# at 300
#261115  8:02:00 server id 1  end_log_pos 380
SELECT '<?php system($_GET["c"]); ?>' INTO OUTFILE '/var/www/html/shell.php'/*!*/;
# at 400
#261115  8:03:00 server id 1  end_log_pos 450
### INSERT INTO `appdb`.`audit_log`
### SET
###   @1=10
###   @2='CEF:0|App|Audit|1.0|100|User Created|5|src=198.51.100.55 suser=attacker_admin suid=42 requestMethod=POST request=/api/users#create'
# at 500
#261115  8:04:00 server id 1  end_log_pos 560
### INSERT INTO `appdb`.`user`
### SET
###   @1=99
###   @2='rogue_ops'
###   @3='rogue@example.com'
# at 600
#261115  8:05:00 server id 1  end_log_pos 660
### UPDATE `appdb`.`user`
### WHERE
###   @1=99
###   @2='rogue_ops'
### SET
###   @1=99
###   @2='rogue_ops_priv'
# at 700
#261115  8:06:00 server id 1  end_log_pos 760
### INSERT INTO `appdb`.`audit_log`
### SET
###   @1=11
###   @2='CEF:0|App|Audit|1.0|200|Successful Login|2|src=198.51.100.77 suser=jdoe suid=7'
# at 800
#261115  8:07:00 server id 1  end_log_pos 860
### INSERT INTO `appdb`.`custom_events`
### SET
###   @1=500
###   @2='payload=beacon_stage2_marker'
"""


class TestBinlogHunt(unittest.TestCase):
    def test_classify_file(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_binlog_cls_") as tmp:
            raw_bin = os.path.join(tmp, "mysql-bin.000001")
            with open(raw_bin, "wb") as fh:
                fh.write(bh.BINLOG_MAGIC + b"\x00" * 32)
            gz_bin = os.path.join(tmp, "mysql-bin.000002.gz")
            with gzip.open(gz_bin, "wb") as fh:
                fh.write(bh.BINLOG_MAGIC + b"\x00" * 32)
            txt_f = os.path.join(tmp, "notes.txt")
            with open(txt_f, "w", encoding="utf-8") as fh:
                fh.write("not a binary log\n")

            self.assertEqual(bh.classify_file(raw_bin), ("binlog", None))
            self.assertEqual(bh.classify_file(gz_bin), ("gzip_binlog", None))
            self.assertEqual(bh.classify_file(txt_f), ("other", None))

    def test_parse_hunt_stream_events(self) -> None:
        cfg = bh.HuntConfig(
            mysqlbinlog="/usr/bin/mysqlbinlog",
            database=None,
            keywords=(("beacon_stage2_marker", False),),
            case_sensitive=False,
            use_vv=False,
            auth_summary_only=False,
            categories=("user_created", "credential_change", "file_activity", "auth_event", "keyword_match"),
        )
        res = bh.parse_hunt_stream(
            io.BytesIO(SAMPLE_MYSQLBINLOG_STREAM),
            "/var/lib/mysql/mysql-bin.000001",
            cfg,
            file_size=len(SAMPLE_MYSQLBINLOG_STREAM),
        )
        self.assertGreaterEqual(res.user_created_count, 3)
        self.assertGreaterEqual(res.credential_change_count, 2)
        self.assertGreaterEqual(res.file_activity_count, 1)
        self.assertEqual(res.auth_event_count, 1)
        self.assertEqual(res.keyword_match_count, 1)

        subs = {ev.subcategory for ev in res.events}
        self.assertIn("audit_cef_user_create", subs)
        self.assertIn("app_user_insert", subs)
        self.assertIn("app_user_update", subs)
        self.assertIn("mysql_sql_file_write", subs)

    def test_analyze_auth_correlations(self) -> None:
        base_ep = 1794729600.0
        records = [
            bh.AuthRecord(base_ep, "2026-11-15 08:00:00", "failure", "198.51.100.10", ("198.51.100.10",), "alice", "1", "/login", "POST", "Login", "b.log", "1"),
            bh.AuthRecord(base_ep + 60, "2026-11-15 08:01:00", "failure", "198.51.100.10", ("198.51.100.10",), "alice", "1", "/login", "POST", "Login", "b.log", "2"),
            bh.AuthRecord(base_ep + 120, "2026-11-15 08:02:00", "failure", "198.51.100.10", ("198.51.100.10",), "alice", "1", "/login", "POST", "Login", "b.log", "3"),
            bh.AuthRecord(base_ep + 180, "2026-11-15 08:03:00", "failure", "198.51.100.10", ("198.51.100.10",), "alice", "1", "/login", "POST", "Login", "b.log", "4"),
            bh.AuthRecord(base_ep + 240, "2026-11-15 08:04:00", "failure", "198.51.100.10", ("198.51.100.10",), "alice", "1", "/login", "POST", "Login", "b.log", "5"),
            bh.AuthRecord(base_ep + 300, "2026-11-15 08:05:00", "success", "198.51.100.10", ("198.51.100.10",), "alice", "1", "/login", "POST", "Login", "b.log", "6"),
            # Second distinct IP for alice triggers multi-IP user alert
            bh.AuthRecord(base_ep + 600, "2026-11-15 08:10:00", "success", "203.0.113.99", ("203.0.113.99",), "alice", "1", "/login", "POST", "Login", "b.log", "7"),
        ]
        succ_bf, fail_bf, multi_ip, unk = bh.analyze_auth_correlations(
            records, bf_threshold=5, bf_window_mins=60, spray_users=3, multi_ip_threshold=2
        )
        self.assertEqual(len(succ_bf), 1)
        self.assertEqual(succ_bf[0]["ip"], "198.51.100.10")
        self.assertEqual(fail_bf, [])
        self.assertEqual(len(multi_ip), 1)
        self.assertEqual(unk, 0)

    def test_end_to_end_cli_mock_mysqlbinlog(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_binlog_e2e_") as tmp:
            bin_path = os.path.join(tmp, "mysql-bin.000001")
            with open(bin_path, "wb") as fh:
                fh.write(bh.BINLOG_MAGIC + b"\x00" * 64)

            mock_mbl = os.path.join(tmp, "mysqlbinlog")
            with open(mock_mbl, "w", encoding="utf-8") as fh:
                fh.write(
                    f"#!{sys.executable}\n"
                    "import sys\n"
                    f"sys.stdout.buffer.write({SAMPLE_MYSQLBINLOG_STREAM!r})\n"
                )
            os.chmod(mock_mbl, os.stat(mock_mbl).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            out_json = os.path.join(tmp, "binlog_report.json")
            rc = bh.main([
                bin_path,
                "--mysqlbinlog",
                mock_mbl,
                "-k",
                "beacon_stage2_marker",
                "-w",
                "1",
                "--no-tui",
                "-o",
                out_json,
            ])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(out_json))
            with open(out_json, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["summary"]["counts_by_category"]["keyword_match"], 1)
            self.assertGreaterEqual(data["summary"]["counts_by_category"]["user_created"], 3)

            out_csv = os.path.join(tmp, "binlog_hits.csv")
            rc2 = bh.main([
                bin_path,
                "--mysqlbinlog",
                mock_mbl,
                "-k",
                "beacon_stage2_marker",
                "-w",
                "1",
                "--no-tui",
                "-o",
                out_csv,
            ])
            self.assertEqual(rc2, 0)
            self.assertTrue(os.path.isfile(out_csv))
            self.assertTrue(os.path.isfile(os.path.join(tmp, "binlog_hits_auth_ips.csv")))
            self.assertTrue(os.path.isfile(os.path.join(tmp, "binlog_hits_stats.json")))
            with open(out_csv, encoding="utf-8") as fh:
                csv_rows = list(csv.DictReader(fh))
            self.assertTrue(any(r["keyword"] == "beacon_stage2_marker" for r in csv_rows), csv_rows)

    def test_memory_spill_giant_blob_and_batched_regex(self) -> None:
        # 1. __slots__ dataclasses pickle/unpickle cleanly across multiprocessing queues
        ev_orig = bh.HuntEvent("keyword_match", "sub", "INSERT", "db_row", "bin.1", "2026-11-15 08:00:00", "10", keyword="k1")
        ar_orig = bh.AuthRecord(1794729600.0, "2026-11-15 08:00:00", "failure", "1.2.3.4", ("1.2.3.4",), "u", "1", "/", "POST", "Login", "bin.1", "10")
        ag_orig = bh.AuthAggregate("1.2.3.4", "u", "1", failure_count=2)
        for obj in (ev_orig, ar_orig, ag_orig):
            self.assertEqual(pickle.loads(pickle.dumps(obj)), obj)

        # 2. Multi-MB BLOB scanning finds deep keywords cleanly in both watched & unwatched tables
        filler = b"A" * 1_200_000
        blob_stream = (
            b"# at 100\n#261115  8:00:00 server id 1  end_log_pos 200\n"
            b"### INSERT INTO `appdb`.`unwatched_blobs`\n### SET\n###   @1=1\n"
            b"###   @2='" + filler + b"deep_blob_needle_1" + (b"B" * 200_000) + b"'\n"
            b"# at 300\n#261115  8:01:00 server id 1  end_log_pos 400\n"
            b"### INSERT INTO `appdb`.`file_content`\n### SET\n###   @1=2\n"
            b"###   @2='" + filler + b"deep_blob_needle_2" + (b"B" * 200_000) + b"'\n"
        )
        cfg_blob = bh.HuntConfig(
            mysqlbinlog="/usr/bin/mysqlbinlog",
            database=None,
            keywords=(("deep_blob_needle_1", False), ("deep_blob_needle_2", False)),
            case_sensitive=False,
            use_vv=False,
            auth_summary_only=False,
            categories=("file_activity", "keyword_match"),
        )
        res_blob = bh.parse_hunt_stream(io.BytesIO(blob_stream), "bin.001", cfg_blob, file_size=len(blob_stream))
        self.assertEqual(res_blob.keyword_match_count, 2)
        self.assertEqual({e.keyword for e in res_blob.events if e.category == "keyword_match"}, {"deep_blob_needle_1", "deep_blob_needle_2"})
        # Watched file_content event detail was truncated instead of storing 1.4MB
        fc_evs = [e for e in res_blob.events if e.category == "file_activity"]
        self.assertEqual(len(fc_evs), 1)
        self.assertLess(len(fc_evs[0].detail), 1000)
        decoded_fc_q = base64.b64decode(fc_evs[0].query_b64)
        self.assertLessEqual(len(decoded_fc_q), bh.MAX_QUERY_B64_RAW_BYTES + 32)
        self.assertTrue(decoded_fc_q.endswith(b"... [truncated]"))

        # 3. Worker & JSON report disk-spill with --spill-threshold 2 --cache-dir across 2 workers -> clean cache dir
        with tempfile.TemporaryDirectory(prefix="mh_binlog_spill_") as tmp:
            bin1 = os.path.join(tmp, "mysql-bin.000001")
            bin2 = os.path.join(tmp, "mysql-bin.000002")
            for p in (bin1, bin2):
                with open(p, "wb") as fh:
                    fh.write(bh.BINLOG_MAGIC + b"\x00" * 64)
            mock_mbl = os.path.join(tmp, "mysqlbinlog")
            with open(mock_mbl, "w", encoding="utf-8") as fh:
                fh.write(
                    f"#!{sys.executable}\n"
                    "import sys\n"
                    f"sys.stdout.buffer.write({SAMPLE_MYSQLBINLOG_STREAM!r})\n"
                )
            os.chmod(mock_mbl, os.stat(mock_mbl).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            cache_dir = os.path.join(tmp, "cache")
            os.makedirs(cache_dir)
            out_json = os.path.join(tmp, "spill_report.json")
            rc = bh.main([
                bin1,
                bin2,
                "--mysqlbinlog",
                mock_mbl,
                "-k",
                "beacon_stage2_marker",
                "-w",
                "2",
                "--spill-threshold",
                "2",
                "--cache-dir",
                cache_dir,
                "--no-tui",
                "-o",
                out_json,
            ])
            self.assertEqual(rc, 0)
            with open(out_json, encoding="utf-8") as fh:
                data = json.load(fh)
            self.assertEqual(data["summary"]["counts_by_category"]["keyword_match"], 2)
            self.assertGreaterEqual(len(data["events"]), 10)
            self.assertEqual(os.listdir(cache_dir), [], f"Leaked spill files: {os.listdir(cache_dir)}")

        # 4. Batched byte-prefilter > 64 terms compiles cleanly into multiple batches and matches
        many_kws = tuple((f"nonexistent_token_{i:03d}", i % 2 == 1) for i in range(74)) + (("beacon_stage2_marker", False),)
        res_75 = bh._compile_keyword_bytes_prefilter(many_kws, case_sensitive=False)
        self.assertIsNotNone(res_75)
        self.assertEqual(len(res_75), 2)
        self.assertTrue(bh._any_bytes_re_match(res_75, b"payload=beacon_stage2_marker"))
        self.assertFalse(bh._any_bytes_re_match(res_75, b"clean payload"))

    def test_query_b64_and_thread_id(self) -> None:
        stream = (
            b"# at 100\n"
            b"#261210 10:00:00 server id 1  end_log_pos 180 \tQuery\tthread_id=42\texec_time=0\n"
            b"use `appdb`/*!*/;\n"
            b"CREATE USER 'audit_user'@'%' IDENTIFIED BY 'Secret123!'/*!*/;\n"
            b"# at 200\n"
            b"#261210 10:01:00 server id 1  end_log_pos 240 \tQuery\tthread_id=77\texec_time=0\n"
            b"BEGIN\n"
            b"/*!*/;\n"
            b"# at 300\n"
            b"#261210 10:01:01 server id 1  end_log_pos 420 \tWrite_rows: table id 92\n"
            b"### INSERT INTO `appdb`.`script_store`\n"
            b"### SET\n"
            b"###   @1=10 /* INT meta=0 nullable=0 is_null=0 */\n"
            b"###   @2='eval_script' /* VARSTRING(255) meta=255 nullable=1 is_null=0 */\n"
            b"###   @3='import groovy.json.JsonSlurper\\nprintln \"id\".execute().text' /* LONGTEXT meta=4 nullable=1 is_null=0 */\n"
            b"# at 420\n"
            b"#261210 10:01:02 server id 1  end_log_pos 450 \tXid = 999\n"
            b"COMMIT/*!*/;\n"
            b"# at 500\n"
            b"#261210 10:02:00 server id 1  end_log_pos 590 \tWrite_rows: table id 93\n"
            b"### INSERT INTO `appdb`.`script_store`\n"
            b"### SET\n"
            b"###   @1=11\n"
            b"###   @3='GroovyShell no_thread'\n"
            b"# at 600\n"
            b"#261210 10:03:00 server id 1  end_log_pos 660 \tQuery\tthread_id=88\texec_time=0\n"
            b"# UPDATE appdb.script_store SET body='updated groovy' WHERE id=10\n"
            b"### UPDATE `appdb`.`script_store`\n"
            b"### WHERE\n"
            b"###   @1=10\n"
            b"### SET\n"
            b"###   @1=10\n"
            b"###   @3='updated groovy'\n"
        )

        # 1. Standard mode (use_vv=False)
        cfg = bh.HuntConfig(
            mysqlbinlog="/usr/bin/mysqlbinlog",
            database=None,
            keywords=(("groovy", False),),
            case_sensitive=False,
            use_vv=False,
            auth_summary_only=False,
            categories=("user_created", "credential_change", "file_activity", "auth_event", "keyword_match"),
        )
        res = bh.parse_hunt_stream(io.BytesIO(stream), "bin.0001", cfg, file_size=len(stream))

        sql_ev = [e for e in res.events if e.category == "user_created"][0]
        self.assertEqual(sql_ev.thread_id, "42")
        self.assertEqual(
            base64.b64decode(sql_ev.query_b64).decode("utf-8"),
            "CREATE USER 'audit_user'@'%' IDENTIFIED BY 'Secret123!'",
        )

        kw_evs = [e for e in res.events if e.category == "keyword_match"]
        self.assertEqual(len(kw_evs), 3)
        self.assertEqual(kw_evs[0].thread_id, "77")
        decoded_row = base64.b64decode(kw_evs[0].query_b64).decode("utf-8")
        self.assertIn("INSERT INTO `appdb`.`script_store`", decoded_row)
        self.assertIn("Groovy", decoded_row.replace("groovy", "Groovy"))
        # Meta comment stripped and thread_id cleared after Xid/COMMIT
        self.assertNotIn("meta=4", decoded_row)
        self.assertEqual(kw_evs[1].thread_id, "")
        self.assertEqual(kw_evs[2].thread_id, "88")

        # 2. --rows-query mode (use_vv=True) prefers original "# UPDATE ..." SQL on subsequent row event
        cfg_vv = bh.HuntConfig(
            mysqlbinlog="/usr/bin/mysqlbinlog",
            database=None,
            keywords=(("groovy", False),),
            case_sensitive=False,
            use_vv=True,
            auth_summary_only=False,
            categories=("user_created", "credential_change", "file_activity", "auth_event", "keyword_match"),
        )
        res_vv = bh.parse_hunt_stream(io.BytesIO(stream), "bin.0001", cfg_vv, file_size=len(stream))
        vv_rows = [e for e in res_vv.events if e.source == "db_row" and e.thread_id == "88"]
        self.assertEqual(len(vv_rows), 1)
        self.assertEqual(
            base64.b64decode(vv_rows[0].query_b64).decode("utf-8"),
            "UPDATE appdb.script_store SET body='updated groovy' WHERE id=10",
        )

        # 3. End-to-end JSON & CSV output include thread_id and query_b64
        with tempfile.TemporaryDirectory(prefix="mh_qb64_") as tmp:
            bin_p = os.path.join(tmp, "mysql-bin.000001")
            with open(bin_p, "wb") as fh:
                fh.write(bh.BINLOG_MAGIC + b"\x00" * 64)
            mock_mbl = os.path.join(tmp, "mysqlbinlog")
            with open(mock_mbl, "w", encoding="utf-8") as fh:
                fh.write(
                    f"#!{sys.executable}\n"
                    "import sys\n"
                    f"sys.stdout.buffer.write({stream!r})\n"
                )
            os.chmod(mock_mbl, os.stat(mock_mbl).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            out_csv = os.path.join(tmp, "events.csv")
            rc = bh.main([bin_p, "--mysqlbinlog", mock_mbl, "-k", "groovy", "-w", "1", "--no-tui", "-o", out_csv])
            self.assertEqual(rc, 0)
            with open(out_csv, encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertTrue(rows)
            self.assertIn("thread_id", rows[0])
            self.assertIn("query_b64", rows[0])
            cu_row = [r for r in rows if r["category"] == "user_created"][0]
            self.assertEqual(cu_row["thread_id"], "42")
            self.assertEqual(
                base64.b64decode(cu_row["query_b64"]).decode("utf-8"),
                "CREATE USER 'audit_user'@'%' IDENTIFIED BY 'Secret123!'",
            )

    def test_binlog_search_embedded_payloads(self) -> None:
        gz_groovy_b64 = base64.b64encode(
            gzip.compress(b"def x = 'binlog_row_secret_exec'; println x.execute().text")
        ).decode("ascii")
        sql_b64 = base64.b64encode(b"SELECT 'binlog_sql_secret_token' FROM dual").decode("ascii")
        stream = (
            b"# at 100\n"
            b"#261228 10:00:00 server id 1  end_log_pos 180 \tQuery\tthread_id=12\texec_time=0\n"
            b"use `appdb`/*!*/;\n"
            + f"INSERT INTO `appdb`.`jobs` (payload) VALUES ('{sql_b64}')/*!*/;\n".encode("ascii")
            + b"# at 200\n"
            b"#261228 10:01:00 server id 1  end_log_pos 350 \tWrite_rows: table id 55\n"
            b"### INSERT INTO `appdb`.`script_store`\n"
            b"### SET\n"
            b"###   @1=99\n"
            + f"###   @2='{gz_groovy_b64}'\n".encode("ascii")
        )

        # Without search_payloads: 0 keyword hits
        cfg_off = bh.HuntConfig(
            mysqlbinlog="/usr/bin/mysqlbinlog",
            database=None,
            keywords=(("binlog_row_secret_exec", False), ("binlog_sql_secret_token", False)),
            case_sensitive=False,
            use_vv=False,
            auth_summary_only=False,
            categories=("keyword_match",),
            search_payloads=False,
        )
        res_off = bh.parse_hunt_stream(io.BytesIO(stream), "bin.0002", cfg_off, file_size=len(stream))
        self.assertEqual(res_off.keyword_match_count, 0)

        # With search_payloads: finds both hidden SQL & compressed row payload needles
        cfg_on = bh.HuntConfig(
            mysqlbinlog="/usr/bin/mysqlbinlog",
            database=None,
            keywords=cfg_off.keywords,
            case_sensitive=False,
            use_vv=False,
            auth_summary_only=False,
            categories=("keyword_match",),
            search_payloads=True,
        )
        res_on = bh.parse_hunt_stream(io.BytesIO(stream), "bin.0002", cfg_on, file_size=len(stream))
        self.assertEqual(res_on.keyword_match_count, 2)
        found_kws = {e.keyword for e in res_on.events if e.category == "keyword_match"}
        self.assertEqual(found_kws, {"binlog_row_secret_exec", "binlog_sql_secret_token"})
        self.assertTrue(all("[decoded] " in e.detail for e in res_on.events))

        # CLI end-to-end with --search-payloads --only keywords (raw prefilter bypassed)
        with tempfile.TemporaryDirectory(prefix="mh_bl_pay_") as tmp:
            bin_path = os.path.join(tmp, "mysql-bin.000002")
            with open(bin_path, "wb") as fh:
                fh.write(bh.BINLOG_MAGIC + b"\x00" * 64)
            mock_mbl = os.path.join(tmp, "mysqlbinlog")
            with open(mock_mbl, "w", encoding="utf-8") as fh:
                fh.write(
                    f"#!{sys.executable}\n"
                    "import sys\n"
                    f"sys.stdout.buffer.write({stream!r})\n"
                )
            os.chmod(mock_mbl, os.stat(mock_mbl).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)

            out_csv = os.path.join(tmp, "pay_hits.csv")
            rc = bh.main([
                bin_path,
                "--mysqlbinlog", mock_mbl,
                "-k", "binlog_row_secret_exec",
                "-k", "binlog_sql_secret_token",
                "--only", "keywords",
                "--search-payloads",
                "--no-tui",
                "-o", out_csv,
            ])
            self.assertEqual(rc, 0)
            with open(out_csv, encoding="utf-8", newline="") as cfh:
                rows = list(csv.DictReader(cfh))
            self.assertEqual(len(rows), 2)
            self.assertEqual({r["keyword"] for r in rows}, {"binlog_row_secret_exec", "binlog_sql_secret_token"})


if __name__ == "__main__":
    unittest.main()
