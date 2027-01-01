"""CSV, pure-native Typst diagram, Markdown, and JSON report renderers for `motlhala trace`."""

from __future__ import annotations

from collections import Counter
import csv
import json
import os
import re
import shutil
import subprocess
from typing import Dict, List, Optional, Sequence, Tuple

from . import mitre_attack
from .trace_rules import EventChain, Finding, TraceReport

CSV_COLUMNS: Tuple[str, ...] = (
    "finding_id",
    "ts",
    "hostname",
    "source",
    "category",
    "rule_id",
    "rule_name",
    "severity",
    "mitre_tactics",
    "mitre_techniques",
    "mitre_urls",
    "chain_ids",
    "chain_roles",
    "hosts_extracted",
    "creds_extracted",
    "artifacts_extracted",
    "match",
    "line",
    "file",
    "line_no",
)


def _join_list(items: List[str]) -> str:
    return "; ".join(x for x in items if x)


def _single_line(text: str, max_len: int = 160) -> str:
    s = " ".join((text or "").replace("\r", " ").replace("\n", " ").replace("\t", " ").split())
    if max_len > 3 and len(s) > max_len:
        return s[: max_len - 3] + "..."
    return s


def _typst_str(text: str, max_len: int = 0) -> str:
    """Safely encode arbitrary log text as a Typst string literal."""
    s = (text or "").replace("\r", " ").replace("\n", " ").replace("\t", " ")
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]", "", s)
    if max_len > 3 and len(s) > max_len:
        s = s[: max_len - 3] + "..."
    s = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def _md_cell(text: str, max_len: int = 140) -> str:
    s = _single_line(text, max_len=max_len)
    return s.replace("|", "\\|").replace("`", "'")


def _mermaid_label(text: str, max_len: int = 90) -> str:
    s = _single_line(text, max_len=max_len)
    return s.replace('"', "'").replace("<", "&lt;").replace(">", "&gt;")


def write_trace_csv(report: TraceReport, out_path: str) -> int:
    """Write flat findings CSV compatible with `motlhala log --load` and `motlhala excel`."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(CSV_COLUMNS)
        for f in report.findings:
            writer.writerow(
                [
                    f.finding_id,
                    f.event.ts,
                    f.event.host,
                    f.event.source,
                    f.category,
                    f.rule_id,
                    f.rule_name,
                    f.severity,
                    mitre_attack.format_attack_tactics(f.tags, category=f.category),
                    mitre_attack.format_attack_labeled(f.tags, category=f.category),
                    mitre_attack.format_attack_urls(f.tags),
                    _join_list(f.chain_ids),
                    _join_list(f.chain_roles),
                    _join_list(f.entities.get("hosts", [])),
                    _join_list(f.entities.get("creds", [])),
                    _join_list(f.entities.get("artifacts", [])),
                    f.matched_text,
                    f.event.text,
                    f.event.file,
                    f.event.line_no,
                ]
            )
    return len(report.findings)


def dump_example_typst_style() -> str:
    """Return a starter Typst style override file consumed via `--typst-style`."""
    return '''// Custom style overrides for `motlhala trace --typst-style <this-file.typ>`
// Only the keys you specify override the built-in defaults (nested dicts are merged).

#let theme-overrides = (
  page_fill: rgb("#ffffff"),
  paper: "a4",
  flipped: true,
  margin: 1.1cm,
  font: "Liberation Sans",
  mono_font: "Liberation Mono",
  font_size: 8.5pt,
  card_width: 100%,
  card_radius: 5pt,
  card_inset: 9pt,
  card_fill: rgb("#f8fafc"),
  card_stroke: 0.7pt + rgb("#cbd5e1"),
  arrow_color: rgb("#334155"),
  arrow_width: 1.3pt,
  arrow_height: 18pt,
  severity: (
    critical: rgb("#dc2626"),
    high: rgb("#ea580c"),
    medium: rgb("#d97706"),
    low: rgb("#2563eb"),
  ),
  stage: (
    download: rgb("#0284c7"),
    extract: rgb("#4f46e5"),
    create_write: rgb("#7c3aed"),
    stage_perm: rgb("#d97706"),
    execute: rgb("#dc2626"),
    network_use: rgb("#059669"),
    delete_cleanup: rgb("#64748b"),
    reference: rgb("#475569"),
  ),
)
'''


def _chain_to_typst_call(chain: EventChain) -> str:
    node_items: List[str] = []
    for n in chain.nodes:
        ent_parts: List[str] = []
        for k in ("hosts", "creds", "artifacts"):
            vals = n.entities.get(k) or []
            if vals:
                ent_parts.append(f"{k}: {', '.join(vals[:5])}")
        ent_str = " | ".join(ent_parts)
        att_refs = mitre_attack.resolve_attack_refs(n.tags, category=n.category)
        mitre_items = ", ".join(
            f"(id: {_typst_str(r['id'])}, url: {_typst_str(r['url'])})" for r in att_refs
        )
        mitre_tuple = f"({mitre_items},)" if len(att_refs) == 1 else f"({mitre_items})"
        node_items.append(
            "    (\n"
            f"      step: {n.step_index},\n"
            f"      stage: {_typst_str(n.stage)},\n"
            f"      ts: {_typst_str(n.event.ts or 'undated')},\n"
            f"      host: {_typst_str(n.event.host or '-')},\n"
            f"      rule: {_typst_str(n.rule_id)},\n"
            f"      category: {_typst_str(n.category)},\n"
            f"      severity: {_typst_str(n.severity)},\n"
            f"      summary: {_typst_str(n.summary, 140)},\n"
            f"      detail: {_typst_str(n.event.text, 220)},\n"
            f"      entities: {_typst_str(ent_str, 180)},\n"
            f"      mitre: {mitre_tuple},\n"
            "    ),"
        )
    nodes_block = "\n".join(node_items)
    return (
        "#chain-section(\n"
        f"  id: {_typst_str(chain.chain_id)},\n"
        f"  kind: {_typst_str(chain.kind)},\n"
        f"  title: {_typst_str(chain.title)},\n"
        f"  description: {_typst_str(chain.description, 220)},\n"
        f"  severity: {_typst_str(chain.severity)},\n"
        f"  host: {_typst_str(chain.host or 'multi-host')},\n"
        f"  target: {_typst_str(chain.target)},\n"
        "  nodes: (\n"
        f"{nodes_block}\n"
        "  ),\n"
        ")\n"
    )


def render_typst_diagram(
    report: TraceReport,
    *,
    style_path: Optional[str] = None,
    title: Optional[str] = None,
) -> str:
    """Render a pure native Typst event-chain diagram with overridable `trace-theme` styling."""
    doc_title = title or report.title
    lines: List[str] = [
        "// Generated by motlhala trace (pure native Typst — zero external packages)",
        "",
        "#let merge-theme(base, over) = {",
        "  let out = base",
        "  for (k, v) in over {",
        "    if k in out and type(out.at(k)) == dictionary and type(v) == dictionary {",
        "      out.insert(k, out.at(k) + v)",
        "    } else {",
        "      out.insert(k, v)",
        "    }",
        "  }",
        "  out",
        "}",
        "",
        "#let trace-theme = (",
        '  paper: "a4",',
        "  flipped: true,",
        "  margin: 1.1cm,",
        '  page_fill: rgb("#ffffff"),',
        '  font: "Liberation Sans",',
        '  mono_font: "Liberation Mono",',
        "  font_size: 8.5pt,",
        '  heading_color: rgb("#0f172a"),',
        '  muted_color: rgb("#475569"),',
        "  card_width: 100%,",
        "  card_radius: 5pt,",
        "  card_inset: 9pt,",
        '  card_fill: rgb("#f8fafc"),',
        '  card_stroke: 0.7pt + rgb("#cbd5e1"),',
        '  arrow_color: rgb("#334155"),',
        "  arrow_width: 1.3pt,",
        "  arrow_height: 18pt,",
        "  severity: (",
        '    critical: rgb("#dc2626"),',
        '    high: rgb("#ea580c"),',
        '    medium: rgb("#d97706"),',
        '    low: rgb("#2563eb"),',
        "  ),",
        "  stage: (",
        '    download: rgb("#0284c7"),',
        '    extract: rgb("#4f46e5"),',
        '    create_write: rgb("#7c3aed"),',
        '    stage_perm: rgb("#d97706"),',
        '    execute: rgb("#dc2626"),',
        '    network_use: rgb("#059669"),',
        '    delete_cleanup: rgb("#64748b"),',
        '    reference: rgb("#475569"),',
        "  ),",
        ")",
    ]
    if style_path:
        clean_style = style_path.replace("\\", "/").replace('"', '\\"')
        lines.extend(
            [
                "",
                f'#import "{clean_style}": theme-overrides',
                "#let trace-theme = merge-theme(trace-theme, theme-overrides)",
            ]
        )

    lines.extend(
        [
            "",
            "#set page(",
            "  paper: trace-theme.paper,",
            "  flipped: trace-theme.flipped,",
            "  margin: trace-theme.margin,",
            "  fill: trace-theme.page_fill,",
            '  footer: align(right, text(size: 7pt, fill: trace-theme.muted_color, context [Page #counter(page).display("1 / 1", both: true)])),',
            ")",
            "#set text(font: trace-theme.font, size: trace-theme.font_size, fill: trace-theme.heading_color, hyphenate: false)",
            r'#let wrap-long(s) = s.replace(regex("[^\\s]{14,}"), m => m.text.clusters().join(sym.zws))',
            "#let wrap-code(s) = text(font: trace-theme.mono_font, size: 7pt, wrap-long(s))",
            "",
            "#let sev-color(sev) = trace-theme.severity.at(lower(sev), default: trace-theme.muted_color)",
            "#let stage-color(stg) = trace-theme.stage.at(lower(stg), default: trace-theme.muted_color)",
            "",
            "#let pill(label, tint) = box(",
            "  fill: tint.lighten(84%),",
            "  stroke: 0.6pt + tint,",
            "  radius: 3pt,",
            "  inset: (x: 5pt, y: 2pt),",
            "  text(size: 7.2pt, weight: \"bold\", fill: tint.darken(15%), label),",
            ")",
            "",
            "#let chain-arrow() = align(center, box(width: 24pt, height: trace-theme.arrow_height, {",
            "  let mid = 12pt",
            "  let h = trace-theme.arrow_height",
            "  place(top + left, line(start: (mid, 0pt), end: (mid, h - 5pt), stroke: trace-theme.arrow_width + trace-theme.arrow_color))",
            "  place(top + left, polygon(fill: trace-theme.arrow_color, (mid - 4pt, h - 6pt), (mid + 4pt, h - 6pt), (mid, h)))",
            "}))",
            "",
            "#let chain-card(node) = {",
            "  let accent = if node.stage != \"\" { stage-color(node.stage) } else { sev-color(node.severity) }",
            "  let body = (",
            "    grid(columns: (auto, 1fr, auto), column-gutter: 6pt, align: horizon,",
            "      pill(\"#\" + str(node.step) + \" \" + upper(node.stage), accent),",
            "      text(weight: \"bold\", size: 8.6pt, wrap-long(node.summary)),",
            "      pill(upper(node.severity), sev-color(node.severity)),",
            "    ),",
            "    text(size: 7.5pt, fill: trace-theme.muted_color,",
            "      wrap-long(node.ts + \"  |  host: \" + node.host + \"  |  rule: \" + node.rule + \" (\" + node.category + \")\"),",
            "    ),",
            "  )",
            "  if node.mitre.len() > 0 {",
            "    body.push(block(inset: 0pt, for m in node.mitre {",
            "      link(m.url, pill(m.id, rgb(\"#7c3aed\")))",
            "      h(4pt)",
            "    }))",
            "  }",
            "  body.push(block(breakable: true, width: 100%, fill: rgb(\"#eef2f6\"), radius: 3pt, inset: (x: 6pt, y: 4pt),",
            "    wrap-code(node.detail),",
            "  ))",
            "  if node.entities != \"\" {",
            "    body.push(text(size: 7.3pt, fill: accent.darken(20%), wrap-long(node.entities)))",
            "  }",
            "  block(",
            "    breakable: true,",
            "    width: trace-theme.card_width,",
            "    fill: trace-theme.card_fill,",
            "    radius: trace-theme.card_radius,",
            "    inset: trace-theme.card_inset,",
            "    stroke: (left: 3.5pt + accent, rest: trace-theme.card_stroke),",
            "    align(left, stack(dir: ttb, spacing: 4pt, ..body)),",
            "  )",
            "}",
            "",
            "#let chain-section(id: \"\", kind: \"\", title: \"\", description: \"\", severity: \"medium\", host: \"\", target: \"\", nodes: ()) = block(",
            "  breakable: true,",
            "  above: 14pt,",
            "  below: 12pt,",
            "  {",
            "    rect(width: 100%, fill: sev-color(severity).lighten(92%), stroke: (bottom: 1.2pt + sev-color(severity)), inset: (x: 8pt, y: 6pt),",
            "      grid(columns: (1fr, auto), align: horizon,",
            "        stack(dir: ttb, spacing: 2pt,",
            "          text(weight: \"bold\", size: 10.5pt, \"[\" + id + \"] \" + title),",
            "          text(size: 7.8pt, fill: trace-theme.muted_color,",
            "            \"kind: \" + kind + \"  |  host: \" + host + if target != \"\" { \"  |  target: \" + target } else { \"\" },",
            "          ),",
            "        ),",
            "        pill(upper(severity), sev-color(severity)),",
            "      )",
            "    )",
            "    if description != \"\" { v(3pt); text(size: 8pt, fill: trace-theme.muted_color, wrap-long(description)) }",
            "    v(6pt)",
            "    for (i, n) in nodes.enumerate() {",
            "      align(center, chain-card(n))",
            "      if i < nodes.len() - 1 { chain-arrow() }",
            "    }",
            "  }",
            ")",
            "",
            f"#heading(level: 1, {_typst_str(doc_title)})",
            f"#text(size: 8pt, fill: trace-theme.muted_color, {_typst_str('Inputs: ' + ', '.join(report.inputs))})",
            "#v(8pt)",
            "#grid(columns: (1fr, 1fr, 1fr, 1fr, 1fr), column-gutter: 6pt,",
            f"  rect(width: 100%, radius: 4pt, fill: trace-theme.card_fill, stroke: trace-theme.card_stroke, inset: 7pt)[#text(size: 7pt, fill: trace-theme.muted_color)[Events]\\ *{report.events_scanned}*],",
            f"  rect(width: 100%, radius: 4pt, fill: trace-theme.card_fill, stroke: trace-theme.card_stroke, inset: 7pt)[#text(size: 7pt, fill: trace-theme.muted_color)[Findings]\\ *{len(report.findings)}*],",
            f"  rect(width: 100%, radius: 4pt, fill: trace-theme.card_fill, stroke: trace-theme.card_stroke, inset: 7pt)[#text(size: 7pt, fill: trace-theme.muted_color)[Chains]\\ *{len(report.chains)}*],",
            f"  rect(width: 100%, radius: 4pt, fill: trace-theme.card_fill, stroke: trace-theme.card_stroke, inset: 7pt)[#text(size: 7pt, fill: trace-theme.muted_color)[Pivot Hosts]\\ *{len(report.additional_hosts)}*],",
            f"  rect(width: 100%, radius: 4pt, fill: trace-theme.card_fill, stroke: trace-theme.card_stroke, inset: 7pt)[#text(size: 7pt, fill: trace-theme.muted_color)[Cred Indicators]\\ *{len(report.compromised_creds)}*],",
            ")",
            "",
        ]
    )

    if report.chains:
        lines.append("== Event Chains & Provenance")
        lines.append("")
        for ch in report.chains:
            lines.append(_chain_to_typst_call(ch))
    else:
        lines.append("== Event Chains & Provenance")
        lines.append("No multi-step event chains or provenance traces were matched.")
        lines.append("")

    mitre_rows = mitre_attack.summarize_attack_coverage(
        [(f.tags, f.category) for f in report.findings]
    )
    if mitre_rows:
        lines.extend(
            [
                "== MITRE ATT&CK Mapping",
                "#table(",
                "  columns: (16%, 12%, 1fr, 8%),",
                "  align: top,",
                "  inset: (x: 5pt, y: 4.5pt),",
                '  stroke: 0.5pt + rgb("#cbd5e1"),',
                '  fill: (_, y) => if y == 0 { rgb("#e2e8f0") } else if calc.odd(y) { rgb("#f8fafc") } else { none },',
                '  table.header(strong("Tactic"), strong("Technique"), strong("Name"), strong("Findings")),',
            ]
        )
        for mr in mitre_rows:
            lines.append(
                f"  {_typst_str(str(mr['tactic']))}, "
                f"link({_typst_str(str(mr['url']))}, {_typst_str(str(mr['id']))}), "
                f"{_typst_str(str(mr['name']))}, "
                f"{_typst_str(str(mr['count']))},"
            )
        lines.extend([")", ""])

    if report.additional_hosts:
        lines.extend(
            [
                "== Additional Observed Hosts",
                "#table(",
                "  columns: (22%, 7%, 15%, 1fr),",
                "  align: top,",
                "  inset: (x: 5pt, y: 4.5pt),",
                '  stroke: 0.5pt + rgb("#cbd5e1"),',
                '  fill: (_, y) => if y == 0 { rgb("#e2e8f0") } else if calc.odd(y) { rgb("#f8fafc") } else { none },',
                '  table.header(strong("Host / IP"), strong("Hits"), strong("First Seen"), strong("Observed Rules")),',
            ]
        )
        for h, meta in sorted(report.additional_hosts.items()):
            rules_s = ", ".join(sorted(meta.get("rules", [])))  # type: ignore[arg-type]
            lines.append(
                f"  wrap-long({_typst_str(h)}), {_typst_str(str(meta.get('count', 0)))}, {_typst_str(str(meta.get('first_seen') or 'undated'))}, wrap-long({_typst_str(rules_s, 100)}),"
            )
        lines.extend([")", ""])

    if report.compromised_creds:
        lines.extend(
            [
                "== Credential Indicators",
                "#table(",
                "  columns: (14%, 13%, 17%, 1fr),",
                "  align: top,",
                "  inset: (x: 5pt, y: 4.5pt),",
                '  stroke: 0.5pt + rgb("#cbd5e1"),',
                '  fill: (_, y) => if y == 0 { rgb("#e2e8f0") } else if calc.odd(y) { rgb("#f8fafc") } else { none },',
                '  table.header(strong("Timestamp"), strong("Host"), strong("Rule"), strong("Indicator")),',
            ]
        )
        for c in report.compromised_creds[:100]:
            lines.append(
                f"  {_typst_str(c.get('ts') or 'undated')}, wrap-long({_typst_str(c.get('host') or '-')}), wrap-long({_typst_str(c.get('rule_id') or '-')}), wrap-code({_typst_str(c.get('indicator') or '', 120)}),"
            )
        lines.extend([")", ""])

    return "\n".join(lines).rstrip() + "\n"


def write_typst_diagram(
    report: TraceReport,
    out_path: str,
    *,
    style_path: Optional[str] = None,
    title: Optional[str] = None,
) -> str:
    """Write the Typst diagram source file to disk."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    eff_style = style_path
    if style_path:
        eff_style = os.path.relpath(os.path.abspath(style_path), start=parent or os.getcwd())
    content = render_typst_diagram(report, style_path=eff_style, title=title)
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write(content)
    return abs_out


def compile_typst_file(typ_path: str, out_format: str = "pdf") -> Tuple[bool, str]:
    """Compile a generated .typ file to PDF/SVG/PNG when `typst` is installed."""
    abs_typ = os.path.abspath(typ_path)
    ext = (out_format or "pdf").lstrip(".").lower()
    stem, _ = os.path.splitext(abs_typ)
    out_file = f"{stem}.{ext}"
    typst_bin = shutil.which("typst")
    if not typst_bin:
        return (
            False,
            f"typst binary not found in PATH; install Typst and run: typst compile {abs_typ} {out_file}",
        )
    proc = subprocess.run(
        [typst_bin, "compile", abs_typ, out_file],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return False, f"typst compile failed: {err}"
    return True, out_file


def render_markdown_report(report: TraceReport, *, title: Optional[str] = None) -> str:
    """Render a Markdown report with summary tables, hosts, creds, Mermaid chains, and findings."""
    doc_title = title or report.title
    sev_counts = Counter(f.severity for f in report.findings)
    cat_counts = Counter(f.category for f in report.findings)

    lines: List[str] = [
        f"# {doc_title}",
        "",
        "## Executive Summary",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Inputs | {len(report.inputs)} |",
        f"| Events Scanned | {report.events_scanned:,} |",
        f"| Total Findings | {len(report.findings):,} |",
        f"| Event Chains / Traces | {len(report.chains):,} |",
        f"| Additional Observed Hosts | {len(report.additional_hosts):,} |",
        f"| Credential Indicators | {len(report.compromised_creds):,} |",
        "",
    ]

    if sev_counts or cat_counts:
        lines.extend(["### Breakdown by Severity & Category", ""])
        if sev_counts:
            lines.extend(["| Severity | Count |", "| --- | ---: |"])
            for sev in ("critical", "high", "medium", "low"):
                if sev_counts.get(sev):
                    lines.append(f"| {sev} | {sev_counts[sev]:,} |")
            lines.append("")
        if cat_counts:
            lines.extend(["| Category | Count |", "| --- | ---: |"])
            for cat, cnt in cat_counts.most_common():
                lines.append(f"| `{cat}` | {cnt:,} |")
            lines.append("")

    mitre_rows = mitre_attack.summarize_attack_coverage(
        [(f.tags, f.category) for f in report.findings]
    )
    if mitre_rows:
        lines.extend(
            [
                "## MITRE ATT&CK Mapping",
                "",
                "| Tactic | Technique | Name | Findings | Reference |",
                "| --- | --- | --- | ---: | --- |",
            ]
        )
        for mr in mitre_rows:
            url = str(mr["url"])
            tid = str(mr["id"])
            lines.append(
                f"| {_md_cell(str(mr['tactic']))} | [`{tid}`]({url}) | "
                f"{_md_cell(str(mr['name']))} | {mr['count']} | [MITRE ATT&CK]({url}) |"
            )
        lines.append("")

    if report.additional_hosts:
        lines.extend(
            [
                "## Additional Observed Hosts",
                "",
                "| Host / IP | Hits | First Seen | Last Seen | Rules |",
                "| --- | ---: | --- | --- | --- |",
            ]
        )
        for h, meta in sorted(report.additional_hosts.items()):
            rules_s = ", ".join(sorted(meta.get("rules", [])))  # type: ignore[arg-type]
            lines.append(
                f"| `{_md_cell(h)}` | {meta.get('count', 0)} | "
                f"{_md_cell(str(meta.get('first_seen') or 'undated'))} | "
                f"{_md_cell(str(meta.get('last_seen') or 'undated'))} | "
                f"{_md_cell(rules_s, 100)} |"
            )
        lines.append("")

    if report.compromised_creds:
        lines.extend(
            [
                "## Compromised Credential Indicators",
                "",
                "| Timestamp | Host | Rule | Indicator | Source |",
                "| --- | --- | --- | --- | --- |",
            ]
        )
        for c in report.compromised_creds:
            lines.append(
                f"| {_md_cell(c.get('ts') or 'undated')} | {_md_cell(c.get('host') or '-')} | "
                f"`{_md_cell(c.get('rule_id') or '-')}` | `{_md_cell(c.get('indicator') or '', 120)}` | "
                f"{_md_cell(c.get('file') or '-')} |"
            )
        lines.append("")

    lines.extend(["## Event Chains & Provenance", ""])
    if not report.chains:
        lines.extend(["_No event chains or provenance traces matched._", ""])
    for ch in report.chains:
        tgt_part = f" | Target: `{ch.target}`" if ch.target else ""
        lines.extend(
            [
                f"### [{ch.chain_id}] {ch.title}",
                "",
                f"- **Kind**: `{ch.kind}` | **Severity**: `{ch.severity}` | **Host**: `{ch.host or 'multi-host'}`{tgt_part}",
            ]
        )
        if ch.description:
            lines.append(f"- **Summary**: {ch.description}")
        lines.extend(
            [
                "",
                "| Step | Stage | Timestamp | Host | Rule | MITRE ATT&CK | Detail |",
                "| ---: | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for n in ch.nodes:
            att_md = mitre_attack.format_attack_markdown(n.tags) or "-"
            lines.append(
                f"| {n.step_index} | `{_md_cell(n.stage)}` | {_md_cell(n.event.ts or 'undated')} | "
                f"{_md_cell(n.event.host or '-')} | `{_md_cell(n.rule_id)}` | {att_md} | {_md_cell(n.event.text, 120)} |"
            )
        lines.extend(["", "```mermaid", "flowchart TD"])
        prev_id = ""
        for idx, n in enumerate(ch.nodes, 1):
            nid = f"N{idx}"
            lbl = _mermaid_label(f"{idx}. [{n.stage}] {n.event.ts or 'undated'} | {n.event.text}", 92)
            lines.append(f'    {nid}["{lbl}"]')
            if prev_id:
                lines.append(f"    {prev_id} --> {nid}")
            prev_id = nid
        lines.extend(["```", ""])

    lines.extend(["## Detailed Findings", ""])
    if not report.findings:
        lines.extend(["_No findings matched._", ""])
    else:
        lines.extend(
            [
                "| ID | Timestamp | Host | Category | Severity | Rule | MITRE ATT&CK | Chains | Event |",
                "| --- | --- | --- | --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in report.findings:
            att_md = mitre_attack.format_attack_markdown(f.tags) or "-"
            lines.append(
                f"| `{f.finding_id}` | {_md_cell(f.event.ts or 'undated')} | {_md_cell(f.event.host or '-')} | "
                f"`{f.category}` | `{f.severity}` | `{f.rule_id}` | {att_md} | "
                f"{_md_cell(_join_list(f.chain_ids) or '-')} | {_md_cell(f.event.text, 120)} |"
            )
        lines.append("")

    if report.errors:
        lines.extend(["## Input Errors", ""])
        for path, err in report.errors:
            lines.append(f"- `{path}`: {err}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_markdown_report(report: TraceReport, out_path: str, *, title: Optional[str] = None) -> str:
    """Write Markdown report to disk."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write(render_markdown_report(report, title=title))
    return abs_out


def write_trace_json(report: TraceReport, out_path: str) -> str:
    """Write structured JSON trace report to disk."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    payload: Dict[str, object] = {
        "title": report.title,
        "inputs": report.inputs,
        "events_scanned": report.events_scanned,
        "summary": {
            "total_findings": len(report.findings),
            "total_chains": len(report.chains),
            "additional_hosts": len(report.additional_hosts),
            "compromised_creds": len(report.compromised_creds),
        },
        "mitre_summary": mitre_attack.summarize_attack_coverage(
            [(f.tags, f.category) for f in report.findings]
        ),
        "additional_hosts": {
            h: {
                "count": meta.get("count", 0),
                "first_seen": meta.get("first_seen", ""),
                "last_seen": meta.get("last_seen", ""),
                "rules": sorted(meta.get("rules", [])),  # type: ignore[arg-type]
            }
            for h, meta in sorted(report.additional_hosts.items())
        },
        "compromised_creds": report.compromised_creds,
        "chains": [
            {
                "chain_id": ch.chain_id,
                "kind": ch.kind,
                "title": ch.title,
                "description": ch.description,
                "severity": ch.severity,
                "host": ch.host,
                "target": ch.target,
                "tags": list(ch.tags),
                "nodes": [
                    {
                        "step_index": n.step_index,
                        "stage": n.stage,
                        "event_id": n.event.event_id,
                        "ts": n.event.ts,
                        "host": n.event.host,
                        "category": n.category,
                        "rule_id": n.rule_id,
                        "severity": n.severity,
                        "summary": n.summary,
                        "matched_text": n.matched_text,
                        "mitre_attack": mitre_attack.resolve_attack_refs(n.tags, category=n.category),
                        "line": n.event.text,
                        "file": n.event.file,
                        "line_no": n.event.line_no,
                        "entities": n.entities,
                    }
                    for n in ch.nodes
                ],
            }
            for ch in report.chains
        ],
        "findings": [
            {
                "finding_id": f.finding_id,
                "event_id": f.event.event_id,
                "ts": f.event.ts,
                "host": f.event.host,
                "source": f.event.source,
                "category": f.category,
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "severity": f.severity,
                "matched_text": f.matched_text,
                "tags": list(f.tags),
                "mitre_attack": mitre_attack.resolve_attack_refs(f.tags, category=f.category),
                "entities": f.entities,
                "chain_ids": f.chain_ids,
                "chain_roles": f.chain_roles,
                "line": f.event.text,
                "file": f.event.file,
                "line_no": f.event.line_no,
            }
            for f in report.findings
        ],
        "errors": [{"path": p, "error": e} for p, e in report.errors],
    }
    with open(abs_out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return abs_out


# ----------------------------------------------------------------------
# Copy-friendly extract writers (used by TUI lead-up / pinned extracts)
# ----------------------------------------------------------------------

EXTRACT_CSV_COLUMNS: Tuple[str, ...] = (
    "step",
    "relation",
    "ts",
    "host",
    "source",
    "severity",
    "rule",
    "mitre_tactics",
    "mitre_techniques",
    "mitre_urls",
    "entities",
    "event_text",
    "decoded_text",
    "file",
    "line_no",
    "notes",
)


def write_extract_csv(
    steps: Sequence[Dict[str, object]],
    out_path: str,
    *,
    include_decoded: bool = True,
) -> int:
    """Write a clean RFC-4180 CSV of trace/pinned events with full untruncated event_text and decoded Base64."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(EXTRACT_CSV_COLUMNS)
        for idx, s in enumerate(steps, 1):
            rel = str(s.get("reason") or s.get("stage") or "")
            dec = str(s.get("decoded_text") or "") if include_decoded else ""
            writer.writerow(
                [
                    s.get("step_index", idx),
                    rel,
                    str(s.get("ts") or ""),
                    str(s.get("host") or ""),
                    str(s.get("source") or ""),
                    str(s.get("severity") or "info"),
                    str(s.get("rule_name") or ""),
                    str(s.get("mitre_tactics") or ""),
                    str(s.get("mitre_techniques") or ""),
                    str(s.get("mitre_urls") or ""),
                    str(s.get("entities") or ""),
                    str(s.get("text") or ""),
                    dec,
                    str(s.get("file") or ""),
                    s.get("line_no", ""),
                    str(s.get("notes") or ""),
                ]
            )
    return len(steps)


def write_extract_typst(
    steps: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Motlhala Event Trace Extract",
    subtitle: str = "",
    include_decoded: bool = True,
) -> str:
    """Write a pure-native Typst (.typ) report with visual timeline cards and a copyable evidence table."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    has_decoded = include_decoded and any(str(s.get("decoded_text") or "").strip() for s in steps)
    has_mitre = any(s.get("mitre_attack") or str(s.get("mitre_techniques") or "").strip() for s in steps)
    hosts = sorted({str(s.get("host") or "") for s in steps if str(s.get("host") or "").strip()})
    dated = [str(s.get("ts") or "") for s in steps if str(s.get("ts") or "").strip()]
    span = f"{dated[0]} .. {dated[-1]}" if dated else "undated"
    hosts_lbl = ", ".join(hosts[:6]) + (f" (+{len(hosts) - 6})" if len(hosts) > 6 else "") if hosts else "-"

    lines: List[str] = [
        "// Generated by motlhala TUI (pure native Typst — zero external packages)",
        "",
        "#set page(",
        '  paper: "a4",',
        "  flipped: true,",
        "  margin: 1.1cm,",
        '  fill: rgb("#ffffff"),',
        '  footer: align(right, text(size: 7pt, fill: rgb("#64748b"), context [Page #counter(page).display("1 / 1", both: true)])),',
        ")",
        '#set text(font: "Liberation Sans", size: 8.5pt, fill: rgb("#0f172a"), hyphenate: false)',
        r'#let wrap-long(s) = s.replace(regex("[^\\s]{14,}"), m => m.text.clusters().join(sym.zws))',
        '#let wrap-code(s, size: 6.8pt, fill: rgb("#0f172a")) = text(font: "Liberation Mono", size: size, fill: fill, wrap-long(s))',
        "",
        "#let sev-color(sev) = {",
        "  let s = lower(sev)",
        '  if s == "critical" { rgb("#dc2626") }',
        '  else if s == "high" { rgb("#ea580c") }',
        '  else if s == "medium" { rgb("#d97706") }',
        '  else if s == "low" { rgb("#2563eb") }',
        '  else { rgb("#64748b") }',
        "}",
        "",
        "#let stage-color(stg) = {",
        "  let s = lower(stg)",
        '  if s == "target" { rgb("#dc2626") }',
        '  else if s == "trace" or s == "download" or s == "extract" or s == "execute" { rgb("#0284c7") }',
        '  else if s == "entity" { rgb("#7c3aed") }',
        '  else { rgb("#475569") }',
        "}",
        "",
        "#let pill(label, tint) = box(",
        "  fill: tint.lighten(84%),",
        "  stroke: 0.6pt + tint,",
        "  radius: 3pt,",
        "  inset: (x: 5pt, y: 2pt),",
        '  text(size: 7pt, weight: "bold", fill: tint.darken(15%), label),',
        ")",
        "",
        "#let flow-arrow() = align(center, box(width: 20pt, height: 14pt, {",
        '  place(top + left, line(start: (10pt, 0pt), end: (10pt, 9pt), stroke: 1.1pt + rgb("#64748b")))',
        '  place(top + left, polygon(fill: rgb("#64748b"), (6.5pt, 8pt), (13.5pt, 8pt), (10pt, 14pt)))',
        "}))",
        "",
        "#let step-card(step: 1, stage: \"\", reason: \"\", ts: \"\", host: \"\", severity: \"info\", rule: \"\", entities: \"\", detail: \"\", decoded: \"\", mitre: (), is-target: false) = {",
        '  let accent = if is-target { rgb("#dc2626") } else { stage-color(stage) }',
        '  let bg = if is-target { rgb("#fef2f2") } else { rgb("#f8fafc") }',
        "  let body = (",
        "    grid(columns: (auto, 1fr, auto), column-gutter: 6pt, align: horizon,",
        '      pill("#" + str(step) + " " + if is-target { "TARGET EVENT" } else { reason }, accent),',
        '      text(weight: "bold", size: 8.2pt, wrap-long(if rule != "" { rule } else { "Event" })),',
        "      pill(upper(severity), sev-color(severity)),",
        "    ),",
        '    text(size: 7.4pt, fill: rgb("#475569"), wrap-long(ts + "  |  host: " + host + if entities != "" { "  |  entities: " + entities } else { "" })),',
        "  )",
        "  if mitre.len() > 0 {",
        "    body.push(block(inset: 0pt, for m in mitre {",
        '      link(m.url, pill(m.id, rgb("#7c3aed")))',
        "      h(4pt)",
        "    }))",
        "  }",
        '  body.push(block(breakable: true, width: 100%, fill: rgb("#eef2f6"), radius: 3pt, inset: (x: 6pt, y: 4pt),',
        "    wrap-code(detail, size: 7pt),",
        "  ))",
        '  if decoded != "" {',
        '    body.push(block(breakable: true, width: 100%, fill: rgb("#ecfdf5"), stroke: 0.5pt + rgb("#10b981"), radius: 3pt, inset: (x: 6pt, y: 4pt),',
        "      stack(dir: ttb, spacing: 2pt,",
        '        text(size: 6.5pt, weight: "bold", fill: rgb("#047857"), "[B64 DECODED]"),',
        '        wrap-code(decoded, size: 7pt, fill: rgb("#064e3b")),',
        "      )",
        "    ))",
        "  }",
        "  block(",
        "    breakable: true,",
        "    width: 100%,",
        "    fill: bg,",
        "    radius: 4pt,",
        "    inset: 8pt,",
        '    stroke: (left: 3.5pt + accent, rest: 0.6pt + rgb("#cbd5e1")),',
        "    align(left, stack(dir: ttb, spacing: 3.5pt, ..body)),",
        "  )",
        "}",
        "",
        f"#heading(level: 1, {_typst_str(title)})",
    ]
    if subtitle:
        lines.append(f'#text(size: 8pt, fill: rgb("#475569"), {_typst_str(subtitle)})')
    lines.extend(
        [
            "#v(6pt)",
            "#grid(columns: (1fr, 1fr, 2fr), column-gutter: 6pt,",
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt, stack(dir: ttb, spacing: 2pt, text(size: 7pt, fill: rgb("#64748b"), "Steps"), strong({_typst_str(str(len(steps)))}))),',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt, stack(dir: ttb, spacing: 2pt, text(size: 7pt, fill: rgb("#64748b"), "Hosts"), strong({_typst_str(hosts_lbl)}))),',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt, stack(dir: ttb, spacing: 2pt, text(size: 7pt, fill: rgb("#64748b"), "Time Span"), strong({_typst_str(span)}))),',
            ")",
            "",
            "== Chronological Trace",
            "",
        ]
    )
    for i, s in enumerate(steps):
        is_tgt = bool(s.get("is_target"))
        dec_val = str(s.get("decoded_text") or "") if include_decoded else ""
        att_refs = s.get("mitre_attack") or []
        mitre_items = ", ".join(
            f"(id: {_typst_str(str(r.get('id') or ''))}, url: {_typst_str(str(r.get('url') or ''))})"
            for r in att_refs
            if isinstance(r, dict) and r.get("id") and r.get("url")
        )
        valid_att_cnt = sum(1 for r in att_refs if isinstance(r, dict) and r.get("id") and r.get("url"))
        mitre_tuple = f"({mitre_items},)" if valid_att_cnt == 1 else f"({mitre_items})"
        lines.append(
            "#step-card("
            f"step: {s.get('step_index', i + 1)}, "
            f"stage: {_typst_str(str(s.get('stage') or ''))}, "
            f"reason: {_typst_str(str(s.get('reason') or s.get('stage') or ''))}, "
            f"ts: {_typst_str(str(s.get('ts') or 'undated'))}, "
            f"host: {_typst_str(str(s.get('host') or '-'))}, "
            f"severity: {_typst_str(str(s.get('severity') or 'info'))}, "
            f"rule: {_typst_str(str(s.get('rule_name') or ''), 120)}, "
            f"entities: {_typst_str(str(s.get('entities') or ''), 140)}, "
            f"detail: {_typst_str(str(s.get('text') or ''))}, "
            f"decoded: {_typst_str(dec_val)}, "
            f"mitre: {mitre_tuple}, "
            f"is-target: {'true' if is_tgt else 'false'}"
            ")"
        )
        if i < len(steps) - 1:
            lines.append("#flow-arrow()")

    tbl_cols = ["2.2em", "11%", "9%", "11%"]
    tbl_hdrs = ['strong("#")', 'strong("Timestamp")', 'strong("Host")', 'strong("Relation")']
    if has_mitre:
        tbl_cols.append("9%")
        tbl_hdrs.append('strong("ATT&CK")')
    tbl_cols.append("1.35fr" if has_decoded else "1fr")
    tbl_hdrs.append('strong("Event / Command")')
    if has_decoded:
        tbl_cols.append("1fr")
        tbl_hdrs.append('strong("Decoded Base64")')
    lines.extend(
        [
            "",
            "== Copyable Evidence Table",
            "",
            "#table(",
            f"  columns: ({', '.join(tbl_cols)}),",
            "  align: top,",
            "  inset: (x: 4pt, y: 4pt),",
            '  stroke: 0.5pt + rgb("#cbd5e1"),',
            '  fill: (_, y) => if y == 0 { rgb("#e2e8f0") } else if calc.odd(y) { rgb("#f8fafc") } else { none },',
            f"  table.header({', '.join(tbl_hdrs)}),",
        ]
    )
    for i, s in enumerate(steps, 1):
        cells = [
            _typst_str(str(s.get("step_index", i))),
            _typst_str(str(s.get("ts") or "undated")),
            f"wrap-long({_typst_str(str(s.get('host') or '-'))})",
            f"wrap-long({_typst_str(str(s.get('reason') or s.get('stage') or ''))})",
        ]
        if has_mitre:
            att_refs = [
                r for r in (s.get("mitre_attack") or [])
                if isinstance(r, dict) and r.get("id") and r.get("url")
            ]
            if len(att_refs) == 1:
                r = att_refs[0]
                cells.append(f"link({_typst_str(str(r['url']))}, {_typst_str(str(r['id']))})")
            elif len(att_refs) > 1:
                lnk = "#linebreak()".join(
                    f"#link({_typst_str(str(r['url']))}, {_typst_str(str(r['id']))})"
                    for r in att_refs
                )
                cells.append(f"[{lnk}]")
            else:
                cells.append('"-"')
        cells.append(f"wrap-code({_typst_str(str(s.get('text') or ''))})")
        if has_decoded:
            dec_val = str(s.get("decoded_text") or "")
            cells.append(f'wrap-code({_typst_str(dec_val)}, fill: rgb("#065f46"))')
        lines.append(f"  {', '.join(cells)},")
    lines.append(")")
    lines.append("")

    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return abs_out


def write_extract_markdown(
    steps: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Motlhala Event Trace Extract",
    subtitle: str = "",
    include_decoded: bool = True,
) -> str:
    """Write a copy-friendly Markdown table report of trace/pinned events."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    has_decoded = include_decoded and any(str(s.get("decoded_text") or "").strip() for s in steps)
    has_mitre = any(s.get("mitre_attack") or str(s.get("mitre_techniques") or "").strip() for s in steps)
    lines: List[str] = [f"# {title}", ""]
    if subtitle:
        lines.extend([subtitle, ""])
    hdr_cols = ["#", "Timestamp", "Host", "Relation", "Severity"]
    sep_cols = ["---:", "---", "---", "---", "---"]
    if has_mitre:
        hdr_cols.append("ATT&CK")
        sep_cols.append("---")
    hdr_cols.append("Event / Command")
    sep_cols.append("---")
    if has_decoded:
        hdr_cols.append("Decoded Base64")
        sep_cols.append("---")
    lines.append("| " + " | ".join(hdr_cols) + " |")
    lines.append("| " + " | ".join(sep_cols) + " |")
    for i, s in enumerate(steps, 1):
        row = [
            str(s.get("step_index", i)),
            _md_cell(str(s.get("ts") or "undated"), 40),
            _md_cell(str(s.get("host") or "-"), 40),
            _md_cell(str(s.get("reason") or s.get("stage") or ""), 48),
            _md_cell(str(s.get("severity") or "info"), 16),
        ]
        if has_mitre:
            att_refs = [
                r for r in (s.get("mitre_attack") or [])
                if isinstance(r, dict) and r.get("id") and r.get("url")
            ]
            if att_refs:
                row.append(" ".join(f"[`{r['id']}`]({r['url']})" for r in att_refs))
            else:
                row.append(_md_cell(str(s.get("mitre_techniques") or "-"), 48))
        row.append(f"`{_md_cell(str(s.get('text') or ''), 400)}`")
        if has_decoded:
            dec_val = str(s.get("decoded_text") or "")
            row.append(f"`{_md_cell(dec_val, 400)}`" if dec_val else "-")
        lines.append("| " + " | ".join(row) + " |")
    lines.append("")
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return abs_out


def write_extract_json(
    steps: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Motlhala Event Trace Extract",
    subtitle: str = "",
    include_decoded: bool = True,
) -> str:
    """Write a structured JSON extract of trace/pinned events."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    out_steps: List[Dict[str, object]] = []
    for s in steps:
        if include_decoded:
            out_steps.append(dict(s))
        else:
            out_steps.append({k: v for k, v in s.items() if k != "decoded_text"})
    payload = {"title": title, "subtitle": subtitle, "count": len(out_steps), "steps": out_steps}
    with open(abs_out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return abs_out


# ----------------------------------------------------------------------
# Selective IOC / Entity CSV writer (`--extract` CLI & TUI `i` modal)
# ----------------------------------------------------------------------

IOC_CSV_COLUMNS: Tuple[str, ...] = (
    "ts",
    "ioc_type",
    "ioc_value",
    "ip_scope",
    "source_host",
    "source",
    "severity",
    "rule_id",
    "rule_name",
    "mitre_tactics",
    "mitre_techniques",
    "mitre_urls",
    "chain_ids",
    "first_seen",
    "last_seen",
    "hit_count",
    "event_text",
    "decoded_text",
    "file",
    "line_no",
)

IOC_UNIQUE_CSV_COLUMNS: Tuple[str, ...] = (
    "ioc_type",
    "ioc_value",
    "ip_scope",
    "first_seen",
    "last_seen",
    "hit_count",
    "max_severity",
    "source_hosts",
    "rules",
    "mitre_tactics",
    "mitre_techniques",
    "mitre_urls",
    "chain_ids",
    "sample_event",
    "sample_decoded",
    "sample_file",
    "sample_line_no",
)


def write_iocs_csv(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    unique: bool = False,
    include_decoded: bool = True,
) -> int:
    """Write selective IOC rows (chronological occurrences or unique rollup) to RFC-4180 CSV."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    cols = IOC_UNIQUE_CSV_COLUMNS if unique else IOC_CSV_COLUMNS
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        for r in rows:
            if unique:
                dec = str(r.get("sample_decoded") or "") if include_decoded else ""
                writer.writerow(
                    [
                        str(r.get("ioc_type") or ""),
                        str(r.get("ioc_value") or ""),
                        str(r.get("ip_scope") or ""),
                        str(r.get("first_seen") or ""),
                        str(r.get("last_seen") or ""),
                        r.get("hit_count", 0),
                        str(r.get("max_severity") or "info"),
                        str(r.get("source_hosts") or ""),
                        str(r.get("rules") or ""),
                        str(r.get("mitre_tactics") or ""),
                        str(r.get("mitre_techniques") or ""),
                        str(r.get("mitre_urls") or ""),
                        str(r.get("chain_ids") or ""),
                        str(r.get("sample_event") or ""),
                        dec,
                        str(r.get("sample_file") or ""),
                        r.get("sample_line_no", ""),
                    ]
                )
            else:
                dec = str(r.get("decoded_text") or "") if include_decoded else ""
                writer.writerow(
                    [
                        str(r.get("ts") or ""),
                        str(r.get("ioc_type") or ""),
                        str(r.get("ioc_value") or ""),
                        str(r.get("ip_scope") or ""),
                        str(r.get("source_host") or ""),
                        str(r.get("source") or ""),
                        str(r.get("severity") or "info"),
                        str(r.get("rule_id") or ""),
                        str(r.get("rule_name") or ""),
                        str(r.get("mitre_tactics") or ""),
                        str(r.get("mitre_techniques") or ""),
                        str(r.get("mitre_urls") or ""),
                        str(r.get("chain_ids") or ""),
                        str(r.get("first_seen") or ""),
                        str(r.get("last_seen") or ""),
                        r.get("hit_count", 1),
                        str(r.get("event_text") or ""),
                        dec,
                        str(r.get("file") or ""),
                        r.get("line_no", ""),
                    ]
                )
    return len(rows)
