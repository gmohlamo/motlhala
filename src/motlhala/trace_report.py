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
    "user",
    "source",
    "category",
    "rule_id",
    "rule_name",
    "severity",
    "attribution",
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


def resolve_csv_columns(
    available: Sequence[str],
    columns: Optional[Sequence[str] | str] = None,
) -> Tuple[str, ...]:
    """Validate, deduplicate, and order CSV columns against `available` (case-insensitive)."""
    if columns is None:
        return tuple(available)
    raw_items: List[str] = []
    if isinstance(columns, str):
        raw_items.extend(part.strip() for part in columns.split(",") if part.strip())
    else:
        for item in columns:
            raw_items.extend(part.strip() for part in str(item).split(",") if part.strip())
    if not raw_items:
        return tuple(available)

    canon_map = {col.lower(): col for col in available}
    resolved: List[str] = []
    unknown: List[str] = []
    seen: set[str] = set()
    for name in raw_items:
        key = name.lower()
        if key not in canon_map:
            if name not in unknown:
                unknown.append(name)
            continue
        canon = canon_map[key]
        if canon not in seen:
            seen.add(canon)
            resolved.append(canon)
    if unknown:
        raise ValueError(
            f"Unknown CSV column(s): {', '.join(unknown)}. Valid columns: {', '.join(available)}"
        )
    return tuple(resolved)


def write_trace_csv(
    report: TraceReport,
    out_path: str,
    *,
    columns: Optional[Sequence[str] | str] = None,
    include_mitre: bool = True,
) -> int:
    """Write flat findings CSV compatible with `motlhala log --load` and `motlhala excel`."""
    cols = resolve_csv_columns(CSV_COLUMNS, columns)
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        for f in report.findings:
            row_map: Dict[str, object] = {
                "finding_id": f.finding_id,
                "ts": f.event.ts,
                "hostname": f.event.host,
                "user": f.event.user,
                "source": f.event.source,
                "category": f.category,
                "rule_id": f.rule_id,
                "rule_name": f.rule_name,
                "severity": f.severity,
                "attribution": "analyst_verified" if f.event.verified else "automated",
                "mitre_tactics": mitre_attack.format_attack_tactics(f.tags, category=f.category) if include_mitre else "",
                "mitre_techniques": mitre_attack.format_attack_labeled(f.tags, category=f.category) if include_mitre else "",
                "mitre_urls": mitre_attack.format_attack_urls(f.tags) if include_mitre else "",
                "chain_ids": _join_list(f.chain_ids),
                "chain_roles": _join_list(f.chain_roles),
                "hosts_extracted": _join_list(f.entities.get("hosts", [])),
                "creds_extracted": _join_list(f.entities.get("creds", [])),
                "artifacts_extracted": _join_list(f.entities.get("artifacts", [])),
                "match": f.matched_text,
                "line": f.event.text,
                "file": f.event.file,
                "line_no": f.event.line_no,
            }
            writer.writerow([row_map[c] for c in cols])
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


def _chain_to_typst_call(
    chain: EventChain,
    *,
    include_mitre: bool = True,
    include_decoded: bool = True,
    include_notes: bool = True,
) -> str:
    node_items: List[str] = []
    for n in chain.nodes:
        ent_parts: List[str] = []
        for k in ("hosts", "creds", "artifacts"):
            vals = n.entities.get(k) or []
            if vals:
                ent_parts.append(f"{k}: {', '.join(vals[:5])}")
        ent_str = " | ".join(ent_parts)
        att_refs = mitre_attack.resolve_attack_refs(n.tags, category=n.category) if include_mitre else []
        mitre_items = ", ".join(
            f"(id: {_typst_str(r['id'])}, url: {_typst_str(r['url'])})" for r in att_refs
        )
        mitre_tuple = f"({mitre_items},)" if len(att_refs) == 1 else f"({mitre_items})"
        dec_val = n.event.decoded_text if include_decoded else ""
        note_val = n.event.notes if include_notes else ""
        node_items.append(
            "    (\n"
            f"      step: {n.step_index},\n"
            f"      stage: {_typst_str(n.stage)},\n"
            f"      ts: {_typst_str(n.event.ts or 'undated')},\n"
            f"      host: {_typst_str(n.event.host or '-')},\n"
            f"      user: {_typst_str(n.event.user or '')},\n"
            f"      rule: {_typst_str(n.rule_id)},\n"
            f"      category: {_typst_str(n.category)},\n"
            f"      severity: {_typst_str(n.severity)},\n"
            f"      summary: {_typst_str(n.summary, 140)},\n"
            f"      detail: {_typst_str(n.event.text, 220)},\n"
            f"      decoded: {_typst_str(dec_val, 300)},\n"
            f"      notes: {_typst_str(note_val, 220)},\n"
            f"      entities: {_typst_str(ent_str, 180)},\n"
            f"      verified: {'true' if n.event.verified else 'false'},\n"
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
    include_cards: bool = True,
    include_table: bool = True,
    include_mitre: bool = True,
    include_notes: bool = True,
    include_decoded: bool = True,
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
            "      wrap-long(node.ts + \"  |  host: \" + node.host + if node.user != \"\" { \"  |  user: \" + node.user } else { \"\" } + \"  |  rule: \" + node.rule + \" (\" + node.category + \")\"),",
            "    ),",
            "  )",
            "  if node.mitre.len() > 0 or node.verified {",
            "    body.push(block(inset: 0pt, {",
            "      if node.verified { pill(\"VERIFIED\", rgb(\"#059669\")); h(4pt) }",
            "      for m in node.mitre { link(m.url, pill(m.id, rgb(\"#7c3aed\"))); h(4pt) }",
            "    }))",
            "  }",
            "  body.push(block(breakable: true, width: 100%, fill: rgb(\"#eef2f6\"), radius: 3pt, inset: (x: 6pt, y: 4pt),",
            "    wrap-code(node.detail),",
            "  ))",
            "  if node.decoded != \"\" {",
            "    body.push(block(breakable: true, width: 100%, fill: rgb(\"#ecfdf5\"), stroke: 0.5pt + rgb(\"#10b981\"), radius: 3pt, inset: (x: 6pt, y: 4pt),",
            "      stack(dir: ttb, spacing: 2pt,",
            "        text(size: 6.5pt, weight: \"bold\", fill: rgb(\"#047857\"), \"[B64 DECODED]\"),",
            "        wrap-code(node.decoded),",
            "      )",
            "    ))",
            "  }",
            "  if node.notes != \"\" {",
            "    body.push(block(breakable: true, width: 100%, fill: rgb(\"#f5f3ff\"), stroke: 0.5pt + rgb(\"#7c3aed\"), radius: 3pt, inset: (x: 6pt, y: 4pt),",
            "      stack(dir: ttb, spacing: 2pt,",
            "        text(size: 6.5pt, weight: \"bold\", fill: rgb(\"#6d28d9\"), \"[NOTE]\"),",
            "        text(size: 7.2pt, fill: rgb(\"#4c1d95\"), wrap-long(node.notes)),",
            "      )",
            "    ))",
            "  }",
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

    if include_cards:
        if report.chains:
            lines.append("== Event Chains & Provenance")
            lines.append("")
            for ch in report.chains:
                lines.append(
                    _chain_to_typst_call(
                        ch,
                        include_mitre=include_mitre,
                        include_decoded=include_decoded,
                        include_notes=include_notes,
                    )
                )
        else:
            lines.append("== Event Chains & Provenance")
            lines.append("No multi-step event chains or provenance traces were matched.")
            lines.append("")

    mitre_rows = (
        mitre_attack.summarize_attack_coverage([(f.tags, f.category) for f in report.findings])
        if include_mitre
        else []
    )
    if include_mitre and mitre_rows:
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

    if include_table and report.additional_hosts:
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

    if include_table and report.compromised_creds:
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

    if not include_cards and not include_table and not (include_mitre and mitre_rows):
        lines.append("_Summary only — timeline cards and evidence tables were excluded._")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_typst_diagram(
    report: TraceReport,
    out_path: str,
    *,
    style_path: Optional[str] = None,
    title: Optional[str] = None,
    include_cards: bool = True,
    include_table: bool = True,
    include_mitre: bool = True,
    include_notes: bool = True,
    include_decoded: bool = True,
) -> str:
    """Write the Typst diagram source file to disk."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    eff_style = style_path
    if style_path:
        eff_style = os.path.relpath(os.path.abspath(style_path), start=parent or os.getcwd())
    content = render_typst_diagram(
        report,
        style_path=eff_style,
        title=title,
        include_cards=include_cards,
        include_table=include_table,
        include_mitre=include_mitre,
        include_notes=include_notes,
        include_decoded=include_decoded,
    )
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write(content)
    return abs_out


def compile_typst_file(
    typ_path: str,
    out_format: str = "pdf",
    *,
    out_path: Optional[str] = None,
) -> Tuple[bool, str]:
    """Compile a generated .typ file to PDF/SVG/PNG when `typst` is installed."""
    abs_typ = os.path.abspath(typ_path)
    ext = (out_format or "pdf").lstrip(".").lower()
    if out_path:
        out_file = os.path.abspath(out_path)
        parent = os.path.dirname(out_file)
        if parent:
            os.makedirs(parent, exist_ok=True)
    else:
        stem, _ = os.path.splitext(abs_typ)
        out_file = f"{stem}.{ext}"
    typst_bin = shutil.which("typst")
    if not typst_bin:
        return (
            False,
            f"typst binary not found in PATH; install Typst and run: typst compile --format {ext} {abs_typ} {out_file}",
        )
    proc = subprocess.run(
        [typst_bin, "compile", "--format", ext, abs_typ, out_file],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or f"exit code {proc.returncode}").strip()
        return False, f"typst compile failed: {err}"
    return True, out_file


def render_markdown_report(
    report: TraceReport,
    *,
    title: Optional[str] = None,
    include_cards: bool = True,
    include_table: bool = True,
    include_mitre: bool = True,
    include_notes: bool = True,
    include_decoded: bool = True,
) -> str:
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

    mitre_rows = (
        mitre_attack.summarize_attack_coverage([(f.tags, f.category) for f in report.findings])
        if include_mitre
        else []
    )
    if include_mitre and mitre_rows:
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

    if include_table and report.additional_hosts:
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

    if include_table and report.compromised_creds:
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

    if include_cards or include_table:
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
            if include_table:
                hdr_c = ["Step", "Stage", "Timestamp", "Host", "User", "Rule"]
                sep_c = ["---:", "---", "---", "---", "---", "---"]
                if include_mitre:
                    hdr_c.append("MITRE ATT&CK")
                    sep_c.append("---")
                hdr_c.append("Detail")
                sep_c.append("---")
                if include_notes and any(n.event.notes for n in ch.nodes):
                    hdr_c.append("Notes")
                    sep_c.append("---")
                lines.extend(
                    [
                        "",
                        "| " + " | ".join(hdr_c) + " |",
                        "| " + " | ".join(sep_c) + " |",
                    ]
                )
                has_ch_notes = include_notes and any(n.event.notes for n in ch.nodes)
                for n in ch.nodes:
                    ver_md = " `VERIFIED`" if n.event.verified else ""
                    row_c = [
                        str(n.step_index),
                        f"`{_md_cell(n.stage)}`{ver_md}",
                        _md_cell(n.event.ts or "undated"),
                        _md_cell(n.event.host or "-"),
                        _md_cell(n.event.user or "-", 40),
                        f"`{_md_cell(n.rule_id)}`",
                    ]
                    if include_mitre:
                        row_c.append(mitre_attack.format_attack_markdown(n.tags) or "-")
                    det_txt = _md_cell(n.event.text, 120)
                    if include_decoded and n.event.decoded_text:
                        det_txt += f" [B64: `{_md_cell(n.event.decoded_text, 100)}`]"
                    row_c.append(det_txt)
                    if has_ch_notes:
                        row_c.append(_md_cell(n.event.notes or "-", 80))
                    lines.append("| " + " | ".join(row_c) + " |")
            if include_cards:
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
            else:
                lines.append("")

    if include_table:
        lines.extend(["## Detailed Findings", ""])
        if not report.findings:
            lines.extend(["_No findings matched._", ""])
        else:
            f_hdr = ["ID", "Timestamp", "Host", "User", "Category", "Severity", "Rule"]
            f_sep = ["---", "---", "---", "---", "---", "---", "---"]
            if include_mitre:
                f_hdr.append("MITRE ATT&CK")
                f_sep.append("---")
            f_hdr.extend(["Chains", "Event"])
            f_sep.extend(["---", "---"])
            has_f_notes = include_notes and any(f.event.notes for f in report.findings)
            if has_f_notes:
                f_hdr.append("Notes")
                f_sep.append("---")
            lines.extend(
                [
                    "| " + " | ".join(f_hdr) + " |",
                    "| " + " | ".join(f_sep) + " |",
                ]
            )
            for f in report.findings:
                ver_md = " `VERIFIED`" if f.event.verified else ""
                row_f = [
                    f"`{f.finding_id}`{ver_md}",
                    _md_cell(f.event.ts or "undated"),
                    _md_cell(f.event.host or "-"),
                    _md_cell(f.event.user or "-", 40),
                    f"`{f.category}`",
                    f"`{f.severity}`",
                    f"`{f.rule_id}`",
                ]
                if include_mitre:
                    row_f.append(mitre_attack.format_attack_markdown(f.tags) or "-")
                ev_txt = _md_cell(f.event.text, 120)
                if include_decoded and f.event.decoded_text:
                    ev_txt += f" [B64: `{_md_cell(f.event.decoded_text, 100)}`]"
                row_f.extend([_md_cell(_join_list(f.chain_ids) or "-"), ev_txt])
                if has_f_notes:
                    row_f.append(_md_cell(f.event.notes or "-", 80))
                lines.append("| " + " | ".join(row_f) + " |")
            lines.append("")

    if report.errors:
        lines.extend(["## Input Errors", ""])
        for path, err in report.errors:
            lines.append(f"- `{path}`: {err}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def write_markdown_report(
    report: TraceReport,
    out_path: str,
    *,
    title: Optional[str] = None,
    include_cards: bool = True,
    include_table: bool = True,
    include_mitre: bool = True,
    include_notes: bool = True,
    include_decoded: bool = True,
) -> str:
    """Write Markdown report to disk."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write(
            render_markdown_report(
                report,
                title=title,
                include_cards=include_cards,
                include_table=include_table,
                include_mitre=include_mitre,
                include_notes=include_notes,
                include_decoded=include_decoded,
            )
        )
    return abs_out


def write_trace_json(
    report: TraceReport,
    out_path: str,
    *,
    include_mitre: bool = True,
) -> str:
    """Write structured JSON trace report to disk."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    chains_out: List[Dict[str, object]] = []
    for ch in report.chains:
        nodes_out: List[Dict[str, object]] = []
        for n in ch.nodes:
            nd: Dict[str, object] = {
                "step_index": n.step_index,
                "stage": n.stage,
                "event_id": n.event.event_id,
                "ts": n.event.ts,
                "host": n.event.host,
                "user": n.event.user,
                "category": n.category,
                "rule_id": n.rule_id,
                "severity": n.severity,
                "summary": n.summary,
                "matched_text": n.matched_text,
                "line": n.event.text,
                "file": n.event.file,
                "line_no": n.event.line_no,
                "entities": n.entities,
            }
            if include_mitre:
                nd["mitre_attack"] = mitre_attack.resolve_attack_refs(n.tags, category=n.category)
            nodes_out.append(nd)
        chains_out.append(
            {
                "chain_id": ch.chain_id,
                "kind": ch.kind,
                "title": ch.title,
                "description": ch.description,
                "severity": ch.severity,
                "host": ch.host,
                "target": ch.target,
                "tags": list(ch.tags),
                "nodes": nodes_out,
            }
        )
    findings_out: List[Dict[str, object]] = []
    for f in report.findings:
        fd: Dict[str, object] = {
            "finding_id": f.finding_id,
            "event_id": f.event.event_id,
            "ts": f.event.ts,
            "host": f.event.host,
            "user": f.event.user,
            "source": f.event.source,
            "category": f.category,
            "rule_id": f.rule_id,
            "rule_name": f.rule_name,
            "severity": f.severity,
            "verified": bool(f.event.verified),
            "verified_at": f.event.verified_at,
            "matched_text": f.matched_text,
            "tags": list(f.tags),
            "entities": f.entities,
            "chain_ids": f.chain_ids,
            "chain_roles": f.chain_roles,
            "line": f.event.text,
            "file": f.event.file,
            "line_no": f.event.line_no,
        }
        if include_mitre:
            fd["mitre_attack"] = mitre_attack.resolve_attack_refs(f.tags, category=f.category)
        findings_out.append(fd)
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
        "chains": chains_out,
        "findings": findings_out,
        "errors": [{"path": p, "error": e} for p, e in report.errors],
    }
    if include_mitre:
        payload["mitre_summary"] = mitre_attack.summarize_attack_coverage(
            [(f.tags, f.category) for f in report.findings]
        )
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
    "user",
    "source",
    "severity",
    "attribution",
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
    include_mitre: bool = True,
    include_notes: bool = True,
    columns: Optional[Sequence[str] | str] = None,
) -> int:
    """Write a clean RFC-4180 CSV of trace/pinned events with full untruncated event_text and decoded Base64."""
    cols = resolve_csv_columns(EXTRACT_CSV_COLUMNS, columns)
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        for idx, s in enumerate(steps, 1):
            row_map: Dict[str, object] = {
                "step": s.get("step_index", idx),
                "relation": str(s.get("reason") or s.get("stage") or ""),
                "ts": str(s.get("ts") or ""),
                "host": str(s.get("host") or ""),
                "user": str(s.get("user") or ""),
                "source": str(s.get("source") or ""),
                "severity": str(s.get("severity") or "info"),
                "attribution": "analyst_verified" if s.get("verified") else "automated",
                "rule": str(s.get("rule_name") or ""),
                "mitre_tactics": str(s.get("mitre_tactics") or "") if include_mitre else "",
                "mitre_techniques": str(s.get("mitre_techniques") or "") if include_mitre else "",
                "mitre_urls": str(s.get("mitre_urls") or "") if include_mitre else "",
                "entities": str(s.get("entities") or ""),
                "event_text": str(s.get("text") or ""),
                "decoded_text": str(s.get("decoded_text") or "") if include_decoded else "",
                "file": str(s.get("file") or ""),
                "line_no": s.get("line_no", ""),
                "notes": str(s.get("notes") or "") if include_notes else "",
            }
            writer.writerow([row_map[c] for c in cols])
    return len(steps)


def write_extract_typst(
    steps: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Motlhala Event Trace Extract",
    subtitle: str = "",
    include_decoded: bool = True,
    include_cards: bool = True,
    include_table: bool = True,
    include_mitre: bool = True,
    include_notes: bool = True,
) -> str:
    """Write a pure-native Typst (.typ) report with visual timeline cards and a copyable evidence table."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    has_decoded = include_decoded and any(str(s.get("decoded_text") or "").strip() for s in steps)
    has_mitre = include_mitre and any(
        s.get("mitre_attack") or str(s.get("mitre_techniques") or "").strip() for s in steps
    )
    has_notes = include_notes and any(str(s.get("notes") or "").strip() for s in steps)
    hosts = sorted({str(s.get("host") or "") for s in steps if str(s.get("host") or "").strip()})
    users = sorted({str(s.get("user") or "") for s in steps if str(s.get("user") or "").strip()})
    dated = [str(s.get("ts") or "") for s in steps if str(s.get("ts") or "").strip()]
    span = f"{dated[0]} .. {dated[-1]}" if dated else "undated"
    hosts_lbl = ", ".join(hosts[:6]) + (f" (+{len(hosts) - 6})" if len(hosts) > 6 else "") if hosts else "-"
    users_lbl = ", ".join(users[:6]) + (f" (+{len(users) - 6})" if len(users) > 6 else "") if users else "-"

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
        "#let step-card(step: 1, stage: \"\", reason: \"\", ts: \"\", host: \"\", user: \"\", severity: \"info\", rule: \"\", entities: \"\", detail: \"\", decoded: \"\", notes: \"\", mitre: (), verified: false, is-target: false) = {",
        '  let accent = if is-target { rgb("#dc2626") } else { stage-color(stage) }',
        '  let bg = if is-target { rgb("#fef2f2") } else { rgb("#f8fafc") }',
        "  let body = (",
        "    grid(columns: (auto, 1fr, auto), column-gutter: 6pt, align: horizon,",
        '      pill("#" + str(step) + " " + if is-target { "TARGET EVENT" } else { reason }, accent),',
        '      text(weight: "bold", size: 8.2pt, wrap-long(if rule != "" { rule } else { "Event" })),',
        "      pill(upper(severity), sev-color(severity)),",
        "    ),",
        '    text(size: 7.4pt, fill: rgb("#475569"), wrap-long(ts + "  |  host: " + host + if user != "" { "  |  user: " + user } else { "" } + if entities != "" { "  |  entities: " + entities } else { "" })),',
        "  )",
        "  if mitre.len() > 0 or verified {",
        "    body.push(block(inset: 0pt, {",
        '      if verified { pill("VERIFIED", rgb("#059669")); h(4pt) }',
        '      for m in mitre { link(m.url, pill(m.id, rgb("#7c3aed"))); h(4pt) }',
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
        '  if notes != "" {',
        '    body.push(block(breakable: true, width: 100%, fill: rgb("#f5f3ff"), stroke: 0.5pt + rgb("#7c3aed"), radius: 3pt, inset: (x: 6pt, y: 4pt),',
        "      stack(dir: ttb, spacing: 2pt,",
        '        text(size: 6.5pt, weight: "bold", fill: rgb("#6d28d9"), "[NOTE]"),',
        '        text(size: 7.2pt, fill: rgb("#4c1d95"), wrap-long(notes)),',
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
            "#grid(columns: (0.7fr, 1.2fr, 1fr, 1.6fr), column-gutter: 6pt,",
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt, stack(dir: ttb, spacing: 2pt, text(size: 7pt, fill: rgb("#64748b"), "Steps"), strong({_typst_str(str(len(steps)))}))),',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt, stack(dir: ttb, spacing: 2pt, text(size: 7pt, fill: rgb("#64748b"), "Hosts"), strong({_typst_str(hosts_lbl)}))),',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt, stack(dir: ttb, spacing: 2pt, text(size: 7pt, fill: rgb("#64748b"), "Users"), strong({_typst_str(users_lbl)}))),',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt, stack(dir: ttb, spacing: 2pt, text(size: 7pt, fill: rgb("#64748b"), "Time Span"), strong({_typst_str(span)}))),',
            ")",
            "",
        ]
    )
    if include_cards:
        lines.extend(["== Chronological Trace", ""])
        for i, s in enumerate(steps):
            is_tgt = bool(s.get("is_target"))
            dec_val = str(s.get("decoded_text") or "") if include_decoded else ""
            note_val = str(s.get("notes") or "") if include_notes else ""
            if include_mitre:
                att_refs = s.get("mitre_attack") or []
                mitre_items = ", ".join(
                    f"(id: {_typst_str(str(r.get('id') or ''))}, url: {_typst_str(str(r.get('url') or ''))})"
                    for r in att_refs
                    if isinstance(r, dict) and r.get("id") and r.get("url")
                )
                valid_att_cnt = sum(
                    1 for r in att_refs if isinstance(r, dict) and r.get("id") and r.get("url")
                )
                mitre_tuple = f"({mitre_items},)" if valid_att_cnt == 1 else f"({mitre_items})"
            else:
                mitre_tuple = "()"
            lines.append(
                "#step-card("
                f"step: {s.get('step_index', i + 1)}, "
                f"stage: {_typst_str(str(s.get('stage') or ''))}, "
                f"reason: {_typst_str(str(s.get('reason') or s.get('stage') or ''))}, "
                f"ts: {_typst_str(str(s.get('ts') or 'undated'))}, "
                f"host: {_typst_str(str(s.get('host') or '-'))}, "
                f"user: {_typst_str(str(s.get('user') or ''))}, "
                f"severity: {_typst_str(str(s.get('severity') or 'info'))}, "
                f"rule: {_typst_str(str(s.get('rule_name') or ''), 120)}, "
                f"entities: {_typst_str(str(s.get('entities') or ''), 140)}, "
                f"detail: {_typst_str(str(s.get('text') or ''))}, "
                f"decoded: {_typst_str(dec_val)}, "
                f"notes: {_typst_str(note_val)}, "
                f"mitre: {mitre_tuple}, "
                f"verified: {'true' if s.get('verified') else 'false'}, "
                f"is-target: {'true' if is_tgt else 'false'}"
                ")"
            )
            if i < len(steps) - 1:
                lines.append("#flow-arrow()")

    if include_table:
        tbl_cols = ["2.2em", "10.5%", "8.5%", "8%", "10.5%"]
        tbl_hdrs = ['strong("#")', 'strong("Timestamp")', 'strong("Host")', 'strong("User")', 'strong("Relation")']
        if has_mitre:
            tbl_cols.append("8.5%")
            tbl_hdrs.append('strong("ATT&CK")')
        tbl_cols.append("1.3fr" if has_decoded else "1fr")
        tbl_hdrs.append('strong("Event / Command")')
        if has_decoded:
            tbl_cols.append("1fr")
            tbl_hdrs.append('strong("Decoded Base64")')
        if has_notes:
            tbl_cols.append("11%")
            tbl_hdrs.append('strong("Notes")')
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
                f"wrap-long({_typst_str(str(s.get('user') or '-'))})",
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
            if has_notes:
                note_val = str(s.get("notes") or "")
                cells.append(f'wrap-long({_typst_str(note_val)})')
            lines.append(f"  {', '.join(cells)},")
        lines.append(")")
        lines.append("")

    if not include_cards and not include_table:
        lines.append("_Summary only — timeline cards and evidence table were excluded._")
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
    include_cards: bool = True,
    include_table: bool = True,
    include_mitre: bool = True,
    include_notes: bool = True,
) -> str:
    """Write a copy-friendly Markdown report of trace/pinned events."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    has_decoded = include_decoded and any(str(s.get("decoded_text") or "").strip() for s in steps)
    has_mitre = include_mitre and any(
        s.get("mitre_attack") or str(s.get("mitre_techniques") or "").strip() for s in steps
    )
    has_notes = include_notes and any(str(s.get("notes") or "").strip() for s in steps)
    lines: List[str] = [f"# {title}", ""]
    if subtitle:
        lines.extend([subtitle, ""])
    if include_cards and not include_table:
        lines.extend(["## Chronological Trace", ""])
        for i, s in enumerate(steps, 1):
            step_no = s.get("step_index", i)
            reason = str(s.get("reason") or s.get("stage") or "Event")
            if s.get("is_target"):
                reason = "TARGET EVENT"
            ver_md = " `VERIFIED`" if s.get("verified") else ""
            lines.extend([f"### #{step_no} — {reason}{ver_md}", ""])
            meta = (
                f"- **Time**: `{s.get('ts') or 'undated'}` | "
                f"**Host**: `{s.get('host') or '-'}` | "
                f"**User**: `{s.get('user') or '-'}` | "
                f"**Severity**: `{s.get('severity') or 'info'}`"
            )
            if s.get("rule_name"):
                meta += f" | **Rule**: {s.get('rule_name')}"
            lines.append(meta)
            if include_mitre:
                att_refs = [
                    r for r in (s.get("mitre_attack") or [])
                    if isinstance(r, dict) and r.get("id") and r.get("url")
                ]
                if att_refs:
                    links = " ".join(f"[`{r['id']}`]({r['url']})" for r in att_refs)
                    lines.append(f"- **MITRE ATT&CK**: {links}")
                elif str(s.get("mitre_techniques") or "").strip():
                    lines.append(f"- **MITRE ATT&CK**: `{s.get('mitre_techniques')}`")
            lines.extend(["", "```text", str(s.get("text") or ""), "```", ""])
            if include_decoded and str(s.get("decoded_text") or "").strip():
                lines.extend(["**Decoded Base64:**", "", "```text", str(s.get("decoded_text") or ""), "```", ""])
            if include_notes and str(s.get("notes") or "").strip():
                lines.extend([f"> **Note:** {str(s.get('notes') or '')}", ""])
    elif include_table:
        hdr_cols = ["#", "Timestamp", "Host", "User", "Relation", "Severity"]
        sep_cols = ["---:", "---", "---", "---", "---", "---"]
        if has_mitre:
            hdr_cols.append("ATT&CK")
            sep_cols.append("---")
        hdr_cols.append("Event / Command")
        sep_cols.append("---")
        if has_decoded:
            hdr_cols.append("Decoded Base64")
            sep_cols.append("---")
        if has_notes:
            hdr_cols.append("Notes")
            sep_cols.append("---")
        lines.append("| " + " | ".join(hdr_cols) + " |")
        lines.append("| " + " | ".join(sep_cols) + " |")
        for i, s in enumerate(steps, 1):
            rel_md = _md_cell(str(s.get("reason") or s.get("stage") or ""), 48)
            if s.get("verified"):
                rel_md += " **[VERIFIED]**"
            row = [
                str(s.get("step_index", i)),
                _md_cell(str(s.get("ts") or "undated"), 40),
                _md_cell(str(s.get("host") or "-"), 40),
                _md_cell(str(s.get("user") or "-"), 40),
                rel_md,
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
            if has_notes:
                row.append(_md_cell(str(s.get("notes") or "-"), 120))
            lines.append("| " + " | ".join(row) + " |")
        lines.append("")
    else:
        lines.extend([f"_Summary only ({len(steps)} step(s)) — timeline cards and evidence table were excluded._", ""])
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
    include_mitre: bool = True,
    include_notes: bool = True,
) -> str:
    """Write a structured JSON extract of trace/pinned events."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    omit_keys: set[str] = set()
    if not include_decoded:
        omit_keys.add("decoded_text")
    if not include_mitre:
        omit_keys.update({"mitre_tactics", "mitre_techniques", "mitre_urls", "mitre_attack"})
    if not include_notes:
        omit_keys.add("notes")
    out_steps: List[Dict[str, object]] = []
    for s in steps:
        if omit_keys:
            out_steps.append({k: v for k, v in s.items() if k not in omit_keys})
        else:
            out_steps.append(dict(s))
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
    "user",
    "source",
    "severity",
    "attribution",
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
    "attribution",
    "source_hosts",
    "users",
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


ENDPOINTS_CSV_COLUMNS: Tuple[str, ...] = (
    "ts",
    "source_host",
    "endpoint",
    "ports",
    "protocol",
    "command_used",
    "credentials",
    "source_os",
    "user",
    "endpoint_type",
    "ip_scope",
    "via_loop",
    "loop_kind",
    "estimated_targets",
    "severity",
    "alert_tag",
    "attribution",
    "mitre_techniques",
    "command",
    "source",
    "file",
    "line_no",
)

ENDPOINTS_UNIQUE_CSV_COLUMNS: Tuple[str, ...] = (
    "source_host",
    "endpoint",
    "ports",
    "protocols",
    "commands_used",
    "credentials",
    "source_os",
    "endpoint_type",
    "ip_scope",
    "first_seen",
    "last_seen",
    "hit_count",
    "via_loop",
    "users",
    "max_severity",
    "alert_tags",
    "attribution",
    "mitre_techniques",
    "sample_command",
    "sample_file",
    "sample_line_no",
)

CREDENTIALS_CSV_COLUMNS: Tuple[str, ...] = (
    "ts",
    "username",
    "obfuscated_password",
    "where_seen",
    "cred_kind",
    "source_host",
    "source",
    "file",
    "line_no",
    "command",
)

CREDENTIALS_UNIQUE_CSV_COLUMNS: Tuple[str, ...] = (
    "first_seen",
    "last_seen",
    "hit_count",
    "username",
    "obfuscated_password",
    "where_seen",
    "cred_kind",
    "source_host",
    "sample_command",
)


CSV_COLUMN_SCHEMAS: Dict[str, Tuple[str, ...]] = {
    "trace": CSV_COLUMNS,
    "case": CSV_COLUMNS,
    "extract": EXTRACT_CSV_COLUMNS,
    "ioc": IOC_CSV_COLUMNS,
    "ioc_unique": IOC_UNIQUE_CSV_COLUMNS,
    "endpoints": ENDPOINTS_CSV_COLUMNS,
    "endpoints_unique": ENDPOINTS_UNIQUE_CSV_COLUMNS,
    "credentials": CREDENTIALS_CSV_COLUMNS,
    "credentials_unique": CREDENTIALS_UNIQUE_CSV_COLUMNS,
}


def write_iocs_csv(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    unique: bool = False,
    include_decoded: bool = True,
    columns: Optional[Sequence[str] | str] = None,
) -> int:
    """Write selective IOC rows (chronological occurrences or unique rollup) to RFC-4180 CSV."""
    base_cols = IOC_UNIQUE_CSV_COLUMNS if unique else IOC_CSV_COLUMNS
    cols = resolve_csv_columns(base_cols, columns)
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        for r in rows:
            if unique:
                row_map: Dict[str, object] = {
                    "ioc_type": str(r.get("ioc_type") or ""),
                    "ioc_value": str(r.get("ioc_value") or ""),
                    "ip_scope": str(r.get("ip_scope") or ""),
                    "first_seen": str(r.get("first_seen") or ""),
                    "last_seen": str(r.get("last_seen") or ""),
                    "hit_count": r.get("hit_count", 0),
                    "max_severity": str(r.get("max_severity") or "info"),
                    "attribution": str(r.get("attribution") or "automated"),
                    "source_hosts": str(r.get("source_hosts") or ""),
                    "users": str(r.get("users") or ""),
                    "rules": str(r.get("rules") or ""),
                    "mitre_tactics": str(r.get("mitre_tactics") or ""),
                    "mitre_techniques": str(r.get("mitre_techniques") or ""),
                    "mitre_urls": str(r.get("mitre_urls") or ""),
                    "chain_ids": str(r.get("chain_ids") or ""),
                    "sample_event": str(r.get("sample_event") or ""),
                    "sample_decoded": str(r.get("sample_decoded") or "") if include_decoded else "",
                    "sample_file": str(r.get("sample_file") or ""),
                    "sample_line_no": r.get("sample_line_no", ""),
                }
            else:
                row_map = {
                    "ts": str(r.get("ts") or ""),
                    "ioc_type": str(r.get("ioc_type") or ""),
                    "ioc_value": str(r.get("ioc_value") or ""),
                    "ip_scope": str(r.get("ip_scope") or ""),
                    "source_host": str(r.get("source_host") or ""),
                    "user": str(r.get("user") or ""),
                    "source": str(r.get("source") or ""),
                    "severity": str(r.get("severity") or "info"),
                    "attribution": str(r.get("attribution") or "automated"),
                    "rule_id": str(r.get("rule_id") or ""),
                    "rule_name": str(r.get("rule_name") or ""),
                    "mitre_tactics": str(r.get("mitre_tactics") or ""),
                    "mitre_techniques": str(r.get("mitre_techniques") or ""),
                    "mitre_urls": str(r.get("mitre_urls") or ""),
                    "chain_ids": str(r.get("chain_ids") or ""),
                    "first_seen": str(r.get("first_seen") or ""),
                    "last_seen": str(r.get("last_seen") or ""),
                    "hit_count": r.get("hit_count", 1),
                    "event_text": str(r.get("event_text") or ""),
                    "decoded_text": str(r.get("decoded_text") or "") if include_decoded else "",
                    "file": str(r.get("file") or ""),
                    "line_no": r.get("line_no", ""),
                }
            writer.writerow([row_map[c] for c in cols])
    return len(rows)


# ----------------------------------------------------------------------
# Contacted Endpoints Scope writers (connections + programmatic loops)
# ----------------------------------------------------------------------

def _endpoints_summary_stats(rows: Sequence[Dict[str, object]], *, unique: bool = False) -> Dict[str, int]:
    ep_set = {str(r.get("endpoint") or "").lower() for r in rows if r.get("endpoint")}
    int_cnt = sum(1 for r in rows if str(r.get("ip_scope") or "").lower() == "internal")
    ext_cnt = sum(1 for r in rows if str(r.get("ip_scope") or "").lower() == "internet")
    loop_cnt = sum(1 for r in rows if str(r.get("via_loop") or "").lower() == "yes")
    return {
        "rows": len(rows),
        "unique_endpoints": len(ep_set),
        "internal": int_cnt,
        "internet": ext_cnt,
        "via_loop": loop_cnt,
    }


def write_endpoints_csv(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    unique: bool = False,
    columns: Optional[Sequence[str] | str] = None,
) -> int:
    """Write contacted endpoints (chronological or unique scope rollup) to RFC-4180 CSV."""
    base_cols = ENDPOINTS_UNIQUE_CSV_COLUMNS if unique else ENDPOINTS_CSV_COLUMNS
    cols = resolve_csv_columns(base_cols, columns)
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        for r in rows:
            writer.writerow(["" if r.get(c) is None else r.get(c, "") for c in cols])
    return len(rows)


def write_endpoints_json(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Contacted Endpoints Scope",
    subtitle: str = "",
    unique: bool = False,
) -> str:
    """Write contacted endpoints JSON, omitting empty optional fields cleanly."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    keep_always = {"endpoint", "command"} if not unique else {"endpoint", "sample_command"}
    cleaned: List[Dict[str, object]] = []
    for r in rows:
        item: Dict[str, object] = {}
        for k, v in r.items():
            if k in keep_always or (v is not None and v != ""):
                item[k] = v
        cleaned.append(item)
    payload = {
        "title": title,
        "subtitle": subtitle,
        "unique": bool(unique),
        "count": len(cleaned),
        "endpoints": cleaned,
    }
    with open(abs_out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return abs_out


def write_endpoints_markdown(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Contacted Endpoints Scope",
    subtitle: str = "",
    unique: bool = False,
) -> str:
    """Write contacted endpoints scope table in Markdown, omitting completely empty optional columns."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    st = _endpoints_summary_stats(rows, unique=unique)
    has_ports = any(str(r.get("ports") or "").strip() for r in rows)
    has_creds = any(str(r.get("credentials") or "").strip() for r in rows)

    lines: List[str] = [f"# {title}", ""]
    if subtitle:
        lines.extend([subtitle, ""])
    lines.extend(
        [
            f"- **Rows**: {st['rows']} | **Unique Endpoints**: {st['unique_endpoints']} | "
            f"**Internal**: {st['internal']} | **Internet**: {st['internet']} | **Via Loop**: {st['via_loop']}",
            "",
        ]
    )
    if not rows:
        lines.append("_No contacted network endpoints detected._\n")
    else:
        hdr = ["Window" if unique else "Time", "Source Host", "Target Host"]
        sep = ["---", "---", "---"]
        if has_ports:
            hdr.append("Target Port")
            sep.append("---")
        hdr.extend(["Protocol", "Command Used"])
        sep.extend(["---", "---"])
        if has_creds:
            hdr.append("Credentials")
            sep.append("---")
        if unique:
            hdr.append("Hits")
            sep.append("---:")
        lines.append("| " + " | ".join(hdr) + " |")
        lines.append("| " + " | ".join(sep) + " |")
        for r in rows:
            time_cell = (
                f"{r.get('first_seen') or 'undated'} .. {r.get('last_seen') or 'undated'}"
                if unique
                else str(r.get("ts") or "undated")
            )
            cells = [
                _md_cell(time_cell, 44),
                _md_cell(str(r.get("source_host") or "-"), 32),
                f"`{_md_cell(str(r.get('endpoint') or ''), 120)}`",
            ]
            if has_ports:
                cells.append(_md_cell(str(r.get("ports") or "-"), 24))
            cells.append(_md_cell(str(r.get("protocols" if unique else "protocol") or "-"), 24))
            cmd_used_val = str(r.get("commands_used" if unique else "command_used") or "-")
            cells.append(f"`{_md_cell(cmd_used_val, 36)}`")
            if has_creds:
                cells.append(f"`{_md_cell(str(r.get('credentials') or '-'), 80)}`")
            if unique:
                cells.append(str(r.get("hit_count", 1)))
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return abs_out


def write_endpoints_typst(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Contacted Endpoints Scope",
    subtitle: str = "",
    unique: bool = False,
) -> str:
    """Write a landscape pure-native Typst contacted endpoints scope report."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    st = _endpoints_summary_stats(rows, unique=unique)
    has_ports = any(str(r.get("ports") or "").strip() for r in rows)
    has_creds = any(str(r.get("credentials") or "").strip() for r in rows)

    lines: List[str] = [
        "// Generated by motlhala trace (contacted endpoints scope report)",
        '#set page(paper: "a4", flipped: true, margin: 1.0cm, fill: rgb("#ffffff"), footer: align(right, text(size: 7pt, fill: rgb("#64748b"), context [Page #counter(page).display("1 / 1", both: true)])))',
        '#set text(font: "Liberation Sans", size: 7.4pt, fill: rgb("#0f172a"), hyphenate: false)',
        r'#let wrap-long(s) = s.replace(regex("[^\\s]{14,}"), m => m.text.clusters().join(sym.zws))',
        '#let wrap-code(s) = text(font: "Liberation Mono", size: 6.4pt, wrap-long(s))',
        "",
        f"#heading(level: 1, {_typst_str(title)})",
    ]
    if subtitle:
        lines.append(f'#text(size: 7.6pt, fill: rgb("#475569"), {_typst_str(subtitle)})')
    lines.extend(
        [
            "#v(6pt)",
            "#grid(columns: (1fr, 1fr, 1fr, 1fr, 1fr), column-gutter: 6pt,",
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt)[#text(size: 6.8pt, fill: rgb("#475569"))[Rows]\\ *{st["rows"]}*],',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt)[#text(size: 6.8pt, fill: rgb("#475569"))[Unique Endpoints]\\ *{st["unique_endpoints"]}*],',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt)[#text(size: 6.8pt, fill: rgb("#475569"))[Internal]\\ *{st["internal"]}*],',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt)[#text(size: 6.8pt, fill: rgb("#475569"))[Internet]\\ *{st["internet"]}*],',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt)[#text(size: 6.8pt, fill: rgb("#475569"))[Via Loop]\\ *{st["via_loop"]}*],',
            ")",
            "#v(8pt)",
        ]
    )
    if not rows:
        lines.append("_No contacted network endpoints detected._")
    else:
        col_widths = ["13%" if unique else "12%", "11%", "1fr"]
        hdrs = [
            f'strong({"Window" if unique else "Time"!r})'.replace("'", '"'),
            'strong("Source Host")',
            'strong("Target Host")',
        ]
        if has_ports:
            col_widths.append("9%")
            hdrs.append('strong("Target Port")')
        col_widths.extend(["9%", "12%"])
        hdrs.extend(['strong("Protocol")', 'strong("Command Used")'])
        if has_creds:
            col_widths.append("20%")
            hdrs.append('strong("Credentials")')
        if unique:
            col_widths.append("5%")
            hdrs.append('strong("Hits")')
        lines.extend(
            [
                "#table(",
                f"  columns: ({', '.join(col_widths)}),",
                "  align: top,",
                "  inset: (x: 4pt, y: 3.5pt),",
                '  stroke: 0.5pt + rgb("#cbd5e1"),',
                '  fill: (_, y) => if y == 0 { rgb("#e2e8f0") } else if calc.odd(y) { rgb("#f8fafc") } else { none },',
                f"  table.header({', '.join(hdrs)}),",
            ]
        )
        for r in rows:
            time_cell = (
                f"{r.get('first_seen') or 'undated'} .. {r.get('last_seen') or 'undated'}"
                if unique
                else str(r.get("ts") or "undated")
            )
            cells = [
                f"wrap-long({_typst_str(time_cell)})",
                f"wrap-long({_typst_str(str(r.get('source_host') or '-'))})",
                f"wrap-code({_typst_str(str(r.get('endpoint') or ''))})",
            ]
            if has_ports:
                cells.append(f"wrap-long({_typst_str(str(r.get('ports') or '-'))})")
            cells.append(f"wrap-long({_typst_str(str(r.get('protocols' if unique else 'protocol') or '-'))})")
            cmd_used_val = str(r.get("commands_used" if unique else "command_used") or "-")
            cells.append(f"wrap-code({_typst_str(cmd_used_val)})")
            if has_creds:
                cells.append(f"wrap-code({_typst_str(str(r.get('credentials') or '-'))})")
            if unique:
                cells.append(_typst_str(str(r.get("hit_count", 1))))
            lines.append(f"  {', '.join(cells)},")
        lines.append(")")
    lines.append("")
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return abs_out


# ----------------------------------------------------------------------
# Credentials Scope writers
# ----------------------------------------------------------------------

def write_credentials_csv(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    unique: bool = False,
    columns: Optional[Sequence[str] | str] = None,
) -> int:
    """Write credentials scope rows (chronological or unique rollup) to RFC-4180 CSV."""
    base_cols = CREDENTIALS_UNIQUE_CSV_COLUMNS if unique else CREDENTIALS_CSV_COLUMNS
    cols = resolve_csv_columns(base_cols, columns)
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_out, "w", encoding="utf-8", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(cols)
        for r in rows:
            writer.writerow(["" if r.get(c) is None else r.get(c, "") for c in cols])
    return len(rows)


def write_credentials_json(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Credentials Scope",
    subtitle: str = "",
    unique: bool = False,
) -> str:
    """Write credentials scope JSON, omitting empty optional fields (e.g. obfuscated_password on file-only rows)."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    keep_always = {"username", "where_seen"}
    cleaned: List[Dict[str, object]] = []
    for r in rows:
        item: Dict[str, object] = {}
        for k, v in r.items():
            if k in keep_always or (v is not None and v != ""):
                item[k] = v
        cleaned.append(item)
    payload = {
        "title": title,
        "subtitle": subtitle,
        "unique": bool(unique),
        "count": len(cleaned),
        "credentials": cleaned,
    }
    with open(abs_out, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)
    return abs_out


def write_credentials_markdown(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Credentials Scope",
    subtitle: str = "",
    unique: bool = False,
) -> str:
    """Write credentials scope table in Markdown."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    lines: List[str] = [f"# {title}", ""]
    if subtitle:
        lines.extend([subtitle, ""])
    file_only_cnt = sum(1 for r in rows if str(r.get("cred_kind") or "") in ("cred_file", "key_file", "ticket_file"))
    lines.extend(
        [
            f"- **Rows**: {len(rows)} | **File / Key / Ticket References**: {file_only_cnt}",
            "",
        ]
    )
    if not rows:
        lines.append("_No credential indicators detected._\n")
    else:
        hdr = ["Window" if unique else "Time", "Username", "Obfuscated Password"]
        sep = ["---", "---", "---"]
        if unique:
            hdr.append("Hits")
            sep.append("---:")
        hdr.append("Where Seen")
        sep.append("---")
        lines.append("| " + " | ".join(hdr) + " |")
        lines.append("| " + " | ".join(sep) + " |")
        for r in rows:
            time_cell = (
                f"{r.get('first_seen') or 'undated'} .. {r.get('last_seen') or 'undated'}"
                if unique
                else str(r.get("ts") or "undated")
            )
            obf = str(r.get("obfuscated_password") or "")
            cells = [
                _md_cell(time_cell, 44),
                f"`{_md_cell(str(r.get('username') or '-'), 64)}`",
                f"`{_md_cell(obf, 48)}`" if obf else "-",
            ]
            if unique:
                cells.append(str(r.get("hit_count", 1)))
            cells.append(_md_cell(str(r.get("where_seen") or "-"), 200))
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return abs_out


def write_credentials_typst(
    rows: Sequence[Dict[str, object]],
    out_path: str,
    *,
    title: str = "Credentials Scope",
    subtitle: str = "",
    unique: bool = False,
) -> str:
    """Write a landscape pure-native Typst credentials scope report."""
    abs_out = os.path.abspath(out_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)
    file_only_cnt = sum(1 for r in rows if str(r.get("cred_kind") or "") in ("cred_file", "key_file", "ticket_file"))
    lines: List[str] = [
        "// Generated by motlhala trace (credentials scope report)",
        '#set page(paper: "a4", flipped: true, margin: 1.0cm, fill: rgb("#ffffff"), footer: align(right, text(size: 7pt, fill: rgb("#64748b"), context [Page #counter(page).display("1 / 1", both: true)])))',
        '#set text(font: "Liberation Sans", size: 7.4pt, fill: rgb("#0f172a"), hyphenate: false)',
        r'#let wrap-long(s) = s.replace(regex("[^\\s]{14,}"), m => m.text.clusters().join(sym.zws))',
        '#let wrap-code(s) = text(font: "Liberation Mono", size: 6.4pt, wrap-long(s))',
        "",
        f"#heading(level: 1, {_typst_str(title)})",
    ]
    if subtitle:
        lines.append(f'#text(size: 7.6pt, fill: rgb("#475569"), {_typst_str(subtitle)})')
    lines.extend(
        [
            "#v(6pt)",
            "#grid(columns: (1fr, 1fr), column-gutter: 6pt,",
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt)[#text(size: 6.8pt, fill: rgb("#475569"))[Rows]\\ *{len(rows)}*],',
            f'  rect(width: 100%, radius: 4pt, fill: rgb("#f8fafc"), stroke: 0.6pt + rgb("#cbd5e1"), inset: 6pt)[#text(size: 6.8pt, fill: rgb("#475569"))[File / Key / Ticket Refs]\\ *{file_only_cnt}*],',
            ")",
            "#v(8pt)",
        ]
    )
    if not rows:
        lines.append("_No credential indicators detected._")
    else:
        col_widths = ["16%" if unique else "13%", "18%", "15%"]
        hdrs = [
            f'strong({"Window" if unique else "Time"!r})'.replace("'", '"'),
            'strong("Username")',
            'strong("Obfuscated Password")',
        ]
        if unique:
            col_widths.append("5%")
            hdrs.append('strong("Hits")')
        col_widths.append("1fr")
        hdrs.append('strong("Where Seen")')
        lines.extend(
            [
                "#table(",
                f"  columns: ({', '.join(col_widths)}),",
                "  align: top,",
                "  inset: (x: 4pt, y: 3.5pt),",
                '  stroke: 0.5pt + rgb("#cbd5e1"),',
                '  fill: (_, y) => if y == 0 { rgb("#e2e8f0") } else if calc.odd(y) { rgb("#f8fafc") } else { none },',
                f"  table.header({', '.join(hdrs)}),",
            ]
        )
        for r in rows:
            time_cell = (
                f"{r.get('first_seen') or 'undated'} .. {r.get('last_seen') or 'undated'}"
                if unique
                else str(r.get("ts") or "undated")
            )
            obf = str(r.get("obfuscated_password") or "")
            cells = [
                f"wrap-long({_typst_str(time_cell)})",
                f"wrap-code({_typst_str(str(r.get('username') or '-'))})",
                f"wrap-code({_typst_str(obf)})" if obf else _typst_str("-"),
            ]
            if unique:
                cells.append(_typst_str(str(r.get("hit_count", 1))))
            cells.append(f"wrap-long({_typst_str(str(r.get('where_seen') or '-'))})")
            lines.append(f"  {', '.join(cells)},")
        lines.append(")")
    lines.append("")
    with open(abs_out, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))
    return abs_out
