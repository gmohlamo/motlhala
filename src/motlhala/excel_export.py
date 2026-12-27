"""Zero-dependency OOXML (.xlsx) exporter converting CSV timelines into host-color-coded Excel workbooks."""

from __future__ import annotations

import argparse
from collections import deque
import colorsys
import csv
from dataclasses import dataclass, field
import os
import re
import sys
from typing import Callable, Deque, Dict, Iterable, Iterator, List, Optional, Sequence, Tuple
from xml.sax.saxutils import escape as _sax_escape
import zipfile

try:
    csv.field_size_limit(min(sys.maxsize, 100 * 1024 * 1024))
except OverflowError:
    pass

MAX_EXCEL_ROWS = 1_048_576
MAX_EXCEL_COLS = 16_384
MAX_EXCEL_CELL_CHARS = 32_767

RE_XML_INVALID = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff]")
RE_CLEAN_INT = re.compile(r"^[+-]?(?:0|[1-9]\d{0,14})$")
RE_HEX6 = re.compile(r"^#?([0-9a-fA-F]{6})$")

HOST_COLUMN_CANDIDATES: Tuple[str, ...] = (
    "hostname",
    "host",
    "devicename",
    "computer",
    "computername",
    "machine",
    "endpoint",
    "server",
    "node",
    "asset",
    "system",
    "workstation",
    "_hostname",
    "host_name",
    "src_host",
    "source_host",
    "dst_host",
)

TS_COLUMN_CANDIDATES: Tuple[str, ...] = (
    "ts",
    "timestamp",
    "timegenerated",
    "eventtime",
    "datetime",
    "time",
    "date",
)

WRAP_COLUMN_NAMES = {
    "line",
    "decoded_line",
    "b64_decoded",
    "parsed_output",
    "message",
    "commandline",
    "processcommandline",
    "context_before",
    "context_after",
    "query",
    "details",
    "description",
    "notes",
    "note",
    "analyst_notes",
    "comment",
    "comments",
}

INT_COLUMN_NAMES = {
    "line_no",
    "b64_count",
    "b64_max_depth",
    "event_index",
    "count",
    "events",
    "rows",
}

HOST_COLOR_PALETTE: Tuple[str, ...] = (
    "DCEEFF",
    "DDF5E5",
    "FFF0D6",
    "EDE2FF",
    "FCE4EC",
    "D9F5F0",
    "FFF9C4",
    "E8F0D8",
    "E3E8FF",
    "FDE6DC",
    "F3E5F5",
    "DCF2FA",
    "F5ECD7",
    "E0F2F1",
    "FFE8EE",
    "E8EAF6",
)


@dataclass
class ExcelExportSummary:
    input_path: str
    output_path: str
    sheet_name: str
    host_column: Optional[str]
    row_count: int
    column_count: int
    host_counts: Dict[str, int] = field(default_factory=dict)
    host_colors: Dict[str, str] = field(default_factory=dict)
    truncated_rows: int = 0
    legend_included: bool = True


def _xml_text(s: str) -> str:
    return _sax_escape(s)


def _xml_attr(s: str) -> str:
    return _sax_escape(s, {'"': "&quot;", "'": "&apos;"})


def _clean_cell_text(val: object) -> str:
    s = "" if val is None else str(val)
    s = RE_XML_INVALID.sub("", s)
    if len(s) > MAX_EXCEL_CELL_CHARS:
        suffix = " ... [truncated]"
        s = s[: MAX_EXCEL_CELL_CHARS - len(suffix)] + suffix
    return s


def _col_letter(col_idx_1based: int) -> str:
    if col_idx_1based < 1:
        raise ValueError(f"Column index must be >= 1, got {col_idx_1based}")
    letters: List[str] = []
    n = col_idx_1based
    while n > 0:
        n, rem = divmod(n - 1, 26)
        letters.append(chr(65 + rem))
    return "".join(reversed(letters))


def _sanitize_sheet_name(name: str, default: str = "Timeline") -> str:
    cleaned = re.sub(r"[:\\/*?\[\]]", "_", (name or "").strip())
    cleaned = cleaned.strip("'")
    if len(cleaned) > 31:
        cleaned = cleaned[:31].rstrip("'")
    return cleaned or default


def _normalize_hex_color(color: str) -> str:
    m = RE_HEX6.match((color or "").strip())
    if not m:
        raise ValueError(f"Invalid hex color {color!r} (expected #RRGGBB or RRGGBB).")
    return m.group(1).upper()


def parse_host_color_specs(specs: Sequence[str]) -> Dict[str, str]:
    """Parse ['HOST=#RRGGBB', ...] into {host_lower: 'RRGGBB'}."""
    out: Dict[str, str] = {}
    for raw in specs:
        if "=" not in raw:
            raise ValueError(f"Invalid --host-color {raw!r}: expected HOST=#RRGGBB.")
        host_part, color_part = raw.split("=", 1)
        host_key = host_part.strip().lower()
        if not host_key:
            raise ValueError(f"Invalid --host-color {raw!r}: empty host name.")
        out[host_key] = _normalize_hex_color(color_part)
    return out


def _generate_pastel_hex(index: int) -> str:
    if 0 <= index < len(HOST_COLOR_PALETTE):
        return HOST_COLOR_PALETTE[index]
    hue = ((index - len(HOST_COLOR_PALETTE)) * 0.618033988749895) % 1.0
    r, g, b = colorsys.hls_to_rgb(hue, 0.90, 0.60)
    return f"{round(r * 255):02X}{round(g * 255):02X}{round(b * 255):02X}"


def _detect_column_index(
    headers: Sequence[str],
    explicit_col: Optional[str],
    candidates: Sequence[str],
) -> Optional[int]:
    low_map = {h.strip().lower(): i for i, h in enumerate(headers) if h.strip()}
    if explicit_col is not None:
        key = explicit_col.strip().lower()
        if key not in low_map:
            raise ValueError(
                f"Column {explicit_col!r} not found in headers: {', '.join(headers)}"
            )
        return low_map[key]
    for cand in candidates:
        if cand in low_map:
            return low_map[cand]
    return None


def _detect_csv_delimiter(csv_path: str, encoding: str = "utf-8-sig") -> str:
    with open(csv_path, "r", encoding=encoding, errors="replace", newline="") as fh:
        first_line = fh.readline(65536)
    tabs = first_line.count("\t")
    commas = first_line.count(",")
    semicolons = first_line.count(";")
    if tabs > commas and commas == 0:
        return "\t"
    if semicolons > commas and commas == 0:
        return ";"
    return ","


def _build_content_types_xml(include_legend: bool) -> str:
    legend_ov = (
        '  <Override PartName="/xl/worksheets/sheet2.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\n'
        if include_legend
        else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">\n'
        '  <Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>\n'
        '  <Default Extension="xml" ContentType="application/xml"/>\n'
        '  <Override PartName="/xl/workbook.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>\n'
        '  <Override PartName="/xl/worksheets/sheet1.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>\n'
        f"{legend_ov}"
        '  <Override PartName="/xl/styles.xml" '
        'ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>\n'
        "</Types>\n"
    )


def _build_root_rels_xml() -> str:
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" '
        'Target="xl/workbook.xml"/>\n'
        "</Relationships>\n"
    )


def _build_workbook_xml(sheet_name: str, legend_name: Optional[str]) -> str:
    legend_el = (
        f'    <sheet name="{_xml_attr(legend_name)}" sheetId="2" r:id="rId2"/>\n'
        if legend_name
        else ""
    )
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">\n'
        "  <sheets>\n"
        f'    <sheet name="{_xml_attr(sheet_name)}" sheetId="1" r:id="rId1"/>\n'
        f"{legend_el}"
        "  </sheets>\n"
        "</workbook>\n"
    )


def _build_workbook_rels_xml(include_legend: bool) -> str:
    if include_legend:
        sheet2_rel = (
            '  <Relationship Id="rId2" '
            'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            'Target="worksheets/sheet2.xml"/>\n'
        )
        style_rid = "rId3"
    else:
        sheet2_rel = ""
        style_rid = "rId2"
    return (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">\n'
        '  <Relationship Id="rId1" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
        'Target="worksheets/sheet1.xml"/>\n'
        f"{sheet2_rel}"
        f'  <Relationship Id="{style_rid}" '
        'Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" '
        'Target="styles.xml"/>\n'
        "</Relationships>\n"
    )


def _build_styles_xml(palette_hex: Sequence[str]) -> str:
    """Build styles.xml with base fills + 3 xf variants (normal, wrap, bold) per host color."""
    fills = [
        '    <fill><patternFill patternType="none"/></fill>',
        '    <fill><patternFill patternType="gray125"/></fill>',
        '    <fill><patternFill patternType="solid"><fgColor rgb="FF1F4E78"/><bgColor indexed="64"/></patternFill></fill>',
        '    <fill><patternFill patternType="solid"><fgColor rgb="FFF6F8FA"/><bgColor indexed="64"/></patternFill></fill>',
    ]
    for hx in palette_hex:
        fills.append(
            f'    <fill><patternFill patternType="solid"><fgColor rgb="FF{hx}"/><bgColor indexed="64"/></patternFill></fill>'
        )

    xfs = [
        '    <xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>',
        '    <xf numFmtId="0" fontId="1" fillId="2" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment horizontal="left" vertical="center"/></xf>',
        '    <xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="0"/></xf>',
        '    <xf numFmtId="0" fontId="0" fillId="3" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>',
    ]
    for idx in range(len(palette_hex)):
        fid = 4 + idx
        xfs.append(
            f'    <xf numFmtId="0" fontId="0" fillId="{fid}" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="0"/></xf>'
        )
        xfs.append(
            f'    <xf numFmtId="0" fontId="0" fillId="{fid}" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf>'
        )
        xfs.append(
            f'    <xf numFmtId="0" fontId="2" fillId="{fid}" borderId="1" xfId="0" applyFont="1" applyFill="1" applyBorder="1" applyAlignment="1"><alignment vertical="top" wrapText="0"/></xf>'
        )

    lines = [
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>',
        '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
        '  <fonts count="3">',
        '    <font><sz val="10"/><name val="Calibri"/><color rgb="FF1F2328"/></font>',
        '    <font><b/><sz val="10"/><name val="Calibri"/><color rgb="FFFFFFFF"/></font>',
        '    <font><b/><sz val="10"/><name val="Calibri"/><color rgb="FF1F2328"/></font>',
        "  </fonts>",
        f'  <fills count="{len(fills)}">',
        *fills,
        "  </fills>",
        '  <borders count="2">',
        "    <border><left/><right/><top/><bottom/><diagonal/></border>",
        "    <border>"
        '<left style="thin"><color rgb="FFD9D9D9"/></left>'
        '<right style="thin"><color rgb="FFD9D9D9"/></right>'
        '<top style="thin"><color rgb="FFD9D9D9"/></top>'
        '<bottom style="thin"><color rgb="FFD9D9D9"/></bottom>'
        "<diagonal/></border>",
        "  </borders>",
        '  <cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>',
        f'  <cellXfs count="{len(xfs)}">',
        *xfs,
        "  </cellXfs>",
        '  <cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles>',
        "</styleSheet>",
    ]
    return "\n".join(lines) + "\n"


def _write_cell_xml(
    out_chunks: List[str],
    col_letter: str,
    row_num: int,
    style_idx: int,
    raw_val: object,
    *,
    numeric: bool = False,
) -> None:
    ref = f"{col_letter}{row_num}"
    s_txt = _clean_cell_text(raw_val)
    if numeric and RE_CLEAN_INT.match(s_txt):
        out_chunks.append(f'<c r="{ref}" s="{style_idx}" t="n"><v>{s_txt.lstrip("+")}</v></c>')
    elif s_txt == "":
        out_chunks.append(f'<c r="{ref}" s="{style_idx}"/>')
    else:
        needs_pres = bool(s_txt) and (s_txt[0].isspace() or s_txt[-1].isspace() or "\n" in s_txt)
        pres = ' xml:space="preserve"' if needs_pres else ""
        out_chunks.append(f'<c r="{ref}" s="{style_idx}" t="inlineStr"><is><t{pres}>{_xml_text(s_txt)}</t></is></c>')


def _write_worksheet_stream(
    fh,
    headers: Sequence[str],
    row_iter_fn: Callable[[], Iterable[Sequence[object]]],
    *,
    col_widths: Sequence[float],
    col_letters: Sequence[str],
    wrap_cols: Sequence[bool],
    int_cols: Sequence[bool],
    host_col_idx: Optional[int],
    host_style_slot: Dict[str, int],
    max_data_rows: int,
    total_rows_with_header: int,
) -> None:
    num_cols = len(headers)
    last_col = col_letters[-1]
    dim_ref = f"A1:{last_col}{max(1, total_rows_with_header)}"

    fh.write(
        (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
            f'  <dimension ref="{dim_ref}"/>\n'
            "  <sheetViews>\n"
            '    <sheetView tabSelected="1" workbookViewId="0">\n'
            '      <pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>\n'
            "    </sheetView>\n"
            "  </sheetViews>\n"
            "  <cols>\n"
        ).encode("utf-8")
    )
    for c_idx, width in enumerate(col_widths, 1):
        fh.write(
            f'    <col min="{c_idx}" max="{c_idx}" width="{width:.2f}" customWidth="1"/>\n'.encode("utf-8")
        )
    fh.write(b"  </cols>\n  <sheetData>\n")

    hdr_chunks = ['    <row r="1" ht="22" customHeight="1">']
    for c_idx, h_name in enumerate(headers):
        _write_cell_xml(hdr_chunks, col_letters[c_idx], 1, 1, h_name, numeric=False)
    hdr_chunks.append("</row>\n")
    fh.write("".join(hdr_chunks).encode("utf-8"))

    written = 0
    for r_vals in row_iter_fn():
        if written >= max_data_rows:
            break
        written += 1
        excel_row = written + 1

        host_key = ""
        if host_col_idx is not None and host_col_idx < len(r_vals):
            host_key = _clean_cell_text(r_vals[host_col_idx]).strip().lower()
        slot = host_style_slot.get(host_key) if host_key else None

        row_chunks = [f'    <row r="{excel_row}">']
        for c_idx in range(num_cols):
            val = r_vals[c_idx] if c_idx < len(r_vals) else ""
            if slot is None:
                st_idx = 3 if wrap_cols[c_idx] else 2
            elif host_col_idx is not None and c_idx == host_col_idx:
                st_idx = 4 + slot * 3 + 2
            elif wrap_cols[c_idx]:
                st_idx = 4 + slot * 3 + 1
            else:
                st_idx = 4 + slot * 3
            _write_cell_xml(row_chunks, col_letters[c_idx], excel_row, st_idx, val, numeric=int_cols[c_idx])
        row_chunks.append("</row>\n")
        fh.write("".join(row_chunks).encode("utf-8"))

    fh.write(
        (
            "  </sheetData>\n"
            f'  <autoFilter ref="{dim_ref}"/>\n'
            "</worksheet>\n"
        ).encode("utf-8")
    )


def _write_legend_sheet_stream(
    fh,
    *,
    host_display: Dict[str, str],
    host_counts: Dict[str, int],
    host_colors: Dict[str, str],
    host_style_slot: Dict[str, int],
    host_first_ts: Dict[str, str],
    host_last_ts: Dict[str, str],
    unassigned_count: int,
    has_ts: bool,
    total_events: int,
) -> None:
    headers = ["Host", "Color", "Events", "Share (%)"] + (
        ["First Timestamp", "Last Timestamp"] if has_ts else []
    )
    widths = [28.0, 12.0, 12.0, 12.0] + ([24.0, 24.0] if has_ts else [])
    for k, disp in host_display.items():
        widths[0] = min(48.0, max(widths[0], len(disp) + 4.0))
        if has_ts:
            widths[4] = min(36.0, max(widths[4], len(host_first_ts.get(k, "")) + 4.0))
            widths[5] = min(36.0, max(widths[5], len(host_last_ts.get(k, "")) + 4.0))

    sorted_hosts = sorted(host_counts.keys(), key=lambda k: (-host_counts[k], host_display[k].lower()))
    legend_rows_n = len(sorted_hosts) + (1 if unassigned_count > 0 else 0)
    col_letters = [_col_letter(i + 1) for i in range(len(headers))]
    dim_ref = f"A1:{col_letters[-1]}{max(1, 1 + legend_rows_n)}"

    fh.write(
        (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">\n'
            f'  <dimension ref="{dim_ref}"/>\n'
            "  <sheetViews>\n"
            '    <sheetView workbookViewId="0">\n'
            '      <pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>\n'
            "    </sheetView>\n"
            "  </sheetViews>\n"
            "  <cols>\n"
        ).encode("utf-8")
    )
    for c_idx, width in enumerate(widths, 1):
        fh.write(f'    <col min="{c_idx}" max="{c_idx}" width="{width:.2f}" customWidth="1"/>\n'.encode("utf-8"))
    fh.write(b"  </cols>\n  <sheetData>\n")

    hdr_chunks = ['    <row r="1" ht="22" customHeight="1">']
    for c_idx, h_name in enumerate(headers):
        _write_cell_xml(hdr_chunks, col_letters[c_idx], 1, 1, h_name, numeric=False)
    hdr_chunks.append("</row>\n")
    fh.write("".join(hdr_chunks).encode("utf-8"))

    row_num = 1
    denom = max(1, total_events)
    for h_key in sorted_hosts:
        row_num += 1
        cnt = host_counts[h_key]
        hx = host_colors[h_key]
        slot = host_style_slot[h_key]
        pct = f"{(cnt / denom) * 100.0:.1f}%"
        vals: List[object] = [host_display[h_key], f"#{hx}", cnt, pct]
        if has_ts:
            vals.extend([host_first_ts.get(h_key, ""), host_last_ts.get(h_key, "")])

        chunks = [f'    <row r="{row_num}">']
        for c_idx, val in enumerate(vals):
            st_idx = (4 + slot * 3 + 2) if c_idx == 0 else (4 + slot * 3)
            _write_cell_xml(chunks, col_letters[c_idx], row_num, st_idx, val, numeric=(c_idx == 2))
        chunks.append("</row>\n")
        fh.write("".join(chunks).encode("utf-8"))

    if unassigned_count > 0:
        row_num += 1
        pct = f"{(unassigned_count / denom) * 100.0:.1f}%"
        vals_u: List[object] = ["(unassigned)", "#F6F8FA", unassigned_count, pct]
        if has_ts:
            vals_u.extend(["", ""])
        chunks = [f'    <row r="{row_num}">']
        for c_idx, val in enumerate(vals_u):
            _write_cell_xml(chunks, col_letters[c_idx], row_num, 2, val, numeric=(c_idx == 2))
        chunks.append("</row>\n")
        fh.write("".join(chunks).encode("utf-8"))

    fh.write(
        (
            "  </sheetData>\n"
            f'  <autoFilter ref="{dim_ref}"/>\n'
            "</worksheet>\n"
        ).encode("utf-8")
    )


def _export_table_to_excel(
    *,
    input_path: str,
    headers: Sequence[str],
    row_iter_fn: Callable[[], Iterable[Sequence[object]]],
    output_path: str,
    host_column: Optional[str],
    ts_column: Optional[str],
    host_colors: Optional[Dict[str, str]],
    sheet_name: str,
    include_legend: bool,
    wrap_text: bool,
) -> ExcelExportSummary:
    if not headers:
        raise ValueError(f"Input CSV {input_path!r} has no header columns.")

    raw_headers = [_clean_cell_text(h) for h in headers[:MAX_EXCEL_COLS]]
    num_cols = len(raw_headers)
    host_col_idx = _detect_column_index(raw_headers, host_column, HOST_COLUMN_CANDIDATES)
    ts_col_idx = _detect_column_index(raw_headers, ts_column, TS_COLUMN_CANDIDATES)

    low_headers = [h.strip().lower() for h in raw_headers]
    wrap_cols = [wrap_text and (lh in WRAP_COLUMN_NAMES) for lh in low_headers]
    int_cols = [lh in INT_COLUMN_NAMES for lh in low_headers]

    widths: List[float] = [max(10.0, min(40.0, float(len(h) + 4))) for h in raw_headers]
    host_order: List[str] = []
    host_display: Dict[str, str] = {}
    host_counts: Dict[str, int] = {}
    host_first_ts: Dict[str, str] = {}
    host_last_ts: Dict[str, str] = {}
    unassigned_count = 0

    max_data_rows = MAX_EXCEL_ROWS - 1
    row_count = 0
    truncated_rows = 0

    for row in row_iter_fn():
        if row_count >= max_data_rows:
            truncated_rows += 1
            continue
        row_count += 1
        for c_idx in range(min(num_cols, len(row))):
            cell_s = _clean_cell_text(row[c_idx])
            if cell_s:
                line_len = max((len(seg) for seg in cell_s.splitlines()), default=0) if wrap_cols[c_idx] else len(cell_s)
                cap = 85.0 if wrap_cols[c_idx] else 45.0
                widths[c_idx] = max(widths[c_idx], min(cap, float(line_len + 3)))

        if host_col_idx is not None:
            raw_host = _clean_cell_text(row[host_col_idx]).strip() if host_col_idx < len(row) else ""
            if raw_host:
                h_key = raw_host.lower()
                if h_key not in host_counts:
                    host_order.append(h_key)
                    host_display[h_key] = raw_host
                    host_counts[h_key] = 0
                host_counts[h_key] += 1
                if ts_col_idx is not None and ts_col_idx < len(row):
                    ts_s = _clean_cell_text(row[ts_col_idx]).strip()
                    if ts_s:
                        prev_f = host_first_ts.get(h_key)
                        prev_l = host_last_ts.get(h_key)
                        if prev_f is None or ts_s < prev_f:
                            host_first_ts[h_key] = ts_s
                        if prev_l is None or ts_s > prev_l:
                            host_last_ts[h_key] = ts_s
            else:
                unassigned_count += 1

    norm_overrides: Dict[str, str] = {}
    if host_colors:
        for k, v in host_colors.items():
            norm_overrides[k.strip().lower()] = _normalize_hex_color(v)

    assigned_colors: Dict[str, str] = {}
    palette_hex: List[str] = []
    hex_to_slot: Dict[str, int] = {}
    host_style_slot: Dict[str, int] = {}

    auto_idx = 0
    used_auto = set(norm_overrides.values())
    for h_key in host_order:
        if h_key in norm_overrides:
            hx = norm_overrides[h_key]
        else:
            while True:
                cand = _generate_pastel_hex(auto_idx)
                auto_idx += 1
                if cand not in used_auto or auto_idx > 512:
                    hx = cand
                    used_auto.add(cand)
                    break
        disp = host_display[h_key]
        assigned_colors[disp] = hx
        if hx not in hex_to_slot:
            hex_to_slot[hx] = len(palette_hex)
            palette_hex.append(hx)
        host_style_slot[h_key] = hex_to_slot[hx]

    main_tab = _sanitize_sheet_name(sheet_name, default="Timeline")
    legend_tab: Optional[str] = None
    if include_legend and host_col_idx is not None and (host_order or unassigned_count > 0):
        legend_tab = "Legend" if main_tab.lower() == "host legend" else "Host Legend"

    abs_out = os.path.abspath(output_path)
    parent = os.path.dirname(abs_out)
    if parent:
        os.makedirs(parent, exist_ok=True)

    col_letters = [_col_letter(i + 1) for i in range(num_cols)]
    has_legend = legend_tab is not None

    with zipfile.ZipFile(abs_out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", _build_content_types_xml(has_legend).encode("utf-8"))
        zf.writestr("_rels/.rels", _build_root_rels_xml().encode("utf-8"))
        zf.writestr("xl/workbook.xml", _build_workbook_xml(main_tab, legend_tab).encode("utf-8"))
        zf.writestr("xl/_rels/workbook.xml.rels", _build_workbook_rels_xml(has_legend).encode("utf-8"))
        zf.writestr("xl/styles.xml", _build_styles_xml(palette_hex).encode("utf-8"))

        with zf.open("xl/worksheets/sheet1.xml", "w") as s1:
            _write_worksheet_stream(
                s1,
                raw_headers,
                row_iter_fn,
                col_widths=widths,
                col_letters=col_letters,
                wrap_cols=wrap_cols,
                int_cols=int_cols,
                host_col_idx=host_col_idx,
                host_style_slot=host_style_slot,
                max_data_rows=max_data_rows,
                total_rows_with_header=1 + row_count,
            )

        if has_legend:
            with zf.open("xl/worksheets/sheet2.xml", "w") as s2:
                _write_legend_sheet_stream(
                    s2,
                    host_display=host_display,
                    host_counts=host_counts,
                    host_colors={k: assigned_colors[host_display[k]] for k in host_order},
                    host_style_slot=host_style_slot,
                    host_first_ts=host_first_ts,
                    host_last_ts=host_last_ts,
                    unassigned_count=unassigned_count,
                    has_ts=(ts_col_idx is not None),
                    total_events=row_count,
                )

    display_counts = {host_display[k]: host_counts[k] for k in host_order}
    return ExcelExportSummary(
        input_path=input_path,
        output_path=abs_out,
        sheet_name=main_tab,
        host_column=raw_headers[host_col_idx] if host_col_idx is not None else None,
        row_count=row_count,
        column_count=num_cols,
        host_counts=display_counts,
        host_colors=assigned_colors,
        truncated_rows=truncated_rows,
        legend_included=has_legend,
    )


_OVERFLOW_MERGE_CANDIDATES: Tuple[str, ...] = (
    "line",
    "decoded_line",
    "b64_decoded",
    "commandline",
    "processcommandline",
    "message",
    "query",
    "parsed_output",
    "notes",
    "note",
    "details",
    "description",
)


def _parse_line_boundary_quotes(line: str, delimiter: str = ",") -> Tuple[List[str], bool]:
    """Parse one CSV line treating interior quotes as literals unless followed by delimiter or EOL."""
    s = line.rstrip("\r\n")
    n = len(s)
    if n == 0:
        return [], True
    fields: List[str] = []
    i = 0
    while True:
        if i < n and s[i] == '"':
            i += 1
            buf: List[str] = []
            closed = False
            while i < n:
                ch = s[i]
                if ch == '"':
                    if i + 1 == n or s[i + 1] == delimiter:
                        i += 1
                        closed = True
                        break
                    if s[i + 1] == '"':
                        buf.append('"')
                        i += 2
                    else:
                        buf.append('"')
                        i += 1
                else:
                    buf.append(ch)
                    i += 1
            fields.append("".join(buf))
            if not closed:
                return fields, False
            if i == n:
                break
            if s[i] == delimiter:
                i += 1
                if i == n:
                    fields.append("")
                    break
            else:
                # Extra trailing text after closing quote before next delimiter
                j = s.find(delimiter, i)
                if j == -1:
                    fields[-1] += s[i:]
                    break
                fields[-1] += s[i:j]
                i = j + 1
                if i == n:
                    fields.append("")
                    break
        else:
            j = s.find(delimiter, i)
            if j == -1:
                fields.append(s[i:])
                break
            fields.append(s[i:j])
            i = j + 1
            if i == n:
                fields.append("")
                break
    return fields, True


def _repair_overflow_row(fields: List[str], headers: Sequence[str], delimiter: str) -> List[str]:
    """Merge extra split fields back into the best free-text column so column alignment stays intact."""
    ncols = len(headers)
    if len(fields) <= ncols or ncols == 0:
        return fields
    extra = len(fields) - ncols
    low_map = {h.strip().lower(): i for i, h in enumerate(headers)}
    merge_idx = ncols - 1
    for cand in _OVERFLOW_MERGE_CANDIDATES:
        if cand in low_map:
            merge_idx = low_map[cand]
            break
    merged = delimiter.join(fields[merge_idx : merge_idx + extra + 1])
    return [*fields[:merge_idx], merged, *fields[merge_idx + extra + 1 :]]


def iter_csv_rows_resilient(
    csv_path: str,
    *,
    delimiter: str = ",",
    encoding: str = "utf-8-sig",
    max_multiline_lines: int = 64,
) -> Iterator[List[str]]:
    """Yield header row then data rows from a CSV, recovering from unescaped/unclosed quotes and NUL bytes."""
    with open(csv_path, "r", encoding=encoding, errors="replace", newline="") as fh:
        pending: Deque[str] = deque()

        def _next_raw() -> Optional[str]:
            if pending:
                return pending.popleft()
            ln = fh.readline()
            return ln.replace("\x00", "") if ln else None

        first_line = None
        while True:
            cand = _next_raw()
            if cand is None:
                return
            if cand.strip():
                first_line = cand
                break

        headers = next(csv.reader([first_line], delimiter=delimiter), [])
        if not headers:
            return
        ncols = len(headers)
        yield headers

        def _try_strict(text: str) -> Optional[List[str]]:
            try:
                parsed = list(csv.reader([text], delimiter=delimiter, strict=True))
                if len(parsed) == 1:
                    return parsed[0]
            except csv.Error:
                return None
            return None

        while True:
            raw_ln = _next_raw()
            if raw_ln is None:
                break
            if not raw_ln.strip():
                continue

            # 1. Fast RFC-4180 strict single-line parse
            row_strict = _try_strict(raw_ln)
            if row_strict is not None and len(row_strict) == ncols:
                yield row_strict
                continue

            # 2. Backslash-escaped quotes (e.g. \"foo, bar\")
            if '\\"' in raw_ln:
                try:
                    parsed_bs = list(csv.reader([raw_ln], delimiter=delimiter, escapechar="\\"))
                    if len(parsed_bs) == 1 and len(parsed_bs[0]) == ncols:
                        yield parsed_bs[0]
                        continue
                except csv.Error:
                    pass

            # 3. Unescaped interior quotes within quoted fields
            b_fields, b_closed = _parse_line_boundary_quotes(raw_ln, delimiter)
            if b_closed and len(b_fields) == ncols:
                yield b_fields
                continue

            # 4. Strict parse failed -> could be a legitimate RFC-4180 multi-line quoted cell
            if row_strict is None:
                lookahead: List[str] = []
                buf = raw_ln
                closed_row: Optional[List[str]] = None
                for _ in range(max_multiline_lines):
                    nxt = _next_raw()
                    if nxt is None:
                        break
                    lookahead.append(nxt)
                    buf += nxt
                    cand_row = _try_strict(buf)
                    if cand_row is not None and len(cand_row) == ncols:
                        closed_row = cand_row
                        break
                if closed_row is not None:
                    yield closed_row
                    continue
                # Never swallow subsequent lines on a genuinely malformed unclosed quote
                for prev_ln in reversed(lookahead):
                    pending.appendleft(prev_ln)
                yield _repair_overflow_row(b_fields, headers, delimiter)
                continue

            # 5. Strict parse succeeded with wrong column count -> repair overflow into free-text column
            if len(row_strict) > ncols:
                yield _repair_overflow_row(row_strict, headers, delimiter)
            else:
                yield row_strict


def iter_csv_dicts_resilient(
    csv_path: str,
    *,
    delimiter: Optional[str] = None,
    encoding: str = "utf-8-sig",
) -> Tuple[List[str], Iterator[Dict[str, str]]]:
    """Return (headers, dict_row_iterator) using resilient CSV parsing."""
    delim = delimiter or _detect_csv_delimiter(csv_path, encoding=encoding)
    row_it = iter_csv_rows_resilient(csv_path, delimiter=delim, encoding=encoding)
    headers = next(row_it, [])

    def _gen() -> Iterator[Dict[str, str]]:
        for r in row_it:
            yield {headers[i]: (r[i] if i < len(r) else "") for i in range(len(headers))}

    return headers, _gen()


def csv_to_excel(
    csv_path: str,
    output_path: Optional[str] = None,
    *,
    host_column: Optional[str] = None,
    ts_column: Optional[str] = None,
    host_colors: Optional[Dict[str, str]] = None,
    sheet_name: str = "Timeline",
    include_legend: bool = True,
    wrap_text: bool = True,
    delimiter: Optional[str] = None,
    encoding: str = "utf-8-sig",
) -> ExcelExportSummary:
    """Convert any CSV file into a color-coded Excel workbook (.xlsx) grouped visually by host."""
    if not os.path.isfile(csv_path):
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    delim = delimiter or _detect_csv_delimiter(csv_path, encoding=encoding)
    out_p = output_path or (os.path.splitext(os.path.abspath(csv_path))[0] + ".xlsx")

    head_it = iter_csv_rows_resilient(csv_path, delimiter=delim, encoding=encoding)
    headers = next(head_it, None)
    if not headers:
        raise ValueError(f"CSV file {csv_path!r} is empty or has no header row.")

    def _iter_csv_rows() -> Iterable[Sequence[str]]:
        it = iter_csv_rows_resilient(csv_path, delimiter=delim, encoding=encoding)
        next(it, None)
        for row in it:
            yield row

    return _export_table_to_excel(
        input_path=os.path.abspath(csv_path),
        headers=headers,
        row_iter_fn=_iter_csv_rows,
        output_path=out_p,
        host_column=host_column,
        ts_column=ts_column,
        host_colors=host_colors,
        sheet_name=sheet_name,
        include_legend=include_legend,
        wrap_text=wrap_text,
    )


def rows_to_excel(
    headers: Sequence[str],
    rows: Sequence[Sequence[object]],
    output_path: str,
    *,
    host_column: Optional[str] = None,
    ts_column: Optional[str] = None,
    host_colors: Optional[Dict[str, str]] = None,
    sheet_name: str = "Timeline",
    include_legend: bool = True,
    wrap_text: bool = True,
    input_label: str = "<memory>",
) -> ExcelExportSummary:
    """Write an in-memory sequence of rows into a host-color-coded Excel workbook (.xlsx)."""
    mat_rows = list(rows)
    return _export_table_to_excel(
        input_path=input_label,
        headers=headers,
        row_iter_fn=lambda: iter(mat_rows),
        output_path=output_path,
        host_column=host_column,
        ts_column=ts_column,
        host_colors=host_colors,
        sheet_name=sheet_name,
        include_legend=include_legend,
        wrap_text=wrap_text,
    )


def build_arg_parser() -> argparse.ArgumentParser:
    epilog = (
        "Examples:\n"
        "  Convert any CSV (Defender KQL, log-hunt, decoded CSV) to color-coded Excel:\n"
        "    motlhala excel hits.csv -o hits.xlsx\n\n"
        "  Color by a custom column (e.g. source or DeviceName) and pin host colors:\n"
        "    motlhala excel report.csv --host-col source --host-color web=#DCEEFF --host-color db=#FCE4EC -o report.xlsx\n"
    )
    parser = argparse.ArgumentParser(
        prog="motlhala excel",
        description="Convert a CSV file into a color-coded Excel (.xlsx) workbook with each host shaded in its own color.",
        epilog=epilog,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "csv_file",
        help="Input CSV file path.",
    )
    parser.add_argument(
        "-o",
        "--output",
        default=None,
        metavar="FILE.xlsx",
        help="Output Excel workbook path (default: <input_stem>.xlsx).",
    )
    parser.add_argument(
        "--host-col",
        "--color-by",
        dest="host_col",
        default=None,
        metavar="COLUMN",
        help="Column name used to assign row colors (default: auto-detect hostname/host/DeviceName/Computer/etc.).",
    )
    parser.add_argument(
        "--ts-col",
        "--timestamp-col",
        dest="ts_col",
        default=None,
        metavar="COLUMN",
        help="Explicit timestamp column name used for Host Legend First/Last Timestamp (default: auto-detect).",
    )
    parser.add_argument(
        "--host-color",
        dest="host_colors",
        action="append",
        default=[],
        metavar="HOST=#RRGGBB",
        help="Pin a specific hex fill color to a host/value (repeatable, e.g. --host-color dc01=#FFCDD2).",
    )
    parser.add_argument(
        "--sheet-name",
        default="Timeline",
        help="Main worksheet tab name (default: Timeline).",
    )
    parser.add_argument(
        "--no-legend",
        action="store_true",
        help="Do not generate the Host Legend summary worksheet.",
    )
    parser.add_argument(
        "--no-wrap",
        action="store_true",
        help="Disable text wrapping on long log/command columns.",
    )
    parser.add_argument(
        "--delimiter",
        default=None,
        help="Explicit CSV delimiter (default: auto-detect ',', '\\t', or ';').",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    try:
        pinned = parse_host_color_specs(args.host_colors)
        summary = csv_to_excel(
            args.csv_file,
            output_path=args.output,
            host_column=args.host_col,
            ts_column=args.ts_col,
            host_colors=pinned,
            sheet_name=args.sheet_name,
            include_legend=not args.no_legend,
            wrap_text=not args.no_wrap,
            delimiter=args.delimiter,
        )
    except (OSError, ValueError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    host_note = (
        f"{len(summary.host_colors)} unique '{summary.host_column}' color(s)"
        if summary.host_column
        else "no host column detected"
    )
    trunc_note = f" (truncated {summary.truncated_rows:,} row(s) at Excel limit)" if summary.truncated_rows else ""
    print(
        f"Excel export: {summary.row_count:,} row(s), {summary.column_count} col(s), {host_note}{trunc_note} -> {summary.output_path}",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
