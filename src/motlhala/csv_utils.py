"""Pure-stdlib resilient CSV parsing, break detection, and RFC-4180 repair utilities."""

from __future__ import annotations

from collections import deque
import csv
from dataclasses import dataclass, field
import os
import shutil
import sys
import tempfile
from typing import Deque, Dict, Iterator, List, Optional, Sequence, Tuple

if __package__:
    from .progress import ProgressReporter, format_bytes
else:
    from progress import ProgressReporter, format_bytes  # type: ignore[no-redef]

try:
    csv.field_size_limit(min(sys.maxsize, 100 * 1024 * 1024))
except OverflowError:
    pass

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


@dataclass
class CsvBreakReport:
    """Diagnostic summary produced while inspecting or repairing a CSV file."""

    path: str
    delimiter: str
    headers: List[str]
    total_rows: int = 0
    clean_rows: int = 0
    broken_rows: int = 0
    nul_byte_rows: int = 0
    backslash_quote_rows: int = 0
    unescaped_quote_rows: int = 0
    unclosed_quote_rows: int = 0
    overflow_rows: int = 0
    short_rows: int = 0
    sample_breaks: List[Tuple[int, str]] = field(default_factory=list)

    @property
    def is_broken(self) -> bool:
        return self.broken_rows > 0

    def summary_text(self) -> str:
        parts: List[str] = []
        if self.nul_byte_rows:
            parts.append(f"{self.nul_byte_rows} NUL-byte")
        if self.backslash_quote_rows:
            parts.append(f"{self.backslash_quote_rows} backslash-quote")
        if self.unescaped_quote_rows:
            parts.append(f"{self.unescaped_quote_rows} unescaped-quote")
        if self.unclosed_quote_rows:
            parts.append(f"{self.unclosed_quote_rows} unclosed-quote")
        if self.overflow_rows:
            parts.append(f"{self.overflow_rows} overflow-col")
        if self.short_rows:
            parts.append(f"{self.short_rows} short-row")
        detail = f" ({', '.join(parts)})" if parts else ""
        return f"{self.broken_rows:,} broken row(s) out of {self.total_rows:,}{detail}"


def _iter_csv_rows_with_stats(
    csv_path: str,
    *,
    delimiter: str = ",",
    encoding: str = "utf-8-sig",
    max_multiline_lines: int = 64,
    report: Optional[CsvBreakReport] = None,
    progress: Optional[ProgressReporter] = None,
    progress_label: str = "",
    file_size: int = 0,
) -> Iterator[List[str]]:
    """Yield header row then data rows from a CSV, recovering from common breaks and recording stats."""
    with open(csv_path, "r", encoding=encoding, errors="replace", newline="") as fh:
        pending: Deque[Tuple[str, bool]] = deque()
        bytes_seen = 0

        def _next_raw() -> Tuple[Optional[str], bool]:
            nonlocal bytes_seen
            if pending:
                return pending.popleft()
            ln = fh.readline()
            if not ln:
                return None, False
            bytes_seen += len(ln)
            has_nul = "\x00" in ln
            return (ln.replace("\x00", "") if has_nul else ln), has_nul

        first_line = None
        first_had_nul = False
        while True:
            cand, cand_nul = _next_raw()
            if cand is None:
                return
            if cand.strip():
                first_line = cand
                first_had_nul = cand_nul
                break

        headers = next(csv.reader([first_line], delimiter=delimiter), [])
        if not headers:
            return
        ncols = len(headers)
        if report is not None:
            report.headers = list(headers)
            if first_had_nul:
                report.nul_byte_rows += 1
        yield headers

        def _try_strict(text: str) -> Optional[List[str]]:
            try:
                parsed = list(csv.reader([text], delimiter=delimiter, strict=True))
                if len(parsed) == 1:
                    return parsed[0]
            except csv.Error:
                return None
            return None

        def _record(
            row_num: int,
            reasons: List[str],
            *,
            had_nul: bool = False,
            bs: bool = False,
            unesc: bool = False,
            unclosed: bool = False,
            overflow: bool = False,
            short: bool = False,
        ) -> None:
            if report is None:
                return
            report.total_rows += 1
            if had_nul:
                report.nul_byte_rows += 1
            if bs:
                report.backslash_quote_rows += 1
            if unesc:
                report.unescaped_quote_rows += 1
            if unclosed:
                report.unclosed_quote_rows += 1
            if overflow:
                report.overflow_rows += 1
            if short:
                report.short_rows += 1
            if reasons:
                report.broken_rows += 1
                if len(report.sample_breaks) < 5:
                    report.sample_breaks.append((row_num, ", ".join(reasons)))
            else:
                report.clean_rows += 1

        row_num = 0
        while True:
            raw_ln, had_nul = _next_raw()
            if raw_ln is None:
                break
            if not raw_ln.strip():
                continue
            row_num += 1
            if progress is not None and (row_num & 2047) == 0:
                cur_b = min(bytes_seen, file_size) if file_size else None
                det = (
                    f"{row_num:,} rows ({format_bytes(cur_b)}/{format_bytes(file_size)})"
                    if file_size and cur_b is not None
                    else f"{row_num:,} rows"
                )
                progress.update(det, current=cur_b, total=file_size or None)
            reasons: List[str] = ["nul-byte"] if had_nul else []

            # 1. Fast RFC-4180 strict single-line parse
            row_strict = _try_strict(raw_ln)
            if row_strict is not None and len(row_strict) == ncols:
                _record(row_num, reasons, had_nul=had_nul)
                yield row_strict
                continue

            # 2. Backslash-escaped quotes (e.g. \"foo, bar\")
            if '\\"' in raw_ln:
                try:
                    parsed_bs = list(csv.reader([raw_ln], delimiter=delimiter, escapechar="\\"))
                    if len(parsed_bs) == 1 and len(parsed_bs[0]) == ncols:
                        reasons.append("backslash-quote")
                        _record(row_num, reasons, had_nul=had_nul, bs=True)
                        yield parsed_bs[0]
                        continue
                except csv.Error:
                    pass

            # 3. Unescaped interior quotes within quoted fields
            b_fields, b_closed = _parse_line_boundary_quotes(raw_ln, delimiter)
            if b_closed and len(b_fields) == ncols:
                reasons.append("unescaped-quote")
                _record(row_num, reasons, had_nul=had_nul, unesc=True)
                yield b_fields
                continue

            # 4. Strict parse failed -> could be a legitimate RFC-4180 multi-line quoted cell
            if row_strict is None:
                lookahead: List[Tuple[str, bool]] = []
                buf = raw_ln
                closed_row: Optional[List[str]] = None
                multi_nul = had_nul
                for _ in range(max_multiline_lines):
                    nxt, nxt_nul = _next_raw()
                    if nxt is None:
                        break
                    if nxt_nul:
                        multi_nul = True
                    lookahead.append((nxt, nxt_nul))
                    buf += nxt
                    cand_row = _try_strict(buf)
                    if cand_row is not None and len(cand_row) == ncols:
                        closed_row = cand_row
                        break
                if closed_row is not None:
                    if multi_nul and "nul-byte" not in reasons:
                        reasons.append("nul-byte")
                    _record(row_num, reasons, had_nul=multi_nul)
                    yield closed_row
                    continue
                # Never swallow subsequent lines on a genuinely malformed unclosed quote
                for prev_item in reversed(lookahead):
                    pending.appendleft(prev_item)
                is_ov = len(b_fields) > ncols
                is_sh = len(b_fields) < ncols
                reasons.append("unclosed-quote")
                if is_ov:
                    reasons.append("overflow-col")
                elif is_sh:
                    reasons.append("short-row")
                _record(row_num, reasons, had_nul=had_nul, unclosed=True, overflow=is_ov, short=is_sh)
                yield _repair_overflow_row(b_fields, headers, delimiter)
                continue

            # 5. Strict parse succeeded with wrong column count -> repair overflow into free-text column
            if len(row_strict) > ncols:
                reasons.append("overflow-col")
                _record(row_num, reasons, had_nul=had_nul, overflow=True)
                yield _repair_overflow_row(row_strict, headers, delimiter)
            else:
                reasons.append("short-row")
                _record(row_num, reasons, had_nul=had_nul, short=True)
                yield row_strict


def iter_csv_rows_resilient(
    csv_path: str,
    *,
    delimiter: str = ",",
    encoding: str = "utf-8-sig",
    max_multiline_lines: int = 64,
) -> Iterator[List[str]]:
    """Yield header row then data rows from a CSV, recovering from unescaped/unclosed quotes and NUL bytes."""
    return _iter_csv_rows_with_stats(
        csv_path,
        delimiter=delimiter,
        encoding=encoding,
        max_multiline_lines=max_multiline_lines,
        report=None,
    )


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


def default_cleaned_csv_path(csv_path: str) -> str:
    """Return '<stem>_cleaned.csv' alongside csv_path."""
    abs_p = os.path.abspath(csv_path)
    stem, ext = os.path.splitext(abs_p)
    return f"{stem}_cleaned{ext or '.csv'}"


def inspect_csv_breaks(
    csv_path: str,
    *,
    delimiter: Optional[str] = None,
    encoding: str = "utf-8-sig",
    progress: Optional[ProgressReporter] = None,
) -> CsvBreakReport:
    """Scan a CSV/TSV file and return a CsvBreakReport summarizing any formatting breaks."""
    delim = delimiter or _detect_csv_delimiter(csv_path, encoding=encoding)
    try:
        fsize = os.path.getsize(csv_path)
    except OSError:
        fsize = 0
    base = os.path.basename(csv_path)
    if progress is not None:
        progress.start_phase(f"Checking CSV {base}", total=fsize or None)
    report = CsvBreakReport(path=os.path.abspath(csv_path), delimiter=delim, headers=[])
    for _ in _iter_csv_rows_with_stats(
        csv_path,
        delimiter=delim,
        encoding=encoding,
        report=report,
        progress=progress,
        file_size=fsize,
    ):
        pass
    if progress is not None:
        progress.finish_phase(f"Checked CSV {base}: {report.summary_text()}")
    return report


def clean_csv_file(
    csv_path: str,
    out_path: Optional[str] = None,
    *,
    in_place: bool = False,
    delimiter: Optional[str] = None,
    encoding: str = "utf-8-sig",
    progress: Optional[ProgressReporter] = None,
) -> Tuple[str, CsvBreakReport]:
    """Repair a broken CSV/TSV into a strict RFC-4180 UTF-8 file and return (output_path, report)."""
    if not os.path.isfile(csv_path):
        raise FileNotFoundError(f"CSV file not found: {csv_path}")
    abs_in = os.path.abspath(csv_path)
    try:
        fsize = os.path.getsize(abs_in)
    except OSError:
        fsize = 0
    base = os.path.basename(abs_in)
    delim = delimiter or _detect_csv_delimiter(abs_in, encoding=encoding)
    if in_place:
        dst_path = abs_in
    elif out_path and out_path != "__AUTO__":
        dst_path = os.path.abspath(out_path)
    else:
        dst_path = default_cleaned_csv_path(abs_in)
    dst_dir = os.path.dirname(dst_path) or "."
    os.makedirs(dst_dir, exist_ok=True)

    if progress is not None:
        progress.start_phase(f"Cleaning CSV {base}", total=fsize or None)
    report = CsvBreakReport(path=abs_in, delimiter=delim, headers=[])
    fd, tmp_path = tempfile.mkstemp(prefix=".motlhala_cleancsv_", suffix=".csv", dir=dst_dir)
    os.close(fd)
    try:
        with open(tmp_path, "w", encoding="utf-8", newline="") as out_fh:
            writer = csv.writer(out_fh, delimiter=delim, quoting=csv.QUOTE_MINIMAL)
            ncols = 0
            for idx, row in enumerate(
                _iter_csv_rows_with_stats(
                    abs_in,
                    delimiter=delim,
                    encoding=encoding,
                    report=report,
                    progress=progress,
                    file_size=fsize,
                )
            ):
                if idx == 0:
                    ncols = len(row)
                    writer.writerow(row)
                else:
                    if len(row) < ncols:
                        row = [*row, *([""] * (ncols - len(row)))]
                    elif ncols > 0 and len(row) > ncols:
                        row = row[:ncols]
                    writer.writerow(row)
        shutil.move(tmp_path, dst_path)
    except Exception:
        try:
            os.remove(tmp_path)
        except OSError:
            pass
        raise
    if progress is not None:
        progress.finish_phase(f"Cleaned CSV {base} ({report.summary_text()}) -> {dst_path}")
    return dst_path, report


def maybe_clean_broken_csv(
    csv_path: str,
    *,
    clean_csv: Optional[str] = None,
    interactive: bool = True,
    delimiter: Optional[str] = None,
    encoding: str = "utf-8-sig",
    progress: Optional[ProgressReporter] = None,
) -> Tuple[str, Optional[CsvBreakReport]]:
    """Detect broken CSV rows and clean either automatically (--clean-csv) or after prompting on a TTY."""
    if not os.path.isfile(csv_path):
        return csv_path, None
    low = csv_path.lower()
    if not low.endswith((".csv", ".tsv")):
        return csv_path, None

    if clean_csv is not None:
        cleaned_path, rep = clean_csv_file(
            csv_path,
            out_path=None if clean_csv == "__AUTO__" else clean_csv,
            delimiter=delimiter,
            encoding=encoding,
            progress=progress,
        )
        if progress is None or not progress.enabled:
            print(
                f"[CSV] Cleaned {os.path.basename(csv_path)} ({rep.summary_text()}) -> {cleaned_path}",
                file=sys.stderr,
            )
        return cleaned_path, rep

    rep = inspect_csv_breaks(csv_path, delimiter=delimiter, encoding=encoding, progress=progress)
    if not rep.is_broken:
        return csv_path, rep

    if interactive and sys.stdin.isatty():
        def_out = default_cleaned_csv_path(csv_path)
        samples = ""
        if rep.sample_breaks:
            samples = " | e.g. " + ", ".join(f"row {rn}: {why}" for rn, why in rep.sample_breaks[:3])
        if progress is not None:
            progress.clear()
        try:
            sys.stderr.write(
                f"[CSV] Detected {rep.summary_text()} in {os.path.basename(csv_path)}{samples}.\n"
                f"Save a repaired RFC-4180 copy to [{def_out}]? [Y/n/path]: "
            )
            sys.stderr.flush()
            ans = input().strip()
        except EOFError:
            ans = "n"
        if ans.lower() not in ("n", "no"):
            target = def_out if ans.lower() in ("", "y", "yes") else ans
            cleaned_path, _ = clean_csv_file(
                csv_path, out_path=target, delimiter=delimiter, encoding=encoding, progress=progress
            )
            if progress is None or not progress.enabled:
                print(f"[CSV] Wrote repaired CSV -> {cleaned_path}", file=sys.stderr)
            return cleaned_path, rep
    else:
        note = (
            f"[CSV] Note: {os.path.basename(csv_path)} has {rep.summary_text()} "
            f"(using resilient parser; pass --clean-csv to write a clean copy)."
        )
        if progress is not None:
            progress.log(note)
        else:
            print(note, file=sys.stderr)
    return csv_path, rep
