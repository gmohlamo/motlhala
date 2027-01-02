"""motlhala — Zero-dependency forensics & threat hunting library and CLI toolkit."""

from __future__ import annotations

from . import binlog_hunt, completion, csv_utils, log_hunt, payloads, trace_creds, trace_db, trace_dbquery, trace_enum, trace_hunt, trace_rebuild, trace_report, trace_rules
from .trace_db import TraceGraphDB
from .trace_hunt import run_trace
from .trace_rebuild import RebuiltFile, export_rebuilt_files, reconstruct_files
from .trace_report import render_markdown_report, render_typst_diagram, write_trace_csv
from .trace_rules import (
    ChainNode,
    EventChain,
    Finding,
    FindingRule,
    RuleRegistry,
    SequenceRule,
    SequenceStep,
    TraceEvent,
    TraceReport,
    build_default_registry,
)
from .csv_utils import (
    CsvBreakReport,
    clean_csv_file,
    inspect_csv_breaks,
    iter_csv_dicts_resilient,
    iter_csv_rows_resilient,
    maybe_clean_broken_csv,
)
from .binlog_hunt import (
    AuthAggregate,
    AuthRecord,
    FileHuntResult as BinlogFileResult,
    HuntConfig,
    HuntEvent,
    analyze_auth_correlations,
    classify_file as classify_binlog_file,
    discover_binlogs,
    parse_hunt_stream,
    process_one_file,
)
from .payloads import RecursiveDecodeResult, decode_text_recursively, extract_searchable_payload_text
from .log_hunt import (
    ExternalMatchStore,
    FileSearchResult,
    LogMatch,
    SearchConfig,
    classify_log_file,
    cut_csv_column,
    discover_log_files,
    extract_line_timestamp,
    fix_file_timestamps,
    format_expanded_record,
    iter_records_from_file,
    load_records_from_file,
    merge_output_files,
    prettify_log_payload,
    resolve_timezone,
    search_one_file,
)

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "log_hunt",
    "binlog_hunt",
    "csv_utils",
    "completion",
    "payloads",
    "trace_hunt",
    "trace_creds",
    "trace_db",
    "trace_dbquery",
    "trace_enum",
    "trace_rebuild",
    "trace_rules",
    "trace_report",
    # Trace IOC extraction & provenance
    "TraceGraphDB",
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
    # Excel export
    "CsvBreakReport",
    "iter_csv_rows_resilient",
    "iter_csv_dicts_resilient",
    "inspect_csv_breaks",
    "clean_csv_file",
    "maybe_clean_broken_csv",
    # Log hunting
    "LogMatch",
    "FileSearchResult",
    "SearchConfig",
    "ExternalMatchStore",
    "discover_log_files",
    "classify_log_file",
    "cut_csv_column",
    "search_one_file",
    "extract_line_timestamp",
    "fix_file_timestamps",
    "resolve_timezone",
    "iter_records_from_file",
    "load_records_from_file",
    "merge_output_files",
    "prettify_log_payload",
    "format_expanded_record",
    "RecursiveDecodeResult",
    "decode_text_recursively",
    "extract_searchable_payload_text",
    # Binlog hunting
    "HuntEvent",
    "AuthRecord",
    "AuthAggregate",
    "BinlogFileResult",
    "HuntConfig",
    "discover_binlogs",
    "classify_binlog_file",
    "parse_hunt_stream",
    "process_one_file",
    "analyze_auth_correlations",
]
