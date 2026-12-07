"""motlhala — Zero-dependency forensics & threat hunting library and CLI toolkit."""

from __future__ import annotations

from . import binlog_hunt, log_hunt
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
from .log_hunt import (
    ExternalMatchStore,
    FileSearchResult,
    LogMatch,
    SearchConfig,
    classify_log_file,
    discover_log_files,
    extract_line_timestamp,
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
    # Log hunting
    "LogMatch",
    "FileSearchResult",
    "SearchConfig",
    "ExternalMatchStore",
    "discover_log_files",
    "classify_log_file",
    "search_one_file",
    "extract_line_timestamp",
    "resolve_timezone",
    "iter_records_from_file",
    "load_records_from_file",
    "merge_output_files",
    "prettify_log_payload",
    "format_expanded_record",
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
