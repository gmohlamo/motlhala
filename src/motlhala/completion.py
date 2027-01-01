"""Dynamic Bash completion generator introspecting live `motlhala` argparse parsers."""

from __future__ import annotations

import argparse
import sys
from typing import Dict, List, Optional, Sequence, Tuple

from . import binlog_hunt, log_hunt, trace_hunt


def _extract_parser_spec(parser: argparse.ArgumentParser) -> Tuple[List[str], Dict[str, List[str]]]:
    """Extract visible flags and explicit choice mappings from an ArgumentParser."""
    flags: List[str] = []
    seen: set[str] = set()
    choices_map: Dict[str, List[str]] = {}

    for action in parser._actions:
        if action.help == argparse.SUPPRESS:
            continue
        opts = [o for o in action.option_strings if o]
        if not opts:
            continue
        for o in opts:
            if o not in seen:
                seen.add(o)
                flags.append(o)
        if action.choices:
            vals = [str(c) for c in action.choices]
            for o in opts:
                choices_map[o] = vals
    return flags, choices_map


def _format_case_block(choices_map: Dict[str, List[str]], indent: str) -> str:
    if not choices_map:
        return ""
    lines = [f'{indent}case "$prev" in']
    for flag, vals in sorted(choices_map.items()):
        joined = " ".join(vals)
        lines.append(f"{indent}  {flag})")
        lines.append(f'{indent}    COMPREPLY=( $(compgen -W "{joined}" -- "$cur") )')
        lines.append(f"{indent}    return 0")
        lines.append(f"{indent}    ;;")
    lines.append(f"{indent}esac")
    return "\n".join(lines)


def render_bash_completion() -> str:
    """Render a self-contained Bash completion script for motlhala and standalone entrypoints."""
    specs = {
        "log": _extract_parser_spec(log_hunt.build_arg_parser()),
        "binlog": _extract_parser_spec(binlog_hunt.build_arg_parser()),
        "trace": _extract_parser_spec(trace_hunt.build_arg_parser()),
    }

    parts: List[str] = [
        "# Bash completion for motlhala, log-hunt, binlog-hunt, and trace-hunt",
        "# Generated dynamically by: motlhala completion bash",
        "# Enable with: source <(motlhala completion bash)",
        "",
        "_motlhala_complete_subcmd() {",
        '  local sub="$1"',
        '  local cur="${COMP_WORDS[COMP_CWORD]}"',
        '  local prev="${COMP_WORDS[COMP_CWORD-1]}"',
        '  case "$sub" in',
    ]

    for sub, (flags, cmap) in specs.items():
        flag_str = " ".join(flags)
        parts.append(f"    {sub})")
        cblock = _format_case_block(cmap, "      ")
        if cblock:
            parts.append(cblock)
        parts.append('      if [[ "$cur" == -* ]]; then')
        parts.append(f'        COMPREPLY=( $(compgen -W "{flag_str}" -- "$cur") )')
        parts.append("      else")
        parts.append('        COMPREPLY=( $(compgen -f -- "$cur") )')
        parts.append("      fi")
        parts.append("      return 0")
        parts.append("      ;;")

    parts.extend(
        [
            "    completion)",
            '      COMPREPLY=( $(compgen -W "bash -h --help" -- "$cur") )',
            "      return 0",
            "      ;;",
            "  esac",
            "}",
            "",
            "_motlhala_complete() {",
            '  local cur="${COMP_WORDS[COMP_CWORD]}"',
            "  if [[ $COMP_CWORD -eq 1 ]]; then",
            '    COMPREPLY=( $(compgen -W "log binlog trace completion -V --version -h --help" -- "$cur") )',
            "    return 0",
            "  fi",
            '  _motlhala_complete_subcmd "${COMP_WORDS[1]}"',
            "}",
            "",
            "_log_hunt_complete() { _motlhala_complete_subcmd log; }",
            "_binlog_hunt_complete() { _motlhala_complete_subcmd binlog; }",
            "_trace_hunt_complete() { _motlhala_complete_subcmd trace; }",
            "",
            "complete -o default -o bashdefault -F _motlhala_complete motlhala",
            "complete -o default -o bashdefault -F _log_hunt_complete log-hunt",
            "complete -o default -o bashdefault -F _binlog_hunt_complete binlog-hunt",
            "complete -o default -o bashdefault -F _trace_hunt_complete trace-hunt",
            "",
        ]
    )
    return "\n".join(parts)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="motlhala completion",
        description="Generate shell completion scripts for motlhala.",
    )
    parser.add_argument(
        "shell",
        choices=("bash",),
        help="Target shell ('bash').",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.shell == "bash":
        sys.stdout.write(render_bash_completion())
        return 0
    return 2
