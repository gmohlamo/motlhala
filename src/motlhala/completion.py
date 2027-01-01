"""Dynamic Bash completion generator introspecting live `motlhala` argparse parsers."""

from __future__ import annotations

import argparse
import os
import re
import sys
from typing import Dict, List, Optional, Tuple

from . import binlog_hunt, log_hunt, trace_hunt

BASHRC_MARKER = "# >>> motlhala bash completion >>>"
BASHRC_MARKER_END = "# <<< motlhala bash completion <<<"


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
            "    enable)",
            '      COMPREPLY=( $(compgen -W "bash --disable --remove --no-bashrc --path --bashrc -h --help" -- "$cur") )',
            "      return 0",
            "      ;;",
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
            '    COMPREPLY=( $(compgen -W "log binlog trace enable completion -V --version -h --help" -- "$cur") )',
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


def default_bash_completion_path() -> str:
    """Return the XDG user bash-completion destination for motlhala."""
    xdg_data = os.environ.get("XDG_DATA_HOME") or os.path.expanduser("~/.local/share")
    return os.path.join(xdg_data, "bash-completion", "completions", "motlhala")


def _strip_bashrc_block(text: str) -> Tuple[str, bool]:
    pattern = re.compile(
        r"\n?" + re.escape(BASHRC_MARKER) + r".*?" + re.escape(BASHRC_MARKER_END) + r"\n?",
        re.DOTALL,
    )
    new_text, count = pattern.subn("\n", text)
    if count == 0:
        return text, False
    # Clean trailing extra blank lines introduced on removal while keeping final newline
    new_text = re.sub(r"\n{3,}", "\n\n", new_text)
    if new_text and not new_text.endswith("\n"):
        new_text += "\n"
    return new_text, True


def enable_bash_completion(
    *,
    target_path: Optional[str] = None,
    bashrc_path: Optional[str] = None,
    update_bashrc: bool = True,
) -> Tuple[str, bool]:
    """Write Bash completion script and idempotently register it in ~/.bashrc."""
    abs_target = os.path.abspath(os.path.expanduser(target_path or default_bash_completion_path()))
    parent = os.path.dirname(abs_target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(abs_target, "w", encoding="utf-8") as fh:
        fh.write(render_bash_completion())

    bashrc_updated = False
    if update_bashrc:
        abs_rc = os.path.abspath(os.path.expanduser(bashrc_path or "~/.bashrc"))
        rc_parent = os.path.dirname(abs_rc)
        if rc_parent:
            os.makedirs(rc_parent, exist_ok=True)
        existing = ""
        if os.path.isfile(abs_rc):
            with open(abs_rc, "r", encoding="utf-8", errors="replace") as fh:
                existing = fh.read()
        escaped_target = abs_target.replace("\\", "\\\\").replace('"', '\\"')
        block = (
            f"{BASHRC_MARKER}\n"
            f'[ -f "{escaped_target}" ] && source "{escaped_target}"\n'
            f"{BASHRC_MARKER_END}\n"
        )
        if BASHRC_MARKER in existing and BASHRC_MARKER_END in existing:
            pattern = re.compile(
                re.escape(BASHRC_MARKER) + r".*?" + re.escape(BASHRC_MARKER_END) + r"\n?",
                re.DOTALL,
            )
            updated = pattern.sub(block, existing, count=1)
        else:
            sep = "" if (not existing or existing.endswith("\n")) else "\n"
            sep2 = "" if not existing else "\n"
            updated = existing + sep + sep2 + block
        if updated != existing:
            with open(abs_rc, "w", encoding="utf-8") as fh:
                fh.write(updated)
            bashrc_updated = True
    return abs_target, bashrc_updated


def disable_bash_completion(
    *,
    target_path: Optional[str] = None,
    bashrc_path: Optional[str] = None,
) -> Tuple[bool, bool]:
    """Remove installed Bash completion file and strip its block from ~/.bashrc."""
    abs_target = os.path.abspath(os.path.expanduser(target_path or default_bash_completion_path()))
    removed_file = False
    if os.path.isfile(abs_target):
        os.remove(abs_target)
        removed_file = True

    updated_rc = False
    abs_rc = os.path.abspath(os.path.expanduser(bashrc_path or "~/.bashrc"))
    if os.path.isfile(abs_rc):
        with open(abs_rc, "r", encoding="utf-8", errors="replace") as fh:
            existing = fh.read()
        cleaned, changed = _strip_bashrc_block(existing)
        if changed:
            with open(abs_rc, "w", encoding="utf-8") as fh:
                fh.write(cleaned)
            updated_rc = True
    return removed_file, updated_rc


def build_enable_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="motlhala enable",
        description="Install and enable persistent Bash tab-completion for motlhala in one command.",
    )
    parser.add_argument(
        "shell",
        nargs="?",
        default="bash",
        choices=("bash",),
        help="Target shell (default: bash).",
    )
    parser.add_argument(
        "--disable",
        "--remove",
        dest="disable",
        action="store_true",
        help="Remove installed completion script and its ~/.bashrc hook.",
    )
    parser.add_argument(
        "--no-bashrc",
        action="store_true",
        help="Write the XDG completion file without modifying ~/.bashrc.",
    )
    parser.add_argument(
        "--path",
        dest="target_path",
        default=None,
        metavar="FILE",
        help="Custom destination path for the completion script.",
    )
    parser.add_argument(
        "--bashrc",
        dest="bashrc_path",
        default=None,
        metavar="FILE",
        help="Custom rc file path (default: ~/.bashrc).",
    )
    return parser


def main_enable(argv: Optional[List[str]] = None) -> int:
    parser = build_enable_arg_parser()
    args = parser.parse_args(argv)
    if args.disable:
        removed, updated_rc = disable_bash_completion(
            target_path=args.target_path,
            bashrc_path=args.bashrc_path,
        )
        print(
            f"Disabled motlhala Bash completion "
            f"(file removed: {'yes' if removed else 'no'}, rc updated: {'yes' if updated_rc else 'no'})."
        )
        return 0

    abs_target, updated_rc = enable_bash_completion(
        target_path=args.target_path,
        bashrc_path=args.bashrc_path,
        update_bashrc=not args.no_bashrc,
    )
    rc_label = os.path.abspath(os.path.expanduser(args.bashrc_path or "~/.bashrc"))
    print(f"Installed Bash completion -> {abs_target}")
    if not args.no_bashrc:
        status = "updated" if updated_rc else "already configured"
        print(f"Shell rc ({rc_label}): {status}")
    print("Restart your terminal or run this once in your current shell:")
    print(f'  source "{abs_target}"')
    return 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    if args.shell == "bash":
        sys.stdout.write(render_bash_completion())
        return 0
    return 2
