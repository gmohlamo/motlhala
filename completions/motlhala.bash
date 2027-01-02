# Bash completion for motlhala, log-hunt, binlog-hunt, and trace-hunt
# Generated dynamically by: motlhala completion bash
# Enable with: source <(motlhala completion bash)

_motlhala_complete_subcmd() {
  local sub="$1"
  local cur="${COMP_WORDS[COMP_CWORD]}"
  local prev="${COMP_WORDS[COMP_CWORD-1]}"
  case "$sub" in
    log)
      case "$prev" in
        --format)
          COMPREPLY=( $(compgen -W "csv json jsonl text" -- "$cur") )
          return 0
          ;;
        --sort)
          COMPREPLY=( $(compgen -W "asc desc none" -- "$cur") )
          return 0
          ;;
        --ui)
          COMPREPLY=( $(compgen -W "auto fzf curses" -- "$cur") )
          return 0
          ;;
        -F)
          COMPREPLY=( $(compgen -W "csv json jsonl text" -- "$cur") )
          return 0
          ;;
      esac
      if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "-h --help --regex-help --help-syntax -f --file --source --no-recursive -k --keyword -e --regex-pattern -K --keyword-file --keywords-file -m --merge --combine --regex --case-sensitive -o --output -F --format --clean-csv --no-clean-prompt -C --context --max-per-file --include --exclude --start-date --from --end-date --to --include-undated --ts-format --ts-col --timestamp-col --fix-ts --reparse-ts --in-place --cut-after --cut-col --cut-regex --cut-out-col --open-lnav --lnav-filter -w --workers --no-tui --summary-md --no-summary --sort --compact --no-color --utc --input-tz --source-tz --output-tz --tz --cache-dir --temp-dir --spill-threshold --browse --view --load --ui --focus-col --browse-col --display-col --fuzzy --no-wrap --no-decode-b64 --py-parser --parse-py --python-parser --sh-parser --shell-parser --parse-sh --shell --transform-list --export-dir --export-payloads --decode-csv --decoded-csv --decoded-only --b64-depth --search-payloads --search-decoded --deep-search --save-cleaned --clean-out --hostname --host --filter-source --only-source --filter-src --exclude-source --exclude-src --filter-hostname --filter-host --only-host --exclude-hostname --exclude-host" -- "$cur") )
      else
        COMPREPLY=( $(compgen -f -- "$cur") )
      fi
      return 0
      ;;
    binlog)
      case "$prev" in
        --format)
          COMPREPLY=( $(compgen -W "json jsonl csv" -- "$cur") )
          return 0
          ;;
        -f)
          COMPREPLY=( $(compgen -W "json jsonl csv" -- "$cur") )
          return 0
          ;;
      esac
      if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "-h --help --regex-help --help-syntax -r --recursive -o --output -f --format -k --keyword -e --regex-pattern --search-payloads --search-decoded --deep-search --b64-depth --keywords-file --keywords-only --only --no-prefilter --regex --case-sensitive --rows-query --auth-summary-only --bf-threshold --bf-window-mins --spray-users --multi-ip-threshold --start-date --from --end-date --to --ts-format -d --database -w --workers --no-tui --mysqlbinlog --cache-dir --temp-dir --spill-threshold --list-tables --schema-report --schema --table --samples" -- "$cur") )
      else
        COMPREPLY=( $(compgen -f -- "$cur") )
      fi
      return 0
      ;;
    trace)
      case "$prev" in
        --min-severity)
          COMPREPLY=( $(compgen -W "low medium high critical" -- "$cur") )
          return 0
          ;;
        --severity)
          COMPREPLY=( $(compgen -W "low medium high critical" -- "$cur") )
          return 0
          ;;
      esac
      if [[ "$cur" == -* ]]; then
        COMPREPLY=( $(compgen -W "-h --help -f --file --no-recursive --include --exclude --host --hostname --host-os --only-host --filter-host --input-tz --output-tz --utc --from --start-date --to --end-date --ts-col --event-col --host-col --source-col --user-col --clean-csv --no-clean-prompt -q --quiet --no-progress -k --keyword -K --keyword-file --trace --case-sensitive --rules --no-default-rules --category --min-severity --window --lookback --cross-host --redact-creds --no-decode-b64 --b64-depth -o --csv --csv-columns --list-csv-columns --extract --extract-out --extract-unique --extract-findings-only --rebuild-files --export-endpoints --endpoints-unique --expand-ranges --export-creds --creds-unique --typst --typst-style --compile --md --json --title --list-rules --print-rule-schema --print-plugin-template --print-typst-style --db --tui --graph-summary --pivot --depth --path-from --path-to --max-depth --chronological --rescan --mark-noise --unmark-noise --include-noise --set-mitre --set-host-os --verify --unverify --verified-only --add-node --add-edge --add-event --link-node --trace-id --stage --ts --severity --note --event-text" -- "$cur") )
      else
        COMPREPLY=( $(compgen -f -- "$cur") )
      fi
      return 0
      ;;
    enable)
      COMPREPLY=( $(compgen -W "bash --disable --remove --no-bashrc --path --bashrc -h --help" -- "$cur") )
      return 0
      ;;
    completion)
      COMPREPLY=( $(compgen -W "bash -h --help" -- "$cur") )
      return 0
      ;;
  esac
}

_motlhala_complete() {
  local cur="${COMP_WORDS[COMP_CWORD]}"
  if [[ $COMP_CWORD -eq 1 ]]; then
    COMPREPLY=( $(compgen -W "log binlog trace enable completion -V --version -h --help" -- "$cur") )
    return 0
  fi
  _motlhala_complete_subcmd "${COMP_WORDS[1]}"
}

_log_hunt_complete() { _motlhala_complete_subcmd log; }
_binlog_hunt_complete() { _motlhala_complete_subcmd binlog; }
_trace_hunt_complete() { _motlhala_complete_subcmd trace; }

complete -o default -o bashdefault -F _motlhala_complete motlhala
complete -o default -o bashdefault -F _log_hunt_complete log-hunt
complete -o default -o bashdefault -F _binlog_hunt_complete binlog-hunt
complete -o default -o bashdefault -F _trace_hunt_complete trace-hunt
