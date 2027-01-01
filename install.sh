#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EDITABLE=0
UNINSTALL=0
INSTALL_TUI=1
INSTALL_COMPLETION=1
BIN_DIR="${XDG_BIN_HOME:-$HOME/.local/bin}"
COMP_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/bash-completion/completions"

usage() {
  cat <<'EOF'
Usage: ./install.sh [options]

Install motlhala via pipx, build the zero-dependency Go TUI binary (motlhala-tui),
and install Bash tab-completion.

Options:
  -e, --editable     Install Python package in editable mode (pipx install --force -e .)
  -u, --uninstall    Uninstall motlhala (pipx package, motlhala-tui binary, and Bash completion)
      --bin-dir DIR  Install directory for motlhala-tui (default: ~/.local/bin)
      --no-tui       Skip building/installing motlhala-tui
      --no-completion Skip installing Bash completion script
  -h, --help         Show this help message and exit
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -e|--editable)
      EDITABLE=1
      shift
      ;;
    -u|--uninstall)
      UNINSTALL=1
      shift
      ;;
    --bin-dir)
      [[ $# -ge 2 ]] || { echo "Error: --bin-dir requires a directory path" >&2; exit 2; }
      BIN_DIR="$2"
      shift 2
      ;;
    --no-tui)
      INSTALL_TUI=0
      shift
      ;;
    --no-completion)
      INSTALL_COMPLETION=0
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: Unknown option '$1' (run ./install.sh --help)" >&2
      exit 2
      ;;
  esac
done

do_uninstall() {
  echo "[1/3] Removing Bash completion..."
  if command -v motlhala >/dev/null 2>&1; then
    motlhala enable --disable >/dev/null 2>&1 || true
  elif command -v python3 >/dev/null 2>&1; then
    PYTHONPATH="$ROOT_DIR/src" python3 -m motlhala enable --disable >/dev/null 2>&1 || true
  fi
  if [[ -f "$COMP_DIR/motlhala" ]]; then
    rm -f "$COMP_DIR/motlhala"
    echo "      Removed: $COMP_DIR/motlhala"
  else
    echo "      Not present: $COMP_DIR/motlhala"
  fi

  echo "[2/3] Uninstalling motlhala Python package via pipx..."
  if command -v pipx >/dev/null 2>&1; then
    if ! pipx uninstall motlhala; then
      echo "      Note: 'motlhala' was not installed via pipx (or already removed)."
    fi
  else
    echo "      Note: 'pipx' not found in PATH; skipping pipx uninstall."
  fi

  echo "[3/3] Removing compiled Go TUI binary..."
  local removed_tui=0
  if [[ -f "$BIN_DIR/motlhala-tui" ]]; then
    rm -f "$BIN_DIR/motlhala-tui"
    echo "      Removed: $BIN_DIR/motlhala-tui"
    removed_tui=1
  fi
  if [[ -f "$ROOT_DIR/tui/motlhala-tui" ]]; then
    rm -f "$ROOT_DIR/tui/motlhala-tui"
    echo "      Removed: $ROOT_DIR/tui/motlhala-tui"
    removed_tui=1
  fi
  if [[ "$removed_tui" -eq 0 ]]; then
    echo "      Not present: $BIN_DIR/motlhala-tui"
  fi

  echo ""
  echo "Uninstall complete! Your SQLite case .db files were not touched."
}

if [[ "$UNINSTALL" -eq 1 ]]; then
  do_uninstall
  exit 0
fi

if ! command -v pipx >/dev/null 2>&1; then
  echo "Error: 'pipx' not found in PATH. Install pipx first or run: pip install -e \"$ROOT_DIR\"" >&2
  exit 1
fi

echo "[1/3] Installing motlhala Python package with pipx..."
if [[ "$EDITABLE" -eq 1 ]]; then
  pipx install --force -e "$ROOT_DIR"
else
  pipx install --force "$ROOT_DIR"
fi

detect_go_install_cmd() {
  local sudo_pfx=""
  if [[ "${EUID:-$(id -u)}" -ne 0 ]] && command -v sudo >/dev/null 2>&1; then
    sudo_pfx="sudo "
  fi
  if command -v pacman >/dev/null 2>&1; then
    echo "${sudo_pfx}pacman -S --needed go"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "${sudo_pfx}apt-get update && ${sudo_pfx}apt-get install -y golang-go"
  elif command -v dnf >/dev/null 2>&1; then
    echo "${sudo_pfx}dnf install -y golang"
  elif command -v yum >/dev/null 2>&1; then
    echo "${sudo_pfx}yum install -y golang"
  elif command -v zypper >/dev/null 2>&1; then
    echo "${sudo_pfx}zypper install -y go"
  elif command -v apk >/dev/null 2>&1; then
    echo "${sudo_pfx}apk add go"
  elif command -v brew >/dev/null 2>&1; then
    echo "brew install go"
  else
    echo ""
  fi
}

ensure_go_installed() {
  if command -v go >/dev/null 2>&1; then
    return 0
  fi

  local install_cmd
  install_cmd="$(detect_go_install_cmd)"
  echo "Notice: 'go' is not installed or not in PATH (needed to build motlhala-tui)." >&2

  if [[ ! -t 0 ]]; then
    if [[ -n "$install_cmd" ]]; then
      echo "Install Go with: $install_cmd" >&2
    else
      echo "Download Go from: https://go.dev/dl/" >&2
    fi
    echo "Or re-run with --no-tui to install without the Go TUI." >&2
    return 1
  fi

  while ! command -v go >/dev/null 2>&1; do
    if [[ -n "$install_cmd" ]]; then
      read -r -p "Install Go now using '$install_cmd'? [Y]es / [s]kip TUI / [q]uit: " ans || ans="q"
      case "${ans,,}" in
        ""|y|yes)
          echo "Running: $install_cmd"
          if bash -c "$install_cmd"; then
            hash -r
            if command -v go >/dev/null 2>&1; then
              echo "Go installed: $(go version)"
              return 0
            fi
          fi
          echo "Warning: Go installation did not succeed or 'go' is not yet in PATH." >&2
          read -r -p "Continue without TUI? [s]kip TUI / [q]uit: " post_ans || post_ans="q"
          case "${post_ans,,}" in
            s|skip)
              INSTALL_TUI=0
              return 0
              ;;
            *)
              return 1
              ;;
          esac
          ;;
        s|skip)
          INSTALL_TUI=0
          return 0
          ;;
        q|quit|n|no)
          return 1
          ;;
        *)
          echo "Please enter y (install), s (skip TUI), or q (quit)."
          ;;
      esac
    else
      echo "No supported package manager detected. Install Go manually from: https://go.dev/dl/" >&2
      read -r -p "Press [Enter] once Go is installed to re-check, [s]kip TUI, or [q]uit: " ans || ans="q"
      case "${ans,,}" in
        s|skip)
          INSTALL_TUI=0
          return 0
          ;;
        q|quit|n|no)
          return 1
          ;;
        *)
          hash -r
          ;;
      esac
    fi
  done
  return 0
}

if [[ "$INSTALL_TUI" -eq 1 ]]; then
  echo "[2/3] Building Go TUI binary (motlhala-tui)..."
  if ! ensure_go_installed; then
    exit 1
  fi
  if [[ "$INSTALL_TUI" -eq 1 ]]; then
    mkdir -p "$BIN_DIR"
    go -C "$ROOT_DIR/tui" build -o "$BIN_DIR/motlhala-tui" .
    if [[ "$EDITABLE" -eq 1 ]]; then
      go -C "$ROOT_DIR/tui" build -o "$ROOT_DIR/tui/motlhala-tui" .
    fi
    echo "      Installed: $BIN_DIR/motlhala-tui"
  else
    echo "      Skipped Go TUI build."
  fi
else
  echo "[2/3] Skipping Go TUI build (--no-tui)."
fi

if [[ "$INSTALL_COMPLETION" -eq 1 ]]; then
  echo "[3/3] Installing Bash completion..."
  mkdir -p "$COMP_DIR"
  if command -v motlhala >/dev/null 2>&1; then
    motlhala completion bash > "$COMP_DIR/motlhala"
  else
    PYTHONPATH="$ROOT_DIR/src" python3 -m motlhala completion bash > "$COMP_DIR/motlhala"
  fi
  echo "      Installed: $COMP_DIR/motlhala"
else
  echo "[3/3] Skipping Bash completion (--no-completion)."
fi

echo ""
echo "Done! CLI entrypoints installed in ~/.local/bin (motlhala, log-hunt, binlog-hunt, trace-hunt)."
if [[ "$INSTALL_COMPLETION" -eq 1 ]]; then
  echo "To enable tab-completion in your current shell:"
  echo "  source \"$COMP_DIR/motlhala\""
fi
