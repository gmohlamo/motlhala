"""Zero-dependency live progress reporting for CLI phases (TTY spinner/bar + plain fallback)."""

from __future__ import annotations

import os
import re
import shutil
import sys
import time
from typing import Optional

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def format_duration(seconds: float) -> str:
    """Format elapsed seconds into a compact human-readable string."""
    s = max(0.0, float(seconds))
    if s < 60.0:
        return f"{s:.1f}s"
    mins = int(s // 60)
    rem = int(round(s - mins * 60))
    if rem == 60:
        mins += 1
        rem = 0
    if mins < 60:
        return f"{mins}m{rem:02d}s"
    hours = mins // 60
    mins = mins % 60
    return f"{hours}h{mins:02d}m"


def format_bytes(num_bytes: int) -> str:
    """Format a byte count into B/KB/MB/GB/TB units."""
    val = float(max(0, int(num_bytes)))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if val < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(val)}B"
            return f"{val:.1f}{unit}"
        val /= 1024.0
    return f"{val:.1f}TB"


def _visible_len(text: str) -> int:
    """Return printed column length ignoring ANSI escape sequences."""
    return len(_ANSI_RE.sub("", text))


def _clip_ansi(text: str, max_width: int) -> str:
    """Clip a string containing ANSI SGR sequences to at most max_width visible chars."""
    if max_width <= 0:
        return ""
    if _visible_len(text) <= max_width:
        return text

    ellipsis = "…" if max_width >= 2 else "~"
    limit = max(0, max_width - len(ellipsis))
    out: list[str] = []
    vis = 0
    pos = 0
    had_ansi = False

    while pos < len(text) and vis < limit:
        m = _ANSI_RE.match(text, pos)
        if m:
            out.append(m.group(0))
            had_ansi = True
            pos = m.end()
            continue
        out.append(text[pos])
        vis += 1
        pos += 1

    out.append(ellipsis)
    if had_ansi:
        out.append("\x1b[0m")
    return "".join(out)


class ProgressReporter:
    """Render live single-line progress on TTY stderr and throttled plain milestones otherwise."""

    UNICODE_SPINNER = ("⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏")
    ASCII_SPINNER = ("|", "/", "-", "\\")

    def __init__(
        self,
        *,
        enabled: bool = True,
        plain: bool = False,
        stream=None,
        min_interval: float = 0.08,
        plain_interval: float = 2.0,
    ) -> None:
        self.stream = stream if stream is not None else sys.stderr
        self.enabled = bool(enabled)
        self.min_interval = max(0.0, float(min_interval))
        self.plain_interval = max(0.0, float(plain_interval))

        is_tty_fn = getattr(self.stream, "isatty", None)
        stream_is_tty = bool(callable(is_tty_fn) and is_tty_fn())
        self.is_tty = bool(self.enabled and not plain and stream_is_tty)
        self.use_color = self.is_tty and ("NO_COLOR" not in os.environ)
        enc = (getattr(self.stream, "encoding", None) or "").lower()
        self.use_unicode = enc.startswith("utf")

        self._label = ""
        self._total: Optional[int] = None
        self._phase_start = 0.0
        self._last_draw = 0.0
        self._last_plain = 0.0
        self._spin_idx = 0
        self._active_line = False
        self._in_phase = False

    def __enter__(self) -> "ProgressReporter":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.clear()

    def _c(self, code: str, text: str) -> str:
        return f"\x1b[{code}m{text}\x1b[0m" if self.use_color else text

    def _term_width(self) -> int:
        try:
            cols = shutil.get_terminal_size(fallback=(100, 24)).columns
            return max(30, cols - 1)
        except OSError:
            return 99

    def _bar(self, ratio: float, width: int = 16) -> str:
        clamped = max(0.0, min(1.0, ratio))
        filled = int(round(clamped * width))
        f_ch, e_ch = ("█", "░") if self.use_unicode else ("#", "-")
        filled_s = self._c("36", f_ch * filled) if filled else ""
        empty_s = self._c("2", e_ch * (width - filled)) if filled < width else ""
        return f"[{filled_s}{empty_s}]"

    def _write_tty_line(self, content: str) -> None:
        clipped = _clip_ansi(content, self._term_width())
        self.stream.write(f"\r\x1b[2K{clipped}")
        self.stream.flush()
        self._active_line = True

    def clear(self) -> None:
        """Erase the active transient TTY progress line, if any."""
        if self._active_line:
            self.stream.write("\r\x1b[2K")
            self.stream.flush()
            self._active_line = False

    def log(self, message: str) -> None:
        """Write a permanent message to the progress stream without colliding with a spinner."""
        self.clear()
        self.stream.write(f"{message}\n")
        self.stream.flush()

    def start_phase(self, label: str, detail: str = "", *, total: Optional[int] = None) -> None:
        """Begin a named progress phase and immediately render initial TTY feedback."""
        if not self.enabled:
            return
        now = time.monotonic()
        self._label = label
        self._total = total if (total is not None and total > 0) else None
        self._phase_start = now
        self._last_draw = 0.0
        self._last_plain = now
        self._in_phase = True
        if self.is_tty:
            self.update(detail, current=0 if self._total else None, total=self._total, force=True)

    def update(
        self,
        detail: str = "",
        *,
        current: Optional[int] = None,
        total: Optional[int] = None,
        force: bool = False,
    ) -> None:
        """Update the current phase status (throttled on both TTY and non-TTY streams)."""
        if not self.enabled:
            return
        if total is not None:
            self._total = total if total > 0 else None
        eff_total = self._total
        now = time.monotonic()
        elapsed = format_duration(now - self._phase_start) if self._phase_start else "0.0s"

        if self.is_tty:
            if not force and self._last_draw and (now - self._last_draw) < self.min_interval:
                return
            self._last_draw = now
            frames = self.UNICODE_SPINNER if self.use_unicode else self.ASCII_SPINNER
            spin = self._c("36", frames[self._spin_idx % len(frames)])
            self._spin_idx += 1

            parts = [spin, self._c("1", self._label or "Working")]
            if eff_total is not None and eff_total > 0 and current is not None:
                ratio = max(0.0, min(1.0, current / eff_total))
                parts.append(f"{self._bar(ratio)} {ratio * 100:5.1f}%")
            if detail:
                parts.append(detail)
            parts.append(self._c("2", elapsed))
            self._write_tty_line("  ".join(parts))
            return

        if not force and (now - self._last_plain) < self.plain_interval:
            return
        self._last_plain = now
        prefix = f"[PROGRESS] {self._label or 'Working'}"
        info_parts: list[str] = []
        if eff_total is not None and eff_total > 0 and current is not None:
            ratio = max(0.0, min(1.0, current / eff_total))
            info_parts.append(f"{ratio * 100:.1f}%")
        if detail:
            info_parts.append(detail)
        info_str = " ".join(info_parts)
        line = f"{prefix}: {info_str} ({elapsed})" if info_str else f"{prefix} ({elapsed})"
        self.stream.write(f"{line}\n")
        self.stream.flush()

    def finish_phase(self, summary: str = "") -> None:
        """Complete the current phase and emit a permanent summary line."""
        if not self.enabled:
            return
        self.clear()
        elapsed = format_duration(time.monotonic() - self._phase_start) if self._phase_start else "0.0s"
        msg = summary or self._label or "Done"
        self._in_phase = False
        self._total = None
        if self.is_tty:
            icon = self._c("1;32", "✓" if self.use_unicode else "*")
            self.stream.write(f"{icon} {msg} {self._c('2', f'({elapsed})')}\n")
        else:
            self.stream.write(f"[OK] {msg} ({elapsed})\n")
        self.stream.flush()
