package main

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

const maxOSC52Bytes = 100_000

// clipboardCopyFn is swapped in unit tests so tests never touch the host clipboard.
var clipboardCopyFn = defaultCopyToClipboard

// formatOSC52 wraps text in an OSC-52 clipboard escape sequence (with optional tmux passthrough).
func formatOSC52(text string, inTmux bool) string {
	b64 := base64.StdEncoding.EncodeToString([]byte(text))
	if inTmux {
		return "\x1bPtmux;\x1b\x1b]52;c;" + b64 + "\x07\x1b\\"
	}
	return "\x1b]52;c;" + b64 + "\x07"
}

func runClipboardCmd(text, bin string, args ...string) bool {
	if _, err := exec.LookPath(bin); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = strings.NewReader(text)
	// Leave Stdout/Stderr nil so forked Wayland/X11 clipboard daemons never hang Wait().
	cmd.Stdout = nil
	cmd.Stderr = nil
	return cmd.Run() == nil
}

func tryNativeClipboard(text string) string {
	if os.Getenv("WAYLAND_DISPLAY") != "" && runClipboardCmd(text, "wl-copy") {
		return "wl-copy"
	}
	if os.Getenv("DISPLAY") != "" {
		if runClipboardCmd(text, "xclip", "-selection", "clipboard") {
			return "xclip"
		}
		if runClipboardCmd(text, "xsel", "--clipboard", "--input") {
			return "xsel"
		}
	}
	if runClipboardCmd(text, "pbcopy") {
		return "pbcopy"
	}
	if runClipboardCmd(text, "clip.exe") {
		return "clip.exe"
	}
	return ""
}

func defaultCopyToClipboard(text string) (string, error) {
	if text == "" {
		return "", errors.New("nothing to copy")
	}
	var methods []string
	if native := tryNativeClipboard(text); native != "" {
		methods = append(methods, native)
	}
	if len(text) <= maxOSC52Bytes {
		seq := formatOSC52(text, os.Getenv("TMUX") != "")
		if _, err := os.Stdout.WriteString(seq); err == nil {
			methods = append(methods, "OSC52")
		}
	}
	if len(methods) == 0 {
		return "", fmt.Errorf("no clipboard tool (wl-copy/xclip/xsel) or OSC52 stdout available")
	}
	return strings.Join(methods, " + "), nil
}
