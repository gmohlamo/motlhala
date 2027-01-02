package main

import (
	"os"
	"os/signal"
	"syscall"
	"time"
	"unicode/utf8"
	"unsafe"
)

type KeyKind int

const (
	KeyNone KeyKind = iota
	KeyRune
	KeyUp
	KeyDown
	KeyLeft
	KeyRight
	KeyEnter
	KeyTab
	KeyShiftTab
	KeyEsc
	KeyBackspace
	KeyDelete
	KeyCtrlA
	KeyCtrlC
	KeyCtrlD
	KeyCtrlE
	KeyCtrlK
	KeyCtrlU
	KeyCtrlX
	KeyPgUp
	KeyPgDn
	KeyHome
	KeyEnd
)

type KeyEvent struct {
	Kind KeyKind
	Rune rune
}

type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

type Terminal struct {
	fd       uintptr
	orig     syscall.Termios
	restored bool
	sigCh    chan os.Signal
}

func EnterRawTerminal() (*Terminal, error) {
	fd := os.Stdin.Fd()
	var orig syscall.Termios
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&orig))); errno != 0 {
		return nil, errno
	}
	raw := orig
	raw.Iflag &^= syscall.IGNBRK | syscall.BRKINT | syscall.PARMRK | syscall.ISTRIP | syscall.INLCR | syscall.IGNCR | syscall.ICRNL | syscall.IXON
	raw.Oflag &^= syscall.OPOST
	raw.Lflag &^= syscall.ECHO | syscall.ECHONL | syscall.ICANON | syscall.ISIG | syscall.IEXTEN
	raw.Cflag &^= syscall.CSIZE | syscall.PARENB
	raw.Cflag |= syscall.CS8
	raw.Cc[syscall.VMIN] = 0
	raw.Cc[syscall.VTIME] = 1 // 100ms read timeout so Esc & SIGWINCH stay responsive

	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&raw))); errno != 0 {
		return nil, errno
	}

	t := &Terminal{
		fd:    fd,
		orig:  orig,
		sigCh: make(chan os.Signal, 4),
	}
	signal.Notify(t.sigCh, syscall.SIGWINCH)
	// Alternate screen + hide cursor
	_, _ = os.Stdout.WriteString("\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")
	return t, nil
}

func (t *Terminal) Restore() {
	if t == nil || t.restored {
		return
	}
	t.restored = true
	signal.Stop(t.sigCh)
	_, _ = os.Stdout.WriteString("\x1b[0m\x1b[?25h\x1b[?1049l")
	_, _, _ = syscall.Syscall(syscall.SYS_IOCTL, t.fd, syscall.TCSETS, uintptr(unsafe.Pointer(&t.orig)))
}

func (t *Terminal) Size() (int, int) {
	var ws winsize
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, os.Stdout.Fd(), syscall.TIOCGWINSZ, uintptr(unsafe.Pointer(&ws))); errno == 0 {
		if ws.Col > 0 && ws.Row > 0 {
			return int(ws.Col), int(ws.Row)
		}
	}
	return 100, 30
}

func (t *Terminal) ResizeCh() <-chan os.Signal {
	return t.sigCh
}

func (t *Terminal) PollResize() bool {
	select {
	case <-t.sigCh:
		// drain queued signals
		for {
			select {
			case <-t.sigCh:
			default:
				return true
			}
		}
	default:
		return false
	}
}

func parseCSITilde(params []byte) KeyKind {
	n := 0
	for _, b := range params {
		if b == ';' {
			break
		}
		if b < '0' || b > '9' {
			return KeyNone
		}
		n = n*10 + int(b-'0')
	}
	switch n {
	case 1, 7:
		return KeyHome
	case 3:
		return KeyDelete
	case 4, 8:
		return KeyEnd
	case 5:
		return KeyPgUp
	case 6:
		return KeyPgDn
	default:
		return KeyNone
	}
}

// parseKeys decodes every complete keystroke/escape sequence in buf and returns
// the parsed events along with the number of bytes consumed.
func parseKeys(buf []byte) ([]KeyEvent, int) {
	var events []KeyEvent
	i := 0
	n := len(buf)
	for i < n {
		b := buf[i]
		switch b {
		case 1:
			events = append(events, KeyEvent{Kind: KeyCtrlA})
			i++
		case 3:
			events = append(events, KeyEvent{Kind: KeyCtrlC})
			i++
		case 4:
			events = append(events, KeyEvent{Kind: KeyCtrlD})
			i++
		case 5:
			events = append(events, KeyEvent{Kind: KeyCtrlE})
			i++
		case 11:
			events = append(events, KeyEvent{Kind: KeyCtrlK})
			i++
		case 21:
			events = append(events, KeyEvent{Kind: KeyCtrlU})
			i++
		case 24:
			events = append(events, KeyEvent{Kind: KeyCtrlX})
			i++
		case '\r', '\n':
			events = append(events, KeyEvent{Kind: KeyEnter})
			i++
		case '\t':
			events = append(events, KeyEvent{Kind: KeyTab})
			i++
		case 127, 8:
			events = append(events, KeyEvent{Kind: KeyBackspace})
			i++
		case 27:
			if i+1 >= n {
				// Lone ESC at end of buffer — let caller flush if read times out.
				return events, i
			}
			nxt := buf[i+1]
			if nxt == 'O' {
				// SS3 sequence (e.g. \x1bOA in application cursor mode)
				if i+2 >= n {
					return events, i
				}
				switch buf[i+2] {
				case 'A':
					events = append(events, KeyEvent{Kind: KeyUp})
				case 'B':
					events = append(events, KeyEvent{Kind: KeyDown})
				case 'C':
					events = append(events, KeyEvent{Kind: KeyRight})
				case 'D':
					events = append(events, KeyEvent{Kind: KeyLeft})
				case 'H':
					events = append(events, KeyEvent{Kind: KeyHome})
				case 'F':
					events = append(events, KeyEvent{Kind: KeyEnd})
				}
				i += 3
				continue
			}
			if nxt == '[' {
				// CSI sequence: \x1b[ [params 0x30-0x3f]* [interm 0x20-0x2f]* [final 0x40-0x7e]
				j := i + 2
				for j < n && buf[j] >= 0x20 && buf[j] <= 0x3f {
					j++
				}
				if j >= n {
					// Incomplete CSI sequence — wait for remaining bytes.
					return events, i
				}
				final := buf[j]
				if final >= 0x40 && final <= 0x7e {
					params := buf[i+2 : j]
					switch final {
					case 'A':
						events = append(events, KeyEvent{Kind: KeyUp})
					case 'B':
						events = append(events, KeyEvent{Kind: KeyDown})
					case 'C':
						events = append(events, KeyEvent{Kind: KeyRight})
					case 'D':
						events = append(events, KeyEvent{Kind: KeyLeft})
					case 'H':
						events = append(events, KeyEvent{Kind: KeyHome})
					case 'F':
						events = append(events, KeyEvent{Kind: KeyEnd})
					case 'Z':
						events = append(events, KeyEvent{Kind: KeyShiftTab})
					case '~':
						if kind := parseCSITilde(params); kind != KeyNone {
							events = append(events, KeyEvent{Kind: kind})
						}
					}
					i = j + 1
					continue
				}
				// Malformed CSI sequence: emit ESC and advance past it cleanly.
				events = append(events, KeyEvent{Kind: KeyEsc})
				i = j + 1
				continue
			}
			// Alt+key or double ESC: consume ESC+next cleanly without leaking stray rune.
			if nxt == 27 {
				events = append(events, KeyEvent{Kind: KeyEsc})
				i++
			} else {
				i += 2
			}
		default:
			if b < 0x20 {
				// Unhandled control byte — skip silently.
				i++
				continue
			}
			rem := buf[i:]
			if !utf8.FullRune(rem) {
				return events, i
			}
			r, sz := utf8.DecodeRune(rem)
			if sz > 0 {
				events = append(events, KeyEvent{Kind: KeyRune, Rune: r})
				i += sz
			} else {
				i++
			}
		}
	}
	return events, i
}

// StartKeyReader starts a background goroutine reading stdin and emitting parsed KeyEvents.
func (t *Terminal) StartKeyReader() (<-chan KeyEvent, func()) {
	keyCh := make(chan KeyEvent, 256)
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		defer close(keyCh)
		var buf [256]byte
		var pending []byte

		emit := func(ke KeyEvent) bool {
			select {
			case keyCh <- ke:
				return true
			case <-stopCh:
				return false
			}
		}

		for {
			select {
			case <-stopCh:
				return
			default:
			}
			n, err := os.Stdin.Read(buf[:])
			if n > 0 {
				pending = append(pending, buf[:n]...)
				evs, consumed := parseKeys(pending)
				if consumed > 0 {
					remaining := len(pending) - consumed
					copy(pending, pending[consumed:])
					pending = pending[:remaining]
				}
				for _, ke := range evs {
					if !emit(ke) {
						return
					}
				}
				continue
			}
			if len(pending) == 1 && pending[0] == 27 {
				pending = pending[:0]
				if !emit(KeyEvent{Kind: KeyEsc}) {
					return
				}
			} else if len(pending) > 0 {
				evs, consumed := parseKeys(pending)
				if consumed > 0 {
					remaining := len(pending) - consumed
					copy(pending, pending[consumed:])
					pending = pending[:remaining]
				} else if pending[0] == 27 {
					// Flush stale truncated escape sequence on timeout as Esc.
					pending = pending[:0]
					if !emit(KeyEvent{Kind: KeyEsc}) {
						return
					}
				}
				for _, ke := range evs {
					if !emit(ke) {
						return
					}
				}
			}
			if err != nil && err != syscall.EAGAIN && err != syscall.EINTR {
				time.Sleep(15 * time.Millisecond)
			}
		}
	}()

	stop := func() {
		close(stopCh)
		select {
		case <-doneCh:
		case <-time.After(250 * time.Millisecond):
		}
	}
	return keyCh, stop
}
