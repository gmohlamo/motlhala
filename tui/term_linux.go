package main

import (
	"os"
	"os/signal"
	"syscall"
	"time"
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
	KeyEsc
	KeyBackspace
	KeyCtrlC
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

func (t *Terminal) ReadKey() (KeyEvent, bool) {
	var buf [32]byte
	n, err := os.Stdin.Read(buf[:])
	if err != nil || n == 0 {
		if err != nil && err != syscall.EAGAIN && err != syscall.EINTR {
			time.Sleep(15 * time.Millisecond)
		}
		return KeyEvent{}, false
	}
	b := buf[:n]
	if b[0] == 3 {
		return KeyEvent{Kind: KeyCtrlC}, true
	}
	if b[0] == '\r' || b[0] == '\n' {
		return KeyEvent{Kind: KeyEnter}, true
	}
	if b[0] == '\t' {
		return KeyEvent{Kind: KeyTab}, true
	}
	if b[0] == 127 || b[0] == 8 {
		return KeyEvent{Kind: KeyBackspace}, true
	}
	if b[0] == 27 {
		if n == 1 {
			return KeyEvent{Kind: KeyEsc}, true
		}
		if n >= 3 && b[1] == '[' {
			switch b[2] {
			case 'A':
				return KeyEvent{Kind: KeyUp}, true
			case 'B':
				return KeyEvent{Kind: KeyDown}, true
			case 'C':
				return KeyEvent{Kind: KeyRight}, true
			case 'D':
				return KeyEvent{Kind: KeyLeft}, true
			case 'H':
				return KeyEvent{Kind: KeyHome}, true
			case 'F':
				return KeyEvent{Kind: KeyEnd}, true
			case '5':
				return KeyEvent{Kind: KeyPgUp}, true
			case '6':
				return KeyEvent{Kind: KeyPgDn}, true
			}
		}
		return KeyEvent{Kind: KeyEsc}, true
	}
	// Decode UTF-8 rune
	r := []rune(string(b))
	if len(r) > 0 {
		return KeyEvent{Kind: KeyRune, Rune: r[0]}, true
	}
	return KeyEvent{}, false
}
