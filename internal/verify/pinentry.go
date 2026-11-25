package verify

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"
)

// ErrCancelled means the user closed the dialog or said no.
var ErrCancelled = errors.New("cancelled by the user")

// Pinentry is a dialog program speaking the Assuan protocol, as used by GnuPG.
type Pinentry struct {
	// Program is the path of the pinentry executable.
	Program string
}

// FindPinentry returns the program named by TPM_PASSKEY_PINENTRY, or the first
// graphical pinentry installed.
func FindPinentry() (Pinentry, error) {
	if p := os.Getenv("TPM_PASSKEY_PINENTRY"); p != "" {
		return Pinentry{p}, nil
	}
	for _, name := range []string{"pinentry-gnome3", "pinentry-qt", "pinentry-gtk", "pinentry-gtk-2", "pinentry"} {
		if p, err := exec.LookPath(name); err == nil {
			return Pinentry{p}, nil
		}
	}
	return Pinentry{}, errors.New("no pinentry program found")
}

// Dialog is what to show.
type Dialog struct {
	Description string
	Error       string
	OK          string
	NotOK       string // if set, a third button
}

// AskPIN shows a PIN dialog.
func (p Pinentry) AskPIN(ctx context.Context, d Dialog) (string, error) {
	var pin string
	err := p.run(ctx, d, "GETPIN", func(data string) { pin = data })
	return pin, err
}

// errNotOK is the third button.
var errNotOK = errors.New("declined")

// Confirm shows a dialog without a PIN field. It returns false if the third
// button was pressed, and ErrCancelled if the dialog was cancelled.
func (p Pinentry) Confirm(ctx context.Context, d Dialog) (bool, error) {
	err := p.run(ctx, d, "CONFIRM", func(string) {})
	if errors.Is(err, errNotOK) {
		return false, nil
	}
	return err == nil, err
}

func (p Pinentry) run(ctx context.Context, d Dialog, command string, data func(string)) (err error) {
	cmd := exec.CommandContext(ctx, p.Program)
	cmd.WaitDelay = time.Second
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start pinentry: %w", err)
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
		if ctx.Err() != nil {
			err = ctx.Err()
		}
	}()

	// The kill does not reach children of a pinentry wrapper, and one of those
	// could keep the pipe open.
	stop := context.AfterFunc(ctx, func() { _ = stdout.Close() })
	defer stop()

	out := bufio.NewScanner(stdout)
	reply := func() error {
		for out.Scan() {
			line := out.Text()
			word, rest, _ := strings.Cut(line, " ")
			switch word {
			case "OK":
				return nil
			case "ERR":
				return assuanError(rest)
			case "D":
				data(assuanDecode(rest))
			}
		}
		return errors.Join(errors.New("pinentry stopped unexpectedly"), out.Err())
	}
	send := func(line string) error {
		if _, err := fmt.Fprintln(stdin, line); err != nil {
			return err
		}
		return reply()
	}

	if err := reply(); err != nil { // greeting
		return err
	}
	setup := []struct{ name, value string }{
		{"SETTITLE", "Passkey"},
		{"SETDESC", d.Description},
		{"SETPROMPT", "PIN:"},
		{"SETERROR", d.Error},
		{"SETOK", d.OK},
		{"SETNOTOK", d.NotOK},
	}
	for _, s := range setup {
		if s.value == "" {
			continue
		}
		if err := send(s.name + " " + assuanEncode(s.value)); err != nil {
			return fmt.Errorf("pinentry %s: %w", s.name, err)
		}
	}
	if tty := os.Getenv("GPG_TTY"); tty != "" {
		_ = send("OPTION ttyname=" + assuanEncode(tty))
	}
	if err := send(command); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(stdin, "BYE")
	return nil
}

func assuanError(rest string) error {
	var code int
	if _, err := fmt.Sscan(rest, &code); err != nil {
		return fmt.Errorf("pinentry: %s", rest)
	}
	switch code & 0xffff { // the low half is the code, the high half its source
	case 99: // GPG_ERR_CANCELED
		return ErrCancelled
	case 114: // GPG_ERR_NOT_CONFIRMED
		return errNotOK
	}
	return fmt.Errorf("pinentry: %s", rest)
}

func assuanEncode(s string) string {
	return strings.NewReplacer("%", "%25", "\n", "%0A", "\r", "%0D").Replace(s)
}

func assuanDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		var c byte
		if s[i] == '%' && i+2 < len(s) {
			if _, err := fmt.Sscanf(s[i+1:i+3], "%02x", &c); err == nil {
				b.WriteByte(c)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// clean makes text from a website safe to show: one line, no control or
// direction-changing characters, and not long enough to push other text away.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return -1
		}
		return r
	}, s)
	const limit = 64
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit]) + "…"
	}
	return s
}
