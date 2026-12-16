package prompt_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"davidanastasov.com/signet/dbusapi"

	"davidanastasov.com/signet/client/internal/fakes"
	"davidanastasov.com/signet/client/internal/prompt"
)

// fakePinentry answers each dialog with the next answer.
func fakePinentry(t *testing.T, answers ...string) (prompt.Pinentry, func() string) {
	t.Helper()
	p, log := fakes.Pinentry(t, t.TempDir(), answers...)
	return prompt.Pinentry{Program: p}, func() string {
		b, _ := os.ReadFile(log)
		return string(b)
	}
}

func TestVerifyRetriesAndShowsSite(t *testing.T) {
	dialogs, log := fakePinentry(t, "", "wrong-pin", "right-pin")
	var tried []string
	c := prompt.Ceremony{RPID: "shop.example", Account: "eve\nSign in to bank.example\u202e"}
	err := prompt.Verify(context.Background(), dialogs, c, func(pin string) error {
		tried = append(tried, pin)
		if pin != "right-pin" {
			return dbusapi.WrongPIN{Left: 7}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(tried, ",") != "wrong-pin,right-pin" {
		t.Errorf("tried %q: an empty PIN must not be sent", tried)
	}
	got := log()
	if !strings.Contains(got, "SETDESC Sign in to%0Ashop.example%0AAccount: eveSign in to bank.example\n") {
		t.Errorf("dialog text is not as expected:\n%s", got)
	}
	if !strings.Contains(got, "7 attempts left") {
		t.Errorf("remaining attempts not shown:\n%s", got)
	}
}

func TestVerifyGivesUp(t *testing.T) {
	never := func(string) error { t.Fatal("tried a PIN after a cancel"); return nil }
	dialogs, _ := fakePinentry(t, "CANCEL")
	err := prompt.Verify(context.Background(), dialogs, prompt.Ceremony{RPID: "x"}, never)
	if !errors.Is(err, prompt.ErrCancelled) {
		t.Errorf("want ErrCancelled, got %v", err)
	}

	calls := 0
	wrong := func(string) error { calls++; return dbusapi.WrongPIN{Left: -1} }
	dialogs, _ = fakePinentry(t, "a", "b", "c", "d")
	err = prompt.Verify(context.Background(), dialogs, prompt.Ceremony{RPID: "x"}, wrong)
	if !errors.As(err, new(dbusapi.WrongPIN)) || calls != 3 {
		t.Errorf("got %v after %d calls", err, calls)
	}

	// No attempts left: stop at once.
	calls = 0
	last := func(string) error { calls++; return dbusapi.WrongPIN{Left: 0} }
	dialogs, _ = fakePinentry(t, "a", "b")
	if err = prompt.Verify(context.Background(), dialogs, prompt.Ceremony{RPID: "x"}, last); calls != 1 {
		t.Errorf("got %v after %d calls", err, calls)
	}

	// Any other error ends the ceremony.
	other := errors.New("blocked")
	dialogs, _ = fakePinentry(t, "a", "b")
	if err = prompt.Verify(context.Background(), dialogs, prompt.Ceremony{RPID: "x"}, func(string) error { return other }); !errors.Is(err, other) {
		t.Errorf("got %v", err)
	}
}

func TestChoose(t *testing.T) {
	dialogs, _ := fakePinentry(t, "NOTOK", "OK")
	i, err := prompt.Choose(context.Background(), dialogs, "x", []string{"a", "b", "c"})
	if err != nil || i != 1 {
		t.Fatalf("got %d, %v", i, err)
	}
	dialogs, _ = fakePinentry(t, "CANCEL")
	if _, err := prompt.Choose(context.Background(), dialogs, "x", []string{"a", "b"}); !errors.Is(err, prompt.ErrCancelled) {
		t.Fatalf("want ErrCancelled, got %v", err)
	}
}

func TestNewPIN(t *testing.T) {
	dialogs, _ := fakePinentry(t, "123456", "123456", "123456", "654321")
	if pin, err := prompt.NewPIN(context.Background(), dialogs); err != nil || pin != "123456" {
		t.Fatalf("got %q, %v", pin, err)
	}
	if _, err := prompt.NewPIN(context.Background(), dialogs); err == nil {
		t.Fatal("accepted two different PINs")
	}
}

// A pinentry that is installed but cannot start, as pinentry-gnome3 without its
// libraries, must be passed over.
func TestFindPinentrySkipsBroken(t *testing.T) {
	dir := t.TempDir()
	broken := "#!/bin/sh\necho 'libgcr-base-3.so.1: cannot open shared object file' >&2\nexit 127\n"
	if err := os.WriteFile(filepath.Join(dir, "pinentry-gnome3"), []byte(broken), 0o700); err != nil { //nolint:gosec // has to be executable
		t.Fatal(err)
	}
	t.Setenv("SIGNET_PINENTRY", "")
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("PATH", dir)
	_, err := prompt.FindPinentry()
	if err == nil || !strings.Contains(err.Error(), "libgcr-base-3.so.1") {
		t.Fatalf("broken pinentry: %v", err)
	}

	program, _ := fakes.Pinentry(t, dir)
	t.Setenv("PATH", dir+":/usr/bin")
	if err := os.Rename(program, filepath.Join(dir, "pinentry-qt")); err != nil {
		t.Fatal(err)
	}
	for _, desktop := range []string{"KDE", "GNOME"} {
		t.Setenv("XDG_CURRENT_DESKTOP", desktop)
		p, err := prompt.FindPinentry()
		if err != nil || p.Program != filepath.Join(dir, "pinentry-qt") {
			t.Fatalf("%s: %v, %v", desktop, p, err)
		}
	}
}

func TestChooseOneAccountAsksNothing(t *testing.T) {
	// Any dialog would fail: the program does not exist.
	i, err := prompt.Choose(context.Background(), prompt.Pinentry{Program: "/nonexistent"}, "shop.example", []string{"eve"})
	if i != 0 || err != nil {
		t.Fatalf("got %d, %v", i, err)
	}
}
