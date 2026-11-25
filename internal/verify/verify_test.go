package verify_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/tpmtest"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

const pin = "correct-horse%1"

type fixture struct {
	sw    *tpmtest.SWTPM
	dir   string
	store *store.Store
	vault *verify.Vault
}

func (f *fixture) reopen(t *testing.T) {
	t.Helper()
	dev, err := tpm.New(f.sw.Path)
	if err != nil {
		t.Fatal(err)
	}
	if f.store, err = store.Open(f.dir); err != nil {
		t.Fatal(err)
	}
	f.vault = verify.NewVault(dev, f.store)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{sw: tpmtest.Start(t), dir: t.TempDir()}
	f.reopen(t)
	if err := f.vault.SetPIN(pin); err != nil {
		t.Fatal(err)
	}
	return f
}

// fakePinentry answers each GETPIN with the next line of answers.
func fakePinentry(t *testing.T, answers ...string) (verify.Pinentry, func() string) {
	t.Helper()
	dir := t.TempDir()
	p, log := tpmtest.FakePinentry(t, dir, answers...)
	return verify.Pinentry{Program: p}, func() string {
		b, _ := os.ReadFile(log)
		return string(b)
	}
}

func TestPINRules(t *testing.T) {
	f := newFixture(t)
	if err := f.vault.SetPIN("another-pin"); !errors.Is(err, store.ErrPINExists) {
		t.Fatalf("want ErrPINExists, got %v", err)
	}
	for _, bad := range []string{"", "12345", strings.Repeat("x", 64), "\xff\xff\xff\xff\xff\xff"} {
		if err := f.vault.ChangePIN(pin, bad); err == nil {
			t.Errorf("accepted bad PIN %q", bad)
		}
	}
	if err := f.vault.ChangePIN(pin, "new-pin-123"); err != nil {
		t.Fatal(err)
	}
	if err := f.vault.CheckPIN(pin); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("old PIN: %v", err)
	}
	if err := f.vault.CheckPIN("new-pin-123"); err != nil {
		t.Fatal(err)
	}
}

// Many different PINs, because go-tpm mishandles zero bytes in auth values and
// would fail for roughly one PIN in eight without the hex encoding.
func TestManyPINsWork(t *testing.T) {
	f := newFixture(t)
	old := pin
	for i := range 20 {
		next := strings.Repeat(string(rune('a'+i)), 8)
		if err := f.vault.ChangePIN(old, next); err != nil {
			t.Fatal(err)
		}
		if err := f.vault.CheckPIN(next); err != nil {
			t.Fatalf("PIN %q: %v", next, err)
		}
		old = next
	}
}

func TestLockoutSurvivesDaemonRestart(t *testing.T) {
	f := newFixture(t)
	l, err := f.vault.Lockout()
	if err != nil {
		t.Fatal(err)
	}
	for range l.Remaining() {
		if err := f.vault.CheckPIN("wrong-pin"); !errors.Is(err, tpm.ErrWrongPIN) {
			t.Fatal(err)
		}
	}
	f.reopen(t)
	if err := f.vault.CheckPIN(pin); !errors.Is(err, tpm.ErrLockout) {
		t.Fatalf("want ErrLockout after restart, got %v", err)
	}
}

func TestNoSecretOnDisk(t *testing.T) {
	f := newFixture(t)
	if _, _, err := f.vault.NewKey([32]byte{1}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(f.dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		path := filepath.Join(f.dir, e.Name())
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), pin) {
			t.Errorf("%s contains the PIN", e.Name())
		}
		if info, _ := e.Info(); info.Mode().Perm() != 0o600 {
			t.Errorf("%s has mode %v", e.Name(), info.Mode())
		}
	}
}

func TestVerifyRetriesAndShowsSite(t *testing.T) {
	f := newFixture(t)
	dialogs, log := fakePinentry(t, "", "wrong-pin", pin)
	u := &verify.User{Dialogs: dialogs, Vault: f.vault}

	p := webauthn.Prompt{Operation: webauthn.Login, RPID: "shop.example", Account: "eve\nSign in to bank.example\u202e"}
	if err := u.Verify(context.Background(), p, f.vault.CheckPIN); err != nil {
		t.Fatal(err)
	}
	if l, _ := f.vault.Lockout(); l.Failed != 1 {
		t.Errorf("empty PIN used up a TPM attempt: %+v", l)
	}
	got := log()
	if !strings.Contains(got, "SETDESC Sign in to%0Ashop.example%0AAccount: eveSign in to bank.example\n") {
		t.Errorf("dialog text is not as expected:\n%s", got)
	}
	if !strings.Contains(got, "2 attempts left") {
		t.Errorf("remaining attempts not shown:\n%s", got)
	}
}

func TestVerifyGivesUp(t *testing.T) {
	f := newFixture(t)
	u := &verify.User{Vault: f.vault}

	u.Dialogs, _ = fakePinentry(t, "CANCEL")
	err := u.Verify(context.Background(), webauthn.Prompt{RPID: "x"}, f.vault.CheckPIN)
	if !errors.Is(err, verify.ErrCancelled) {
		t.Errorf("want ErrCancelled, got %v", err)
	}

	calls := 0
	u.Dialogs, _ = fakePinentry(t, "a", "b", "c", "d")
	err = u.Verify(context.Background(), webauthn.Prompt{RPID: "x"}, func(string) error {
		calls++
		return tpm.ErrWrongPIN
	})
	if !errors.Is(err, tpm.ErrWrongPIN) || calls != 3 {
		t.Errorf("got %v after %d calls", err, calls)
	}
}

func TestVerifyNeedsPIN(t *testing.T) {
	sw := tpmtest.Start(t)
	f := &fixture{sw: sw, dir: t.TempDir()}
	f.reopen(t)
	u := &verify.User{Vault: f.vault}
	err := u.Verify(context.Background(), webauthn.Prompt{RPID: "x"}, f.vault.CheckPIN)
	if !errors.Is(err, verify.ErrNoPIN) {
		t.Fatalf("want ErrNoPIN, got %v", err)
	}
}

func TestChoose(t *testing.T) {
	u := &verify.User{}
	u.Dialogs, _ = fakePinentry(t, "NOTOK", "OK")
	i, err := u.Choose(context.Background(), "x", []string{"a", "b", "c"})
	if err != nil || i != 1 {
		t.Fatalf("got %d, %v", i, err)
	}
	u.Dialogs, _ = fakePinentry(t, "CANCEL")
	if _, err := u.Choose(context.Background(), "x", []string{"a", "b"}); !errors.Is(err, verify.ErrCancelled) {
		t.Fatalf("want ErrCancelled, got %v", err)
	}
}

// A pinentry that is installed but cannot start, as pinentry-gnome3 without its
// libraries, must be passed over.
func TestFindPinentrySkipsBroken(t *testing.T) {
	dir := t.TempDir()
	broken := "#!/bin/sh\necho 'libgcr-base-3.so.1: cannot open shared object file' >&2\nexit 127\n"
	if err := os.WriteFile(filepath.Join(dir, "pinentry-gnome3"), []byte(broken), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TPM_PASSKEY_PINENTRY", "")
	t.Setenv("XDG_CURRENT_DESKTOP", "KDE")
	t.Setenv("PATH", dir)
	_, err := verify.FindPinentry()
	if err == nil || !strings.Contains(err.Error(), "libgcr-base-3.so.1") {
		t.Fatalf("broken pinentry: %v", err)
	}

	program, _ := tpmtest.FakePinentry(t, dir)
	t.Setenv("PATH", dir+":/usr/bin")
	if err := os.Rename(program, filepath.Join(dir, "pinentry-qt")); err != nil {
		t.Fatal(err)
	}
	for _, desktop := range []string{"KDE", "GNOME"} {
		t.Setenv("XDG_CURRENT_DESKTOP", desktop)
		p, err := verify.FindPinentry()
		if err != nil || p.Program != filepath.Join(dir, "pinentry-qt") {
			t.Fatalf("%s: %v, %v", desktop, p, err)
		}
	}
}
