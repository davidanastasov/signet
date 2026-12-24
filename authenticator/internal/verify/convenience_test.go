package verify_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/verify"
)

func wantConvenience(t *testing.T, v *verify.Vault, on, armed bool) {
	t.Helper()
	if gotOn, gotArmed, err := v.Convenience(); err != nil || gotOn != on || gotArmed != armed {
		t.Fatalf("on %v, armed %v (%v), want %v, %v", gotOn, gotArmed, err, on, armed)
	}
}

func TestConvenience(t *testing.T) {
	f := newFixture(t)
	t.Cleanup(func() { _ = f.vault.Reset() }) // also empties the keyring entry
	rp := [32]byte{1}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	wantConvenience(t, f.vault, false, false)
	if _, _, err := f.vault.NewKey(rp, true); !errors.Is(err, verify.ErrConvenienceOff) {
		t.Fatalf("convenient key while off: %v", err)
	}

	if err := f.vault.SetConvenience(true, "wrong-pin"); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("on with a wrong PIN: %v", err)
	}

	wantConvenience(t, f.vault, false, false)
	must(f.vault.SetConvenience(true, pin))
	wantConvenience(t, f.vault, true, true)
	key, _, err := f.vault.NewKey(rp, true)
	must(err)

	sign := func() error { _, err := f.vault.SignConvenient(*key, rp, rp); return err }
	f.reopen(t) // the service exits when idle
	must(sign())

	// A PIN change disarms; the next PIN entry arms again.
	must(f.vault.ChangePIN(pin, "new-pin-123"))
	wantConvenience(t, f.vault, true, false)
	if err := sign(); !errors.Is(err, verify.ErrNotArmed) {
		t.Fatalf("after a PIN change: %v", err)
	}

	must(f.vault.CheckPIN("new-pin-123"))
	must(sign())

	// Too many failed checks: only the PIN, until it is right once.
	for range verify.MaxBiometricFailures {
		must(sign())
		must(f.vault.BiometricResult(false))
	}

	wantConvenience(t, f.vault, true, false)
	if err := sign(); !errors.Is(err, verify.ErrNotArmed) {
		t.Fatalf("after failed checks: %v", err)
	}

	if _, err := f.vault.Sign("new-pin-123", *key, rp, rp); err != nil {
		t.Fatal(err)
	}

	must(sign())

	// An old lock.json with an older value: not armed, and not a wrong PIN.
	lock := filepath.Join(f.dir, "lock.json")
	old, err := os.ReadFile(lock)
	must(err)
	must(f.vault.SetConvenience(true, "new-pin-123"))
	must(os.WriteFile(lock, old, 0o600))
	if err := sign(); !errors.Is(err, verify.ErrNotArmed) || errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("old lock.json: %v", err)
	}

	must(f.vault.CheckPIN("new-pin-123"))
	must(sign())

	// Off, and the passkey keeps working with the PIN.
	whileOn, err := os.ReadFile(lock)
	must(err)
	if err := f.vault.SetConvenience(false, "wrong-pin"); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("off with a wrong PIN: %v", err)
	}

	wantConvenience(t, f.vault, true, true)
	must(f.vault.SetConvenience(false, "new-pin-123"))
	wantConvenience(t, f.vault, false, false)
	if err := sign(); !errors.Is(err, verify.ErrNotArmed) {
		t.Fatalf("while off: %v", err)
	}

	if _, err := f.vault.Sign("new-pin-123", *key, rp, rp); err != nil {
		t.Fatal(err)
	}

	// The files from while it was on are dead.
	off, err := os.ReadFile(lock)
	must(err)
	must(os.WriteFile(lock, whileOn, 0o600))
	if err := f.vault.CheckPIN("new-pin-123"); !errors.Is(err, tpm.ErrLockInvalid) {
		t.Fatalf("lock from while it was on: %v", err)
	}

	must(os.WriteFile(lock, off, 0o600))
	must(f.vault.SetConvenience(true, "new-pin-123")) // on again: same object, same passkeys
	must(sign())
}
