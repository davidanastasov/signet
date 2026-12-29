package verify_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/tpmtest"
	"davidanastasov.com/signet/authenticator/internal/verify"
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
	if _, _, err := f.vault.NewKey([32]byte{1}, false); err != nil {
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

func TestUserLimit(t *testing.T) {
	f := newFixture(t)
	f.sw.SetMaxTries(t, 32) // as on many hardware TPMs, so the user's limit comes first
	for i := range verify.MaxFailures - 1 {
		if err := f.vault.CheckPIN("wrong-pin"); !errors.Is(err, tpm.ErrWrongPIN) {
			t.Fatalf("guess %d: %v", i, err)
		}
	}

	// A right PIN resets the count.
	if err := f.vault.CheckPIN(pin); err != nil {
		t.Fatal(err)
	}

	if left, _ := f.vault.TriesLeft(); left != verify.MaxFailures {
		t.Fatalf("%d tries left after a right PIN", left)
	}

	for range verify.MaxFailures {
		_ = f.vault.CheckPIN("wrong-pin")
	}

	before, _ := f.vault.Lockout()
	for _, use := range []func() error{
		func() error { return f.vault.CheckPIN(pin) },
		func() error { _, err := f.vault.Sign(pin, tpm.Wrapped{}, [32]byte{}, [32]byte{}); return err },
		func() error { return f.vault.ChangePIN(pin, "another-pin") },
	} {
		if err := use(); !errors.Is(err, verify.ErrBlocked) {
			t.Fatalf("want ErrBlocked, got %v", err)
		}
	}

	if after, _ := f.vault.Lockout(); after.Failed != before.Failed {
		t.Error("a blocked user still reached the TPM")
	}

	f.reopen(t) // the count is on disk
	if blocked, _ := f.vault.Blocked(); !blocked {
		t.Fatal("block did not survive a restart")
	}

	if err := f.vault.Unblock(); err != nil {
		t.Fatal(err)
	}

	if err := f.vault.CheckPIN(pin); err != nil {
		t.Fatalf("after unblock: %v", err)
	}
}

// Users share the TPM, not their PINs: each has their own PIN object, and their
// keys answer only to it.
func TestUsersAreSeparate(t *testing.T) {
	sw := tpmtest.Start(t)
	dev, err := tpm.New(sw.Path)
	if err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	vaults := map[uint32]*verify.Vault{}
	for uid, p := range map[uint32]string{1000: "alice-pin", 1001: "bob-pin1"} {
		st, err := store.ForUser(root, uid)
		if err != nil {
			t.Fatal(err)
		}

		vaults[uid] = verify.NewVault(dev, st)
		if err := vaults[uid].SetPIN(p); err != nil {
			t.Fatal(err)
		}
	}

	rp := [32]byte{1}
	key, _, err := vaults[1000].NewKey(rp, false)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := vaults[1000].Sign("alice-pin", *key, rp, rp); err != nil {
		t.Fatal(err)
	}

	// Bob has Alice's key file, and even her PIN, but not her PIN object.
	for _, p := range []string{"bob-pin1", "alice-pin"} {
		if _, err := vaults[1001].Sign(p, *key, rp, rp); err == nil {
			t.Fatalf("Bob signed with Alice's key using %q", p)
		}
	}

	if vaults[1001].Owns(*key, rp) {
		t.Error("Bob's vault claims Alice's key")
	}
}

// breakLock leaves f in the state of a lock.json older than E, as after a
// rollback or an outside increment. With stale, a PIN change to an epoch E has
// also passed is left on disk, as after a lost lock.next.json put back.
func (f *fixture) breakLock(t *testing.T, stale bool) {
	t.Helper()
	old, _, err := f.store.Lock()
	if err != nil {
		t.Fatal(err)
	}

	for range 2 {
		if err := f.vault.ChangePIN(pin, pin); err != nil {
			t.Fatal(err)
		}
	}

	if err := f.store.SaveLock(*old); err != nil {
		t.Fatal(err)
	}

	if stale {
		p := store.Pending{Pending: tpm.Pending{Epoch: old.Lock.Epoch + 1}, Salt: old.Salt, Iterations: old.Iterations}
		if err := f.store.SavePending(p); err != nil {
			t.Fatal(err)
		}
	}
}

// A lock that can never be used again is reported as such by every call that
// needs it, the right and a wrong PIN alike, and costs no attempt.
func TestInvalidLock(t *testing.T) {
	for _, stale := range []bool{false, true} {
		f := newFixture(t)
		f.breakLock(t, stale)
		before, err := f.vault.TriesLeft()
		if err != nil {
			t.Fatal(err)
		}

		if has, err := f.vault.HasPIN(); err != nil || !has {
			t.Fatalf("stale %v: HasPIN %v, %v", stale, has, err)
		}

		var key tpm.Wrapped
		var rp [32]byte
		for name, err := range map[string]error{
			"CheckLock":       f.vault.CheckLock(),
			"CheckPIN":        f.vault.CheckPIN(pin),
			"CheckPIN wrong":  f.vault.CheckPIN("wrong-pin-1"),
			"ChangePIN":       f.vault.ChangePIN(pin, "new-pin-123"),
			"ChangePIN wrong": f.vault.ChangePIN("wrong-pin-1", "new-pin-123"),
			"Sign":            func() error { _, err := f.vault.Sign(pin, key, rp, rp); return err }(),
		} {
			if !errors.Is(err, tpm.ErrLockInvalid) {
				t.Errorf("stale %v, %s: want ErrLockInvalid, got %v", stale, name, err)
			}
		}

		if n, _, err := f.store.Failures(); err != nil || n != 0 {
			t.Errorf("stale %v: %d failures counted, %v", stale, n, err)
		}

		if after, err := f.vault.TriesLeft(); err != nil || after != before {
			t.Errorf("stale %v: tries left %d -> %d, %v", stale, before, after, err)
		}
	}
}
