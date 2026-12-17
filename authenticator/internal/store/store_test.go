package store

import (
	"errors"
	"os"
	"testing"

	"davidanastasov.com/signet/authenticator/internal/tpm"
)

func testLock(epoch uint64) Lock {
	return Lock{Lock: tpm.Lock{Handle: uint32(tpm.EpochFirst), Epoch: epoch}, Salt: []byte("salt"), Iterations: 1}
}

func TestLockCopies(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if l, err := s.Lock(); err != nil || l != nil {
		t.Fatalf("empty store: %v, %v", l, err)
	}
	if err := s.CreateLock(testLock(5)); err != nil {
		t.Fatal(err)
	}
	if err := s.CreateLock(testLock(6)); !errors.Is(err, ErrPINExists) {
		t.Fatalf("second lock: want ErrPINExists, got %v", err)
	}
	if err := s.SaveLock(testLock(7)); err != nil {
		t.Fatal(err)
	}
	// One damaged or missing copy loses nothing.
	for _, damage := range []func(string) error{
		func(p string) error { return os.WriteFile(p, []byte("{garbage"), 0o600) },
		os.Remove,
	} {
		if err := damage(s.path(lockName)); err != nil {
			t.Fatal(err)
		}
		l, err := s.Lock()
		if err != nil || l == nil || l.Lock.Epoch != 7 {
			t.Fatalf("after damage: %+v, %v", l, err)
		}
		if err := s.SaveLock(*l); err != nil { // repairs it
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(s.path(lockCopy), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.path(lockName), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Lock(); err == nil {
		t.Fatal("both copies damaged, but no error")
	}
}
