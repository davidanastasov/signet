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

func TestLockAndPending(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if l, pending, err := s.Lock(); err != nil || l != nil || pending != nil {
		t.Fatalf("empty store: %v, %v, %v", l, pending, err)
	}

	if err := s.CreateLock(testLock(5)); err != nil {
		t.Fatal(err)
	}

	if err := s.CreateLock(testLock(6)); !errors.Is(err, ErrPINExists) {
		t.Fatalf("second lock: want ErrPINExists, got %v", err)
	}

	// A PIN change in progress sits beside the lock until the new lock is saved.
	if err := s.SavePending(Pending{Pending: tpm.Pending{Epoch: 6, Seed: []byte("seed")}}); err != nil {
		t.Fatal(err)
	}

	l, pending, err := s.Lock()
	if err != nil || l.Lock.Epoch != 5 || l.Lock.Handle != uint32(tpm.EpochFirst) || string(l.Salt) != "salt" ||
		pending == nil || pending.Epoch != 6 || string(pending.Seed) != "seed" {
		t.Fatalf("with a pending change: %+v, %+v, %v", l, pending, err)
	}

	if err := s.SaveLock(testLock(6)); err != nil {
		t.Fatal(err)
	}

	if l, pending, err = s.Lock(); err != nil || l.Lock.Epoch != 6 || pending != nil {
		t.Fatalf("after saving: %+v, %+v, %v", l, pending, err)
	}

	// A damaged lock is an error, never "no PIN".
	if err := os.WriteFile(s.path(lockFile), []byte("{garbage"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, _, err := s.Lock(); err == nil {
		t.Fatal("damaged lock, but no error")
	}
}
