package tpm_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"testing"

	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/tpmtest"
)

var (
	rightPIN = bytes.Repeat([]byte("a"), tpm.AuthSize)
	wrongPIN = bytes.Repeat([]byte("b"), tpm.AuthSize)
	rpA      = sha256.Sum256([]byte("a.example"))
	rpB      = sha256.Sum256([]byte("b.example"))
	digest   = sha256.Sum256([]byte("message"))
)

func open(t *testing.T, s *tpmtest.SWTPM) *tpm.TPM {
	t.Helper()
	dev, err := tpm.New(s.Path)
	if err != nil {
		t.Fatal(err)
	}

	return dev
}

// setup returns a TPM with a lock and one key for rpA.
func setup(t *testing.T) (*tpmtest.SWTPM, *tpm.TPM, *tpm.Lock, *tpm.Wrapped, *ecdsa.PublicKey) {
	t.Helper()
	sw := tpmtest.Start(t)
	dev := open(t, sw)
	pin, err := dev.NewLock(rightPIN)
	if err != nil {
		t.Fatal(err)
	}

	key, pub, err := dev.NewKey(pin, rpA, false)
	if err != nil {
		t.Fatal(err)
	}

	return sw, dev, pin, key, pub
}

func TestSignatureVerifies(t *testing.T) {
	sw, dev, pin, key, pub := setup(t)
	check := func() {
		t.Helper()
		sig, err := dev.Sign(pin, rightPIN, *key, rpA, digest)
		if err != nil {
			t.Fatal(err)
		}

		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatal("signature does not verify")
		}
	}
	// Repeating it shows that no handles leak: swtpm has three object slots.
	for range 10 {
		check()
	}

	sw.Reboot(t)
	check()
}

func TestKeysAreDistinct(t *testing.T) {
	_, dev, pin, _, pub := setup(t)
	_, pub2, err := dev.NewKey(pin, rpA, false)
	if err != nil {
		t.Fatal(err)
	}

	if pub.Equal(pub2) {
		t.Fatal("two keys share a public key")
	}
}

func TestBlobFailsOnOtherTPM(t *testing.T) {
	_, _, pin, key, _ := setup(t)
	other := open(t, tpmtest.Start(t))

	if _, err := other.Sign(pin, rightPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrDifferentTPM) {
		t.Fatalf("want ErrDifferentTPM, got %v", err)
	}

	// Ignoring the pinned SRK name, the blob itself must also be rejected.
	otherPIN, err := other.NewLock(rightPIN)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := other.Sign(otherPIN, rightPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrInvalidBlob) {
		t.Fatalf("want ErrInvalidBlob, got %v", err)
	}

	moved := *pin
	moved.SRKName = otherPIN.SRKName
	if err := other.CheckPIN(&moved, rightPIN); !errors.Is(err, tpm.ErrInvalidBlob) {
		t.Fatalf("want ErrInvalidBlob for the lock, got %v", err)
	}
}

func TestTamperedBlobFails(t *testing.T) {
	_, dev, pin, key, _ := setup(t)
	flip := func(b []byte, i int) []byte {
		c := bytes.Clone(b)
		c[i] ^= 1

		return c
	}
	for i := 0; i < len(key.Private); i += 7 {
		bad := tpm.Wrapped{Private: flip(key.Private, i), Public: key.Public}
		if _, err := dev.Sign(pin, rightPIN, bad, rpA, digest); !errors.Is(err, tpm.ErrInvalidBlob) {
			t.Fatalf("private byte %d: want ErrInvalidBlob, got %v", i, err)
		}
	}

	for i := range key.Public {
		bad := tpm.Wrapped{Private: key.Private, Public: flip(key.Public, i)}
		if _, err := dev.Sign(pin, rightPIN, bad, rpA, digest); err == nil {
			t.Fatalf("public byte %d: tampered key signed", i)
		}
	}

	// A failed load must not count as a PIN failure.
	if l, err := dev.Lockout(); err != nil || l.Failed != 0 {
		t.Fatalf("lockout = %+v, %v", l, err)
	}
}

func TestKeyIsBoundToRelyingParty(t *testing.T) {
	_, dev, pin, key, _ := setup(t)
	if !tpm.KeyMatches(pin, *key, rpA) || tpm.KeyMatches(pin, *key, rpB) {
		t.Fatal("KeyMatches is wrong")
	}

	// Even with the right PIN, the TPM itself refuses.
	if _, err := dev.Sign(pin, rightPIN, *key, rpB, digest); !errors.Is(err, tpm.ErrPolicy) {
		t.Fatalf("want ErrPolicy, got %v", err)
	}
}

func TestKeyNeedsItsOwnPINObject(t *testing.T) {
	_, dev, _, key, _ := setup(t)
	attacker, err := dev.NewLock(wrongPIN)
	if err != nil {
		t.Fatal(err)
	}

	// Same TPM, but the attacker chose this PIN object's PIN.
	if _, err := dev.Sign(attacker, wrongPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrPolicy) {
		t.Fatalf("want ErrPolicy, got %v", err)
	}
}

func TestWrongPINCountsAndLocksOut(t *testing.T) {
	sw, dev, pin, key, _ := setup(t)
	before, err := dev.Lockout()
	if err != nil || before.Max == 0 {
		t.Fatalf("lockout = %+v, %v", before, err)
	}

	if _, err := dev.Sign(pin, wrongPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("want ErrWrongPIN, got %v", err)
	}

	if l, _ := dev.Lockout(); l.Failed != before.Failed+1 {
		t.Fatalf("failure not counted: %+v", l)
	}

	for i := uint32(1); i < before.Max; i++ {
		if err := dev.CheckPIN(pin, wrongPIN); !errors.Is(err, tpm.ErrWrongPIN) {
			t.Fatalf("attempt %d: want ErrWrongPIN, got %v", i, err)
		}
	}

	locked := func() {
		t.Helper()
		if _, err := dev.Sign(pin, rightPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrLockout) {
			t.Fatalf("right PIN during lockout: want ErrLockout, got %v", err)
		}
	}
	locked()
	dev = open(t, sw) // daemon restart
	locked()
	sw.Reboot(t) // machine reboot
	dev = open(t, sw)
	locked()
}

var newPIN = bytes.Repeat([]byte("c"), tpm.AuthSize)

// keep is a save callback that keeps the pending rotation.
func keep(p **tpm.Pending) func(*tpm.Pending) error {
	return func(got *tpm.Pending) error { *p = got; return nil }
}

func mustSign(t *testing.T, dev *tpm.TPM, l *tpm.Lock, auth []byte, key *tpm.Wrapped, pub *ecdsa.PublicKey) {
	t.Helper()
	sig, err := dev.Sign(l, auth, *key, rpA, digest)
	if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatalf("does not sign: %v", err)
	}
}

// A PIN change keeps every key, and kills every older copy of the lock: the
// rollback of plan 1.
func TestRotateKeepsKeysAndRefusesRollback(t *testing.T) {
	_, dev, old, key, pub := setup(t)
	var pending *tpm.Pending
	if _, err := dev.Rotate(old, wrongPIN, newPIN, keep(&pending)); !errors.Is(err, tpm.ErrWrongPIN) || pending != nil {
		t.Fatalf("want ErrWrongPIN and nothing saved, got %v", err)
	}

	changed, err := dev.Rotate(old, rightPIN, newPIN, keep(&pending))
	if err != nil {
		t.Fatal(err)
	}

	if changed.Epoch != old.Epoch+1 || pending == nil || pending.Epoch != changed.Epoch {
		t.Fatalf("epoch %d -> %d, pending %+v", old.Epoch, changed.Epoch, pending)
	}

	mustSign(t, dev, changed, newPIN, key, pub)
	if err := dev.CheckPIN(changed, rightPIN); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("old PIN: want ErrWrongPIN, got %v", err)
	}

	for _, auth := range [][]byte{rightPIN, newPIN} {
		if _, err := dev.Sign(old, auth, *key, rpA, digest); !errors.Is(err, tpm.ErrLockInvalid) {
			t.Fatalf("old lock put back: want ErrLockInvalid, got %v", err)
		}
	}

	// The same PIN again still rotates.
	again, err := dev.Rotate(changed, newPIN, newPIN, keep(&pending))
	if err != nil {
		t.Fatal(err)
	}

	mustSign(t, dev, again, newPIN, key, pub)
	if err := dev.CheckPIN(changed, newPIN); !errors.Is(err, tpm.ErrLockInvalid) {
		t.Fatalf("lock of the last epoch: want ErrLockInvalid, got %v", err)
	}
}

// A crash after E moved: the saved pending rotation gives the new lock.
func TestCompleteAfterCrash(t *testing.T) {
	sw, dev, old, key, pub := setup(t)
	var pending *tpm.Pending
	if _, err := dev.Rotate(old, rightPIN, newPIN, keep(&pending)); err != nil {
		t.Fatal(err)
	}

	sw.Reboot(t)
	done, err := dev.Complete(old, pending)
	if err != nil || done == nil {
		t.Fatalf("complete: %v, %v", done, err)
	}

	mustSign(t, dev, done, newPIN, key, pub)
}

// A crash before E moved: the pending rotation is dropped, the old PIN stays.
func TestCompleteBeforeIncrement(t *testing.T) {
	_, dev, old, key, pub := setup(t)
	var pending *tpm.Pending
	crash := errors.New("crash")
	_, err := dev.Rotate(old, rightPIN, newPIN, func(p *tpm.Pending) error { pending = p; return crash })
	if !errors.Is(err, crash) {
		t.Fatalf("want the crash, got %v", err)
	}

	done, err := dev.Complete(old, pending)
	if err != nil || done != nil {
		t.Fatalf("complete: want nothing to do, got %v, %v", done, err)
	}

	mustSign(t, dev, old, rightPIN, key, pub)
}

// CheckLock tells a dead lock from a live one without the PIN, and counts nothing.
func TestCheckLock(t *testing.T) {
	_, dev, old, _, _ := setup(t)
	if err := dev.CheckLock(old); err != nil {
		t.Fatalf("live lock: %v", err)
	}

	before, err := dev.Lockout()
	if err != nil {
		t.Fatal(err)
	}

	changed, err := dev.Rotate(old, rightPIN, newPIN, keep(new(*tpm.Pending)))
	if err != nil {
		t.Fatal(err)
	}

	if err := dev.CheckLock(changed); err != nil {
		t.Fatalf("rotated lock: %v", err)
	}

	if err := dev.CheckLock(old); !errors.Is(err, tpm.ErrLockInvalid) {
		t.Fatalf("lock of the last epoch: want ErrLockInvalid, got %v", err)
	}

	if err := dev.DeleteLock(changed); err != nil {
		t.Fatal(err)
	}

	if err := dev.CheckLock(changed); !errors.Is(err, tpm.ErrLockInvalid) {
		t.Fatalf("counter deleted: want ErrLockInvalid, got %v", err)
	}

	if after, err := dev.Lockout(); err != nil || after.Failed != before.Failed {
		t.Fatalf("lockout counter moved: %+v -> %+v, %v", before, after, err)
	}
}

func TestLocksGetTheirOwnCounters(t *testing.T) {
	_, dev, first, _, _ := setup(t)
	second, err := dev.NewLock(wrongPIN)
	if err != nil {
		t.Fatal(err)
	}

	if first.Handle == second.Handle || first.Handle < uint32(tpm.EpochFirst) || second.Handle > uint32(tpm.EpochLast) {
		t.Fatalf("handles %#x and %#x", first.Handle, second.Handle)
	}

	if err := dev.CheckPIN(first, rightPIN); err != nil {
		t.Fatal(err)
	}

	if err := dev.CheckPIN(second, wrongPIN); err != nil {
		t.Fatal(err)
	}
}

// Deleting E kills the lock and its passkeys, and leaves other locks alone.
func TestDeleteLock(t *testing.T) {
	_, dev, l, key, _ := setup(t)
	other, err := dev.NewLock(wrongPIN)
	if err != nil {
		t.Fatal(err)
	}

	// A lock that names another user's counter: that counter is left alone.
	forged := *l
	forged.Handle = other.Handle
	if err := dev.DeleteLock(&forged); err != nil {
		t.Fatal(err)
	}

	if err := dev.CheckPIN(other, wrongPIN); err != nil {
		t.Fatalf("another user's counter was touched: %v", err)
	}

	if err := dev.DeleteLock(l); err != nil {
		t.Fatal(err)
	}

	if err := dev.DeleteLock(l); err != nil {
		t.Fatalf("second delete: %v", err)
	}

	if _, err := dev.Sign(l, rightPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrLockInvalid) {
		t.Fatalf("want ErrLockInvalid, got %v", err)
	}

	// The freed handle is used again.
	again, err := dev.NewLock(rightPIN)
	if err != nil || again.Handle != l.Handle {
		t.Fatalf("new lock: %v, %v", again, err)
	}

	if _, err := dev.Sign(again, rightPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrPolicy) {
		t.Fatalf("old key under a new lock: want ErrPolicy, got %v", err)
	}
}

func TestAuthWithZeroBytesIsRejected(t *testing.T) {
	dev := open(t, tpmtest.Start(t))
	auth := bytes.Clone(rightPIN)
	auth[10] = 0
	if _, err := dev.NewLock(auth); err == nil {
		t.Fatal("auth value with an interior zero byte was accepted")
	}
}

func TestRefusesUnsafePaths(t *testing.T) {
	for _, path := range []string{"", "/dev/tpm0", "nonsense"} {
		if _, err := tpm.New(path); err == nil {
			t.Errorf("path %q was accepted", path)
		}
	}
}
