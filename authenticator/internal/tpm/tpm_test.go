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

// setup returns a TPM with a PIN and one key for rpA.
func setup(t *testing.T) (*tpmtest.SWTPM, *tpm.TPM, *tpm.PINObject, *tpm.Wrapped, *ecdsa.PublicKey) {
	t.Helper()
	sw := tpmtest.Start(t)
	dev := open(t, sw)
	pin, err := dev.NewPIN(rightPIN)
	if err != nil {
		t.Fatal(err)
	}
	key, pub, err := dev.NewKey(pin, rpA)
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
	_, pub2, err := dev.NewKey(pin, rpA)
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
	otherPIN, err := other.NewPIN(rightPIN)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := other.Sign(otherPIN, rightPIN, *key, rpA, digest); !errors.Is(err, tpm.ErrInvalidBlob) {
		t.Fatalf("want ErrInvalidBlob, got %v", err)
	}
	moved := *pin
	moved.SRKName = otherPIN.SRKName
	if err := other.CheckPIN(&moved, rightPIN); !errors.Is(err, tpm.ErrInvalidBlob) {
		t.Fatalf("want ErrInvalidBlob for the PIN object, got %v", err)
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
	attacker, err := dev.NewPIN(wrongPIN)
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

func TestChangePINKeepsKeys(t *testing.T) {
	_, dev, pin, key, pub := setup(t)
	if _, err := dev.ChangePIN(pin, wrongPIN, rightPIN); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("want ErrWrongPIN, got %v", err)
	}
	newPIN := bytes.Repeat([]byte("c"), tpm.AuthSize)
	changed, err := dev.ChangePIN(pin, rightPIN, newPIN)
	if err != nil {
		t.Fatal(err)
	}
	if err := dev.CheckPIN(changed, rightPIN); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("old PIN: want ErrWrongPIN, got %v", err)
	}
	sig, err := dev.Sign(changed, newPIN, *key, rpA, digest)
	if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
		t.Fatalf("new PIN does not sign: %v", err)
	}
	// Known limitation, see docs/design.md: the old wrapped PIN object still
	// works with the old PIN, because the TPM keeps no record of it.
	if err := dev.CheckPIN(pin, rightPIN); err != nil {
		t.Fatalf("documented limitation no longer holds: %v", err)
	}
}

func TestAuthWithZeroBytesIsRejected(t *testing.T) {
	dev := open(t, tpmtest.Start(t))
	auth := bytes.Clone(rightPIN)
	auth[10] = 0
	if _, err := dev.NewPIN(auth); err == nil {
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
