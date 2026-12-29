package tpm_test

import (
	"crypto/ecdsa"
	"errors"
	"testing"

	"davidanastasov.com/signet/authenticator/internal/tpm"
)

func newValue(t *testing.T) []byte {
	t.Helper()
	v, err := tpm.NewValue()
	if err != nil {
		t.Fatal(err)
	}

	return v
}

func TestConvenience(t *testing.T) {
	sw, dev, plain, pinOnly, _ := setup(t)
	if _, err := dev.Arm(plain, wrongPIN, newValue(t)); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("armed with a wrong PIN: %v", err)
	}

	value := newValue(t)
	armed, err := dev.Arm(plain, rightPIN, value)
	if err != nil {
		t.Fatal(err)
	}

	key, pub, err := dev.NewKey(armed, rpA, true)
	if err != nil {
		t.Fatal(err)
	}

	if !tpm.AllowsConvenience(armed, *key, rpA) || !tpm.KeyMatches(armed, *key, rpA) || tpm.KeyMatches(armed, *key, rpB) ||
		!tpm.KeyMatches(armed, *pinOnly, rpA) || tpm.AllowsConvenience(armed, *pinOnly, rpA) {
		t.Fatal("wrong kind of key")
	}

	verify := func(sig []byte, err error) {
		t.Helper()
		if err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatalf("no valid signature: %v", err)
		}
	}
	for range 5 { // no handles leak
		verify(dev.SignConvenient(armed, value, *key, rpA, digest))
	}

	verify(dev.Sign(armed, rightPIN, *key, rpA, digest))
	if _, err := dev.Sign(armed, rightPIN, *pinOnly, rpA, digest); err != nil {
		t.Fatalf("PIN-only key made before convenience: %v", err)
	}

	sw.Reboot(t)
	verify(dev.SignConvenient(armed, value, *key, rpA, digest))

	// The TPM itself refuses the wrong site and a PIN-only key.
	if _, err := dev.SignConvenient(armed, value, *key, rpB, digest); !errors.Is(err, tpm.ErrPolicy) {
		t.Fatalf("another site: %v", err)
	}

	if _, err := dev.SignConvenient(armed, value, *pinOnly, rpA, digest); !errors.Is(err, tpm.ErrPolicy) {
		t.Fatalf("PIN-only key through C: %v", err)
	}

	// A wrong value is not a wrong PIN, and spends none of its tries.
	before, err := dev.Lockout()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := dev.SignConvenient(armed, newValue(t), *key, rpA, digest); !errors.Is(err, tpm.ErrStaleValue) || errors.Is(err, tpm.ErrWrongPIN) {
		t.Fatalf("guessed value: %v", err)
	}

	if after, err := dev.Lockout(); err != nil || after != before {
		t.Fatalf("a guess at C was counted: %+v, was %+v (%v)", after, before, err)
	}

	// Arming again replaces the value and keeps the keys.
	value2 := newValue(t)
	again, err := dev.Arm(armed, rightPIN, value2)
	if err != nil {
		t.Fatal(err)
	}

	verify(dev.SignConvenient(again, value2, *key, rpA, digest))
	if _, err := dev.SignConvenient(again, value, *key, rpA, digest); !errors.Is(err, tpm.ErrStaleValue) {
		t.Fatalf("value from before: %v", err)
	}
}

// A captured value dies with a rotation, also next to the files it worked
// with, and also when a crash cut the rotation short.
func TestAttackCapturedValue(t *testing.T) {
	for _, crashed := range []bool{false, true} {
		_, dev, plain, _, _ := setup(t)
		value := newValue(t)
		armed, err := dev.Arm(plain, rightPIN, value)
		if err != nil {
			t.Fatal(err)
		}

		key, pub, err := dev.NewKey(armed, rpA, true)
		if err != nil {
			t.Fatal(err)
		}

		var pending *tpm.Pending
		rotated, err := dev.Rotate(armed, rightPIN, wrongPIN, keep(&pending))
		if err != nil {
			t.Fatal(err)
		}

		if crashed {
			if rotated, err = dev.Complete(armed, pending); err != nil {
				t.Fatal(err)
			}
		}

		if _, err := dev.SignConvenient(rotated, value, *key, rpA, digest); !errors.Is(err, tpm.ErrStaleValue) {
			t.Fatalf("captured value, new files: %v", err)
		}

		if _, err := dev.SignConvenient(armed, value, *key, rpA, digest); !errors.Is(err, tpm.ErrLockInvalid) {
			t.Fatalf("captured value, old files: %v", err)
		}

		// The passkey itself lives on, with the new PIN and a new value.
		if sig, err := dev.Sign(rotated, wrongPIN, *key, rpA, digest); err != nil || !ecdsa.VerifyASN1(pub, digest[:], sig) {
			t.Fatalf("new PIN: %v", err)
		}

		value = newValue(t)
		if rotated, err = dev.Arm(rotated, wrongPIN, value); err != nil {
			t.Fatal(err)
		}

		if _, err := dev.SignConvenient(rotated, value, *key, rpA, digest); err != nil {
			t.Fatalf("armed again: %v", err)
		}
	}
}
