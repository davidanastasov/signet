package tpm

import (
	"bytes"
	"errors"
	"testing"

	"github.com/google/go-tpm/tpm2"

	"github.com/davidanastasov/tpm-passkey/internal/tpmtest"
)

// The daemon never reuses a policy session. This shows that the TPM would not
// accept it either: one PIN proof is worth one signature.
func TestPINProofIsSingleUse(t *testing.T) {
	dev, err := New(tpmtest.Start(t).Path)
	if err != nil {
		t.Fatal(err)
	}
	auth := bytes.Repeat([]byte("a"), AuthSize)
	pin, err := dev.NewPIN(auth)
	if err != nil {
		t.Fatal(err)
	}
	var rp [32]byte
	key, _, err := dev.NewKey(pin, rp)
	if err != nil {
		t.Fatal(err)
	}
	var first, second error
	err = dev.withSRK(pin.SRKName, func(s srk) error {
		return s.withObject(pin.Wrapped, func(ph tpm2.TPMHandle, pn tpm2.TPM2BName) error {
			return s.withObject(*key, func(kh tpm2.TPMHandle, kn tpm2.TPM2BName) error {
				policy, done, err := tpm2.PolicySession(s.conn, tpm2.TPMAlgSHA256, 16)
				if err != nil {
					return err
				}
				defer func() { _ = done() }()
				err = s.withSession(auth, func(session tpm2.Session) error {
					_, err := tpm2.PolicySecret{
						AuthHandle:    tpm2.AuthHandle{Handle: ph, Name: pn, Auth: session},
						PolicySession: policy.Handle(),
						NonceTPM:      policy.NonceTPM(),
						PolicyRef:     tpm2.TPM2BNonce{Buffer: rp[:]},
					}.Execute(s.conn)
					return err
				})
				if err != nil {
					return err
				}
				sign := func() error {
					_, err := tpm2.Sign{
						KeyHandle:  tpm2.AuthHandle{Handle: kh, Name: kn, Auth: policy},
						Digest:     tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
						Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
					}.Execute(s.conn)
					return mapError(err)
				}
				first, second = sign(), sign()
				return nil
			})
		})
	})
	if err != nil || first != nil {
		t.Fatalf("first signature: %v, %v", err, first)
	}
	if !errors.Is(second, ErrPolicy) {
		t.Fatalf("second signature: want ErrPolicy, got %v", second)
	}
}
