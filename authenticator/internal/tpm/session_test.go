package tpm

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"

	"davidanastasov.com/signet/authenticator/internal/tpmtest"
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

// Attack 1b: malware with access to the TPM and to our files, but not the PIN,
// skips the daemon and tries to use a key directly.
func TestAttackDirectTPM(t *testing.T) {
	dev, err := New(tpmtest.Start(t).Path)
	if err != nil {
		t.Fatal(err)
	}
	pin, err := dev.NewPIN(bytes.Repeat([]byte("a"), AuthSize))
	if err != nil {
		t.Fatal(err)
	}
	var rp [32]byte
	key, _, err := dev.NewKey(pin, rp)
	if err != nil {
		t.Fatal(err)
	}
	err = dev.withSRK(nil, func(s srk) error {
		return s.withObject(*key, func(kh tpm2.TPMHandle, kn tpm2.TPM2BName) error {
			for name, auth := range map[string]tpm2.Session{
				"password": tpm2.PasswordAuth(nil),
				"hmac":     tpm2.HMAC(tpm2.TPMAlgSHA256, 16),
				"policy": tpm2.Policy(tpm2.TPMAlgSHA256, 16,
					func(transport.TPM, tpm2.TPMISHPolicy, tpm2.TPM2BNonce) error { return nil }),
			} {
				_, err := tpm2.Sign{
					KeyHandle:  tpm2.AuthHandle{Handle: kh, Name: kn, Auth: auth},
					Digest:     tpm2.TPM2BDigest{Buffer: make([]byte, 32)},
					Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
				}.Execute(s.conn)
				if err == nil {
					t.Errorf("signed with %s session and no PIN", name)
				}
				fmt.Printf("EVAL\t1b-direct-tpm (%s session)\tblocked\t%v\n", name, err)
			}
			return nil
		})
	})
	if err != nil {
		t.Fatal(err)
	}
}
