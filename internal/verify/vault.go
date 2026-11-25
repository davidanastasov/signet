// Package verify checks that the person at the machine knows the PIN. The TPM
// does the checking and the counting; this package derives the value it checks
// and asks for the PIN.
package verify

import (
	"crypto/ecdsa"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"unicode/utf8"

	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
)

// ErrNoPIN means no PIN has been set up yet.
var ErrNoPIN = errors.New("no PIN is set")

// PIN length limits. The TPM limits guessing, so a short PIN is acceptable, but
// the TPM's counter forgives failures over time, so not too short.
const (
	MinPINLength = 6  // characters
	MaxPINLength = 63 // bytes, as in CTAP
)

// iterations makes guessing a PIN slower for someone who got the authorization
// value out of a broken TPM. The TPM limit is what protects against guessing.
const iterations = 100_000

// Vault ties the TPM, the stored PIN object, and the keys bound to it together.
type Vault struct {
	tpm   *tpm.TPM
	store *store.Store
}

// NewVault returns a vault.
func NewVault(t *tpm.TPM, s *store.Store) *Vault { return &Vault{t, s} }

func derive(pin string, salt []byte, iter int) ([]byte, error) {
	raw, err := pbkdf2.Key(sha256.New, pin, salt, iter, tpm.AuthSize/2)
	if err != nil {
		return nil, err
	}
	// Hex, because an authorization value must not contain zero bytes.
	return []byte(hex.EncodeToString(raw)), nil
}

func checkNewPIN(pin string) error {
	switch {
	case !utf8.ValidString(pin):
		return errors.New("PIN is not valid UTF-8")
	case utf8.RuneCountInString(pin) < MinPINLength:
		return fmt.Errorf("PIN must have at least %d characters", MinPINLength)
	case len(pin) > MaxPINLength:
		return fmt.Errorf("PIN must have at most %d bytes", MaxPINLength)
	}
	return nil
}

func newSalt() ([]byte, error) {
	salt := make([]byte, 16)
	_, err := rand.Read(salt)
	return salt, err
}

// HasPIN reports whether a PIN is set.
func (v *Vault) HasPIN() (bool, error) {
	pin, err := v.store.PIN()
	return pin != nil, err
}

// SetPIN sets the first PIN.
func (v *Vault) SetPIN(pin string) error {
	if err := checkNewPIN(pin); err != nil {
		return err
	}
	if has, err := v.HasPIN(); err != nil || has {
		return errors.Join(err, store.ErrPINExists)
	}
	salt, err := newSalt()
	if err != nil {
		return err
	}
	auth, err := derive(pin, salt, iterations)
	if err != nil {
		return err
	}
	obj, err := v.tpm.NewPIN(auth)
	if err != nil {
		return err
	}
	return v.store.CreatePIN(store.PIN{Object: *obj, Salt: salt, Iterations: iterations})
}

// ChangePIN changes the PIN. Existing credentials keep working.
func (v *Vault) ChangePIN(oldPIN, newPIN string) error {
	if err := checkNewPIN(newPIN); err != nil {
		return err
	}
	rec, oldAuth, err := v.unlock(oldPIN)
	if err != nil {
		return err
	}
	salt, err := newSalt()
	if err != nil {
		return err
	}
	newAuth, err := derive(newPIN, salt, iterations)
	if err != nil {
		return err
	}
	obj, err := v.tpm.ChangePIN(&rec.Object, oldAuth, newAuth)
	if err != nil {
		return err
	}
	return v.store.ReplacePIN(store.PIN{Object: *obj, Salt: salt, Iterations: iterations})
}

// unlock returns the PIN record and the authorization value for a PIN that has
// not been checked yet.
func (v *Vault) unlock(pin string) (*store.PIN, []byte, error) {
	rec, err := v.record()
	if err != nil {
		return nil, nil, err
	}
	auth, err := derive(pin, rec.Salt, rec.Iterations)
	return rec, auth, err
}

func (v *Vault) record() (*store.PIN, error) {
	rec, err := v.store.PIN()
	if err == nil && rec == nil {
		err = ErrNoPIN
	}
	return rec, err
}

// CheckPIN has the TPM check the PIN.
func (v *Vault) CheckPIN(pin string) error {
	rec, auth, err := v.unlock(pin)
	if err != nil {
		return err
	}
	return v.tpm.CheckPIN(&rec.Object, auth)
}

// NewKey creates a signing key bound to the PIN and to a relying party.
func (v *Vault) NewKey(rpIDHash [32]byte) (*tpm.Wrapped, *ecdsa.PublicKey, error) {
	rec, err := v.record()
	if err != nil {
		return nil, nil, err
	}
	return v.tpm.NewKey(&rec.Object, rpIDHash)
}

// Owns reports whether a wrapped key looks like one made here for this relying
// party. Only the TPM can say for sure, when the key is used.
func (v *Vault) Owns(key tpm.Wrapped, rpIDHash [32]byte) bool {
	rec, err := v.record()
	return err == nil && tpm.KeyMatches(&rec.Object, key, rpIDHash)
}

// Sign has the TPM check the PIN and, in the same session, sign a digest.
func (v *Vault) Sign(pin string, key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error) {
	rec, auth, err := v.unlock(pin)
	if err != nil {
		return nil, err
	}
	return v.tpm.Sign(&rec.Object, auth, key, rpIDHash, digest)
}

// Lockout reports the TPM's dictionary-attack state.
func (v *Vault) Lockout() (tpm.Lockout, error) { return v.tpm.Lockout() }
