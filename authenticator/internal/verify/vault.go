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

	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
)

var (
	// ErrNoPIN means no PIN has been set up yet.
	ErrNoPIN = errors.New("no PIN is set")
	// ErrBlocked means the user entered too many wrong PINs in a row.
	ErrBlocked = errors.New("too many wrong PINs: an administrator must unblock")
	// ErrBadPIN means a new PIN does not meet the rules.
	ErrBadPIN = errors.New("PIN does not meet the rules")
)

// MaxFailures is how many wrong PINs in a row one user may enter. Any program
// of the user can send guesses without a dialog, and the TPM's own limit is
// shared by everyone on the machine, so each user gets a stricter one.
const MaxFailures = 8

// PIN length limits. The TPM limits guessing, so a short PIN is acceptable, but
// the TPM's counter forgives failures over time, so not too short.
const (
	MinPINLength = 6  // characters
	MaxPINLength = 63 // bytes, as in CTAP
)

// iterations makes guessing a PIN slower for someone who got the authorization
// value out of a broken TPM. The TPM limit is what protects against guessing.
const iterations = 100_000

// Vault ties the TPM, the stored lock, and the keys bound to it together.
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
		return fmt.Errorf("%w: it is not valid UTF-8", ErrBadPIN)
	case utf8.RuneCountInString(pin) < MinPINLength:
		return fmt.Errorf("%w: at least %d characters", ErrBadPIN, MinPINLength)
	case len(pin) > MaxPINLength:
		return fmt.Errorf("%w: at most %d bytes", ErrBadPIN, MaxPINLength)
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
	l, _, err := v.store.Lock()
	return l != nil, err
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

	l, err := v.tpm.NewLock(auth)
	if err != nil {
		return err
	}

	if err := v.store.CreateLock(store.Lock{Lock: *l, Salt: salt, Iterations: iterations}); err != nil {
		return errors.Join(err, v.tpm.DeleteLock(l)) // nothing refers to it
	}

	return nil
}

// ChangePIN changes the PIN and moves the lock to a new epoch, so that no older
// copy of it works again. Existing credentials keep working.
func (v *Vault) ChangePIN(oldPIN, newPIN string) error {
	if err := checkNewPIN(newPIN); err != nil {
		return err
	}

	rec, oldAuth, err := v.unlock(oldPIN)
	if err != nil {
		return err
	}

	return v.rotate(rec, oldAuth, newPIN, rec.Convenience)
}

// rotate moves the lock to a new epoch with newPIN, which may be the old one.
// It leaves convenience unarmed: the next PIN entry arms it if it is on.
func (v *Vault) rotate(rec *store.Lock, oldAuth []byte, newPIN string, convenience bool) error {
	salt, err := newSalt()
	if err != nil {
		return err
	}

	newAuth, err := derive(newPIN, salt, iterations)
	if err != nil {
		return err
	}

	var l *tpm.Lock
	err = v.counted(func() (err error) {
		l, err = v.tpm.Rotate(&rec.Lock, oldAuth, newAuth, func(pending *tpm.Pending) error {
			// The PIN was right. Saved first, so that a crash from here on cannot
			// leave convenience on after the user turned it off.
			if rec.Convenience != convenience {
				rec.Convenience = convenience
				if err := v.store.SaveLock(*rec); err != nil {
					return err
				}
			}

			return v.store.SavePending(store.Pending{Pending: *pending, Salt: salt, Iterations: iterations})
		})

		return err
	})
	if err != nil {
		return err
	}

	err = v.store.SaveLock(store.Lock{Lock: *l, Salt: salt, Iterations: iterations, Convenience: convenience})
	if rec.Lock.Conv != nil { // its value is dead already
		err = errors.Join(err, v.value().Drop())
	}

	return err
}

// Reset deletes the user's lock, epoch counter and passkeys, so that a new PIN
// can be set.
func (v *Vault) Reset() error {
	l, _, err := v.store.Lock()
	switch {
	case err != nil:
		return err
	case l != nil:
		if err := v.tpm.DeleteLock(&l.Lock); err != nil {
			return err
		}

		if l.Lock.Conv != nil {
			if err := v.value().Drop(); err != nil {
				return err
			}
		}
	}

	return v.store.Remove()
}

// counted runs a TPM operation that checks the PIN, within the user's limit.
// The check and the update are not atomic: callers must run one operation at a
// time (the service holds its mutex for the whole call). Only during the one
// second in which an exiting instance finishes calls already on their way can a
// new instance run beside it, which allows at most one extra attempt.
func (v *Vault) counted(fn func() error) error {
	n, _, err := v.store.Failures()
	if err != nil {
		return err
	}

	if n >= MaxFailures {
		return ErrBlocked
	}

	err = fn()
	switch {
	case err == nil:
		return v.store.ResetFailures()
	case errors.Is(err, tpm.ErrWrongPIN):
		if _, serr := v.store.RecordFailure(); serr != nil {
			return errors.Join(err, serr)
		}
	}

	return err
}

// Blocked reports whether the user reached the limit of wrong PINs.
func (v *Vault) Blocked() (bool, error) {
	n, _, err := v.store.Failures()
	return n >= MaxFailures, err
}

// TriesLeft is how many wrong PINs the user may still enter: the smaller of the
// user's own allowance and the TPM's.
func (v *Vault) TriesLeft() (int, error) {
	n, _, err := v.store.Failures()
	if err != nil {
		return 0, err
	}

	l, err := v.tpm.Lockout()
	if err != nil {
		return 0, err
	}

	return max(0, min(MaxFailures-n, int(l.Remaining()))), nil
}

// Unblock clears the user's count of wrong PINs.
func (v *Vault) Unblock() error { return v.store.ResetFailures() }

// unlock returns the lock and the authorization value for a PIN that has not
// been checked yet.
func (v *Vault) unlock(pin string) (*store.Lock, []byte, error) {
	rec, err := v.record()
	if err != nil {
		return nil, nil, err
	}

	auth, err := derive(pin, rec.Salt, rec.Iterations)

	return rec, auth, err
}

// record returns the lock, after finishing a PIN change that was cut short.
func (v *Vault) record() (*store.Lock, error) {
	rec, pending, err := v.store.Lock()
	if err == nil && rec == nil {
		err = ErrNoPIN
	}

	if err != nil || pending == nil {
		return rec, err
	}

	done, err := v.tpm.Complete(&rec.Lock, &pending.Pending)
	if err != nil {
		return nil, fmt.Errorf("finish PIN change: %w", err)
	}

	if done != nil { // otherwise it never reached the TPM, and rec stays
		rec = &store.Lock{Lock: *done, Salt: pending.Salt, Iterations: pending.Iterations, Convenience: rec.Convenience}
	}

	return rec, v.store.SaveLock(*rec)
}

// CheckPIN has the TPM check the PIN.
func (v *Vault) CheckPIN(pin string) error {
	rec, auth, err := v.unlock(pin)
	if err != nil {
		return err
	}

	err = v.counted(func() error { return v.tpm.CheckPIN(&rec.Lock, auth) })
	if err == nil {
		v.rearm(rec, auth)
	}

	return err
}

// CheckLock reports tpm.ErrLockInvalid if the user's lock can never be used
// again, before any PIN is asked for. With no PIN set there is nothing to check.
func (v *Vault) CheckLock() error {
	rec, err := v.record()
	switch {
	case errors.Is(err, ErrNoPIN):
		return nil
	case err != nil:
		return err
	}

	return v.tpm.CheckLock(&rec.Lock)
}

// NewKey creates a signing key bound to the PIN and to a relying party. A
// convenient one can also be used after a biometric check.
func (v *Vault) NewKey(rpIDHash [32]byte, convenient bool) (*tpm.Wrapped, *ecdsa.PublicKey, error) {
	rec, err := v.record()
	if err != nil {
		return nil, nil, err
	}

	if convenient && !rec.Convenience {
		return nil, nil, ErrConvenienceOff
	}

	return v.tpm.NewKey(&rec.Lock, rpIDHash, convenient)
}

// Owns reports whether a wrapped key looks like one made here for this relying
// party. Only the TPM can say for sure, when the key is used.
func (v *Vault) Owns(key tpm.Wrapped, rpIDHash [32]byte) bool {
	rec, err := v.record()
	return err == nil && tpm.KeyMatches(&rec.Lock, key, rpIDHash)
}

// Sign has the TPM check the PIN and, in the same session, sign a digest.
func (v *Vault) Sign(pin string, key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error) {
	rec, auth, err := v.unlock(pin)
	if err != nil {
		return nil, err
	}

	var sig []byte
	err = v.counted(func() (err error) {
		sig, err = v.tpm.Sign(&rec.Lock, auth, key, rpIDHash, digest)
		return err
	})
	if err == nil {
		v.rearm(rec, auth)
	}

	return sig, err
}

// Lockout reports the TPM's dictionary-attack state.
func (v *Vault) Lockout() (tpm.Lockout, error) { return v.tpm.Lockout() }
