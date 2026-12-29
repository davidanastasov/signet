package verify

import (
	"errors"
	"log/slog"
	"time"

	"davidanastasov.com/signet/authenticator/internal/keyring"
	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
)

// MaxBiometricFailures is how many failed checks in a row are allowed before
// the PIN is needed again.
const MaxBiometricFailures = 5

// armedFor is how long after a PIN entry a biometric check may replace the PIN.
const armedFor = 8 * time.Hour

var (
	// ErrNotArmed means only the PIN signs now: convenience is off, not armed
	// since the last reboot or timeout, or had too many failed checks.
	ErrNotArmed = errors.New("the PIN is needed")
	// ErrConvenienceOff means a passkey for convenience was asked for while it is off.
	ErrConvenienceOff = errors.New("convenience is off")
)

// value is where the convenience object's value is kept while armed.
func (v *Vault) value() keyring.Entry { return keyring.Entry("signet:" + v.store.Dir()) }

// Convenience reports whether the user turned convenience on, and whether a
// biometric check can replace the PIN right now.
func (v *Vault) Convenience() (on, armed bool, err error) {
	rec, _, err := v.store.Lock()
	if err != nil || rec == nil || !rec.Convenience {
		return false, false, err
	}

	pins, checks, err := v.store.Failures()
	if err != nil || pins >= MaxFailures || checks >= MaxBiometricFailures {
		return true, false, err
	}

	value, err := v.value().Get()

	return true, value != nil, err
}

// SetConvenience turns convenience on or off, with the PIN. Off moves the lock
// to a new epoch, so that a value captured while it was on is worth nothing.
func (v *Vault) SetConvenience(on bool, pin string) error {
	rec, auth, err := v.unlock(pin)
	switch {
	case err != nil:
		return err
	case on:
		return v.counted(func() error { return v.arm(rec, auth) })
	case !rec.Convenience:
		return v.CheckPIN(pin)
	}

	return v.rotate(rec, auth, pin, false)
}

// arm gives the convenience object a new value and keeps that in the keyring.
func (v *Vault) arm(rec *store.Lock, auth []byte) error {
	value, err := tpm.NewValue()
	if err != nil {
		return err
	}

	l, err := v.tpm.Arm(&rec.Lock, auth, value)
	if err != nil {
		return err
	}

	next := *rec
	next.Lock, next.Convenience = *l, true
	if err := v.store.SaveLock(next); err != nil {
		return err
	}

	return v.value().Put(value, armedFor)
}

// rearm runs after a right PIN: it arms convenience if that is on but not
// armed. What the PIN was entered for has succeeded, so a failure is only logged.
func (v *Vault) rearm(rec *store.Lock, auth []byte) {
	on, armed, err := v.Convenience()
	if err == nil && on && !armed {
		err = v.arm(rec, auth)
	}

	if err != nil {
		slog.Warn("convenience not armed", "error", err)
	}
}

// AllowsConvenience reports whether a passkey was made for convenience.
func (v *Vault) AllowsConvenience(key tpm.Wrapped, rpIDHash [32]byte) bool {
	rec, err := v.record()
	return err == nil && tpm.AllowsConvenience(&rec.Lock, key, rpIDHash)
}

// SignConvenient signs without the PIN. The caller must have checked the user.
func (v *Vault) SignConvenient(key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error) {
	rec, err := v.record()
	if err != nil {
		return nil, err
	}

	if _, armed, err := v.Convenience(); err != nil || !armed {
		return nil, errors.Join(err, ErrNotArmed)
	}

	value, err := v.value().Get()
	if err != nil || value == nil {
		return nil, errors.Join(err, ErrNotArmed)
	}

	sig, err := v.tpm.SignConvenient(&rec.Lock, value, key, rpIDHash, digest)
	if errors.Is(err, tpm.ErrStaleValue) { // lock.json was put back, or a bug
		return nil, errors.Join(ErrNotArmed, err, v.value().Drop())
	}

	return sig, err
}

// BiometricResult counts failed checks in a row; a passed one clears them.
func (v *Vault) BiometricResult(passed bool) error { return v.store.BiometricResult(passed) }
