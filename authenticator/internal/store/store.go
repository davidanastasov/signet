// Package store keeps credentials and the PIN object on disk. Nothing in it is
// secret on its own: keys and the PIN object are wrapped by the TPM. See
// docs/design.md for what a stolen copy reveals.
package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"davidanastasov.com/signet/authenticator/internal/tpm"
)

// Credential is a resident (discoverable) credential.
type Credential struct {
	ID          []byte      `json:"id"`
	RPID        string      `json:"rpId"`
	RPName      string      `json:"rpName,omitempty"`
	UserID      []byte      `json:"userId"`
	UserName    string      `json:"userName,omitempty"`
	DisplayName string      `json:"displayName,omitempty"`
	Key         tpm.Wrapped `json:"key"`
	Created     time.Time   `json:"created"`
}

// PIN is everything needed to check a PIN, except the PIN and the TPM.
type PIN struct {
	Object     tpm.PINObject `json:"object"`
	Salt       []byte        `json:"salt"`
	Iterations int           `json:"iterations"`
}

// state is the whole file. One file, replaced atomically, cannot be half updated.
type state struct {
	Version     int          `json:"version"`
	PIN         *PIN         `json:"pin,omitempty"`
	Credentials []Credential `json:"credentials,omitempty"`
	// Counters holds signature counters by hash of the credential ID, so it also
	// works for credentials that are not resident without storing their IDs.
	Counters map[string]uint32 `json:"counters,omitempty"`
	// Failures counts wrong PINs in a row, for the per-user limit.
	Failures int `json:"failures,omitempty"`
}

// Store is a directory holding the state. Every call reads the file again under
// a lock, so the daemon and the CLI can be used side by side.
type Store struct{ dir string }

// Open creates the directory if needed.
func Open(dir string) (*Store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &Store{dir}, nil
}

// Root is the folder holding every user's state: systemd's StateDirectory, or
// SIGNET_STATE.
func Root() (string, error) {
	if dir, _, _ := strings.Cut(os.Getenv("STATE_DIRECTORY"), ":"); filepath.IsAbs(dir) {
		return dir, nil
	}
	if dir := os.Getenv("SIGNET_STATE"); filepath.IsAbs(dir) {
		return dir, nil
	}
	return "", errors.New("no state folder: run under systemd (StateDirectory=) or set SIGNET_STATE to an absolute path")
}

// ForUser opens the state of one user, in its own folder under root.
func ForUser(root string, uid uint32) (*Store, error) {
	return Open(filepath.Join(root, strconv.FormatUint(uint64(uid), 10)))
}

func (s *Store) path() string { return filepath.Join(s.dir, "state.json") }

// locked runs fn on the state and, if fn asks for it, saves the result.
func (s *Store) locked(fn func(*state) (save bool, err error)) error {
	lock, err := os.OpenFile(filepath.Join(s.dir, "lock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = lock.Close() }() // also releases the lock
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock state: %w", err)
	}

	st := state{Version: 1}
	data, err := os.ReadFile(s.path())
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(data, &st); err != nil {
			return fmt.Errorf("%s is damaged: %w", s.path(), err)
		}
		if st.Version != 1 {
			return fmt.Errorf("%s has unsupported version %d", s.path(), st.Version)
		}
	}
	save, err := fn(&st)
	if err != nil || !save {
		return err
	}
	return s.write(&st)
}

func (s *Store) write(st *state) error {
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(s.dir, "state-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }() // no-op after the rename
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), s.path()); err != nil {
		return err
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// PIN returns the PIN record, or nil if no PIN is set.
func (s *Store) PIN() (pin *PIN, err error) {
	err = s.locked(func(st *state) (bool, error) {
		pin = st.PIN
		return false, nil
	})
	return pin, err
}

// ErrPINExists means a PIN is already set.
var ErrPINExists = errors.New("a PIN is already set")

// CreatePIN stores the first PIN. It refuses to replace one, because every
// existing credential would stop working.
func (s *Store) CreatePIN(pin PIN) error {
	return s.locked(func(st *state) (bool, error) {
		if st.PIN != nil {
			return false, ErrPINExists
		}
		st.PIN = &pin
		return true, nil
	})
}

// ReplacePIN stores a re-wrapped PIN object after a PIN change.
func (s *Store) ReplacePIN(pin PIN) error {
	return s.locked(func(st *state) (bool, error) {
		st.PIN = &pin
		return true, nil
	})
}

// Put stores a resident credential. One account has one credential per site, so
// an older one for the same site and user ID is replaced.
func (s *Store) Put(c Credential) error {
	return s.locked(func(st *state) (bool, error) {
		kept := st.Credentials[:0]
		for _, old := range st.Credentials {
			if old.RPID == c.RPID && bytes.Equal(old.UserID, c.UserID) {
				delete(st.Counters, counterKey(old.ID))
				continue
			}
			kept = append(kept, old)
		}
		st.Credentials = append(kept, c)
		return true, nil
	})
}

// Delete removes a resident credential and its signature counter.
func (s *Store) Delete(credentialID []byte) error {
	return s.locked(func(st *state) (bool, error) {
		st.Credentials = slices.DeleteFunc(st.Credentials, func(c Credential) bool { return bytes.Equal(c.ID, credentialID) })
		delete(st.Counters, counterKey(credentialID))
		return true, nil
	})
}

// List returns the resident credentials, for one site unless rpID is empty.
func (s *Store) List(rpID string) (list []Credential, err error) {
	err = s.locked(func(st *state) (bool, error) {
		for _, c := range st.Credentials {
			if rpID == "" || c.RPID == rpID {
				list = append(list, c)
			}
		}
		return false, nil
	})
	return list, err
}

// NextCounter increases and returns the signature counter of a credential. The
// new value is on disk before this returns, so a crash cannot repeat one.
func (s *Store) NextCounter(credentialID []byte) (n uint32, err error) {
	err = s.locked(func(st *state) (bool, error) {
		if st.Counters == nil {
			st.Counters = map[string]uint32{}
		}
		key := counterKey(credentialID)
		st.Counters[key]++
		n = st.Counters[key]
		return true, nil
	})
	return n, err
}

func counterKey(credentialID []byte) string {
	sum := sha256.Sum256(credentialID)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// Failures returns the number of wrong PINs in a row.
func (s *Store) Failures() (n int, err error) {
	err = s.locked(func(st *state) (bool, error) {
		n = st.Failures
		return false, nil
	})
	return n, err
}

// RecordFailure counts a wrong PIN and returns the new count.
func (s *Store) RecordFailure() (n int, err error) {
	err = s.locked(func(st *state) (bool, error) {
		st.Failures++
		n = st.Failures
		return true, nil
	})
	return n, err
}

// ResetFailures clears the count, after a right PIN or an unblock.
func (s *Store) ResetFailures() error {
	return s.locked(func(st *state) (bool, error) {
		save := st.Failures != 0
		st.Failures = 0
		return save, nil
	})
}
