// Package store keeps credentials and the PIN lock on disk. Nothing in it is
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

// Lock is everything needed to check a PIN, except the PIN and the TPM. It is
// written only at setup and at a PIN change.
type Lock struct {
	Lock       tpm.Lock `json:"lock"`
	Salt       []byte   `json:"salt"`
	Iterations int      `json:"iterations"`
	// Pending is a PIN change saved before the TPM's epoch counter moved; the
	// next use finishes or drops it.
	Pending *Pending `json:"pending,omitempty"`
}

// Pending is a PIN change in progress: the moved PIN object and the new salt.
type Pending struct {
	tpm.Pending
	Salt       []byte `json:"salt"`
	Iterations int    `json:"iterations"`
}

// version is the format of both files.
const version = 2

// lockFile is lock.json, or one of its copies.
type lockFile struct {
	Version int `json:"version"`
	Lock
}

// state is passkeys.json. One file, replaced atomically, cannot be half updated.
type state struct {
	Version     int          `json:"version"`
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

// The files of one user.
const (
	passkeysFile = "passkeys.json"
	lockName     = "lock.json"
	lockCopy     = "lock.json.1"
)

func (s *Store) path(name string) string { return filepath.Join(s.dir, name) }

// flocked runs fn while holding the folder's flock.
func (s *Store) flocked(fn func() error) error {
	f, err := os.OpenFile(s.path("flock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }() // also releases the flock
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock state: %w", err)
	}
	return fn()
}

// locked runs fn on the passkeys and, if fn asks for it, saves the result.
func (s *Store) locked(fn func(*state) (save bool, err error)) error {
	return s.flocked(func() error {
		st := state{Version: version}
		if err := s.read(passkeysFile, &st, &st.Version); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		save, err := fn(&st)
		if err != nil || !save {
			return err
		}
		return s.write(passkeysFile, &st)
	})
}

// read decodes a file of the current version.
func (s *Store) read(name string, v any, ver *int) error {
	data, err := os.ReadFile(s.path(name))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", s.path(name), err)
	}
	if *ver != version {
		return fmt.Errorf("%s has unsupported version %d", s.path(name), *ver)
	}
	return nil
}

// readLock returns the lock, nil if there is none. If lock.json is damaged or
// missing, its copy is used, so losing one copy loses nothing.
func (s *Store) readLock() (*Lock, error) {
	var f lockFile
	err := s.read(lockName, &f, &f.Version)
	if err == nil {
		return &f.Lock, nil
	}
	f = lockFile{}
	cerr := s.read(lockCopy, &f, &f.Version)
	switch {
	case cerr == nil:
		return &f.Lock, nil
	case errors.Is(err, os.ErrNotExist) && errors.Is(cerr, os.ErrNotExist):
		return nil, nil
	}
	return nil, errors.Join(err, cerr)
}

// writeLock writes both copies of the lock, the main one first.
func (s *Store) writeLock(l *Lock) error {
	f := lockFile{Version: version, Lock: *l}
	return errors.Join(s.write(lockName, &f), s.write(lockCopy, &f))
}

func (s *Store) write(name string, v any) error {
	data, err := json.MarshalIndent(v, "", "  ")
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
	if err := os.Rename(tmp.Name(), s.path(name)); err != nil {
		return err
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return err
	}
	return errors.Join(dir.Sync(), dir.Close())
}

// Lock returns the lock, or nil if no PIN is set.
func (s *Store) Lock() (l *Lock, err error) {
	err = s.flocked(func() error {
		l, err = s.readLock()
		return err
	})
	return l, err
}

// ErrPINExists means a PIN is already set.
var ErrPINExists = errors.New("a PIN is already set")

// CreateLock stores the first lock. It refuses to replace one, because every
// existing credential would stop working.
func (s *Store) CreateLock(l Lock) error {
	return s.flocked(func() error {
		old, err := s.readLock()
		if err != nil {
			return err
		}
		if old != nil {
			return ErrPINExists
		}
		return s.writeLock(&l)
	})
}

// SaveLock replaces the lock: a pending PIN change, or its result.
func (s *Store) SaveLock(l Lock) error {
	return s.flocked(func() error { return s.writeLock(&l) })
}

// Remove deletes the user's folder and everything in it.
func (s *Store) Remove() error {
	f, err := os.OpenFile(s.path("flock"), os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("lock state: %w", err)
	}
	return os.RemoveAll(s.dir)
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
