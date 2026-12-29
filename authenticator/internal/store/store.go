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

// Lock is lock.json: everything needed to check a PIN, except the PIN and the
// TPM. It is written at setup, at a PIN change, and when convenience is armed.
type Lock struct {
	Lock       tpm.Lock `json:"lock"`
	Salt       []byte   `json:"salt"`
	Iterations int      `json:"iterations"`
	// Convenience is the user's choice; what the TPM enforces is who has the
	// convenience object's value.
	Convenience bool `json:"convenience"`
}

// Pending is lock.next.json: a PIN change saved before the TPM's epoch counter
// moved, with the moved PIN object and the new salt. The next use finishes or
// drops it.
type Pending struct {
	tpm.Pending
	Salt       []byte `json:"salt"`
	Iterations int    `json:"iterations"`
}

// epochJSON is E, as both files show it.
type epochJSON struct {
	Handle uint32 `json:"handle,omitempty"`
	Name   []byte `json:"name,omitempty"`
	Value  uint64 `json:"value"`
}

// lockJSON is the shape of lock.json: each part on its own, the PIN derivation
// with A.
type lockJSON struct {
	SRKName []byte      `json:"srkName"`
	Epoch   epochJSON   `json:"epoch"`
	Parent  tpm.Wrapped `json:"parent"`
	PIN     struct {
		tpm.Wrapped
		Salt       []byte `json:"salt"`
		Iterations int    `json:"iterations"`
	} `json:"pin"`
	Convenience *convenienceJSON `json:"convenience,omitempty"`
}

// convenienceJSON is C. It stays when convenience is off: passkeys name it.
type convenienceJSON struct {
	tpm.Wrapped
	On bool `json:"on"`
}

func (l Lock) MarshalJSON() ([]byte, error) {
	var j lockJSON
	j.SRKName, j.Parent = l.Lock.SRKName, l.Lock.Parent
	j.Epoch = epochJSON{l.Lock.Handle, l.Lock.EpochName, l.Lock.Epoch}
	j.PIN.Wrapped, j.PIN.Salt, j.PIN.Iterations = l.Lock.PIN, l.Salt, l.Iterations
	if l.Lock.Conv != nil {
		j.Convenience = &convenienceJSON{*l.Lock.Conv, l.Convenience}
	}

	return json.Marshal(j)
}

func (l *Lock) UnmarshalJSON(data []byte) error {
	var j lockJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}

	*l = Lock{
		Lock: tpm.Lock{
			SRKName: j.SRKName, Handle: j.Epoch.Handle, EpochName: j.Epoch.Name,
			Epoch: j.Epoch.Value, Parent: j.Parent, PIN: j.PIN.Wrapped,
		},
		Salt: j.PIN.Salt, Iterations: j.PIN.Iterations,
	}
	if c := j.Convenience; c != nil {
		l.Lock.Conv, l.Convenience = &c.Wrapped, c.On
	}

	return nil
}

// pendingJSON is the shape of lock.next.json, matching lock.json.
type pendingJSON struct {
	Epoch  epochJSON   `json:"epoch"`
	Parent tpm.Wrapped `json:"parent"`
	PIN    struct {
		Duplicate  []byte `json:"duplicate"`
		Seed       []byte `json:"seed"`
		Salt       []byte `json:"salt"`
		Iterations int    `json:"iterations"`
	} `json:"pin"`
	Convenience *movedJSON `json:"convenience,omitempty"`
}

type movedJSON struct {
	Duplicate []byte `json:"duplicate"`
	Seed      []byte `json:"seed"`
}

func (p Pending) MarshalJSON() ([]byte, error) {
	var j pendingJSON
	j.Epoch.Value, j.Parent = p.Epoch, p.Parent
	j.PIN.Duplicate, j.PIN.Seed, j.PIN.Salt, j.PIN.Iterations = p.Duplicate, p.Seed, p.Salt, p.Iterations
	if p.ConvDuplicate != nil {
		j.Convenience = &movedJSON{p.ConvDuplicate, p.ConvSeed}
	}

	return json.Marshal(j)
}

func (p *Pending) UnmarshalJSON(data []byte) error {
	var j pendingJSON
	if err := json.Unmarshal(data, &j); err != nil {
		return err
	}

	*p = Pending{
		Pending:    tpm.Pending{Epoch: j.Epoch.Value, Parent: j.Parent, Duplicate: j.PIN.Duplicate, Seed: j.PIN.Seed},
		Salt:       j.PIN.Salt,
		Iterations: j.PIN.Iterations,
	}
	if c := j.Convenience; c != nil {
		p.ConvDuplicate, p.ConvSeed = c.Duplicate, c.Seed
	}

	return nil
}

// state is passkeys.json. One file, replaced atomically, cannot be half updated.
type state struct {
	Credentials []Credential `json:"credentials,omitempty"`
	// Counters holds signature counters by hash of the credential ID, so it also
	// works for credentials that are not resident without storing their IDs.
	Counters map[string]uint32 `json:"counters,omitempty"`
	// Failures counts wrong PINs in a row, for the per-user limit.
	Failures int `json:"failures,omitempty"`
	// BiometricFailures counts failed face or fingerprint checks in a row.
	BiometricFailures int `json:"biometricFailures,omitempty"`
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

// Dir is the folder.
func (s *Store) Dir() string { return s.dir }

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
	lockFile     = "lock.json"
	pendingFile  = "lock.next.json"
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
		var st state
		if err := s.read(passkeysFile, &st); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}

		save, err := fn(&st)
		if err != nil || !save {
			return err
		}

		return s.write(passkeysFile, &st)
	})
}

// read decodes a file.
func (s *Store) read(name string, v any) error {
	data, err := os.ReadFile(s.path(name))
	if err != nil {
		return err
	}

	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("%s is damaged: %w", s.path(name), err)
	}

	return nil
}

// readOptional decodes a file into a new T, or returns nil if there is none.
func readOptional[T any](s *Store, name string) (*T, error) {
	v := new(T)
	err := s.read(name, v)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}

	return v, err
}

// write replaces a file atomically: a temporary file, synced, then renamed.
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

// Lock returns the lock, or nil if no PIN is set, and a PIN change in
// progress, or nil if there is none.
func (s *Store) Lock() (l *Lock, pending *Pending, err error) {
	err = s.flocked(func() error {
		if l, err = readOptional[Lock](s, lockFile); err != nil {
			return err
		}

		pending, err = readOptional[Pending](s, pendingFile)

		return err
	})

	return l, pending, err
}

// ErrPINExists means a PIN is already set.
var ErrPINExists = errors.New("a PIN is already set")

// CreateLock stores the first lock. It refuses to replace one, because every
// existing credential would stop working.
func (s *Store) CreateLock(l Lock) error {
	return s.flocked(func() error {
		switch _, err := os.Stat(s.path(lockFile)); {
		case err == nil:
			return ErrPINExists
		case !errors.Is(err, os.ErrNotExist):
			return err
		}

		return s.write(lockFile, &l)
	})
}

// SavePending stores a PIN change before the TPM's epoch counter moves.
func (s *Store) SavePending(pending Pending) error {
	return s.flocked(func() error { return s.write(pendingFile, &pending) })
}

// SaveLock replaces the lock and ends a PIN change in progress. If the
// removal of lock.next.json is lost in a crash, the next use drops it: the
// epoch counter then equals the lock's epoch.
func (s *Store) SaveLock(l Lock) error {
	return s.flocked(func() error {
		if err := s.write(lockFile, &l); err != nil {
			return err
		}

		if err := os.Remove(s.path(pendingFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}

		return nil
	})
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

// Failures returns the numbers of wrong PINs and failed biometric checks in a row.
func (s *Store) Failures() (pins, checks int, err error) {
	err = s.locked(func(st *state) (bool, error) {
		pins, checks = st.Failures, st.BiometricFailures
		return false, nil
	})

	return pins, checks, err
}

// BiometricResult counts a failed biometric check, or clears the count.
func (s *Store) BiometricResult(passed bool) error {
	return s.locked(func(st *state) (bool, error) {
		save := !passed || st.BiometricFailures != 0
		st.BiometricFailures++
		if passed {
			st.BiometricFailures = 0
		}

		return save, nil
	})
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

// ResetFailures clears both counts, after a right PIN or an unblock.
func (s *Store) ResetFailures() error {
	return s.locked(func(st *state) (bool, error) {
		save := st.Failures != 0 || st.BiometricFailures != 0
		st.Failures, st.BiometricFailures = 0, 0

		return save, nil
	})
}
