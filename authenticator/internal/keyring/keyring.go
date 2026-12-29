// Package keyring keeps a secret in the kernel's persistent keyring of the
// user the process runs as. It outlives the process, which exits when idle, but
// not a reboot, and never reaches the disk or swap.
package keyring

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// Entry is one secret. Its value is the key's description.
type Entry string

// persistent returns the user's persistent keyring, linked to the session
// keyring so that this process may use what is in it.
func persistent() (int, error) {
	ring, err := unix.KeyctlInt(unix.KEYCTL_GET_PERSISTENT, -1, unix.KEY_SPEC_SESSION_KEYRING, 0, 0)
	if err != nil {
		return 0, fmt.Errorf("persistent keyring: %w", err)
	}

	return ring, nil
}

// Put stores the secret, replacing an older one. The kernel drops it after ttl.
func (e Entry) Put(secret []byte, ttl time.Duration) error {
	ring, err := persistent()
	if err != nil {
		return err
	}

	id, err := unix.AddKey("user", string(e), secret, ring)
	if err != nil {
		return fmt.Errorf("add key: %w", err)
	}

	if _, err := unix.KeyctlInt(unix.KEYCTL_SET_TIMEOUT, id, int(ttl.Seconds()), 0, 0); err != nil {
		return errors.Join(fmt.Errorf("limit key: %w", err), e.Drop())
	}

	return nil
}

// find returns the key's ID, or 0 if there is none any more.
func (e Entry) find() (ring, id int, err error) {
	if ring, err = persistent(); err != nil {
		return 0, 0, err
	}

	id, err = unix.KeyctlSearch(ring, "user", string(e), 0)
	if errors.Is(err, unix.ENOKEY) || errors.Is(err, unix.EKEYEXPIRED) || errors.Is(err, unix.EKEYREVOKED) {
		return ring, 0, nil
	}

	return ring, id, err
}

// Get returns the secret, or nil if there is none.
func (e Entry) Get() ([]byte, error) {
	_, id, err := e.find()
	if err != nil || id == 0 {
		return nil, err
	}

	buf := make([]byte, 256)
	n, err := unix.KeyctlBuffer(unix.KEYCTL_READ, id, buf, 0)
	if err != nil {
		return nil, fmt.Errorf("read key: %w", err)
	}

	return buf[:min(n, len(buf))], nil
}

// Drop removes the secret. One that is gone already is no error.
func (e Entry) Drop() error {
	ring, id, err := e.find()
	if err != nil || id == 0 {
		return err
	}

	_, err = unix.KeyctlInt(unix.KEYCTL_UNLINK, id, ring, 0, 0)

	return err
}
