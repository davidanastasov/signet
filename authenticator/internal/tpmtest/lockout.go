package tpmtest

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// SetMaxTries changes how many wrong PINs the software TPM allows before its
// lockout (swtpm starts with 3).
func (s *SWTPM) SetMaxTries(t testing.TB, n uint32) {
	t.Helper()
	s.SetLockout(t, n, 7200, 1000)
}

// SetLockout sets the dictionary-attack parameters: wrong tries before lockout,
// seconds until one is forgiven, and seconds the lockout password is barred
// after a wrong try. It needs an empty lockout password. The command is written
// out because go-tpm has no type for it.
func (s *SWTPM) SetLockout(t testing.TB, maxTries, interval, recovery uint32) {
	t.Helper()
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
	cmd = append(cmd, 0, 0, 0, 0) // size, filled in below
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMCCDictionaryAttackParameters))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRHLockout))
	cmd = binary.BigEndian.AppendUint32(cmd, 9)                    // authorization area size
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRSPW)) // password session
	cmd = append(cmd, 0, 0, 0, 0, 0)                               // no nonce, no attributes, empty password
	cmd = binary.BigEndian.AppendUint32(cmd, maxTries)
	cmd = binary.BigEndian.AppendUint32(cmd, interval)
	cmd = binary.BigEndian.AppendUint32(cmd, recovery)
	binary.BigEndian.PutUint32(cmd[2:], uint32(len(cmd))) //nolint:gosec // a few dozen bytes

	conn := s.dial(t)
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write(cmd); err != nil {
		t.Fatal(err)
	}

	rsp := make([]byte, 10)
	if _, err := io.ReadFull(conn, rsp); err != nil {
		t.Fatal(err)
	}

	if rc := tpm2.TPMRC(binary.BigEndian.Uint32(rsp[6:])); rc != tpm2.TPMRCSuccess {
		t.Fatalf("set lockout parameters: %v", rc)
	}
}

// SetAuth sets the password of a hierarchy (TPMRHOwner, TPMRHLockout, ...),
// which must still be empty.
func (s *SWTPM) SetAuth(t testing.TB, hierarchy tpm2.TPMHandle, auth []byte) {
	t.Helper()
	conn := s.dial(t)
	defer func() { _ = conn.Close() }()
	_, err := tpm2.HierarchyChangeAuth{
		AuthHandle: tpm2.AuthHandle{Handle: hierarchy, Auth: tpm2.PasswordAuth(nil)},
		NewAuth:    tpm2.TPM2BAuth{Buffer: auth},
	}.Execute(transport.FromReadWriter(conn))
	if err != nil {
		t.Fatalf("set authorization of %v: %v", hierarchy, err)
	}
}

// dial connects to the software TPM.
func (s *SWTPM) dial(t testing.TB) net.Conn {
	t.Helper()
	// swtpm has a tiny backlog: a connect right after another one can be refused.
	var conn net.Conn
	var err error
	for range 500 {
		if conn, err = net.Dial("unix", strings.TrimPrefix(s.Path, "unix:")); !errors.Is(err, syscall.EAGAIN) {
			break
		}

		time.Sleep(10 * time.Millisecond)
	}

	if err != nil {
		t.Fatal(err)
	}

	return conn
}
