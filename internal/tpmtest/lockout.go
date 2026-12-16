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
)

// SetMaxTries changes how many wrong PINs the software TPM allows before its
// lockout (swtpm starts with 3). It uses the empty lockout authorization of a
// fresh TPM, written out because go-tpm has no type for the command.
func (s *SWTPM) SetMaxTries(t testing.TB, n uint32) {
	t.Helper()
	cmd := binary.BigEndian.AppendUint16(nil, uint16(tpm2.TPMSTSessions))
	cmd = append(cmd, 0, 0, 0, 0) // size, filled in below
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMCCDictionaryAttackParameters))
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRHLockout))
	cmd = binary.BigEndian.AppendUint32(cmd, 9)                    // authorization area size
	cmd = binary.BigEndian.AppendUint32(cmd, uint32(tpm2.TPMRSPW)) // password session
	cmd = append(cmd, 0, 0, 0, 0, 0)                               // no nonce, no attributes, empty password
	cmd = binary.BigEndian.AppendUint32(cmd, n)                    // newMaxTries
	cmd = binary.BigEndian.AppendUint32(cmd, 7200)                 // newRecoveryTime, seconds
	cmd = binary.BigEndian.AppendUint32(cmd, 1000)                 // lockoutRecovery, seconds
	binary.BigEndian.PutUint32(cmd[2:], uint32(len(cmd)))          //nolint:gosec // a few dozen bytes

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
