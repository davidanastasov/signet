package dbusapi

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/davidanastasov/tpm-passkey/internal/verify"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

// The PIN travels through a pipe whose reading end is passed in the call, so it
// is never part of a bus message: bus monitors and logs cannot capture it.

// PINPipe returns the reading end of a pipe that holds pin. The writing end is
// already closed. The caller closes the returned file after the call.
func PINPipe(pin string) (*os.File, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	_, err = io.WriteString(w, pin) // far below the pipe's buffer, so it never blocks
	if err = errors.Join(err, w.Close()); err != nil {
		_ = r.Close()
		return nil, err
	}
	return r, nil
}

// FD is how a pipe goes into a call.
func FD(f *os.File) dbus.UnixFD { return dbus.UnixFD(f.Fd()) } //nolint:gosec // descriptors fit

var errBadPIN = fmt.Errorf("%w: the PIN must come as a pipe of 1 to %d bytes", webauthn.ErrInvalidRequest, verify.MaxPINLength)

// readPIN reads a PIN from a received pipe and closes it. A client that keeps
// the pipe open gets one second, so it cannot hold up the service.
func readPIN(fd dbus.UnixFD) (string, error) {
	if fd < 0 {
		return "", errBadPIN
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(fd), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFIFO {
		_ = unix.Close(int(fd))
		return "", errBadPIN
	}
	if err := unix.SetNonblock(int(fd), true); err != nil {
		_ = unix.Close(int(fd))
		return "", err
	}
	f := os.NewFile(uintptr(fd), "pin") // non-blocking, so deadlines work
	defer func() { _ = f.Close() }()
	if err := f.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		return "", err
	}
	data, err := io.ReadAll(io.LimitReader(f, verify.MaxPINLength+1))
	if err != nil || len(data) == 0 || len(data) > verify.MaxPINLength {
		return "", errBadPIN
	}
	return string(data), nil
}
