package dbusapi

import (
	"errors"
	"io"
	"os"

	"github.com/godbus/dbus/v5"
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
