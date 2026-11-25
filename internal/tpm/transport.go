// Package tpm talks to a TPM 2.0 and provides the few operations the
// authenticator needs: PIN objects, PIN-bound signing keys, and signatures.
package tpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// maxResponse is far above any TPM 2.0 response size (usually 4096).
const maxResponse = 64 * 1024

// openPath opens a TPM given a path specification:
//
//	/dev/tpmrm0          a kernel TPM device (through the resource manager)
//	unix:/path/to/sock   a swtpm data socket
//	tcp:host:port        a swtpm data socket over TCP
func openPath(spec string) (transport.TPMCloser, error) {
	switch {
	case spec == "":
		return nil, errors.New("no TPM selected: set TPM_PATH to /dev/tpmrm0, unix:<socket> or tcp:<host:port>")
	case strings.HasPrefix(spec, "unix:"):
		return dialSocket("unix", strings.TrimPrefix(spec, "unix:"))
	case strings.HasPrefix(spec, "tcp:"):
		return dialSocket("tcp", strings.TrimPrefix(spec, "tcp:"))
	case spec == "/dev/tpm0":
		return nil, errors.New("refusing /dev/tpm0: use /dev/tpmrm0 so the kernel resource manager isolates our handles")
	case strings.HasPrefix(spec, "/dev/"):
		return linuxtpm.Open(spec)
	default:
		return nil, fmt.Errorf("unrecognised TPM path %q", spec)
	}
}

// socketTPM speaks the raw TPM command/response stream that swtpm uses.
type socketTPM struct{ conn net.Conn }

func dialSocket(network, addr string) (transport.TPMCloser, error) {
	// swtpm serves one client at a time with a tiny backlog, so a connect right
	// after another one can be refused for a moment.
	var conn net.Conn
	var err error
	for range 500 {
		conn, err = net.DialTimeout(network, addr, 5*time.Second)
		if !errors.Is(err, syscall.EAGAIN) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err != nil {
		return nil, fmt.Errorf("connect to TPM simulator: %w", err)
	}
	return &socketTPM{conn}, nil
}

func (s *socketTPM) Send(cmd []byte) ([]byte, error) {
	if err := s.conn.SetDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return nil, err
	}
	if _, err := s.conn.Write(cmd); err != nil {
		return nil, fmt.Errorf("send TPM command: %w", err)
	}
	// Header: tag (2) | total size (4) | response code (4).
	var header [10]byte
	if _, err := io.ReadFull(s.conn, header[:]); err != nil {
		return nil, fmt.Errorf("read TPM response: %w", err)
	}
	size := binary.BigEndian.Uint32(header[2:6])
	if size < uint32(len(header)) || size > maxResponse {
		return nil, fmt.Errorf("TPM response has invalid size %d", size)
	}
	rsp := make([]byte, size)
	copy(rsp, header[:])
	if _, err := io.ReadFull(s.conn, rsp[len(header):]); err != nil {
		return nil, fmt.Errorf("read TPM response body: %w", err)
	}
	return rsp, nil
}

func (s *socketTPM) Close() error { return s.conn.Close() }
