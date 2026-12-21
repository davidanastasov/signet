// Package tpm talks to a TPM 2.0 and provides the few operations the
// authenticator needs: PIN objects, PIN-bound signing keys, and signatures.
package tpm

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// maxResponse is far above any TPM 2.0 response size (usually 4096).
const maxResponse = 64 * 1024

// sysTPMRM is where the kernel lists its TPM resource-manager devices.
const sysTPMRM = "/sys/class/tpmrm"

// resolvePath turns an empty path specification into the machine's only TPM.
func resolvePath(spec string) (string, error) {
	if spec != "" {
		return spec, nil
	}

	// Tests must never reach the real TPM, so a test binary never looks for one.
	if testing.Testing() {
		return "", errors.New("no TPM selected: tests must name a software TPM")
	}

	return detect(sysTPMRM)
}

// detect returns the one TPM resource-manager device listed in dir. With none,
// or with several (a firmware TPM next to a discrete one, a vTPM proxy), it
// refuses to guess: keys made on one TPM are useless on another.
func detect(dir string) (string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return "", fmt.Errorf("look for a TPM: %w", err)
	}

	var found []string
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "tpmrm") {
			found = append(found, "/dev/"+e.Name())
		}
	}

	switch len(found) {
	case 0:
		return "", errors.New("no TPM found: set TPM_PATH to /dev/tpmrmN, unix:<socket> or tcp:<host:port>")
	case 1:
		return found[0], nil
	default:
		return "", fmt.Errorf("found %d TPMs (%s): set TPM_PATH to the one to use", len(found), strings.Join(found, ", "))
	}
}

// openPath opens a TPM given a path specification:
//
//	/dev/tpmrm0          a kernel TPM device (through the resource manager)
//	unix:/path/to/sock   a swtpm data socket
//	tcp:host:port        a swtpm data socket over TCP
func openPath(spec string) (transport.TPMCloser, error) {
	switch {
	case strings.HasPrefix(spec, "unix:"):
		return dialSocket("unix", strings.TrimPrefix(spec, "unix:"))
	case strings.HasPrefix(spec, "tcp:"):
		return dialSocket("tcp", strings.TrimPrefix(spec, "tcp:"))
	case strings.HasPrefix(spec, "/dev/tpm") && !strings.HasPrefix(spec, "/dev/tpmrm"):
		return nil, fmt.Errorf("refusing %s: use a /dev/tpmrmN device so the kernel resource manager isolates our handles", spec)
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

// Send resends a command the TPM answered with "retry" or "testing", as the
// kernel does for /dev/tpmrm0. swtpm 0.7 answers so where newer versions do not.
func (s *socketTPM) Send(cmd []byte) ([]byte, error) {
	for range 100 {
		rsp, err := s.send(cmd)
		if err != nil {
			return nil, err
		}

		if rc := binary.BigEndian.Uint32(rsp[6:10]); rc != rcRetry && rc != rcTesting {
			return rsp, nil
		}

		time.Sleep(20 * time.Millisecond)
	}

	return nil, errors.New("TPM kept answering retry")
}

const (
	rcRetry   = 0x922 // TPM_RC_RETRY
	rcTesting = 0x90a // TPM_RC_TESTING
)

func (s *socketTPM) send(cmd []byte) ([]byte, error) {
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
