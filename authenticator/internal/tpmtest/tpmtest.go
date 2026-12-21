// Package tpmtest runs a throwaway software TPM for tests. It never reads
// TPM_PATH and never opens a device, so tests cannot reach the real TPM.
package tpmtest

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// SWTPM is a running software TPM.
type SWTPM struct {
	// Path is the specification to pass to tpm.New.
	Path string

	dir  string
	sock string
	cmd  *exec.Cmd
}

// Start launches a fresh software TPM that is stopped when the test ends.
func Start(t testing.TB) *SWTPM {
	t.Helper()
	// Not t.TempDir(): its path can exceed the 108-byte Unix socket limit.
	dir, err := os.MkdirTemp("", "swtpm-")
	if err != nil {
		t.Fatal(err)
	}

	s, err := Launch(dir)
	if err != nil {
		_ = os.RemoveAll(dir)
		t.Fatal(err)
	}

	t.Cleanup(func() {
		s.Stop()
		_ = os.RemoveAll(dir)
	})

	return s
}

// Launch starts a software TPM with its state in dir.
func Launch(dir string) (*SWTPM, error) {
	s := &SWTPM{dir: dir, sock: filepath.Join(dir, "sock")}
	s.Path = "unix:" + s.sock

	return s, s.run()
}

// Reboot power-cycles the TPM, keeping its persistent state.
func (s *SWTPM) Reboot(t testing.TB) {
	t.Helper()
	s.Stop()
	if err := s.run(); err != nil {
		t.Fatal(err)
	}
}

func (s *SWTPM) run() error {
	_ = os.Remove(s.sock)
	state := filepath.Join(s.dir, "state")
	if err := os.MkdirAll(state, 0o700); err != nil {
		return err
	}

	s.cmd = exec.Command("swtpm", "socket", "--tpm2",
		"--tpmstate", "dir="+state,
		"--server", "type=unixio,path="+s.sock,
		"--flags", "not-need-init,startup-clear",
		"--log", "file="+filepath.Join(s.dir, "log"),
	)
	s.cmd.Env = append(os.Environ(), "TPM_PATH=") // swtpm also reads this name
	s.cmd.Stderr = os.Stderr
	if err := s.cmd.Start(); err != nil {
		return fmt.Errorf("start swtpm (is it installed?): %w", err)
	}

	for range 200 {
		if conn, err := net.Dial("unix", s.sock); err == nil {
			return conn.Close()
		}

		time.Sleep(10 * time.Millisecond)
	}

	s.Stop()

	return fmt.Errorf("swtpm did not come up on %s", s.sock)
}

// Stop terminates the TPM. State on disk is kept.
func (s *SWTPM) Stop() {
	if s.cmd == nil || s.cmd.Process == nil {
		return
	}

	_ = s.cmd.Process.Kill()
	_, _ = s.cmd.Process.Wait()
	s.cmd = nil
}
