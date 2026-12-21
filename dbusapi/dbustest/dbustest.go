// Package dbustest offers a private bus for tests that cannot reach or
// activate anything real.
package dbustest

import (
	"bufio"
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Config is the bus configuration, also used by `make run` and the browser tests.
//
//go:embed bus.conf
var Config []byte

// StartBus runs a private dbus-daemon, so no real bus is ever involved. It
// returns the bus address.
func StartBus(t testing.TB) string {
	t.Helper()
	conf := filepath.Join(t.TempDir(), "bus.conf")
	if err := os.WriteFile(conf, Config, 0o600); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command("dbus-daemon", "--config-file="+conf, "--nofork", "--print-address")
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	addr, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}

	return strings.TrimSpace(addr)
}
