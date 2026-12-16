// Command tpm-passkey-host is started by the browser for each request from the
// extension (native messaging).
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/davidanastasov/tpm-passkey/internal/nativehost"
	"github.com/davidanastasov/tpm-passkey/internal/prompt"
)

func main() {
	// The PIN passes through this process: no core dumps, and no ptrace or
	// memory access by other processes of the same user.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		fmt.Fprintln(os.Stderr, "tpm-passkey-host:", err)
		os.Exit(1)
	}
	h := nativehost.Host{
		Connect: func() (*dbus.Conn, error) { return dbus.ConnectSystemBus() },
		Dialogs: prompt.FindPinentry,
	}
	if err := h.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "tpm-passkey-host:", err)
		os.Exit(1)
	}
}
