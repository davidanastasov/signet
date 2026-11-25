// Command tpm-passkey-host is started by the browser for each request from the
// extension (native messaging).
package main

import (
	"context"
	"fmt"
	"os"

	"github.com/godbus/dbus/v5"

	"github.com/davidanastasov/tpm-passkey/internal/nativehost"
)

func main() {
	h := nativehost.Host{Connect: func() (*dbus.Conn, error) { return dbus.ConnectSessionBus() }}
	if err := h.Serve(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "tpm-passkey-host:", err)
		os.Exit(1)
	}
}
