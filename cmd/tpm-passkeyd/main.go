// Command tpm-passkeyd is the D-Bus service.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/davidanastasov/tpm-passkey/internal/dbusapi"
	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

type list []string

func (l *list) String() string     { return fmt.Sprint(*l) }
func (l *list) Set(s string) error { *l = append(*l, s); return nil }

func main() {
	var allow list
	flag.Var(&allow, "allow", "executable that may call the service (repeatable)")
	insecure := flag.Bool("insecure-callers", false, "also accept -allow paths that are not root-owned (development)")
	flag.Parse()
	if err := run(allow, *insecure); err != nil {
		fmt.Fprintln(os.Stderr, "tpm-passkeyd:", err)
		os.Exit(1)
	}
}

func run(allow []string, insecure bool) error {
	// PINs pass through this process: no core dumps, and no ptrace or memory
	// access by other processes of the same user.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protect process memory: %w", err)
	}
	callers, err := dbusapi.NewCallers(allow, insecure)
	if err != nil {
		return err
	}
	dev, err := tpm.New(os.Getenv("TPM_PATH"))
	if err != nil {
		return err
	}
	dir, err := store.DefaultDir()
	if err != nil {
		return err
	}
	st, err := store.Open(dir)
	if err != nil {
		return err
	}
	dialogs, err := verify.FindPinentry()
	if err != nil {
		return err
	}
	conn, err := dbus.ConnectSessionBus()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	vault := verify.NewVault(dev, st)
	auth := webauthn.New(vault, st, &verify.User{Dialogs: dialogs, Vault: vault})
	if _, err := dbusapi.Serve(conn, callers, auth, st, vault); err != nil {
		return err
	}
	slog.Info("ready", "name", dbusapi.Name, "state", dir, "tpm", os.Getenv("TPM_PATH"), "callers", allow)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-stop:
	case <-conn.Context().Done():
		return fmt.Errorf("lost the bus connection")
	}
	return nil
}
