// Command tpm-passkeyd is the D-Bus service. It runs as its own system user on
// the system bus, started by D-Bus when needed, and exits when idle.
package main

import (
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"
	"time"

	"davidanastasov.com/signet/dbusapi"
	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"davidanastasov.com/signet/authenticator/internal/service"
	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
)

func main() {
	idle := flag.Duration("idle", time.Minute, "exit after this long without calls (0: never)")
	flag.Parse()
	if err := run(*idle); err != nil {
		fmt.Fprintln(os.Stderr, "tpm-passkeyd:", err)
		os.Exit(1)
	}
}

func run(idle time.Duration) error {
	// PINs pass through this process: no core dumps, and no ptrace or memory
	// access by other processes of the same user.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("protect process memory: %w", err)
	}
	dev, err := tpm.New(os.Getenv("TPM_PATH"))
	if err != nil {
		return err
	}
	root, err := store.Root()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	// The system bus, or the one DBUS_SYSTEM_BUS_ADDRESS names (tests).
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close() }()

	svc := service.New(dev, root)
	if err := svc.Serve(conn); err != nil {
		return err
	}
	slog.Info("ready", "name", dbusapi.Name, "state", root, "tpm", dev.Path(), "idle", idle)

	done := make(chan struct{})
	if idle > 0 {
		go func() { svc.WaitIdle(conn, idle); close(done) }()
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	select {
	case <-stop:
	case <-done:
		slog.Info("idle, exiting")
	case <-conn.Context().Done():
		return fmt.Errorf("lost the bus connection")
	}
	return nil
}
