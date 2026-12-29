package test

import (
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/client/internal/fakes"
	"davidanastasov.com/signet/dbusapi"
	"davidanastasov.com/signet/dbusapi/dbustest"
)

const (
	rpID = "example.com"
	pin  = "e2e-test-pin"
)

// These tests run the real client programs against a fake authenticator on a
// private bus. The real chain is covered by the browser tests and the
// authenticator's own D-Bus tests.

// deployment is the fake authenticator on a private bus standing in for the system bus.
type deployment struct {
	bus    string
	auth   *fakes.Authenticator
	client *dbusapi.Client
}

func deploy(t *testing.T) *deployment {
	t.Helper()
	bus := dbustest.StartBus(t)
	conn, err := dbus.Connect(bus)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	return &deployment{bus, fakes.StartAuthenticator(t, bus, pin), dbusapi.NewClient(conn)}
}

func build(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), filepath.Base(pkg))
	if out, err := exec.Command("go", "build", "-tags", "signettest", "-o", bin, pkg).CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, out)
	}

	return bin
}

// env is what programs need to find the test bus instead of the system bus.
func (d *deployment) env(extra ...string) []string {
	return append(os.Environ(), append([]string{"DBUS_SYSTEM_BUS_ADDRESS=" + d.bus}, extra...)...)
}

// call calls a method; pins become pipes after the other arguments.
func (d *deployment) call(method string, out any, args []any, pins ...string) error {
	return d.client.CallWithPINs(context.Background(), method, out, args, pins...)
}

func makeRequest() map[string]any {
	return map[string]any{
		"rpId": rpID, "clientDataHash": make([]byte, 32),
		"userId": []byte("user-1"), "userName": "alice",
		"residentKey": true, "algorithms": []int64{-7},
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 500 {
		if cond() {
			return
		}

		time.Sleep(10 * time.Millisecond)
	}

	t.Fatalf("timed out waiting for %s", what)
}

// report prints a result line that evaluation scripts collect.
func report(attack, outcome, detail string) {
	fmt.Printf("EVAL\t%s\t%s\t%s\n", attack, outcome, detail)
}

// The command line tool talks to the service like the browser does.
func TestCLI(t *testing.T) {
	d := deploy(t)
	dir := t.TempDir()
	program, _ := fakes.Pinentry(t, dir, pin, pin, pin, pin)
	run := func(args ...string) (string, error) {
		cmd := exec.Command(build(t, "../cmd/signet"), args...)
		cmd.Env = d.env("SIGNET_PINENTRY=" + program)
		out, err := cmd.CombinedOutput()

		return string(out), err
	}
	cli := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatalf("signet %v: %v\n%s", args, err, out)
		}

		return out
	}
	created := cli("passkey", "create", rpID, "alice", "--discoverable")
	m := regexp.MustCompile(`id: +(\S+)\npubkey: +(\S+)`).FindStringSubmatch(created)
	if m == nil {
		t.Fatalf("create: %s", created)
	}

	if out := cli("passkey", "sign", rpID, m[1], m[2]); !strings.Contains(out, "signature verifies") {
		t.Fatalf("sign: %s", out)
	}

	// Two passkeys for the site: sign names them and asks for an ID instead of choosing.
	other := regexp.MustCompile(`id: +(\S+)`).FindStringSubmatch(cli("passkey", "create", rpID, "bob", "--discoverable"))
	if out, err := run("passkey", "sign", rpID); err == nil || !strings.Contains(out, m[1]) || !strings.Contains(out, other[1]) {
		t.Fatalf("sign without an ID: %v\n%s", err, out)
	}

	if out := cli("passkey", "list"); !strings.Contains(out, rpID+"  alice") {
		t.Fatalf("list: %s", out)
	}

	if out := cli("status"); !strings.Contains(out, "PIN          ok    set, 8 wrong PINs left\nConvenience  info  off: every sign-in takes the PIN\n"+
		"Passkeys     info  2\nTPM          ok    set up safely\n") {
		t.Fatalf("status: %s", out)
	}

	if out := cli("passkey", "delete", m[1]); !strings.Contains(out, "deleted: "+rpID+"  alice") {
		t.Fatalf("delete: %s", out)
	}

	if out := cli("passkey", "list"); strings.Contains(out, m[1]) {
		t.Fatalf("list after delete: %s", out)
	}
}

// With a lock that can never be used again, the CLI says what happened and who
// can fix it, in status and in any command that fails on it.
func TestCLIInvalidLock(t *testing.T) {
	d := deploy(t)
	d.auth.BreakLock()
	program, _ := fakes.Pinentry(t, t.TempDir(), pin)
	bin := build(t, "../cmd/signet")
	cli := func(args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = d.env("SIGNET_PINENTRY=" + program)
		out, err := cmd.CombinedOutput()

		return string(out), err
	}
	const hint = "sudo signet user reset "
	if out, err := cli("status"); err != nil || !strings.Contains(out, "no longer valid") || !strings.Contains(out, hint) {
		t.Fatalf("status: %v\n%s", err, out)
	}

	if out, err := cli("passkey", "sign", rpID); err == nil || !strings.Contains(out, hint) {
		t.Fatalf("sign: %v\n%s", err, out)
	}

	if out, err := cli("passkey", "list"); err != nil {
		t.Fatalf("list: %v\n%s", err, out)
	}

	if out, err := cli(); err != nil || !strings.HasPrefix(out, "Usage: signet") {
		t.Fatalf("no arguments: %v\n%s", err, out)
	}

	if out, err := cli("list"); err == nil || !strings.Contains(out, "Usage: signet") {
		t.Fatalf("old command: %v\n%s", err, out)
	}
}

// Any process can start the native host and claim to be the extension, with any
// origin. The user then sees a PIN dialog naming the site the attacker chose.
func TestAttackRunsNativeHost(t *testing.T) {
	d := deploy(t)
	dir := t.TempDir()
	program, log := fakes.Pinentry(t, dir, "CANCEL")
	var made map[string]dbus.Variant
	if err := d.call("MakeCredential", &made, []any{makeRequest()}, pin); err != nil {
		t.Fatal(err)
	}

	cmd := exec.Command(build(t, "../cmd/signet-host"))
	cmd.Env = d.env("SIGNET_PINENTRY=" + program)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	msg := `{"command":"get","origin":"https://` + rpID + `","options":{"challenge":"AAAA"}}`
	if err := binary.Write(in, binary.NativeEndian, uint32(len(msg))); err != nil {
		t.Fatal(err)
	}

	if _, err := in.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}

	waitFor(t, "the dialog the attack causes", func() bool {
		b, _ := os.ReadFile(log)
		return strings.Contains(string(b), "GETPIN")
	})
	report("1a-daemon (runs native host)", "prompts user", "the PIN dialog names the site the attacker claims")
}

func TestCLIConvenience(t *testing.T) {
	d := deploy(t)
	program, log := fakes.Pinentry(t, t.TempDir(), pin, pin, pin)
	bin := build(t, "../cmd/signet")
	cli := func(args ...string) (string, error) {
		cmd := exec.Command(bin, args...)
		cmd.Env = d.env("SIGNET_PINENTRY=" + program)
		out, err := cmd.CombinedOutput()

		return string(out), err
	}
	must := func(want string, args ...string) {
		t.Helper()
		if out, err := cli(args...); err != nil || !strings.Contains(out, want) {
			t.Fatalf("%v: want %q, got %v\n%s", args, want, err, out)
		}
	}
	if out, err := cli("passkey", "create", rpID, "alice", "--discoverable", "--convenience"); err == nil || !strings.Contains(out, "signet convenience on") {
		t.Fatalf("while off: %v\n%s", err, out)
	}

	must("convenience is on", "convenience", "on")
	must("on: your face can replace the PIN", "status")
	must("id:", "passkey", "create", rpID, "alice", "--discoverable", "--convenience")
	must("PIN or face", "passkey", "list")
	must("signature:", "passkey", "sign", rpID)
	d.auth.SetFace(fakes.FaceFails)
	must("Enter your PIN", "passkey", "sign", rpID)
	dialogs, err := os.ReadFile(log)
	if err != nil || strings.Count(string(dialogs), "GETPIN") != 3 || !strings.Contains(string(dialogs), "Turn on signing in without the PIN") {
		t.Fatalf("want 3 PIN dialogs, %v:\n%s", err, dialogs)
	}
}
