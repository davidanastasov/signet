package e2e

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/godbus/dbus/v5"

	"github.com/davidanastasov/tpm-passkey/internal/dbusapi"
	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/tpmtest"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
)

// deployment is the real daemon on a private bus.
type deployment struct {
	bus   string // address
	dir   string // pinentry lives here
	state string
}

// startBus runs a private dbus-daemon, so the session bus is never involved.
func startBus(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("dbus-daemon", "--config-file=../bus.conf", "--nofork", "--print-address")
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

func build(t *testing.T, pkg string) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), filepath.Base(pkg))
	if out, err := exec.Command("go", "build", "-o", bin, pkg).CombinedOutput(); err != nil {
		t.Fatalf("build %s: %v\n%s", pkg, err, out)
	}
	return bin
}

// deploy starts the daemon with a PIN set. Each dialog gets the next answer.
func deploy(t *testing.T, allow []string, answers ...string) *deployment {
	t.Helper()
	d := &deployment{bus: startBus(t), dir: t.TempDir(), state: t.TempDir()}
	sw := tpmtest.Start(t)
	dev, err := tpm.New(sw.Path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(d.state)
	if err != nil {
		t.Fatal(err)
	}
	if err := verify.NewVault(dev, st).SetPIN(pin); err != nil {
		t.Fatal(err)
	}
	program, _ := tpmtest.FakePinentry(t, d.dir, answers...)

	args := []string{"-insecure-callers"}
	for _, a := range allow {
		args = append(args, "-allow", a)
	}
	cmd := exec.Command(build(t, "../../cmd/tpm-passkeyd"), args...)
	cmd.Env = append(os.Environ(),
		"DBUS_SESSION_BUS_ADDRESS="+d.bus, "TPM_PATH="+sw.Path,
		"TPM_PASSKEY_STATE="+d.state, "TPM_PASSKEY_PINENTRY="+program)
	var log bytes.Buffer
	cmd.Stdout, cmd.Stderr = &log, &log
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		if t.Failed() {
			t.Logf("daemon log:\n%s", log.String())
		}
	})
	conn := d.connect(t)
	for range 300 {
		var owned bool
		_ = conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, dbusapi.Name).Store(&owned)
		if owned {
			return d
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("daemon did not start")
	return nil
}

func (d *deployment) connect(t *testing.T) *dbus.Conn {
	t.Helper()
	conn, err := dbus.Connect(d.bus)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return conn
}

func call(conn *dbus.Conn, method string, request, response any) error {
	obj := conn.Object(dbusapi.Name, dbusapi.Path)
	if request == nil {
		return obj.Call(dbusapi.Interface+"."+method, 0).Store(response)
	}
	return obj.Call(dbusapi.Interface+"."+method, 0, request).Store(response)
}

func self(t *testing.T) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return exe
}

func makeRequest() map[string]any {
	return map[string]any{
		"rpId": rpID, "clientDataHash": make([]byte, 32),
		"userId": []byte("user-1"), "userName": "alice",
		"residentKey": true, "algorithms": []int64{-7},
	}
}

func wantError(t *testing.T, err error, name string) {
	t.Helper()
	var de dbus.Error
	if !errors.As(err, &de) || !strings.HasSuffix(de.Name, "."+name) {
		t.Fatalf("want error %s, got %v", name, err)
	}
}

func TestDBusRoundTrip(t *testing.T) {
	d := deploy(t, []string{self(t)}, pin, pin, pin)
	conn := d.connect(t)

	var info map[string]dbus.Variant
	if err := call(conn, "GetInfo", nil, &info); err != nil || info["pinSet"].Value() != true {
		t.Fatalf("GetInfo: %v, %v", info, err)
	}
	var made map[string]dbus.Variant
	if err := call(conn, "MakeCredential", makeRequest(), &made); err != nil {
		t.Fatal(err)
	}
	hash := sha256.Sum256([]byte("client data"))
	for _, allow := range [][][]byte{nil, {made["credentialId"].Value().([]byte)}} {
		req := map[string]any{"rpId": rpID, "clientDataHash": hash[:]}
		if allow != nil {
			req["allowList"] = allow
		}
		var got map[string]dbus.Variant
		if err := call(conn, "GetAssertion", req, &got); err != nil {
			t.Fatal(err)
		}
		if string(got["userHandle"].Value().([]byte)) != "user-1" {
			t.Fatalf("user handle = %v", got["userHandle"])
		}
		checkSignature(t, made["authData"].Value().([]byte), got, hash)
	}
	var list []map[string]dbus.Variant
	if err := call(conn, "ListCredentials", nil, &list); err != nil || len(list) != 1 {
		t.Fatalf("ListCredentials: %v, %v", list, err)
	}
	if err := call(conn, "GetAssertion", map[string]any{"rpId": "other.example", "clientDataHash": hash[:]}, &info); err == nil {
		t.Fatal("login to an unknown site succeeded")
	}
}

// checkSignature verifies an assertion with the public key in the registration.
func checkSignature(t *testing.T, regData []byte, got map[string]dbus.Variant, hash [32]byte) {
	t.Helper()
	idLen := int(regData[53])<<8 | int(regData[54])
	var key struct {
		X []byte `cbor:"-2,keyasint"`
		Y []byte `cbor:"-3,keyasint"`
	}
	if err := cbor.Unmarshal(regData[55+idLen:], &key); err != nil {
		t.Fatal(err)
	}
	pub, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), append(append([]byte{4}, key.X...), key.Y...))
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(append(bytes.Clone(got["authData"].Value().([]byte)), hash[:]...))
	if !ecdsa.VerifyASN1(pub, digest[:], got["signature"].Value().([]byte)) {
		t.Fatal("signature does not verify")
	}
}

func TestDBusRejectsOtherCallers(t *testing.T) {
	d := deploy(t, []string{"/usr/bin/busctl"}, pin)
	conn := d.connect(t) // this test binary is not on the list
	var out any
	var m map[string]dbus.Variant
	for method, req := range map[string]any{
		"GetInfo": nil, "ListCredentials": nil,
		"MakeCredential": makeRequest(),
		"GetAssertion":   map[string]any{"rpId": rpID, "clientDataHash": make([]byte, 32)},
	} {
		out = &m
		if method == "ListCredentials" {
			out = &[]map[string]dbus.Variant{}
		}
		wantError(t, call(conn, method, req, out), "AccessDenied")
	}
	if log, err := os.ReadFile(filepath.Join(d.dir, "pinentry.log")); err == nil {
		t.Fatalf("a rejected caller caused a dialog:\n%s", log)
	}
}

func TestDBusErrors(t *testing.T) {
	d := deploy(t, []string{self(t)}, "CANCEL", "bad-pin-1", "CANCEL")
	conn := d.connect(t)
	var out map[string]dbus.Variant
	wantError(t, call(conn, "MakeCredential", makeRequest(), &out), "Cancelled")
	wantError(t, call(conn, "MakeCredential", makeRequest(), &out), "Cancelled")
	wantError(t, call(conn, "GetAssertion", map[string]any{"rpId": rpID, "clientDataHash": make([]byte, 32)}, &out), "NoCredentials")
	wantError(t, call(conn, "GetAssertion", map[string]any{"rpId": rpID, "clientDataHash": []byte("short")}, &out), "InvalidRequest")
	wantError(t, call(conn, "GetAssertion", map[string]any{"rpId": 7, "clientDataHash": make([]byte, 32)}, &out), "InvalidRequest")
	bad := makeRequest()
	bad["algorithms"] = []int64{-257}
	wantError(t, call(conn, "MakeCredential", bad, &out), "NotSupported")
}

func TestDBusOneAtATimeAndCancelOnDisconnect(t *testing.T) {
	d := deploy(t, []string{self(t)})
	// A dialog that stays open until killed, with a child that holds its output.
	hang := "#!/bin/sh\necho OK\nwhile read -r l; do case $l in GETPIN) touch " + d.dir + "/open; sleep 60 & wait;; *) echo OK;; esac; done\n"
	if err := os.WriteFile(filepath.Join(d.dir, "pinentry"), []byte(hang), 0o700); err != nil {
		t.Fatal(err)
	}
	first, err := dbus.Connect(d.bus)
	if err != nil {
		t.Fatal(err)
	}
	obj := first.Object(dbusapi.Name, dbusapi.Path)
	obj.Go(dbusapi.Interface+".MakeCredential", 0, nil, makeRequest())
	waitFor(t, "dialog", func() bool { _, err := os.Stat(d.dir + "/open"); return err == nil })

	second := d.connect(t)
	var out map[string]dbus.Variant
	wantError(t, call(second, "MakeCredential", makeRequest(), &out), "Busy")

	_ = first.Close() // must close the dialog and free the service
	tpmtest.FakePinentry(t, d.dir, pin)
	waitFor(t, "service to be free", func() bool { return call(second, "MakeCredential", makeRequest(), &out) == nil })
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

// Root-owned callers only, unless told otherwise.
func TestCallerFilesMustBeRootOwned(t *testing.T) {
	if _, err := dbusapi.NewCallers([]string{self(t)}, false); err == nil {
		t.Fatal("accepted a user-writable executable")
	}
	if _, err := dbusapi.NewCallers([]string{"/usr/bin/busctl"}, false); err != nil {
		t.Fatal(err)
	}
}

// Register and log in with nothing but busctl.
func TestBusctl(t *testing.T) {
	d := deploy(t, []string{"/usr/bin/busctl"}, pin, pin)
	busctl := func(method string, args ...string) string {
		t.Helper()
		cmd := exec.Command("busctl", append([]string{"--address=" + d.bus, "call", "--",
			dbusapi.Name, string(dbusapi.Path), dbusapi.Interface, method}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("busctl %s: %v\n%s", method, err, out)
		}
		return string(out)
	}
	zeros := strings.Fields(strings.Repeat("0 ", 32))
	args := append([]string{"a{sv}", "5", "rpId", "s", rpID, "clientDataHash", "ay", "32"}, zeros...)
	args = append(args, "userId", "ay", "2", "117", "49", "residentKey", "b", "true", "algorithms", "ax", "1", "-7")
	if out := busctl("MakeCredential", args...); !strings.Contains(out, `"attestationObject"`) {
		t.Fatalf("unexpected output: %s", out)
	}
	args = append([]string{"a{sv}", "2", "rpId", "s", rpID, "clientDataHash", "ay", "32"}, zeros...)
	out := busctl("GetAssertion", args...)
	if !regexp.MustCompile(`"userHandle" ay 2 117 49`).MatchString(out) || !strings.Contains(out, `"signature"`) {
		t.Fatalf("unexpected output: %s", out)
	}
}
