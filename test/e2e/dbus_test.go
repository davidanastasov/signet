package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/godbus/dbus/v5"

	"github.com/davidanastasov/tpm-passkey/internal/dbusapi"
	"github.com/davidanastasov/tpm-passkey/internal/tpmtest"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
)

// deployment is the real daemon on a private bus standing in for the system bus.
type deployment struct {
	bus    string // address
	state  string
	sw     *tpmtest.SWTPM
	daemon *exec.Cmd
	log    *bytes.Buffer
	client *dbusapi.Client
}

// startBus runs a private dbus-daemon, so no real bus is ever involved.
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

// env is what programs need to find the test bus and TPM instead of the real ones.
func (d *deployment) env(extra ...string) []string {
	return append(os.Environ(), append([]string{
		"DBUS_SYSTEM_BUS_ADDRESS=" + d.bus, "TPM_PATH=" + d.sw.Path, "TPM_PASSKEY_STATE=" + d.state,
	}, extra...)...)
}

// deploy starts the daemon and sets the caller's PIN.
func deploy(t *testing.T, args ...string) *deployment {
	t.Helper()
	d := &deployment{bus: startBus(t), state: t.TempDir(), sw: tpmtest.Start(t), log: &bytes.Buffer{}}
	if len(args) == 0 {
		args = []string{"-idle", "0"}
	}
	d.daemon = exec.Command(build(t, "../../cmd/tpm-passkeyd"), args...)
	d.daemon.Env = d.env()
	d.daemon.Stdout, d.daemon.Stderr = d.log, d.log
	if err := d.daemon.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = d.daemon.Process.Kill()
		_ = d.daemon.Wait()
		if t.Failed() {
			t.Logf("daemon log:\n%s", d.log.String())
		}
	})
	d.client = dbusapi.NewClient(d.connect(t))
	waitFor(t, "daemon", func() bool { return d.owned(t) })
	if err := d.client.CallWithPINs(context.Background(), "SetPIN", nil, nil, pin); err != nil {
		t.Fatal(err)
	}
	return d
}

func (d *deployment) owned(t *testing.T) bool {
	conn := d.connect(t)
	var owned bool
	_ = conn.BusObject().Call("org.freedesktop.DBus.NameHasOwner", 0, dbusapi.Name).Store(&owned)
	return owned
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

func wantError(t *testing.T, err error, name string) {
	t.Helper()
	var de dbus.Error
	if !errors.As(err, &de) || !strings.HasSuffix(de.Name, "."+name) {
		t.Fatalf("want error %s, got %v", name, err)
	}
}

func TestDBusRoundTrip(t *testing.T) {
	d := deploy(t)
	var info map[string]dbus.Variant
	if err := d.call("GetInfo", &info, nil); err != nil || info["pinSet"].Value() != true || info["blocked"].Value() != false {
		t.Fatalf("GetInfo: %v, %v", info, err)
	}
	var made map[string]dbus.Variant
	if err := d.call("MakeCredential", &made, []any{makeRequest()}, pin); err != nil {
		t.Fatal(err)
	}
	id := made["credentialId"].Value().([]byte)
	hash := sha256.Sum256([]byte("client data"))
	for _, allow := range [][][]byte{{}, {id}} {
		var found []map[string]dbus.Variant
		if err := d.call("FindCredentials", &found, []any{rpID, allow}); err != nil || len(found) != 1 {
			t.Fatalf("FindCredentials: %v, %v", found, err)
		}
		if found[0]["account"].Value() != "alice" {
			t.Fatalf("account = %v", found[0]["account"])
		}
		req := map[string]any{"rpId": rpID, "clientDataHash": hash[:], "credentialId": found[0]["credentialId"].Value()}
		var got map[string]dbus.Variant
		if err := d.call("GetAssertion", &got, []any{req}, pin); err != nil {
			t.Fatal(err)
		}
		if string(got["userHandle"].Value().([]byte)) != "user-1" {
			t.Fatalf("user handle = %v", got["userHandle"])
		}
		checkSignature(t, made["authData"].Value().([]byte), got, hash)
	}
	var list []map[string]dbus.Variant
	if err := d.call("ListCredentials", &list, nil); err != nil || len(list) != 1 {
		t.Fatalf("ListCredentials: %v, %v", list, err)
	}
	var none []map[string]dbus.Variant
	if err := d.call("FindCredentials", &none, []any{"other.example", [][]byte{}}); err != nil || len(none) != 0 {
		t.Fatalf("found %v for an unknown site: %v", none, err)
	}
	// The state is in the caller's own folder.
	if _, err := os.Stat(filepath.Join(d.state, strconv.Itoa(os.Getuid()), "state.json")); err != nil {
		t.Fatal(err)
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

func TestDBusErrors(t *testing.T) {
	d := deploy(t)
	var out map[string]dbus.Variant
	wantError(t, d.call("MakeCredential", &out, []any{makeRequest()}, "bad-pin-1"), "PinInvalid")
	var made map[string]dbus.Variant
	if err := d.call("MakeCredential", &made, []any{makeRequest()}, pin); err != nil {
		t.Fatal(err)
	}
	hash := make([]byte, 32)
	wantError(t, d.call("GetAssertion", &out, []any{map[string]any{"rpId": rpID, "clientDataHash": hash, "credentialId": []byte{9}}}, pin), "NoCredentials")
	wantError(t, d.call("GetAssertion", &out, []any{map[string]any{"rpId": rpID, "clientDataHash": []byte("short"), "credentialId": []byte{9}}}, pin), "InvalidRequest")
	wantError(t, d.call("GetAssertion", &out, []any{map[string]any{"rpId": 7, "clientDataHash": hash}}, pin), "InvalidRequest")
	bad := makeRequest()
	bad["algorithms"] = []int64{-257}
	wantError(t, d.call("MakeCredential", &out, []any{bad}, pin), "NotSupported")
	wantError(t, d.call("SetPIN", nil, nil, "another-pin"), "PinExists")
	wantError(t, d.call("ChangePIN", nil, nil, pin, "12345"), "PinPolicy")

	// The PIN must come as a pipe of 1 to 63 bytes.
	for _, p := range []string{"", strings.Repeat("x", 64)} {
		wantError(t, d.call("MakeCredential", &out, []any{makeRequest()}, p), "InvalidRequest")
	}
	file, err := os.Open("/etc/hostname")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = file.Close() }()
	wantError(t, d.client.Call(context.Background(), "MakeCredential", &out, makeRequest(), dbusapi.FD(file)), "InvalidRequest")
	// A pipe that is never closed costs the service one second, not more.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close(); _ = w.Close() }()
	start := time.Now()
	wantError(t, d.client.Call(context.Background(), "MakeCredential", &out, makeRequest(), dbusapi.FD(r)), "InvalidRequest")
	if time.Since(start) > 3*time.Second {
		t.Errorf("an open pipe held the service for %v", time.Since(start))
	}
}

// tries returns what GetInfo says about the attempts left.
func (d *deployment) tries(t *testing.T) (uint32, bool) {
	t.Helper()
	var info map[string]dbus.Variant
	if err := d.call("GetInfo", &info, nil); err != nil {
		t.Fatal(err)
	}
	return info["triesLeft"].Value().(uint32), info["blocked"].Value().(bool)
}

func TestDBusUserLimit(t *testing.T) {
	d := deploy(t)
	d.sw.SetMaxTries(t, 32)
	var out map[string]dbus.Variant
	for i := range verify.MaxFailures {
		wantError(t, d.call("MakeCredential", &out, []any{makeRequest()}, "wrong-pin"), "PinInvalid")
		if left, _ := d.tries(t); int(left) != verify.MaxFailures-i-1 {
			t.Fatalf("after %d wrong PINs: %d left", i+1, left)
		}
	}
	if _, blocked := d.tries(t); !blocked {
		t.Fatal("not blocked")
	}
	wantError(t, d.call("MakeCredential", &out, []any{makeRequest()}, pin), "Blocked")
	wantError(t, d.call("Unblock", nil, []any{uint32(os.Getuid())}), "AccessDenied") //nolint:gosec // uids fit
}

func TestDBusExitsWhenIdle(t *testing.T) {
	d := deploy(t, "-idle", "500ms")
	done := make(chan error, 1)
	go func() { done <- d.daemon.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("daemon exited with %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("daemon did not exit when idle")
	}
	if d.owned(t) {
		t.Fatal("name still owned")
	}
	if !strings.Contains(d.log.String(), "idle, exiting") {
		t.Fatalf("log: %s", d.log.String())
	}
}

// The PIN goes through a pipe, so a bus monitor never sees it.
func TestPINNotOnTheBus(t *testing.T) {
	d := deploy(t)
	monitor := exec.Command("busctl", "--address="+d.bus, "monitor")
	var seen bytes.Buffer
	monitor.Stdout = &seen
	if err := monitor.Start(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	var out map[string]dbus.Variant
	if err := d.call("MakeCredential", &out, []any{makeRequest()}, pin); err != nil {
		t.Fatal(err)
	}
	time.Sleep(300 * time.Millisecond)
	_ = monitor.Process.Kill()
	_ = monitor.Wait()
	if !strings.Contains(seen.String(), "MakeCredential") {
		t.Fatalf("the monitor saw nothing:\n%s", seen.String())
	}
	if strings.Contains(seen.String(), pin) {
		t.Fatal("the PIN is visible on the bus")
	}
}

// The command line tool goes through the service like the browser does.
func TestCLI(t *testing.T) {
	d := deploy(t)
	dir := t.TempDir()
	program, _ := tpmtest.FakePinentry(t, dir, pin, pin)
	cli := func(args ...string) string {
		t.Helper()
		cmd := exec.Command(build(t, "../../cmd/tpm-passkey"), args...)
		cmd.Env = d.env("TPM_PASSKEY_PINENTRY=" + program)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("tpm-passkey %v: %v\n%s", args, err, out)
		}
		return string(out)
	}
	created := cli("create", "-rk", rpID, "alice")
	m := regexp.MustCompile(`id: +(\S+)\npubkey: +(\S+)`).FindStringSubmatch(created)
	if m == nil {
		t.Fatalf("create: %s", created)
	}
	if out := cli("sign", rpID, m[1], m[2]); !strings.Contains(out, "signature verifies") {
		t.Fatalf("sign: %s", out)
	}
	if out := cli("list"); !strings.Contains(out, rpID+"  alice") {
		t.Fatalf("list: %s", out)
	}
	if out := cli("status"); !strings.Contains(out, "PIN set:            true") {
		t.Fatalf("status: %s", out)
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
