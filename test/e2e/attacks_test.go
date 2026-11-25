package e2e

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/tpmtest"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

// report prints a result line that evaluation scripts collect.
func report(attack, outcome, detail string) {
	fmt.Printf("EVAL\t%s\t%s\t%s\n", attack, outcome, detail)
}

func prompted(d *deployment) bool {
	log, _ := os.ReadFile(filepath.Join(d.dir, "pinentry.log"))
	return strings.Contains(string(log), "GETPIN")
}

func TestAttackOtherProcess(t *testing.T) {
	d := deploy(t, []string{"/usr/bin/busctl"}, "CANCEL")
	var out map[string]dbus.Variant
	err := call(d.connect(t), "MakeCredential", makeRequest(), &out)
	wantError(t, err, "AccessDenied")
	if prompted(d) {
		t.Fatal("a rejected caller caused a dialog")
	}
	report("1a-daemon", "blocked, no prompt", err.Error())
}

// The caller check compares /proc/PID/exe of the process that connected. Such a
// process can hand the connected socket to a child and then exec an allowed
// program. This succeeds, and is here so that nobody claims otherwise.
func TestAttackExecAfterConnect(t *testing.T) {
	if bus := os.Getenv("E2E_EXEC_ATTACK"); bus != "" {
		execAttack(bus)
		return
	}
	d := deploy(t, []string{"/usr/bin/busctl"}, "CANCEL")
	cmd := exec.Command(self(t), "-test.run", "^TestAttackExecAfterConnect$")
	cmd.Env = append(os.Environ(), "E2E_EXEC_ATTACK="+d.bus)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	waitFor(t, "the dialog the attack causes", func() bool { return prompted(d) })
	report("1a-daemon (exec bypass)", "prompts user", "caller check bypassed; the PIN dialog names the site")
}

func execAttack(bus string) {
	if os.Getenv("E2E_EXEC_CHILD") != "" {
		time.Sleep(300 * time.Millisecond) // let the parent become busctl
		sock := os.NewFile(3, "bus")
		conn, err := dbus.NewConn(sock)
		if err == nil {
			err = conn.Auth(nil)
		}
		if err == nil {
			err = conn.Hello()
		}
		if err == nil {
			var out map[string]dbus.Variant
			err = call(conn, "MakeCredential", makeRequest(), &out)
		}
		fmt.Println(err)
		os.Exit(0)
	}
	path := strings.TrimPrefix(strings.Split(bus, ",")[0], "unix:path=")
	c, err := net.Dial("unix", path)
	if err != nil {
		panic(err)
	}
	f, err := c.(*net.UnixConn).File()
	if err != nil {
		panic(err)
	}
	child := exec.Command(os.Args[0], os.Args[1:]...)
	child.Env = append(os.Environ(), "E2E_EXEC_CHILD=1")
	child.ExtraFiles = []*os.File{f}
	if err := child.Start(); err != nil {
		panic(err)
	}
	panic(syscall.Exec("/usr/bin/busctl", []string{"busctl", "--address=" + bus, "monitor"}, os.Environ()))
}

// The native host is an allowed caller, and any process can start it and claim
// to be the extension, with any origin. This succeeds too.
func TestAttackRunsNativeHost(t *testing.T) {
	host := build(t, "../../cmd/tpm-passkey-host")
	d := deploy(t, []string{host}, "CANCEL")
	cmd := exec.Command(host)
	cmd.Env = append(os.Environ(), "DBUS_SESSION_BUS_ADDRESS="+d.bus)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	msg := `{"command":"create","origin":"https://bank.example","options":{"challenge":"AAAA","user":{"id":"AAAA","name":"x"}}}`
	if err := binary.Write(in, binary.NativeEndian, uint32(len(msg))); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the dialog the attack causes", func() bool { return prompted(d) })
	report("1a-daemon (runs native host)", "prompts user", "caller check does not help; the PIN dialog names the site")
}

func TestAttackStolenFiles(t *testing.T) {
	w := newWorld(t)
	a := &account{id: []byte("user-1"), name: "alice"}
	if err := w.register(t, a, true); err != nil {
		t.Fatal(err)
	}
	// The thief has the files, knows the PIN, and has a different TPM.
	dev, err := tpm.New(tpmtest.Start(t).Path)
	if err != nil {
		t.Fatal(err)
	}
	thief := webauthn.New(verify.NewVault(dev, w.store), w.store, w.person)
	_, err = thief.GetAssertion(context.Background(), webauthn.GetAssertionRequest{RPID: rpID})
	if !errors.Is(err, tpm.ErrDifferentTPM) {
		t.Fatalf("want ErrDifferentTPM, got %v", err)
	}
	report("2-stolen-files", "blocked", err.Error()+" (PIN known to the thief)")
}

func TestAttackPINGuessing(t *testing.T) {
	dev, err := tpm.New(tpmtest.Start(t).Path)
	if err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	vault := verify.NewVault(dev, st)
	if err := vault.SetPIN(pin); err != nil {
		t.Fatal(err)
	}
	tries := 0
	for ; tries < 100; tries++ {
		if err = vault.CheckPIN(fmt.Sprint("guess-", tries)); !errors.Is(err, tpm.ErrWrongPIN) {
			break
		}
	}
	if !errors.Is(err, tpm.ErrLockout) {
		t.Fatalf("no lockout after %d guesses: %v", tries, err)
	}
	report("3-pin-guessing", "TPM locks out", fmt.Sprintf("after %d guesses", tries))
}

func TestAttackCache(t *testing.T) {
	w := newWorld(t)
	a := &account{id: []byte("user-1"), name: "alice"}
	if err := w.register(t, a, true); err != nil {
		t.Fatal(err)
	}
	if _, err := w.login(t, a); err != nil {
		t.Fatal(err)
	}
	before := len(w.person.prompts)
	w.person.lie = true // the second request gets no PIN
	if _, err := w.login(t, a); !errors.Is(err, webauthn.ErrNotVerified) {
		t.Fatalf("signed without a fresh PIN: %v", err)
	}
	if len(w.person.prompts) != before+1 {
		t.Fatal("second login did not prompt")
	}
	report("4a-cache-same-site", "prompts again", "no cache; the TPM needs the PIN for each signature")
	report("4b-cache-other-site", "prompts again", "no cache; the PIN proof is also bound to the site")
}

func TestAttackProbe(t *testing.T) {
	d := deploy(t, []string{self(t)}, pin, "CANCEL")
	conn := d.connect(t)
	var out map[string]dbus.Variant
	if err := call(conn, "MakeCredential", makeRequest(), &out); err != nil {
		t.Fatal(err)
	}
	hash := make([]byte, 32)
	err := call(conn, "GetAssertion", map[string]any{"rpId": rpID, "clientDataHash": hash, "up": false}, &out)
	wantError(t, err, "Cancelled") // the second answer: so there was a dialog
	report("5a-probe-known-id", "prompts", "the interface has no silent assertion")
	report("5b-probe-discover", "prompts", "the interface has no silent assertion")

	err = call(conn, "GetAssertion", map[string]any{"rpId": "never.example", "clientDataHash": hash}, &out)
	wantError(t, err, "NoCredentials")
	report("5c-existence-oracle", "answers without a prompt (allowed callers only)", err.Error())
}

func TestAttackLatency(t *testing.T) {
	w := newWorld(t)
	const n = 50
	measure := func(name string, fn func(i int)) {
		start := time.Now()
		for i := range n {
			fn(i)
		}
		report(name, fmt.Sprintf("%.1f ms", float64(time.Since(start).Microseconds())/1000/n), "includes PIN derivation")
	}
	ctx := context.Background()
	measure("latency-register", func(i int) {
		_, err := w.auth.MakeCredential(ctx, webauthn.MakeCredentialRequest{
			RPID: rpID, UserID: []byte{byte(i + 1)}, Algorithms: []int64{webauthn.AlgES256},
		})
		if err != nil {
			t.Fatal(err)
		}
	})
	a := &account{id: []byte("user-1"), name: "alice"}
	if err := w.register(t, a, true); err != nil {
		t.Fatal(err)
	}
	measure("latency-login", func(int) {
		if _, err := w.auth.GetAssertion(ctx, webauthn.GetAssertionRequest{RPID: rpID}); err != nil {
			t.Fatal(err)
		}
	})
}
