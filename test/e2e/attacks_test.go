package e2e

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/davidanastasov/tpm-passkey/internal/dbusapi"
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

// Any program of the user can call the service: there is no caller check. It
// gets no dialog and needs the PIN, and the service blocks it after 8 guesses,
// before the TPM's own limit, which other users share.
func TestAttackOtherProcess(t *testing.T) {
	d := deploy(t)
	d.sw.SetMaxTries(t, 32) // as on many hardware TPMs
	var made map[string]dbus.Variant
	if err := d.call("MakeCredential", &made, []any{makeRequest()}, pin); err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"rpId": rpID, "clientDataHash": make([]byte, 32), "credentialId": made["credentialId"].Value()}
	guesses := 0
	var err error
	for ; guesses < 100; guesses++ {
		var out map[string]dbus.Variant
		err = d.call("GetAssertion", &out, []any{req}, fmt.Sprint("guess-", guesses))
		if dbusapi.ErrorName(err) != "PinInvalid" {
			break
		}
	}
	wantError(t, err, "Blocked")
	report("1a-daemon", "needs the PIN; blocked", fmt.Sprintf("no dialog, no caller check; blocked after %d guesses", guesses))
}

// Any process can start the native host and claim to be the extension, with any
// origin. The user then sees a PIN dialog naming the site the attacker chose.
func TestAttackRunsNativeHost(t *testing.T) {
	d := deploy(t)
	dir := t.TempDir()
	program, log := tpmtest.FakePinentry(t, dir, "CANCEL")
	var made map[string]dbus.Variant
	if err := d.call("MakeCredential", &made, []any{makeRequest()}, pin); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(build(t, "../../cmd/tpm-passkey-host"))
	cmd.Env = d.env("TPM_PASSKEY_PINENTRY=" + program)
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
	thief := webauthn.New(verify.NewVault(dev, w.store), w.store)
	found, err := thief.Find(rpID, nil)
	if err != nil || len(found) != 1 {
		t.Fatalf("found %v, %v", found, err)
	}
	_, err = thief.GetAssertion(webauthn.GetAssertionRequest{RPID: rpID, CredentialID: found[0].CredentialID}, pin)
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
	w.pin = "" // the second request comes without a PIN
	if _, err := w.login(t, a); !errors.Is(err, webauthn.ErrNotVerified) {
		t.Fatalf("signed without a fresh PIN: %v", err)
	}
	report("4a-cache-same-site", "needs the PIN again", "no cache; the TPM needs the PIN for each signature")
	report("4b-cache-other-site", "needs the PIN again", "no cache; the PIN proof is also bound to the site")
}

func TestAttackProbe(t *testing.T) {
	d := deploy(t)
	var made map[string]dbus.Variant
	if err := d.call("MakeCredential", &made, []any{makeRequest()}, pin); err != nil {
		t.Fatal(err)
	}
	req := map[string]any{"rpId": rpID, "clientDataHash": make([]byte, 32), "credentialId": made["credentialId"].Value(), "up": false}
	var out map[string]dbus.Variant
	err := d.client.Call(context.Background(), "GetAssertion", &out, req)
	if err == nil {
		t.Fatal("signed without a PIN")
	}
	report("5a-probe-known-id", "no signature", "a call without a PIN pipe is refused")

	var found []map[string]dbus.Variant
	if err := d.call("FindCredentials", &found, []any{rpID, [][]byte{}}); err != nil || len(found) != 1 {
		t.Fatalf("FindCredentials: %v, %v", found, err)
	}
	report("5b-probe-discover", "lists accounts, no signature",
		fmt.Sprintf("account %q listed without a PIN, to the caller's own user only", found[0]["account"].Value()))
	report("5c-existence-oracle", "answers without a PIN (caller's own user only)", "FindCredentials")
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
	measure("latency-register", func(i int) {
		_, err := w.auth.MakeCredential(webauthn.MakeCredentialRequest{
			RPID: rpID, UserID: []byte{byte(i + 1)}, Algorithms: []int64{webauthn.AlgES256},
		}, pin)
		if err != nil {
			t.Fatal(err)
		}
	})
	a := &account{id: []byte("user-1"), name: "alice"}
	if err := w.register(t, a, true); err != nil {
		t.Fatal(err)
	}
	measure("latency-login", func(int) {
		if _, err := w.assert(rpID, [32]byte{}, nil); err != nil {
			t.Fatal(err)
		}
	})
}
