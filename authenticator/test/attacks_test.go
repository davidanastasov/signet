package test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"davidanastasov.com/signet/dbusapi"
	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/tpmtest"
	"davidanastasov.com/signet/authenticator/internal/verify"
	"davidanastasov.com/signet/authenticator/internal/webauthn"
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
	// The lock is checked before any account is offered.
	if found, err := thief.Find(rpID, nil); !errors.Is(err, tpm.ErrDifferentTPM) {
		t.Fatalf("Find: want ErrDifferentTPM, got %v, %v", found, err)
	}

	stored, err := w.store.List(rpID)
	if err != nil || len(stored) != 1 {
		t.Fatalf("stored %v, %v", stored, err)
	}

	_, err = thief.GetAssertion(webauthn.GetAssertionRequest{RPID: rpID, CredentialID: stored[0].ID}, pin)
	if !errors.Is(err, tpm.ErrDifferentTPM) {
		t.Fatalf("want ErrDifferentTPM, got %v", err)
	}

	report("2-stolen-files", "blocked", err.Error()+" (PIN known to the thief)")
}

// Root keeps a copy of the lock, the user changes the PIN, and root puts the
// copy back: the old PIN object sits under a parent that can never be used
// again, because the epoch counter does not go back.
func TestAttackRollback(t *testing.T) {
	w := newWorld(t)
	a := &account{id: []byte("user-1"), name: "alice"}
	if err := w.register(t, a, true); err != nil {
		t.Fatal(err)
	}

	lockFile := filepath.Join(w.dir, "lock.json")
	saved, err := os.ReadFile(lockFile)
	if err != nil {
		t.Fatal(err)
	}

	const newPIN = "e2e-new-pin"
	if err := w.vault.ChangePIN(pin, newPIN); err != nil {
		t.Fatal(err)
	}

	w.pin = newPIN
	if _, err := w.login(t, a); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(lockFile, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	passkeys := filepath.Join(w.dir, "passkeys.json")
	before, err := os.ReadFile(passkeys)
	if err != nil {
		t.Fatal(err)
	}

	// Refused before any account is offered or PIN asked for.
	if found, err := w.auth.Find(rpID, nil); !errors.Is(err, tpm.ErrLockInvalid) {
		t.Fatalf("Find: want ErrLockInvalid, got %v, %v", found, err)
	}

	// With no passkey that could match, the lock and so the TPM are not asked at all.
	if found, err := w.auth.Find("other.example", nil); err != nil || len(found) != 0 {
		t.Fatalf("Find for a site without passkeys: %v, %v", found, err)
	}

	if found, err := w.auth.Find(rpID, [][]byte{[]byte("another authenticator's")}); err != nil || len(found) != 0 {
		t.Fatalf("Find for another authenticator's passkey: %v, %v", found, err)
	}

	for _, p := range []string{pin, newPIN} {
		w.pin = p
		if _, err := w.login(t, a); !errors.Is(err, tpm.ErrLockInvalid) {
			t.Fatalf("old lock put back, PIN %q: want ErrLockInvalid, got %v", p, err)
		}

		req := webauthn.GetAssertionRequest{RPID: rpID, CredentialID: a.creds[0].ID}
		if _, err := w.auth.GetAssertion(req, p); !errors.Is(err, tpm.ErrLockInvalid) {
			t.Fatalf("GetAssertion, PIN %q: want ErrLockInvalid, got %v", p, err)
		}
	}

	// No signature counter was spent on the refusals.
	if after, err := os.ReadFile(passkeys); err != nil || !bytes.Equal(before, after) {
		t.Fatalf("passkeys.json changed: %v", err)
	}

	report("6a-rollback", "blocked", "old lock.json put back after a PIN change: refused with the old and the new PIN")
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

// The real daemon has no login session or face helper on this bus: a call
// without the PIN never signs, whatever convenience says.
func TestAttackWithoutPINOrFace(t *testing.T) {
	d := deploy(t)
	t.Cleanup(func() { _ = d.call("SetConvenience", nil, []any{false}, pin) }) // empties the keyring entry
	ctx := context.Background()
	if err := d.client.SetConvenience(ctx, true, "wrong-pin"); !errors.As(err, new(dbusapi.WrongPIN)) {
		t.Fatalf("turned on with a wrong PIN: %v", err)
	}

	if err := d.client.SetConvenience(ctx, true, pin); err != nil {
		t.Fatal(err)
	}

	req := makeRequest()
	req["convenience"] = true
	var made map[string]dbus.Variant
	if err := d.call("MakeCredential", &made, []any{req}, pin); err != nil {
		t.Fatal(err)
	}

	_, err := d.client.GetAssertionWithoutPIN(ctx, dbusapi.GetAssertionRequest{
		RPID: rpID, ClientDataHash: make([]byte, 32), CredentialID: made["credentialId"].Value().([]byte),
	})
	wantError(t, err, "PinNeeded")
	report("6c-no-session", "blocked", "with convenience armed, no signature without the user's desktop session and a face")
}
