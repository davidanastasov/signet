package test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/client/internal/fakes"
)

// runHost sends one request to the real native host, as the extension does, and
// returns its answer. Stdin stays open until the answer: closing it cancels.
func runHost(t *testing.T, d *deployment, pinentry, msg string) []byte {
	t.Helper()
	cmd := exec.Command(build(t, "../cmd/signet-host"))
	cmd.Env = d.env("SIGNET_PINENTRY=" + pinentry)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	if err := binary.Write(in, binary.NativeEndian, uint32(len(msg))); err != nil { //nolint:gosec // short
		t.Fatal(err)
	}
	if _, err := io.WriteString(in, msg); err != nil {
		t.Fatal(err)
	}
	var size uint32
	if err := binary.Read(out, binary.NativeEndian, &size); err != nil {
		t.Fatal(err)
	}
	answer := make([]byte, size)
	if _, err := io.ReadFull(out, answer); err != nil {
		t.Fatal(err)
	}
	_ = in.Close()
	return answer
}

// Two accounts on one site: the host offers both, one at a time, and signs with
// the one chosen. A passkey for another site is never offered.
func TestHostChoosesAccount(t *testing.T) {
	d := deploy(t)
	keys := map[string]*ecdsa.PublicKey{}
	for _, a := range []struct{ rp, user string }{{rpID, "alice"}, {rpID, "bob"}, {"other.example", "carol"}} {
		req := makeRequest()
		req["rpId"], req["userId"], req["userName"] = a.rp, []byte("id-"+a.user), a.user
		var made map[string]dbus.Variant
		if err := d.call("MakeCredential", &made, []any{req}, pin); err != nil {
			t.Fatal(err)
		}
		pub, err := x509.ParsePKIXPublicKey(made["publicKey"].Value().([]byte))
		if err != nil {
			t.Fatal(err)
		}
		keys[a.user] = pub.(*ecdsa.PublicKey)
	}

	// Alice: "Next". Bob: "Use this account". Then the PIN.
	dir := t.TempDir()
	program, log := fakes.Pinentry(t, dir, "NOTOK", "OK", pin)
	answer := runHost(t, d, program,
		`{"command":"get","origin":"https://`+rpID+`","options":{"challenge":"AAAA","rpId":"`+rpID+`"}}`)

	var rsp struct {
		Result struct {
			Response struct {
				ClientData string `json:"clientDataJSON"`
				AuthData   string `json:"authenticatorData"`
				Signature  string `json:"signature"`
				UserHandle string `json:"userHandle"`
			} `json:"response"`
		} `json:"result"`
		Error any `json:"error"`
	}
	if err := json.Unmarshal(answer, &rsp); err != nil || rsp.Error != nil {
		t.Fatalf("host answered %s (%v)", answer, err)
	}
	decode := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(s)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	r := rsp.Result.Response
	if got := string(decode(r.UserHandle)); got != "id-bob" {
		t.Fatalf("signed in as %q, want id-bob", got)
	}
	clientHash := sha256.Sum256(decode(r.ClientData))
	digest := sha256.Sum256(append(decode(r.AuthData), clientHash[:]...))
	if !ecdsa.VerifyASN1(keys["bob"], digest[:], decode(r.Signature)) {
		t.Fatal("signature is not Bob's")
	}

	dialogs, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"Account: alice (1 of 2)", "Account: bob (2 of 2)", "Sign in to%0Aexample.com%0AAccount: bob\n"} {
		if !bytes.Contains(dialogs, []byte(want)) {
			t.Errorf("no dialog with %q:\n%s", want, dialogs)
		}
	}
	if strings.Contains(string(dialogs), "carol") {
		t.Errorf("another site's account was offered:\n%s", dialogs)
	}
}

// A site that offers only algorithms the service cannot make keys for goes back
// to the browser before any dialog: nobody types a PIN for nothing.
func TestHostSkipsUnsupportedAlgorithm(t *testing.T) {
	d := deploy(t)
	program, log := fakes.Pinentry(t, t.TempDir(), pin)
	answer := runHost(t, d, program, `{"command":"create","origin":"https://`+rpID+`","options":{`+
		`"challenge":"AAAA","rp":{"id":"`+rpID+`"},"user":{"id":"AQ","name":"alice"},`+
		`"pubKeyCredParams":[{"type":"public-key","alg":-257},{"type":"public-key","alg":-8}]}}`)
	var rsp struct {
		Error *struct {
			Name     string `json:"name"`
			Fallback bool   `json:"fallback"`
		} `json:"error"`
	}
	if err := json.Unmarshal(answer, &rsp); err != nil || rsp.Error == nil ||
		rsp.Error.Name != "NotAllowedError" || !rsp.Error.Fallback {
		t.Fatalf("host answered %s (%v), want a fallback", answer, err)
	}
	if dialogs, _ := os.ReadFile(log); bytes.Contains(dialogs, []byte("GETPIN")) || bytes.Contains(dialogs, []byte("CONFIRM")) {
		t.Errorf("a dialog was shown:\n%s", dialogs)
	}
}
