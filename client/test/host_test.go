package test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/client/internal/fakes"
	"davidanastasov.com/signet/client/internal/nativehost"
	"davidanastasov.com/signet/client/internal/prompt"
)

// runHost sends one request to the real native host, as the extension does, and
// returns its answer. Stdin stays open until the answer: closing it cancels.
// A question from the host goes to choose, whose reply is sent back.
func runHost(t *testing.T, d *deployment, pinentry, msg string, choose ...func(question []byte) string) []byte {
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
	send := func(msg string) {
		if err := binary.Write(in, binary.NativeEndian, uint32(len(msg))); err != nil {
			t.Fatal(err)
		}

		if _, err := io.WriteString(in, msg); err != nil {
			t.Fatal(err)
		}
	}
	send(msg)
	for {
		var size uint32
		if err := binary.Read(out, binary.NativeEndian, &size); err != nil {
			t.Fatal(err)
		}

		answer := make([]byte, size)
		if _, err := io.ReadFull(out, answer); err != nil {
			t.Fatal(err)
		}

		if !bytes.HasPrefix(answer, []byte(`{"choose":`)) && !bytes.HasPrefix(answer, []byte(`{"related":`)) &&
			!bytes.HasPrefix(answer, []byte(`{"offer":`)) {
			_ = in.Close()
			return answer
		}

		if len(choose) == 0 {
			t.Fatalf("unexpected question %s", answer)
		}

		send(choose[0](answer))
		choose = choose[1:]
	}
}

func registerAccounts(t *testing.T, d *deployment) map[string]*ecdsa.PublicKey {
	t.Helper()
	keys := map[string]*ecdsa.PublicKey{}
	for _, a := range []struct{ rp, user, display string }{
		{rpID, "alice", "Alice Liddell"}, {rpID, "bob", ""}, {"other.example", "carol", "Carol"},
	} {
		req := makeRequest()
		req["rpId"], req["userId"], req["userName"] = a.rp, []byte("id-"+a.user), a.user
		req["rpName"], req["userDisplayName"] = "Example\u202e Shop", a.display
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

	return keys
}

const getRequest = `{"command":"get","origin":"https://` + rpID + `","options":{"challenge":"AAAA","rpId":"` + rpID + `"}}`

// Two accounts on one site: the host asks the extension which one, then the PIN,
// and signs with the one chosen. A passkey for another site is never offered.
func TestHostChoosesAccount(t *testing.T) {
	d := deploy(t)
	keys := registerAccounts(t, d)

	dir := t.TempDir()
	program, log := fakes.Pinentry(t, dir, pin)
	answer := runHost(t, d, program, getRequest, func(question []byte) string {
		// Names from the site arrive cleaned of direction-changing characters.
		want := `{"choose":{"rpId":"` + rpID + `","rpName":"Example Shop","accounts":[` +
			`{"userName":"alice","displayName":"Alice Liddell"},{"userName":"bob","displayName":""}]}}`
		if string(question) != want {
			t.Errorf("question %s\nwant     %s", question, want)
		}

		return `{"choice":1}`
	})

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

	if want := "Sign in to example.com%0AAccount: bob\n"; !bytes.Contains(dialogs, []byte(want)) {
		t.Errorf("no dialog with %q:\n%s", want, dialogs)
	}

	if bytes.Contains(dialogs, []byte("CONFIRM")) {
		t.Errorf("pinentry was asked to choose:\n%s", dialogs)
	}
}

// Without a working PIN dialog nobody is asked to pick an account, by a sign-in
// button or by autofill: the request goes back to the browser.
func TestHostWithoutDialog(t *testing.T) {
	d := deploy(t)
	registerAccounts(t, d)
	h := nativehost.Host{
		Connect: func() (*dbus.Conn, error) { return dbus.Connect(d.bus) },
		Dialogs: func() (prompt.Pinentry, error) { return prompt.Pinentry{}, errors.New("none") },
	}
	for _, command := range []string{"get", "conditional"} {
		msg := `{"command":"` + command + `","origin":"https://` + rpID + `","options":{"challenge":"AAAA"}}`
		in, send := io.Pipe() // stays open: closing it cancels
		go func() {
			_ = binary.Write(send, binary.NativeEndian, uint32(len(msg)))
			_, _ = io.WriteString(send, msg)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second) // ends a wait for an answer
		var out bytes.Buffer
		err := h.Serve(ctx, in, &out)
		cancel()
		_ = send.Close()
		if err != nil {
			t.Fatal(err)
		}

		answer := out.Bytes()[4:] // after the length
		if want := `{"error":{"name":"NotAllowedError"`; !bytes.HasPrefix(answer, []byte(want)) || !bytes.HasSuffix(answer, []byte(`"fallback":true}}`)) {
			t.Errorf("%s: host answered %s, want NotAllowedError and a fallback", command, answer)
		}
	}
}

// A page of another site may use the RP ID only if the RP ID's list names it. The
// chooser and the PIN dialog then name both, and the client data the page.
func TestHostRelatedOrigin(t *testing.T) {
	const page = "https://shop.test"
	getRelated := `{"command":"get","origin":"` + page + `","options":{"challenge":"AAAA","rpId":"` + rpID + `"}}`
	createRelated := `{"command":"create","origin":"` + page + `","options":{"challenge":"AAAA","rp":{"id":"` + rpID + `"},` +
		`"user":{"id":"AQ","name":"dave"},"pubKeyCredParams":[{"type":"public-key","alg":-7}]}}`
	d := deploy(t)
	registerAccounts(t, d)
	list := func(reply string) func([]byte) string {
		return func(question []byte) string {
			if want := `{"related":{"rpId":"` + rpID + `"}}`; string(question) != want {
				t.Errorf("question %s, want %s", question, want)
			}

			return reply
		}
	}
	pick := func(question []byte) string {
		if want := `"site":"shop.test"`; !bytes.Contains(question, []byte(want)) {
			t.Errorf("question %s does not have %s", question, want)
		}

		return `{"choice":0}`
	}
	type response struct {
		Result struct {
			Response struct {
				ClientData string `json:"clientDataJSON"`
			} `json:"response"`
		} `json:"result"`
		Error *struct {
			Name     string `json:"name"`
			Fallback bool   `json:"fallback"`
		} `json:"error"`
	}

	listed := list(`{"origins":["https://other.test","` + page + `"]}`)
	for _, c := range []struct {
		msg, dialog string
		replies     []func([]byte) string
	}{
		{getRelated, "Sign in to " + rpID + "%0ARequested by shop.test%0AAccount: alice\n", []func([]byte) string{listed, pick}},
		{createRelated, "Create a passkey for " + rpID + "%0ARequested by shop.test%0AAccount: dave\n", []func([]byte) string{listed}},
	} {
		program, log := fakes.Pinentry(t, t.TempDir(), pin)
		answer := runHost(t, d, program, c.msg, c.replies...)
		var rsp response
		if err := json.Unmarshal(answer, &rsp); err != nil || rsp.Error != nil {
			t.Fatalf("host answered %s (%v)", answer, err)
		}

		clientData, err := base64.RawURLEncoding.DecodeString(rsp.Result.Response.ClientData)
		if err != nil || !bytes.Contains(clientData, []byte(`"origin":"`+page+`"`)) {
			t.Errorf("client data %s (%v) does not name the page", clientData, err)
		}

		if dialogs, _ := os.ReadFile(log); !bytes.Contains(dialogs, []byte(c.dialog)) {
			t.Errorf("no dialog with %q:\n%s", c.dialog, dialogs)
		}
	}

	for _, msg := range []string{getRelated, createRelated} {
		for _, reply := range []string{`{"origins":["https://other.test"]}`, `{"origins":[]}`, `{"origins":null}`, `{"origins":"` + page + `"}`, `{}`} {
			program, log := fakes.Pinentry(t, t.TempDir(), pin)
			answer := runHost(t, d, program, msg, list(reply))
			var rsp response
			if err := json.Unmarshal(answer, &rsp); err != nil || rsp.Error == nil || rsp.Error.Name != "SecurityError" || !rsp.Error.Fallback {
				t.Errorf("%s: host answered %s (%v), want SecurityError and a fallback", reply, answer, err)
			}

			if dialogs, _ := os.ReadFile(log); bytes.Contains(dialogs, []byte("GETPIN")) {
				t.Errorf("%s: a PIN dialog was shown:\n%s", reply, dialogs)
			}
		}
	}
}

// A conditional request (autofill) shows nothing until the user picks an account from
// the offer. Without a passkey there is no offer.
func TestHostConditional(t *testing.T) {
	d := deploy(t)
	conditional := func(site string) string {
		return `{"command":"conditional","origin":"https://` + site + `","options":{"challenge":"AAAA"}}`
	}
	registerAccounts(t, d)
	program, log := fakes.Pinentry(t, t.TempDir(), pin)
	answer := runHost(t, d, program, conditional(rpID), func(question []byte) string {
		// The offer has the accounts, so that the panel can show them at once.
		want := `{"offer":{"rpId":"` + rpID + `","rpName":"Example Shop","accounts":[` +
			`{"userName":"alice","displayName":"Alice Liddell"},{"userName":"bob","displayName":""}]}}`
		if string(question) != want {
			t.Errorf("question %s\nwant     %s", question, want)
		}

		if dialogs, _ := os.ReadFile(log); bytes.Contains(dialogs, []byte("GETPIN")) {
			t.Errorf("a dialog before the pick:\n%s", dialogs)
		}

		return `{"choice":1}`
	})
	if !bytes.HasPrefix(answer, []byte(`{"result":`)) {
		t.Errorf("host answered %s, want a passkey", answer)
	}

	if dialogs, _ := os.ReadFile(log); !bytes.Contains(dialogs, []byte("Account: bob\n")) {
		t.Errorf("the dialog does not name the chosen account:\n%s", dialogs)
	}

	program, _ = fakes.Pinentry(t, t.TempDir(), pin)
	answer = runHost(t, d, program, conditional("other.example"), func(question []byte) string {
		if bytes.Count(question, []byte("userName")) != 1 {
			t.Errorf("question %s, want an offer of one account", question)
		}

		return `{"choice":0}`
	})
	if !bytes.HasPrefix(answer, []byte(`{"result":`)) {
		t.Errorf("host answered %s, want a passkey", answer)
	}

	answer = runHost(t, d, program, conditional("empty.example")) // an offer fails the test
	if !bytes.HasPrefix(answer, []byte(`{"error":{"name":"NotAllowedError"`)) {
		t.Errorf("host answered %s, want NotAllowedError", answer)
	}
}

// An offer can be picked from again: after a cancel, and while a PIN dialog is open,
// which the new one replaces.
func TestHostConditionalPickedAgain(t *testing.T) {
	d := deploy(t)
	registerAccounts(t, d)
	program, log := fakes.Pinentry(t, t.TempDir(), "CANCEL", "HANG", pin)
	h := nativehost.Host{
		Connect: func() (*dbus.Conn, error) { return dbus.Connect(d.bus) },
		Dialogs: func() (prompt.Pinentry, error) { return prompt.Pinentry{Program: program}, nil },
	}
	in, toHost := io.Pipe()
	fromHost, out := io.Pipe()
	defer func() { _ = toHost.Close() }()
	send := func(msg string) {
		_ = binary.Write(toHost, binary.NativeEndian, uint32(len(msg)))
		_, _ = io.WriteString(toHost, msg)
	}
	receive := func() []byte {
		var size uint32
		if err := binary.Read(fromHost, binary.NativeEndian, &size); err != nil {
			t.Fatal(err)
		}

		msg := make([]byte, size)
		if _, err := io.ReadFull(fromHost, msg); err != nil {
			t.Fatal(err)
		}

		return msg
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	go func() { _ = out.CloseWithError(h.Serve(ctx, in, out)) }()

	send(`{"command":"conditional","origin":"https://` + rpID + `","options":{"challenge":"AAAA"}}`)
	if msg := receive(); !bytes.HasPrefix(msg, []byte(`{"offer":`)) {
		t.Fatalf("host sent %s, want an offer", msg)
	}

	for i, choice := range []string{`{"choice":0}`, `{"choice":0}`, `{"choice":1}`} {
		send(choice)
		for ctx.Err() == nil { // until this pick's dialog has taken its answer
			if left, err := os.ReadFile(filepath.Join(filepath.Dir(program), "answers")); err == nil && bytes.Count(left, []byte("\n")) == 2-i {
				break
			}

			time.Sleep(10 * time.Millisecond)
		}
	}

	if msg := receive(); !bytes.HasPrefix(msg, []byte(`{"result":`)) {
		t.Errorf("host answered %s, want a passkey", msg)
	}

	dialogs, _ := os.ReadFile(log)
	if a, b := bytes.Count(dialogs, []byte("Account: alice\n")), bytes.Count(dialogs, []byte("Account: bob\n")); a != 2 || b != 1 {
		t.Errorf("%d dialogs for alice and %d for bob, want 2 and 1:\n%s", a, b, dialogs)
	}
}

// Closing the chooser, or an answer that names no account, ends the request
// before any PIN dialog.
func TestHostChooserRefused(t *testing.T) {
	d := deploy(t)
	registerAccounts(t, d)
	for reply, wantName := range map[string]string{`{"choice":null}`: "NotAllowedError", `{"choice":2}`: "TypeError", `{"choice":-1}`: "TypeError"} {
		program, log := fakes.Pinentry(t, t.TempDir(), pin)
		answer := runHost(t, d, program, getRequest, func([]byte) string { return reply })
		var rsp struct {
			Error *struct{ Name string } `json:"error"`
		}
		if err := json.Unmarshal(answer, &rsp); err != nil || rsp.Error == nil || rsp.Error.Name != wantName {
			t.Errorf("%s: host answered %s (%v), want %s", reply, answer, err, wantName)
		}

		if dialogs, _ := os.ReadFile(log); bytes.Contains(dialogs, []byte("GETPIN")) {
			t.Errorf("%s: a PIN dialog was shown:\n%s", reply, dialogs)
		}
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

// A lock that can never be used again goes back to the browser before any
// dialog: no account chooser, no PIN typed for nothing, and the page learns
// nothing more than for any other refusal.
func TestHostInvalidLock(t *testing.T) {
	d := deploy(t)
	registerAccounts(t, d)
	d.auth.BreakLock()
	program, log := fakes.Pinentry(t, t.TempDir(), pin)
	answer := runHost(t, d, program, getRequest) // a chooser question fails the test
	var rsp struct {
		Error *struct {
			Name     string `json:"name"`
			Fallback bool   `json:"fallback"`
		} `json:"error"`
	}
	if err := json.Unmarshal(answer, &rsp); err != nil || rsp.Error == nil ||
		rsp.Error.Name != "NotAllowedError" || !rsp.Error.Fallback {
		t.Fatalf("host answered %s (%v), want a plain fallback", answer, err)
	}

	if dialogs, _ := os.ReadFile(log); bytes.Contains(dialogs, []byte("GETPIN")) {
		t.Errorf("a PIN dialog was shown:\n%s", dialogs)
	}
}
