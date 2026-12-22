// Command rp is a small relying party for the browser test. It requires user
// verification and discoverable credentials.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

type user struct{ creds []webauthn.Credential }

func (u *user) WebAuthnID() []byte                         { return []byte("user-1") }
func (u *user) WebAuthnName() string                       { return "alice" }
func (u *user) WebAuthnDisplayName() string                { return "Alice" }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func main() {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	origin := fmt.Sprintf("http://localhost:%d", l.Addr().(*net.TCPAddr).Port)
	w, err := webauthn.New(&webauthn.Config{RPID: "localhost", RPDisplayName: "Test", RPOrigins: []string{origin}})
	if err != nil {
		panic(err)
	}
	u := &user{}
	var session *webauthn.SessionData

	reply := func(rw http.ResponseWriter, v any, err error) {
		if err != nil {
			var pe *protocol.Error
			if errors.As(err, &pe) {
				err = fmt.Errorf("%s: %s", pe.Details, pe.DevInfo)
			}
			v = map[string]string{"error": err.Error()}
		}
		_ = json.NewEncoder(rw).Encode(v)
	}
	http.HandleFunc("/register/begin", func(rw http.ResponseWriter, r *http.Request) {
		opt, s, err := w.BeginRegistration(u,
			webauthn.WithExclusions(webauthn.Credentials(u.creds).CredentialDescriptors()),
			webauthn.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
				ResidentKey: protocol.ResidentKeyRequirementRequired, UserVerification: protocol.VerificationRequired,
				AuthenticatorAttachment: protocol.Platform,
			}))
		session = s
		reply(rw, opt, err)
	})
	http.HandleFunc("/register/finish", func(rw http.ResponseWriter, r *http.Request) {
		c, err := w.FinishRegistration(u, *session, r)
		if err == nil {
			u.creds = append(u.creds, *c)
		}
		reply(rw, map[string]any{"ok": true}, err)
	})
	http.HandleFunc("/login/begin", func(rw http.ResponseWriter, r *http.Request) {
		opt, s, err := w.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
		session = s
		reply(rw, opt, err)
	})
	http.HandleFunc("/login/finish", func(rw http.ResponseWriter, r *http.Request) {
		c, err := w.FinishDiscoverableLogin(func(_, handle []byte) (webauthn.User, error) {
			if !bytes.Equal(handle, u.WebAuthnID()) {
				return nil, errors.New("unknown user")
			}
			return u, nil
		}, *session, r)
		if err != nil {
			reply(rw, nil, err)
			return
		}
		reply(rw, map[string]any{"ok": true, "uv": c.Flags.UserVerified, "count": c.Authenticator.SignCount}, nil)
	})
	http.HandleFunc("/", func(rw http.ResponseWriter, r *http.Request) {
		rw.Header().Set("Content-Type", "text/html")
		_, _ = rw.Write([]byte("<!doctype html><title>test</title>" +
			"<script>const post = async (u, b) => (await fetch(u, {method: 'POST', body: JSON.stringify(b), headers: {'Content-Type': 'application/json'}})).json();" +
			// As @github/webauthn-json does; it throws in strict mode if toJSON is read-only.
			"function replaceToJSON(c) { 'use strict'; const json = c.toJSON(); c.toJSON = () => json; }" +
			"async function register() { const o = await post('/register/begin'); const c = await navigator.credentials.create({publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(o.publicKey)}); replaceToJSON(c); return {...await post('/register/finish', c.toJSON()), instance: c instanceof PublicKeyCredential, attachment: c.authenticatorAttachment, transports: c.response.getTransports()}; }" +
			"async function login() { const o = await post('/login/begin'); const c = await navigator.credentials.get({publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(o.publicKey)}); replaceToJSON(c); return post('/login/finish', c.toJSON()); }" +
			"async function attempt(f) { try { return JSON.stringify(await f()); } catch (e) { return JSON.stringify({exception: e.name, message: e.message}); } }</script>"))
	})
	fmt.Println(origin)
	if err := http.Serve(l, nil); err != nil { //nolint:gosec // test server
		fmt.Fprintln(os.Stderr, err)
	}
}
