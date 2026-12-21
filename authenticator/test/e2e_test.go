// Package test checks our output with an independent relying party library.
package test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	rp "github.com/go-webauthn/webauthn/webauthn"

	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/tpmtest"
	"davidanastasov.com/signet/authenticator/internal/verify"
	"davidanastasov.com/signet/authenticator/internal/webauthn"
)

const (
	rpID   = "example.com"
	origin = "https://example.com"
	pin    = "e2e-test-pin"
)

type world struct {
	auth   *webauthn.Authenticator
	vault  *verify.Vault
	store  *store.Store
	dir    string // the user's state folder
	server *rp.WebAuthn
	pin    string // what the user types
	choose int    // the account the user picks
	offers []webauthn.Account
}

func newWorld(t *testing.T) *world {
	t.Helper()
	dev, err := tpm.New(tpmtest.Start(t).Path)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	st, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}

	vault := verify.NewVault(dev, st)
	if err := vault.SetPIN(pin); err != nil {
		t.Fatal(err)
	}

	server, err := rp.New(&rp.Config{RPID: rpID, RPDisplayName: "Example", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}

	return &world{auth: webauthn.New(vault, st), vault: vault, store: st, dir: dir, server: server, pin: pin}
}

// assert finds the credentials as the native host does, picks one, and signs.
func (w *world) assert(rpID string, hash [32]byte, allow [][]byte) (*webauthn.GetAssertionResponse, error) {
	found, err := w.auth.Find(rpID, allow)
	if err != nil {
		return nil, err
	}

	w.offers = found
	if len(found) == 0 {
		return nil, webauthn.ErrNoCredentials
	}

	req := webauthn.GetAssertionRequest{RPID: rpID, ClientDataHash: hash, CredentialID: found[w.choose].CredentialID}

	return w.auth.GetAssertion(req, w.pin)
}

// account is a relying party's user record.
type account struct {
	id    []byte
	name  string
	creds []rp.Credential
}

func (a *account) WebAuthnID() []byte                   { return a.id }
func (a *account) WebAuthnName() string                 { return a.name }
func (a *account) WebAuthnDisplayName() string          { return a.name }
func (a *account) WebAuthnCredentials() []rp.Credential { return a.creds }

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func clientData(typ, challenge string) ([]byte, [32]byte) {
	data, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin})
	return data, sha256.Sum256(data)
}

func post(body any) *http.Request {
	data, _ := json.Marshal(body)
	r := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")

	return r
}

// register runs a full registration, with user verification required.
func (w *world) register(t *testing.T, a *account, resident bool) error {
	t.Helper()
	options, session, err := w.server.BeginRegistration(a, rp.WithAuthenticatorSelection(protocol.AuthenticatorSelection{
		UserVerification: protocol.VerificationRequired,
	}))
	if err != nil {
		t.Fatal(err)
	}

	cd, hash := clientData("webauthn.create", options.Response.Challenge.String())
	var algs []int64
	for _, p := range options.Response.Parameters {
		algs = append(algs, int64(p.Algorithm))
	}

	rsp, err := w.auth.MakeCredential(webauthn.MakeCredentialRequest{
		RPID: rpID, RPName: "Example", ClientDataHash: hash,
		UserID: a.id, UserName: a.name, ResidentKey: resident, Algorithms: algs,
		ExcludeList: ids(a.creds),
	}, w.pin)
	if err != nil {
		return err
	}

	cred, err := w.server.FinishRegistration(a, *session, post(map[string]any{
		"id": b64(rsp.CredentialID), "rawId": b64(rsp.CredentialID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(cd),
			"attestationObject": b64(rsp.AttestationObject),
		},
	}))
	if err != nil {
		t.Fatalf("relying party rejected the registration: %v", err)
	}

	if !cred.Flags.UserVerified || cred.Flags.BackupEligible || cred.AttestationFormat != "none" {
		t.Fatalf("unexpected credential properties: %+v", cred)
	}

	a.creds = append(a.creds, *cred)

	return nil
}

func ids(creds []rp.Credential) (out [][]byte) {
	for _, c := range creds {
		out = append(out, c.ID)
	}

	return out
}

func assertionBody(rsp *webauthn.GetAssertionResponse, cd []byte) map[string]any {
	response := map[string]any{
		"clientDataJSON":    b64(cd),
		"authenticatorData": b64(rsp.AuthData),
		"signature":         b64(rsp.Signature),
	}
	if rsp.UserHandle != nil {
		response["userHandle"] = b64(rsp.UserHandle)
	}

	return map[string]any{"id": b64(rsp.CredentialID), "rawId": b64(rsp.CredentialID), "type": "public-key", "response": response}
}

// login runs a login with an allow list and returns the new sign counter.
func (w *world) login(t *testing.T, a *account) (uint32, error) {
	t.Helper()
	options, session, err := w.server.BeginLogin(a, rp.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		t.Fatal(err)
	}

	cd, hash := clientData("webauthn.get", options.Response.Challenge.String())
	rsp, err := w.assert(rpID, hash, ids(a.creds))
	if err != nil {
		return 0, err
	}

	cred, err := w.server.FinishLogin(a, *session, post(assertionBody(rsp, cd)))
	if err != nil {
		t.Fatalf("relying party rejected the login: %v", err)
	}

	if !cred.Flags.UserVerified || cred.Authenticator.CloneWarning {
		t.Fatalf("unexpected credential properties: %+v", cred)
	}

	return cred.Authenticator.SignCount, nil
}

// discover runs a passwordless login and returns the user it belongs to.
func (w *world) discover(t *testing.T, accounts ...*account) *account {
	t.Helper()
	options, session, err := w.server.BeginDiscoverableLogin(rp.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		t.Fatal(err)
	}

	cd, hash := clientData("webauthn.get", options.Response.Challenge.String())
	rsp, err := w.assert(rpID, hash, nil)
	if err != nil {
		t.Fatal(err)
	}

	var who *account
	lookup := func(_, userHandle []byte) (rp.User, error) {
		for _, a := range accounts {
			if bytes.Equal(a.id, userHandle) {
				who = a
				return a, nil
			}
		}

		return nil, errors.New("unknown user handle")
	}
	if _, err := w.server.FinishDiscoverableLogin(lookup, *session, post(assertionBody(rsp, cd))); err != nil {
		t.Fatalf("relying party rejected the login: %v", err)
	}

	return who
}

func TestRegisterAndLogin(t *testing.T) {
	for name, resident := range map[string]bool{"resident": true, "non-resident": false} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := &account{id: []byte("user-1"), name: "alice"}
			if err := w.register(t, a, resident); err != nil {
				t.Fatal(err)
			}

			list, err := w.store.List("")
			if err != nil || (len(list) == 1) != resident {
				t.Fatalf("stored credentials: %v, %v", list, err)
			}

			last := uint32(0)
			for range 3 {
				n, err := w.login(t, a)
				if err != nil {
					t.Fatal(err)
				}

				if n <= last {
					t.Fatalf("counter went from %d to %d", last, n)
				}

				last = n
			}
		})
	}
}

func TestDiscoverableLoginChoosesAccount(t *testing.T) {
	w := newWorld(t)
	alice := &account{id: []byte("user-1"), name: "alice"}
	bob := &account{id: []byte("user-2"), name: "bob"}
	for _, a := range []*account{alice, bob} {
		if err := w.register(t, a, true); err != nil {
			t.Fatal(err)
		}
	}

	w.choose = 1
	if got := w.discover(t, alice, bob); got != bob {
		t.Fatalf("logged in as %+v", got)
	}

	if len(w.offers) != 2 || w.offers[0].Name != "alice" {
		t.Fatalf("offered accounts %v", w.offers)
	}
}

func TestReregistrationReplaces(t *testing.T) {
	w := newWorld(t)
	first := &account{id: []byte("user-1"), name: "alice"}
	again := &account{id: []byte("user-1"), name: "alice"}
	for _, a := range []*account{first, again} {
		if err := w.register(t, a, true); err != nil {
			t.Fatal(err)
		}
	}

	if list, _ := w.store.List(rpID); len(list) != 1 {
		t.Fatalf("%d credentials stored, want 1", len(list))
	}

	if _, err := w.login(t, first); !errors.Is(err, webauthn.ErrNoCredentials) {
		t.Fatalf("replaced credential still works: %v", err)
	}
}

func TestExcludeList(t *testing.T) {
	for name, resident := range map[string]bool{"resident": true, "non-resident": false} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := &account{id: []byte("user-1"), name: "alice"}
			if err := w.register(t, a, resident); err != nil {
				t.Fatal(err)
			}

			if err := w.register(t, a, resident); !errors.Is(err, webauthn.ErrCredentialExcluded) {
				t.Fatalf("want ErrCredentialExcluded, got %v", err)
			}

			// Whether an account exists is only revealed to someone with the PIN.
			w.pin = "wrong-pin"
			if err := w.register(t, a, resident); !errors.Is(err, tpm.ErrWrongPIN) {
				t.Fatalf("want ErrWrongPIN, got %v", err)
			}
		})
	}
}

func TestWrongRPIDFails(t *testing.T) {
	for name, resident := range map[string]bool{"resident": true, "non-resident": false} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			a := &account{id: []byte("user-1"), name: "alice"}
			if err := w.register(t, a, resident); err != nil {
				t.Fatal(err)
			}

			for _, allow := range [][][]byte{nil, ids(a.creds)} {
				if found, err := w.auth.Find("evil.example", allow); err != nil || len(found) != 0 {
					t.Fatalf("found %v, %v", found, err)
				}
			}

			// Asking with the right ID for the wrong site.
			req := webauthn.GetAssertionRequest{RPID: "evil.example", CredentialID: a.creds[0].ID}
			if _, err := w.auth.GetAssertion(req, pin); !errors.Is(err, webauthn.ErrNoCredentials) {
				t.Fatalf("want ErrNoCredentials, got %v", err)
			}
		})
	}
}

func TestNothingWithoutVerification(t *testing.T) {
	w := newWorld(t)
	a := &account{id: []byte("user-1"), name: "alice"}
	if err := w.register(t, a, true); err != nil {
		t.Fatal(err)
	}

	other := &account{id: []byte("user-2"), name: "bob"}

	for p, want := range map[string]error{"wrong-pin": tpm.ErrWrongPIN, "": webauthn.ErrNotVerified} {
		w.pin = p
		if _, err := w.login(t, a); !errors.Is(err, want) {
			t.Errorf("login with PIN %q: %v", p, err)
		}

		if err := w.register(t, other, true); !errors.Is(err, want) {
			t.Errorf("registration with PIN %q: %v", p, err)
		}
	}

	if list, _ := w.store.List(rpID); len(list) != 1 {
		t.Errorf("a failed registration stored a credential")
	}
}

func TestRejectsBadRequests(t *testing.T) {
	w := newWorld(t)
	good := webauthn.MakeCredentialRequest{RPID: rpID, UserID: []byte("u"), Algorithms: []int64{webauthn.AlgES256}}
	for name, change := range map[string]func(*webauthn.MakeCredentialRequest){
		"no RP ID":     func(r *webauthn.MakeCredentialRequest) { r.RPID = "" },
		"no user ID":   func(r *webauthn.MakeCredentialRequest) { r.UserID = nil },
		"long user ID": func(r *webauthn.MakeCredentialRequest) { r.UserID = make([]byte, 65) },
		"only RS256":   func(r *webauthn.MakeCredentialRequest) { r.Algorithms = []int64{-257} },
	} {
		req := good
		change(&req)
		if _, err := w.auth.MakeCredential(req, pin); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}

	// Malformed IDs must be ignored, not crash.
	for _, id := range [][]byte{{1}, {1, 0xff, 0xff}, {1, 0, 0}, {1, 0, 0, 0}, bytes.Repeat([]byte{1}, 300)} {
		if found, err := w.auth.Find(rpID, [][]byte{id}); err != nil || len(found) != 0 {
			t.Errorf("ID %x: found %v, %v", id, found, err)
		}

		_, err := w.auth.GetAssertion(webauthn.GetAssertionRequest{RPID: rpID, CredentialID: id}, pin)
		if !errors.Is(err, webauthn.ErrNoCredentials) {
			t.Errorf("ID %x: %v", id, err)
		}
	}

	if l, _ := w.vault.Lockout(); l.Failed != 0 {
		t.Error("bad requests reached the PIN check")
	}
}
