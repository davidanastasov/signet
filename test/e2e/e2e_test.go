// Package e2e checks our output with an independent relying party library.
package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	rp "github.com/go-webauthn/webauthn/webauthn"

	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/tpmtest"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

const (
	rpID   = "example.com"
	origin = "https://example.com"
	pin    = "e2e-test-pin"
)

// person types the PIN given and picks the account given.
type person struct {
	pin      string
	choose   int
	prompts  []webauthn.Prompt
	accounts []string
	lie      bool // claims verification without it happening
}

func (p *person) Verify(_ context.Context, pr webauthn.Prompt, use func(string) error) error {
	p.prompts = append(p.prompts, pr)
	if p.lie {
		return nil
	}
	return use(p.pin)
}

func (p *person) Choose(_ context.Context, _ string, accounts []string) (int, error) {
	p.accounts = accounts
	return p.choose, nil
}

type world struct {
	auth   *webauthn.Authenticator
	person *person
	store  *store.Store
	server *rp.WebAuthn
}

func newWorld(t *testing.T) *world {
	t.Helper()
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
	server, err := rp.New(&rp.Config{RPID: rpID, RPDisplayName: "Example", RPOrigins: []string{origin}})
	if err != nil {
		t.Fatal(err)
	}
	p := &person{pin: pin}
	return &world{webauthn.New(vault, st, p), p, st, server}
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
	rsp, err := w.auth.MakeCredential(context.Background(), webauthn.MakeCredentialRequest{
		RPID: rpID, RPName: "Example", ClientDataHash: hash,
		UserID: a.id, UserName: a.name, ResidentKey: resident, Algorithms: algs,
		ExcludeList: ids(a.creds),
	})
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
	rsp, err := w.auth.GetAssertion(context.Background(), webauthn.GetAssertionRequest{
		RPID: rpID, ClientDataHash: hash, AllowList: ids(a.creds),
	})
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
	rsp, err := w.auth.GetAssertion(context.Background(), webauthn.GetAssertionRequest{RPID: rpID, ClientDataHash: hash})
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
	w.person.choose = 1
	if got := w.discover(t, alice, bob); got != bob {
		t.Fatalf("logged in as %+v", got)
	}
	if len(w.person.accounts) != 2 || w.person.accounts[0] != "alice" {
		t.Fatalf("offered accounts %v", w.person.accounts)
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
			w.person.pin = "wrong-pin"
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
				_, err := w.auth.GetAssertion(context.Background(), webauthn.GetAssertionRequest{RPID: "evil.example", AllowList: allow})
				if !errors.Is(err, webauthn.ErrNoCredentials) {
					t.Fatalf("want ErrNoCredentials, got %v", err)
				}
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

	w.person.pin = "wrong-pin"
	if _, err := w.login(t, a); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Errorf("login with wrong PIN: %v", err)
	}
	if err := w.register(t, other, true); !errors.Is(err, tpm.ErrWrongPIN) {
		t.Errorf("registration with wrong PIN: %v", err)
	}
	// Even if the user interface claims success, no flag and no signature.
	w.person.lie = true
	if _, err := w.login(t, a); !errors.Is(err, webauthn.ErrNotVerified) {
		t.Errorf("login without verification: %v", err)
	}
	if err := w.register(t, other, true); !errors.Is(err, webauthn.ErrNotVerified) {
		t.Errorf("registration without verification: %v", err)
	}
	if list, _ := w.store.List(rpID); len(list) != 1 {
		t.Errorf("a failed registration stored a credential")
	}
}

func TestEveryCeremonyPrompts(t *testing.T) {
	w := newWorld(t)
	a := &account{id: []byte("user-1"), name: "alice"}
	if err := w.register(t, a, true); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := w.login(t, a); err != nil {
			t.Fatal(err)
		}
	}
	if len(w.person.prompts) != 3 {
		t.Fatalf("%d prompts for 3 ceremonies", len(w.person.prompts))
	}
	if p := w.person.prompts[2]; p.RPID != rpID || p.Account != "alice" || p.Operation != webauthn.Login {
		t.Fatalf("prompt = %+v", p)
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
		if _, err := w.auth.MakeCredential(context.Background(), req); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Malformed IDs must be ignored, not crash.
	for _, id := range [][]byte{{}, {1}, {1, 0xff, 0xff}, {1, 0, 0}, {1, 0, 0, 0}, bytes.Repeat([]byte{1}, 300)} {
		_, err := w.auth.GetAssertion(context.Background(), webauthn.GetAssertionRequest{RPID: rpID, AllowList: [][]byte{id}})
		if !errors.Is(err, webauthn.ErrNoCredentials) {
			t.Errorf("ID %x: %v", id, err)
		}
	}
	if len(w.person.prompts) != 0 {
		t.Error("bad requests caused a prompt")
	}
}
