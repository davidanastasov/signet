// Package webauthn implements the WebAuthn authenticator operations on top of
// TPM-bound keys.
package webauthn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
)

var (
	// ErrNoCredentials means no credential here matches the request.
	ErrNoCredentials = errors.New("no matching credentials")
	// ErrCredentialExcluded means a credential from the exclude list lives here.
	ErrCredentialExcluded = errors.New("a credential for this account already exists here")
	// ErrUnsupportedAlgorithm means the request does not allow ES256.
	ErrUnsupportedAlgorithm = errors.New("no supported algorithm requested")
	// ErrInvalidRequest means a request field is missing or malformed.
	ErrInvalidRequest = errors.New("invalid request")
	// ErrNotVerified means the user was not verified. Nothing is ever released
	// in that case.
	ErrNotVerified = errors.New("user was not verified")
)

// Keys creates and uses PIN-bound keys. verify.Vault implements it.
type Keys interface {
	NewKey(rpIDHash [32]byte) (*tpm.Wrapped, *ecdsa.PublicKey, error)
	Owns(key tpm.Wrapped, rpIDHash [32]byte) bool
	CheckPIN(pin string) error
	Sign(pin string, key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error)
}

// Operation is what the user is asked to approve.
type Operation int

// The operations.
const (
	Register Operation = iota
	Login
)

// Prompt describes a ceremony to the user.
type Prompt struct {
	Operation Operation
	RPID      string
	Account   string // may be empty
}

// User interacts with the person at the machine.
type User interface {
	// Verify asks for the PIN and passes it to use, asking again while use
	// reports tpm.ErrWrongPIN. It returns nil only if use did.
	Verify(ctx context.Context, p Prompt, use func(pin string) error) error
	// Choose asks which account to use and returns its index.
	Choose(ctx context.Context, rpID string, accounts []string) (int, error)
}

// Authenticator is a WebAuthn platform authenticator.
type Authenticator struct {
	keys  Keys
	store *store.Store
	user  User
}

// New returns an authenticator.
func New(keys Keys, s *store.Store, user User) *Authenticator {
	return &Authenticator{keys, s, user}
}

// MakeCredentialRequest asks for a new credential.
type MakeCredentialRequest struct {
	RPID           string
	RPName         string
	ClientDataHash [32]byte
	UserID         []byte
	UserName       string
	DisplayName    string
	ResidentKey    bool
	Algorithms     []int64
	ExcludeList    [][]byte
}

// MakeCredentialResponse is a new credential.
type MakeCredentialResponse struct {
	CredentialID      []byte
	AuthData          []byte
	AttestationObject []byte
	PublicKey         *ecdsa.PublicKey
}

// verify runs a ceremony and insists that the PIN really was accepted, so that a
// faulty User cannot lead to a response that claims verification.
func (a *Authenticator) verify(ctx context.Context, p Prompt, use func(pin string) error) error {
	accepted := false
	err := a.user.Verify(ctx, p, func(pin string) error {
		err := use(pin)
		accepted = err == nil
		return err
	})
	if err == nil && !accepted {
		err = ErrNotVerified
	}
	return err
}

// MakeCredential creates a credential after verifying the user.
func (a *Authenticator) MakeCredential(ctx context.Context, req MakeCredentialRequest) (*MakeCredentialResponse, error) {
	if req.RPID == "" || len(req.UserID) == 0 || len(req.UserID) > 64 {
		return nil, fmt.Errorf("%w: RP ID and a user ID of 1 to 64 bytes are required", ErrInvalidRequest)
	}
	if !slices.Contains(req.Algorithms, AlgES256) {
		return nil, ErrUnsupportedAlgorithm
	}
	rpIDHash := sha256.Sum256([]byte(req.RPID))

	prompt := Prompt{Register, req.RPID, accountName(req.UserName, req.DisplayName)}
	if err := a.verify(ctx, prompt, a.keys.CheckPIN); err != nil {
		return nil, err
	}

	// Only now, because the answer reveals whether a credential exists.
	existing, err := a.find(req.RPID, rpIDHash, req.ExcludeList)
	if err != nil {
		return nil, err
	}
	if len(req.ExcludeList) > 0 && len(existing) > 0 {
		return nil, ErrCredentialExcluded
	}

	key, pub, err := a.keys.NewKey(rpIDHash)
	if err != nil {
		return nil, err
	}
	id := encodeWrappedID(*key)
	if req.ResidentKey {
		id = make([]byte, 32)
		if _, err := rand.Read(id); err != nil {
			return nil, err
		}
		id[0] = 0 // cannot be mistaken for a wrapped ID
	}
	attested, err := encodeAttestedCredential(id, pub)
	if err != nil {
		return nil, err
	}
	authData := encodeAuthData(rpIDHash, flagUP|flagUV|flagAT, 0, attested)
	attestation, err := encodeAttestation(authData)
	if err != nil {
		return nil, err
	}
	if req.ResidentKey {
		err := a.store.Put(store.Credential{
			ID: id, RPID: req.RPID, RPName: req.RPName,
			UserID: req.UserID, UserName: req.UserName, DisplayName: req.DisplayName,
			Key: *key, Created: time.Now().UTC().Truncate(time.Second),
		})
		if err != nil {
			return nil, err
		}
	}
	return &MakeCredentialResponse{id, authData, attestation, pub}, nil
}

// GetAssertionRequest asks for a login. An empty allow list asks for any
// resident credential of the site.
type GetAssertionRequest struct {
	RPID           string
	ClientDataHash [32]byte
	AllowList      [][]byte
}

// GetAssertionResponse is a login.
type GetAssertionResponse struct {
	CredentialID []byte
	AuthData     []byte
	Signature    []byte
	UserHandle   []byte // nil unless the credential is resident
}

// GetAssertion signs a login after verifying the user.
func (a *Authenticator) GetAssertion(ctx context.Context, req GetAssertionRequest) (*GetAssertionResponse, error) {
	if req.RPID == "" {
		return nil, fmt.Errorf("%w: RP ID is required", ErrInvalidRequest)
	}
	rpIDHash := sha256.Sum256([]byte(req.RPID))
	found, err := a.find(req.RPID, rpIDHash, req.AllowList)
	if err != nil {
		return nil, err
	}
	if len(found) == 0 {
		return nil, ErrNoCredentials
	}
	choice := found[0]
	if len(found) > 1 {
		names := make([]string, len(found))
		for i, c := range found {
			names[i] = c.account
		}
		i, err := a.user.Choose(ctx, req.RPID, names)
		if err != nil {
			return nil, err
		}
		if i < 0 || i >= len(found) {
			return nil, ErrNotVerified
		}
		choice = found[i]
	}

	counter, err := a.store.NextCounter(choice.id)
	if err != nil {
		return nil, err
	}
	// The flags claim verification, and the signature over them can only exist
	// if the TPM accepted the PIN.
	authData := encodeAuthData(rpIDHash, flagUP|flagUV, counter, nil)
	digest := signedDigest(authData, req.ClientDataHash)

	var signature []byte
	prompt := Prompt{Login, req.RPID, choice.account}
	err = a.verify(ctx, prompt, func(pin string) error {
		var err error
		signature, err = a.keys.Sign(pin, choice.key, rpIDHash, digest)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &GetAssertionResponse{choice.id, authData, signature, choice.userID}, nil
}

// candidate is a credential that may answer a request.
type candidate struct {
	id      []byte
	key     tpm.Wrapped
	userID  []byte
	account string
}

// find returns the credentials for a site, limited to a list of IDs if given.
func (a *Authenticator) find(rpID string, rpIDHash [32]byte, ids [][]byte) ([]candidate, error) {
	stored, err := a.store.List(rpID)
	if err != nil {
		return nil, err
	}
	var out []candidate
	for _, c := range stored {
		listed := func(id []byte) bool { return bytes.Equal(id, c.ID) }
		if len(ids) > 0 && !slices.ContainsFunc(ids, listed) {
			continue
		}
		if a.keys.Owns(c.Key, rpIDHash) {
			out = append(out, candidate{c.ID, c.Key, c.UserID, accountName(c.UserName, c.DisplayName)})
		}
	}
	for _, id := range ids {
		if key, ok := decodeWrappedID(id); ok && a.keys.Owns(key, rpIDHash) {
			out = append(out, candidate{id: id, key: key})
		}
	}
	return out, nil
}

func accountName(userName, displayName string) string {
	if userName != "" {
		return userName
	}
	return displayName
}
