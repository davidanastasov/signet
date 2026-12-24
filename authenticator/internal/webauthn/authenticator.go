// Package webauthn implements the WebAuthn authenticator operations on top of
// TPM-bound keys.
package webauthn

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"time"

	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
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
	// ErrNotVerified means no PIN was given. Nothing is ever released without
	// one that the TPM accepted.
	ErrNotVerified = errors.New("user was not verified")
)

// Keys creates and uses PIN-bound keys. verify.Vault implements it.
type Keys interface {
	NewKey(rpIDHash [32]byte, convenient bool) (*tpm.Wrapped, *ecdsa.PublicKey, error)
	Owns(key tpm.Wrapped, rpIDHash [32]byte) bool
	CheckLock() error
	CheckPIN(pin string) error
	Sign(pin string, key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error)
	AllowsConvenience(key tpm.Wrapped, rpIDHash [32]byte) bool
	SignConvenient(key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error)
}

// Authenticator is a WebAuthn platform authenticator. It shows nothing: the
// caller asks the user and passes the PIN in. Only the TPM decides whether the
// PIN is right.
type Authenticator struct {
	keys  Keys
	store *store.Store
}

// New returns an authenticator.
func New(keys Keys, s *store.Store) *Authenticator {
	return &Authenticator{keys, s}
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
	Convenience    bool // may later sign after a biometric check, not only with the PIN
}

// MakeCredentialResponse is a new credential.
type MakeCredentialResponse struct {
	CredentialID      []byte
	AuthData          []byte
	AttestationObject []byte
	PublicKey         *ecdsa.PublicKey
}

// MakeCredential creates a credential if the TPM accepts the PIN.
func (a *Authenticator) MakeCredential(req MakeCredentialRequest, pin string) (*MakeCredentialResponse, error) {
	if req.RPID == "" || len(req.UserID) == 0 || len(req.UserID) > 64 {
		return nil, fmt.Errorf("%w: RP ID and a user ID of 1 to 64 bytes are required", ErrInvalidRequest)
	}

	if !slices.Contains(req.Algorithms, AlgES256) {
		return nil, ErrUnsupportedAlgorithm
	}

	rpIDHash := sha256.Sum256([]byte(req.RPID))

	if pin == "" {
		return nil, ErrNotVerified
	}

	if err := a.keys.CheckPIN(pin); err != nil {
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

	key, pub, err := a.keys.NewKey(rpIDHash, req.Convenience)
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

// GetAssertionRequest asks for a login with one credential, as found by Find.
type GetAssertionRequest struct {
	RPID           string
	ClientDataHash [32]byte
	CredentialID   []byte
}

// Account is a credential that can sign in to a site.
type Account struct {
	CredentialID []byte
	Name         string // empty for credentials that are not resident
	UserName     string
	DisplayName  string
	RPName       string
	Convenience  bool // made for signing in without the PIN
}

// Find lists the credentials that can sign in to a site. An empty allow list
// means any resident credential of the site. It needs no PIN: the answer says
// which accounts exist, which the user's own programs may know.
func (a *Authenticator) Find(rpID string, allow [][]byte) ([]Account, error) {
	if rpID == "" {
		return nil, fmt.Errorf("%w: RP ID is required", ErrInvalidRequest)
	}

	found, err := a.find(rpID, sha256.Sum256([]byte(rpID)), allow)
	if err != nil {
		return nil, err
	}

	out := make([]Account, len(found))
	for i, c := range found {
		out[i] = Account{c.id, accountName(c.userName, c.displayName), c.userName, c.displayName, c.rpName, a.keys.AllowsConvenience(c.key, sha256.Sum256([]byte(rpID)))}
	}

	return out, nil
}

// GetAssertionResponse is a login.
type GetAssertionResponse struct {
	CredentialID []byte
	AuthData     []byte
	Signature    []byte
	UserHandle   []byte // nil unless the credential is resident
}

// GetAssertion signs a login if the TPM accepts the PIN.
func (a *Authenticator) GetAssertion(req GetAssertionRequest, pin string) (*GetAssertionResponse, error) {
	if pin == "" {
		return nil, ErrNotVerified
	}

	return a.assert(req, func(key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error) {
		return a.keys.Sign(pin, key, rpIDHash, digest)
	})
}

// GetAssertionConvenient signs a login without the PIN. The caller must have
// checked the user, for example by their face; the TPM only checks that
// convenience is armed and that the passkey was made for it.
func (a *Authenticator) GetAssertionConvenient(req GetAssertionRequest) (*GetAssertionResponse, error) {
	return a.assert(req, a.keys.SignConvenient)
}

func (a *Authenticator) assert(req GetAssertionRequest, sign func(key tpm.Wrapped, rpIDHash, digest [32]byte) ([]byte, error)) (*GetAssertionResponse, error) {
	if req.RPID == "" || len(req.CredentialID) == 0 {
		return nil, fmt.Errorf("%w: RP ID and credential ID are required", ErrInvalidRequest)
	}

	rpIDHash := sha256.Sum256([]byte(req.RPID))
	found, err := a.find(req.RPID, rpIDHash, [][]byte{req.CredentialID})
	if err != nil {
		return nil, err
	}

	if len(found) == 0 {
		return nil, ErrNoCredentials
	}

	choice := found[0]

	counter, err := a.store.NextCounter(choice.id)
	if err != nil {
		return nil, err
	}

	// The flags claim verification, and the signature over them can only exist
	// if the TPM accepted the PIN or, after a biometric check, the convenience value.
	authData := encodeAuthData(rpIDHash, flagUP|flagUV, counter, nil)
	digest := signedDigest(authData, req.ClientDataHash)

	signature, err := sign(choice.key, rpIDHash, digest)
	if err != nil {
		return nil, err
	}

	return &GetAssertionResponse{choice.id, authData, signature, choice.userID}, nil
}

// candidate is a credential that may answer a request.
type candidate struct {
	id          []byte
	key         tpm.Wrapped
	userID      []byte
	userName    string
	displayName string
	rpName      string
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

		out = append(out, candidate{c.ID, c.Key, c.UserID, c.UserName, c.DisplayName, c.RPName})
	}

	for _, id := range ids {
		if key, ok := decodeWrappedID(id); ok {
			out = append(out, candidate{id: id, key: key})
		}
	}

	// Nothing to offer, as on most sites: leave the TPM alone.
	if len(out) == 0 {
		return nil, nil
	}

	// A broken lock is reported here, before any account is offered or PIN asked
	// for, and before Owns, which could make it look as if there were no passkey.
	if err := a.keys.CheckLock(); err != nil {
		return nil, err
	}

	return slices.DeleteFunc(out, func(c candidate) bool { return !a.keys.Owns(c.key, rpIDHash) }), nil
}

func accountName(userName, displayName string) string {
	if userName != "" {
		return userName
	}

	return displayName
}
