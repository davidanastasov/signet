package dbusapi

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// Client calls the service. The native host and the command line tool use it.
type Client struct{ conn *dbus.Conn }

// NewClient uses a bus connection, which it closes on Close.
func NewClient(conn *dbus.Conn) *Client { return &Client{conn} }

// Close closes the connection.
func (c *Client) Close() error { return c.conn.Close() }

// Call calls a method and stores its answer in out, unless out is nil.
func (c *Client) Call(ctx context.Context, method string, out any, args ...any) error {
	call := c.conn.Object(Name, Path).CallWithContext(ctx, Interface+"."+method, 0, args...)
	if out == nil {
		return call.Err
	}

	return call.Store(out)
}

// CallWithPINs calls a method with args followed by one pipe per PIN.
func (c *Client) CallWithPINs(ctx context.Context, method string, out any, args []any, pins ...string) error {
	for _, pin := range pins {
		f, err := PINPipe(pin)
		if err != nil {
			return err
		}
		defer func(f *os.File) { _ = f.Close() }(f)
		args = append(args, FD(f))
	}

	return c.Call(ctx, method, out, args...)
}

// ErrorName returns the short name of an error from the service, such as
// "PinInvalid", or "" if err is not one.
func ErrorName(err error) string {
	var de dbus.Error
	if !errors.As(err, &de) {
		return ""
	}

	name, _ := strings.CutPrefix(de.Name, ErrorPrefix)
	if name == de.Name {
		return ""
	}

	return name
}

// Info is the PIN state of the caller.
type Info struct {
	PINSet     bool
	Blocked    bool
	TriesLeft  uint32
	Algorithms []int64 // COSE algorithm IDs the service can make keys for
	// LockValid is false when the PIN lock can never be used again: only an
	// administrator's reset helps. True when an older service does not say.
	LockValid bool
	// Convenience is on: passkeys made for it can sign in after a face or
	// fingerprint check, while Armed. A PIN entry arms it.
	Convenience bool
	Armed       bool
}

// TPMConfig is how the TPM is set up, as GetTPMConfig reports it.
type TPMConfig struct {
	Manufacturer    string
	FirmwareVersion uint64
	SpecRevision    uint32 // the spec version times 100
	OwnerAuthSet    bool
	LockoutAuthSet  bool
	InLockout       bool
	LockoutCounter  uint32
	MaxAuthFail     uint32
	LockoutInterval uint32 // seconds until the TPM forgives one wrong PIN
	LockoutRecovery uint32 // seconds the lockout password is barred after a wrong try
	MissingCommands []string
}

// Account is a passkey offered for a site.
type Account struct {
	CredentialID []byte
	Name         string // UserName, else DisplayName
	UserName     string
	DisplayName  string
	RPName       string
	Biometric    bool // GetAssertionWithoutPIN can sign with it now
}

type MakeCredentialRequest struct {
	RPID           string
	RPName         string
	ClientDataHash []byte
	UserID         []byte
	UserName       string
	DisplayName    string
	ResidentKey    bool
	Algorithms     []int64
	ExcludeList    [][]byte
	Convenience    bool // also allow signing after a biometric check
}

type Registration struct {
	CredentialID      []byte
	AuthData          []byte
	AttestationObject []byte
	PublicKey         []byte
}

type GetAssertionRequest struct {
	RPID           string
	ClientDataHash []byte
	CredentialID   []byte
}

type Assertion struct {
	CredentialID []byte
	AuthData     []byte
	Signature    []byte
	UserHandle   []byte // nil when the service sends none
}

type Credential struct {
	CredentialID []byte
	RPID         string
	UserName     string
	DisplayName  string
	Created      time.Time
	Convenience  bool // made for signing in without the PIN
}

// WrongPIN is a PIN the service refused.
type WrongPIN struct {
	Left int // attempts left before blocking, or -1 if unknown
}

func (WrongPIN) Error() string { return "wrong PIN" }

// answer reads the keys of an a{sv} map and remembers the first missing or
// mistyped one.
type answer struct {
	in  map[string]dbus.Variant
	err error
}

func get[T any](a *answer, key string, required bool) (v T) {
	val, ok := a.in[key]
	if !ok && !required {
		return v
	}

	v, ok = val.Value().(T)
	if !ok && a.err == nil {
		a.err = fmt.Errorf("service answer lacks %s", key)
	}

	return v
}

// Info returns the PIN state and the supported algorithms.
func (c *Client) Info(ctx context.Context) (Info, error) {
	var m map[string]dbus.Variant
	if err := c.Call(ctx, "GetInfo", &m); err != nil {
		return Info{}, err
	}

	a := &answer{in: m}
	lockValid := true
	if _, ok := m["lockValid"]; ok {
		lockValid = get[bool](a, "lockValid", true)
	}

	return Info{
		get[bool](a, "pinSet", true), get[bool](a, "blocked", true), get[uint32](a, "triesLeft", true),
		get[[]int64](a, "algorithms", true), lockValid,
		get[bool](a, "convenience", false), get[bool](a, "convenienceArmed", false),
	}, a.err
}

// TPMConfig returns how the TPM is set up.
func (c *Client) TPMConfig(ctx context.Context) (TPMConfig, error) {
	var m map[string]dbus.Variant
	if err := c.Call(ctx, "GetTPMConfig", &m); err != nil {
		return TPMConfig{}, err
	}

	a := &answer{in: m}

	return TPMConfig{
		Manufacturer:    get[string](a, "manufacturer", true),
		FirmwareVersion: get[uint64](a, "firmwareVersion", true),
		SpecRevision:    get[uint32](a, "specRevision", true),
		OwnerAuthSet:    get[bool](a, "ownerAuthSet", true),
		LockoutAuthSet:  get[bool](a, "lockoutAuthSet", true),
		InLockout:       get[bool](a, "inLockout", true),
		LockoutCounter:  get[uint32](a, "lockoutCounter", true),
		MaxAuthFail:     get[uint32](a, "maxAuthFail", true),
		LockoutInterval: get[uint32](a, "lockoutInterval", true),
		LockoutRecovery: get[uint32](a, "lockoutRecovery", true),
		MissingCommands: get[[]string](a, "missingCommands", true),
	}, a.err
}

// Find returns the passkeys for a site, limited to allow unless that is empty.
func (c *Client) Find(ctx context.Context, rpID string, allow [][]byte) ([]Account, error) {
	if allow == nil {
		allow = [][]byte{}
	}

	var list []map[string]dbus.Variant
	if err := c.Call(ctx, "FindCredentials", &list, rpID, allow); err != nil {
		return nil, err
	}

	out := make([]Account, len(list))
	a := &answer{}
	for i, m := range list {
		a.in = m
		out[i] = Account{
			get[[]byte](a, "credentialId", true), get[string](a, "account", true),
			get[string](a, "userName", false), get[string](a, "userDisplayName", false), get[string](a, "rpName", false),
			slices.Contains(get[[]string](a, "methods", false), "biometric"),
		}
	}

	return out, a.err
}

// MakeCredential creates a passkey. A refused PIN returns WrongPIN.
func (c *Client) MakeCredential(ctx context.Context, r MakeCredentialRequest, pin string) (*Registration, error) {
	if r.ExcludeList == nil {
		r.ExcludeList = [][]byte{}
	}

	req := map[string]any{
		"rpId": r.RPID, "rpName": r.RPName, "clientDataHash": r.ClientDataHash, "userId": r.UserID,
		"userName": r.UserName, "userDisplayName": r.DisplayName, "residentKey": r.ResidentKey,
		"algorithms": r.Algorithms, "excludeList": r.ExcludeList, "convenience": r.Convenience,
	}
	var m map[string]dbus.Variant
	if err := c.CallWithPINs(ctx, "MakeCredential", &m, []any{req}, pin); err != nil {
		return nil, c.wrongPIN(ctx, err)
	}

	a := &answer{in: m}

	return &Registration{
		get[[]byte](a, "credentialId", true), get[[]byte](a, "authData", true),
		get[[]byte](a, "attestationObject", true), get[[]byte](a, "publicKey", true),
	}, a.err
}

// GetAssertion signs. A refused PIN returns WrongPIN.
func (c *Client) GetAssertion(ctx context.Context, r GetAssertionRequest, pin string) (*Assertion, error) {
	var m map[string]dbus.Variant
	if err := c.CallWithPINs(ctx, "GetAssertion", &m, []any{r.fields()}, pin); err != nil {
		return nil, c.wrongPIN(ctx, err)
	}

	return assertion(m)
}

// GetAssertionWithoutPIN signs after the service has checked the user's face or
// fingerprint, which takes seconds. Any error means: ask for the PIN. Closing
// the connection stops the check.
func (c *Client) GetAssertionWithoutPIN(ctx context.Context, r GetAssertionRequest) (*Assertion, error) {
	var m map[string]dbus.Variant
	if err := c.Call(ctx, "GetAssertionWithoutPIN", &m, r.fields()); err != nil {
		return nil, err
	}

	return assertion(m)
}

func (r GetAssertionRequest) fields() map[string]any {
	return map[string]any{"rpId": r.RPID, "clientDataHash": r.ClientDataHash, "credentialId": r.CredentialID}
}

func assertion(m map[string]dbus.Variant) (*Assertion, error) {
	a := &answer{in: m}

	return &Assertion{
		get[[]byte](a, "credentialId", true), get[[]byte](a, "authData", true),
		get[[]byte](a, "signature", true), get[[]byte](a, "userHandle", false),
	}, a.err
}

// wrongPIN turns the service's answer to a wrong PIN into WrongPIN, with the
// attempts left.
func (c *Client) wrongPIN(ctx context.Context, err error) error {
	if ErrorName(err) != "PinInvalid" {
		return err
	}

	info, ierr := c.Info(ctx)
	if ierr != nil {
		return WrongPIN{Left: -1}
	}

	return WrongPIN{Left: int(info.TriesLeft)}
}

// SetPIN sets the first PIN.
func (c *Client) SetPIN(ctx context.Context, pin string) error {
	return c.CallWithPINs(ctx, "SetPIN", nil, nil, pin)
}

// ChangePIN replaces the PIN.
func (c *Client) ChangePIN(ctx context.Context, oldPIN, newPIN string) error {
	return c.CallWithPINs(ctx, "ChangePIN", nil, nil, oldPIN, newPIN)
}

// SetConvenience turns signing in without the PIN on or off. A refused PIN returns WrongPIN.
func (c *Client) SetConvenience(ctx context.Context, on bool, pin string) error {
	return c.wrongPIN(ctx, c.CallWithPINs(ctx, "SetConvenience", nil, []any{on}, pin))
}

// List returns all the caller's passkeys.
func (c *Client) List(ctx context.Context) ([]Credential, error) {
	var list []map[string]dbus.Variant
	if err := c.Call(ctx, "ListCredentials", &list); err != nil {
		return nil, err
	}

	out := make([]Credential, len(list))
	a := &answer{}
	for i, m := range list {
		a.in = m
		out[i] = Credential{
			get[[]byte](a, "credentialId", true), get[string](a, "rpId", true),
			get[string](a, "userName", true), get[string](a, "userDisplayName", true),
			time.Unix(get[int64](a, "created", true), 0), get[bool](a, "convenience", false),
		}
	}

	return out, a.err
}

// DeleteCredential deletes one of the caller's passkeys. A refused PIN returns WrongPIN.
func (c *Client) DeleteCredential(ctx context.Context, id []byte, pin string) error {
	return c.wrongPIN(ctx, c.CallWithPINs(ctx, "DeleteCredential", nil, []any{id}, pin))
}

// Unblock allows PIN entry again for a user after too many wrong PINs.
func (c *Client) Unblock(ctx context.Context, uid uint32) error {
	return c.Call(ctx, "Unblock", nil, uid)
}

// Reset deletes a user's PIN and every passkey of that user.
func (c *Client) Reset(ctx context.Context, uid uint32) error {
	return c.Call(ctx, "Reset", nil, uid)
}
