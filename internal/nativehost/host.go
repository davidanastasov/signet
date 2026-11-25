// Package nativehost is the browser side of the service: it takes WebAuthn
// requests from the extension, does the client part of WebAuthn (origin check
// and client data), and calls the D-Bus service.
package nativehost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/godbus/dbus/v5"

	"github.com/davidanastasov/tpm-passkey/internal/dbusapi"
)

// maxMessage bounds what we read from the extension.
const maxMessage = 1 << 20

// b64 is a byte string written as base64url without padding.
type b64 []byte

func (b b64) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.RawURLEncoding.EncodeToString(b))
}

func (b *b64) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	out, err := base64.RawURLEncoding.DecodeString(s)
	*b = out
	return err
}

// Request is a message from the extension. Origin is set by the extension's
// background script from what the browser reports, never by the page.
type Request struct {
	Command string          `json:"command"` // create, get or info
	Origin  string          `json:"origin"`
	Options json.RawMessage `json:"options"`
}

// Response is the answer: a result or an error.
type Response struct {
	Result any    `json:"result,omitempty"`
	Error  *Error `json:"error,omitempty"`
}

// Error is shown to the page as a DOMException, unless Fallback is set: then the
// extension hands the request to the browser's own WebAuthn.
type Error struct {
	Name     string `json:"name"`
	Message  string `json:"message"`
	Fallback bool   `json:"fallback,omitempty"`
}

type descriptor struct {
	Type string `json:"type"`
	ID   b64    `json:"id"`
}

type createOptions struct {
	RP struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"rp"`
	User struct {
		ID          b64    `json:"id"`
		Name        string `json:"name"`
		DisplayName string `json:"displayName"`
	} `json:"user"`
	Challenge b64 `json:"challenge"`
	Params    []struct {
		Type string `json:"type"`
		Alg  int64  `json:"alg"`
	} `json:"pubKeyCredParams"`
	Exclude   []descriptor `json:"excludeCredentials"`
	Selection struct {
		Attachment string `json:"authenticatorAttachment"`
		Resident   string `json:"residentKey"`
		RequireRK  bool   `json:"requireResidentKey"`
	} `json:"authenticatorSelection"`
	Extensions struct {
		CredProps bool `json:"credProps"`
	} `json:"extensions"`
}

type getOptions struct {
	RPID      string       `json:"rpId"`
	Challenge b64          `json:"challenge"`
	Allow     []descriptor `json:"allowCredentials"`
}

// The response types follow RegistrationResponseJSON and
// AuthenticationResponseJSON from WebAuthn Level 3.
type credential struct {
	ID         b64            `json:"id"`
	RawID      b64            `json:"rawId"`
	Type       string         `json:"type"`
	Attachment string         `json:"authenticatorAttachment"`
	Response   any            `json:"response"`
	Extensions map[string]any `json:"clientExtensionResults"`
}

type registration struct {
	ClientData  b64      `json:"clientDataJSON"`
	AuthData    b64      `json:"authenticatorData"`
	Attestation b64      `json:"attestationObject"`
	PublicKey   b64      `json:"publicKey"`
	Algorithm   int64    `json:"publicKeyAlgorithm"`
	Transports  []string `json:"transports"`
}

type assertion struct {
	ClientData b64  `json:"clientDataJSON"`
	AuthData   b64  `json:"authenticatorData"`
	Signature  b64  `json:"signature"`
	UserHandle *b64 `json:"userHandle"`
}

// Host answers requests.
type Host struct {
	// Connect opens the session bus. It is only called for valid requests.
	Connect func() (*dbus.Conn, error)
}

// Serve answers one request. The extension starts one host per request, so that
// closing the pipe cancels the request: the host exits, its bus connection goes
// away, and the service closes the dialog.
func (h *Host) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	msg, err := readMessage(in)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { // the extension sends nothing more; this ends when it hangs up
		_, _ = io.Copy(io.Discard, in)
		cancel()
	}()

	var req Request
	var rsp Response
	if err := json.Unmarshal(msg, &req); err != nil {
		rsp.Error = toError(fmt.Errorf("%w: %w", errType, err))
	} else if rsp.Result, err = h.handle(ctx, req); err != nil {
		rsp.Error = toError(err)
	}
	return writeMessage(out, rsp)
}

// errType is a malformed request, a TypeError in the page.
var errType = errors.New("invalid request")

func (h *Host) handle(ctx context.Context, req Request) (any, error) {
	switch req.Command {
	case "info":
		return h.info(ctx)
	case "create":
		return h.create(ctx, req)
	case "get":
		return h.get(ctx, req)
	}
	return nil, fmt.Errorf("%w: unknown command", errType)
}

func (h *Host) info(ctx context.Context) (any, error) {
	info, err := h.call(ctx, "GetInfo")
	if err != nil {
		return nil, err
	}
	return map[string]any{"pinSet": info["pinSet"].Value()}, nil
}

func (h *Host) create(ctx context.Context, req Request) (any, error) {
	var opt createOptions
	if err := json.Unmarshal(req.Options, &opt); err != nil {
		return nil, fmt.Errorf("%w: %w", errType, err)
	}
	if len(opt.Challenge) == 0 || len(opt.User.ID) == 0 || len(opt.User.ID) > 64 {
		return nil, fmt.Errorf("%w: challenge or user ID", errType)
	}
	rpID, err := checkRPID(req.Origin, opt.RP.ID)
	if err != nil {
		return nil, err
	}
	var algs []int64
	for _, p := range opt.Params {
		if p.Type == "public-key" {
			algs = append(algs, p.Alg)
		}
	}
	if len(opt.Params) == 0 {
		algs = []int64{-7, -257} // the default in WebAuthn
	}
	resident := opt.Selection.RequireRK || opt.Selection.Resident == "required" || opt.Selection.Resident == "preferred"
	clientData := encodeClientData("webauthn.create", opt.Challenge, req.Origin)
	hash := sha256.Sum256(clientData)

	out, err := h.call(ctx, "MakeCredential", map[string]any{
		"rpId":            rpID,
		"rpName":          opt.RP.Name,
		"clientDataHash":  hash[:],
		"userId":          []byte(opt.User.ID),
		"userName":        opt.User.Name,
		"userDisplayName": opt.User.DisplayName,
		"residentKey":     resident,
		"algorithms":      algs,
		"excludeList":     ids(opt.Exclude),
	})
	if err != nil {
		return nil, err
	}
	f := fields{in: out}
	id := f.bytes("credentialId")
	c := credential{
		ID: id, RawID: id, Type: "public-key", Attachment: "platform",
		Response: registration{
			ClientData:  clientData,
			AuthData:    f.bytes("authData"),
			Attestation: f.bytes("attestationObject"),
			PublicKey:   f.bytes("publicKey"),
			Algorithm:   -7,
			Transports:  []string{"internal"},
		},
		Extensions: map[string]any{},
	}
	if opt.Extensions.CredProps {
		c.Extensions["credProps"] = map[string]any{"rk": resident}
	}
	return c, f.err
}

func (h *Host) get(ctx context.Context, req Request) (any, error) {
	var opt getOptions
	if err := json.Unmarshal(req.Options, &opt); err != nil {
		return nil, fmt.Errorf("%w: %w", errType, err)
	}
	if len(opt.Challenge) == 0 {
		return nil, fmt.Errorf("%w: challenge", errType)
	}
	rpID, err := checkRPID(req.Origin, opt.RPID)
	if err != nil {
		return nil, err
	}
	allow := ids(opt.Allow)
	if len(opt.Allow) > 0 && len(allow) == 0 {
		// Only unknown credential types. An empty list would mean "any".
		return nil, dbus.Error{Name: dbusapi.Name + ".Error.NoCredentials"}
	}
	clientData := encodeClientData("webauthn.get", opt.Challenge, req.Origin)
	hash := sha256.Sum256(clientData)

	out, err := h.call(ctx, "GetAssertion", map[string]any{
		"rpId":           rpID,
		"clientDataHash": hash[:],
		"allowList":      allow,
	})
	if err != nil {
		return nil, err
	}
	f := fields{in: out}
	id := f.bytes("credentialId")
	a := assertion{ClientData: clientData, AuthData: f.bytes("authData"), Signature: f.bytes("signature")}
	if _, ok := out["userHandle"]; ok {
		u := f.bytes("userHandle")
		a.UserHandle = &u
	}
	return credential{
		ID: id, RawID: id, Type: "public-key", Attachment: "platform",
		Response: a, Extensions: map[string]any{},
	}, f.err
}

func ids(list []descriptor) [][]byte {
	out := [][]byte{}
	for _, d := range list {
		if d.Type == "public-key" {
			out = append(out, d.ID)
		}
	}
	return out
}

// encodeClientData writes the JSON in the exact form WebAuthn prescribes, with
// the members in this order. The extension only serves top-level pages, so a
// request is never cross-origin.
func encodeClientData(typ string, challenge []byte, origin string) []byte {
	quote := func(s string) []byte {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		_ = e.Encode(s) // strings always encode
		return bytes.TrimSuffix(b.Bytes(), []byte("\n"))
	}
	return fmt.Appendf(nil, `{"type":%s,"challenge":%s,"origin":%s,"crossOrigin":false}`,
		quote(typ), quote(base64.RawURLEncoding.EncodeToString(challenge)), quote(origin))
}

func (h *Host) call(ctx context.Context, method string, args ...any) (map[string]dbus.Variant, error) {
	conn, err := h.Connect()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnavailable, err)
	}
	defer func() { _ = conn.Close() }()
	var out map[string]dbus.Variant
	err = conn.Object(dbusapi.Name, dbusapi.Path).
		CallWithContext(ctx, dbusapi.Interface+"."+method, 0, args...).Store(&out)
	return out, err
}

var errUnavailable = errors.New("service not available")

// toError decides what the page sees. WebAuthn wants most failures to look the
// same, as NotAllowedError, so that they tell a site nothing.
func toError(err error) *Error {
	const generic = "The operation either timed out or was not allowed."
	switch {
	case errors.Is(err, errType):
		return &Error{Name: "TypeError", Message: err.Error()}
	case errors.Is(err, errSecurity):
		return &Error{Name: "SecurityError", Message: err.Error()}
	case errors.Is(err, errUnavailable):
		return &Error{Name: "NotAllowedError", Message: generic, Fallback: true}
	}
	var de dbus.Error
	if !errors.As(err, &de) {
		return &Error{Name: "NotAllowedError", Message: generic}
	}
	name, ours := strings.CutPrefix(de.Name, dbusapi.Name+".Error.")
	if !ours { // not running, or we are not an allowed caller
		return &Error{Name: "NotAllowedError", Message: generic, Fallback: true}
	}
	switch name {
	case "CredentialExcluded":
		return &Error{Name: "InvalidStateError", Message: "A passkey for this account already exists on this device."}
	// Another authenticator, such as a security key, may still be able to.
	// Cancelling is how the user says so.
	case "NoCredentials", "NotSupported", "PinNotSet", "Cancelled", "Busy":
		return &Error{Name: "NotAllowedError", Message: generic, Fallback: true}
	}
	return &Error{Name: "NotAllowedError", Message: generic}
}

// fields reads byte strings from an answer and remembers a missing one.
type fields struct {
	in  map[string]dbus.Variant
	err error
}

func (f *fields) bytes(key string) b64 {
	v, ok := f.in[key].Value().([]byte)
	if !ok && f.err == nil {
		f.err = fmt.Errorf("service answer lacks %s", key)
	}
	return v
}

// Native messaging: a 32-bit length in native byte order, then JSON.

func readMessage(r io.Reader) ([]byte, error) {
	var size uint32
	if err := binary.Read(r, binary.NativeEndian, &size); err != nil {
		return nil, err
	}
	if size > maxMessage {
		return nil, fmt.Errorf("message of %d bytes is too long", size)
	}
	msg := make([]byte, size)
	_, err := io.ReadFull(r, msg)
	return msg, err
}

func writeMessage(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(data) > maxMessage {
		return errors.New("answer is too long")
	}
	if err := binary.Write(w, binary.NativeEndian, uint32(len(data))); err != nil { //nolint:gosec // bounded above
		return err
	}
	_, err = w.Write(data)
	return err
}
