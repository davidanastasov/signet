package nativehost

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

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
	Command string          `json:"command"` // create, get, conditional (a get for autofill) or info
	Origin  string          `json:"origin"`
	Options json.RawMessage `json:"options"`
}

// Response is the answer: a result or an error.
type Response struct {
	Result any    `json:"result,omitempty"`
	Error  *Error `json:"error,omitempty"`
}

// Question is a message to the extension before the answer. Choose opens the
// extension's window and Close closes it. Offer is Choose for a conditional request: it
// waits until the user opens it, and can be answered again. Related asks which origins
// an RP ID lists as related. One field is set.
type Question struct {
	Choose  *ChooseRequest  `json:"choose,omitempty"`
	Offer   *ChooseRequest  `json:"offer,omitempty"`
	Related *RelatedRequest `json:"related,omitempty"`
	Close   bool            `json:"close,omitempty"`
}

type RelatedRequest struct {
	RPID string `json:"rpId"`
}

type ChooseRequest struct {
	RPID     string          `json:"rpId"`
	RPName   string          `json:"rpName,omitempty"`
	Site     string          `json:"site,omitempty"` // the page's, if it is only related to the RP ID
	Accounts []ChooseAccount `json:"accounts"`
	// Create asks how the new passkey may be used, instead of which account to use.
	Create bool `json:"create,omitempty"`
	// Checking means the only account's biometric check is running already.
	Checking bool `json:"checking,omitempty"`
}

type ChooseAccount struct {
	UserName    string `json:"userName"`
	DisplayName string `json:"displayName"`
	Biometric   bool   `json:"biometric,omitempty"` // can sign in without the PIN now
}

// Ways to sign in, or for a new passkey the most convenient one it allows.
const (
	methodPIN       = "pin"
	methodBiometric = "biometric"
)

// Answer is an index into Accounts, or null when the user closed the window,
// and a method. After "biometric" the window stays open during the check, and a
// second answer may switch to the PIN. To Related it is only Origins, null when
// there is no usable list.
type Answer struct {
	Choice  *int     `json:"choice"`
	Method  string   `json:"method"`
	Back    bool     `json:"back"` // during a face check: stop it and wait for another choice
	Origins []string `json:"origins"`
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
		Resident  string `json:"residentKey"`
		RequireRK bool   `json:"requireResidentKey"`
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
