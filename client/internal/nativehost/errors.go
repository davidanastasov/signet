package nativehost

import (
	"context"
	"errors"
	"strings"

	"davidanastasov.com/signet/dbusapi"
	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/client/internal/prompt"
)

// errType is a malformed request, a TypeError in the page.
var errType = errors.New("invalid request")

// Reasons to hand a request back to the browser's own WebAuthn, where another
// authenticator, such as a security key, may still be able to help.
var (
	errUnavailable   = errors.New("service not available")
	errNoPIN         = errors.New("no PIN is set")
	errBlocked       = errors.New("blocked after too many wrong PINs")
	errNoCredentials = errors.New("no passkey for this site here")
	errAlgorithm     = errors.New("none of the site's algorithms is supported")
)

// toError decides what the page sees. WebAuthn wants most failures to look the
// same, as NotAllowedError, so that they tell a site nothing.
func toError(err error) *Error {
	const generic = "The operation either timed out or was not allowed."
	switch {
	case errors.Is(err, errType):
		return &Error{Name: "TypeError", Message: err.Error()}
	// The browser may know more, such as a list of related origins we could not fetch.
	case errors.Is(err, errSecurity):
		return &Error{Name: "SecurityError", Message: err.Error(), Fallback: true}
	// Cancelling is how the user says "use something else".
	case errors.Is(err, errUnavailable), errors.Is(err, errNoPIN), errors.Is(err, errBlocked),
		errors.Is(err, errNoCredentials), errors.Is(err, errAlgorithm), errors.Is(err, prompt.ErrCancelled),
		errors.Is(err, context.Canceled):
		return &Error{Name: "NotAllowedError", Message: generic, Fallback: true}
	}

	var de dbus.Error
	if !errors.As(err, &de) {
		return &Error{Name: "NotAllowedError", Message: generic}
	}

	name, ours := strings.CutPrefix(de.Name, dbusapi.ErrorPrefix)
	if !ours { // not running, or not installed
		return &Error{Name: "NotAllowedError", Message: generic, Fallback: true}
	}

	switch name {
	case "CredentialExcluded":
		return &Error{Name: "InvalidStateError", Message: "A passkey for this account already exists on this device."}
	case "NoCredentials", "NotSupported", "PinNotSet", "Blocked", "PinBlocked", "LockInvalid":
		return &Error{Name: "NotAllowedError", Message: generic, Fallback: true}
	}

	return &Error{Name: "NotAllowedError", Message: generic}
}
