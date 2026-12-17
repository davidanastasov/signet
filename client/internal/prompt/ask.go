// Package prompt asks the person at the machine, with pinentry dialogs. It runs
// in the user's session (native host, command line tool), never in the service,
// which cannot open windows on a user's desktop.
package prompt

import (
	"context"
	"errors"
	"fmt"

	"davidanastasov.com/signet/dbusapi"
)

// maxTries is how often one ceremony asks for the PIN. The limits that count are
// the service's and the TPM's; this only keeps one request from using them up.
const maxTries = 3

// Ceremony is what the user is asked to approve.
type Ceremony struct {
	Register bool
	Delete   bool
	RPID     string
	Account  string // may be empty
}

// Verify asks for the PIN and passes it to try, again while try returns
// dbusapi.WrongPIN, at most three times. It returns try's last error.
func Verify(ctx context.Context, dialogs Pinentry, c Ceremony, try func(pin string) error) error {
	verb, button := "Sign in to", "Sign in"
	if c.Register {
		verb, button = "Create a passkey for", "Create"
	}
	if c.Delete {
		verb, button = "Delete your passkey for", "Delete"
	}
	// The site comes first and alone on its line: it is what the user must check.
	d := Dialog{Description: fmt.Sprintf("%s\n%s", verb, clean(c.RPID)), OK: button}
	if c.Account != "" {
		d.Description += "\nAccount: " + clean(c.Account)
	}
	var last error = dbusapi.WrongPIN{Left: -1}
	for range maxTries {
		pin, err := dialogs.AskPIN(ctx, d)
		if err != nil {
			return err
		}
		if pin == "" {
			// Not worth one of the limited attempts.
			d.Error = "Enter your PIN."
			continue
		}
		last = try(pin)
		var wrong dbusapi.WrongPIN
		if !errors.As(last, &wrong) {
			return last
		}
		d.Error = "Wrong PIN."
		if wrong.Left >= 0 {
			d.Error = fmt.Sprintf("Wrong PIN. %d attempts left.", wrong.Left)
		}
		if wrong.Left == 0 {
			return last
		}
	}
	return last
}

// Choose asks which account to use and returns its index. It offers one account
// at a time, which needs nothing beyond pinentry.
func Choose(ctx context.Context, dialogs Pinentry, rpID string, accounts []string) (int, error) {
	if len(accounts) == 1 { // nothing to choose
		return 0, nil
	}
	for i, account := range accounts {
		if account == "" {
			account = "(no name)"
		}
		d := Dialog{
			Description: fmt.Sprintf("Sign in to\n%s\nAccount: %s (%d of %d)", clean(rpID), clean(account), i+1, len(accounts)),
			OK:          "Use this account",
			NotOK:       "Next",
		}
		if i == len(accounts)-1 {
			d.NotOK = ""
		}
		yes, err := dialogs.Confirm(ctx, d)
		if err != nil {
			return 0, err
		}
		if yes {
			return i, nil
		}
	}
	return 0, ErrCancelled
}

// NewPIN asks for a new PIN twice.
func NewPIN(ctx context.Context, dialogs Pinentry) (string, error) {
	first, err := dialogs.AskPIN(ctx, Dialog{Description: "Choose a PIN for your passkeys."})
	if err != nil {
		return "", err
	}
	second, err := dialogs.AskPIN(ctx, Dialog{Description: "Repeat the new PIN."})
	if err == nil && first != second {
		err = errors.New("the PINs differ")
	}
	return first, err
}
