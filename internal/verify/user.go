package verify

import (
	"context"
	"errors"
	"fmt"

	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

// maxTries is how often one ceremony asks for the PIN. The TPM's own limit is
// shared by everything on the machine, so one ceremony must not use it up.
const maxTries = 3

// User asks the person at the machine, using pinentry dialogs.
//
// There is no verification cache: every ceremony asks again. The TPM would not
// sign from a cached answer anyway, because the PIN is part of each signature's
// authorization.
type User struct {
	Dialogs Pinentry
	Vault   *Vault
}

var _ webauthn.User = (*User)(nil)

// Verify implements webauthn.User.
func (u *User) Verify(ctx context.Context, p webauthn.Prompt, use func(string) error) error {
	if has, err := u.Vault.HasPIN(); err != nil || !has {
		return errors.Join(err, ErrNoPIN)
	}
	verb, button := "Sign in to", "Sign in"
	if p.Operation == webauthn.Register {
		verb, button = "Create a passkey for", "Create"
	}
	// The site comes first and alone on its line: it is what the user must check.
	d := Dialog{Description: fmt.Sprintf("%s\n%s", verb, clean(p.RPID)), OK: button}
	if p.Account != "" {
		d.Description += "\nAccount: " + clean(p.Account)
	}
	for range maxTries {
		pin, err := u.Dialogs.AskPIN(ctx, d)
		if err != nil {
			return err
		}
		if pin == "" {
			// Not worth one of the TPM's limited attempts.
			d.Error = "Enter your PIN."
			continue
		}
		err = use(pin)
		if !errors.Is(err, tpm.ErrWrongPIN) {
			return err
		}
		d.Error = "Wrong PIN."
		if l, err := u.Vault.Lockout(); err == nil {
			d.Error = fmt.Sprintf("Wrong PIN. %d attempts left before the TPM locks.", l.Remaining())
		}
	}
	return tpm.ErrWrongPIN
}

// Choose implements webauthn.User. It offers one account at a time, which needs
// nothing beyond pinentry.
func (u *User) Choose(ctx context.Context, rpID string, accounts []string) (int, error) {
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
		yes, err := u.Dialogs.Confirm(ctx, d)
		if err != nil {
			return 0, err
		}
		if yes {
			return i, nil
		}
	}
	return 0, ErrCancelled
}
