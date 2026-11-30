// Command tpm-passkey sets the PIN and tries the authenticator by hand.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"

	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

const usage = `usage:
  tpm-passkey status                      TPM and PIN state
  tpm-passkey pin set|change              set or change the PIN
  tpm-passkey list                        resident credentials
  tpm-passkey create [-rk] RPID USER      create a credential
  tpm-passkey sign RPID [ID [PUBKEY]]     sign in, and check the signature
TPM_PATH selects the TPM: /dev/tpmrm0, unix:<socket> or tcp:<host:port>.
Without it the machine's only TPM is used.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "tpm-passkey:", err)
		os.Exit(1)
	}
}

type app struct {
	tpm   *tpm.TPM
	store *store.Store
	vault *verify.Vault
	user  *verify.User
	auth  *webauthn.Authenticator
}

func setup() (*app, error) {
	dev, err := tpm.New(os.Getenv("TPM_PATH"))
	if err != nil {
		return nil, err
	}
	dir, err := store.DefaultDir()
	if err != nil {
		return nil, err
	}
	st, err := store.Open(dir)
	if err != nil {
		return nil, err
	}
	dialogs, err := verify.FindPinentry()
	if err != nil {
		return nil, err
	}
	vault := verify.NewVault(dev, st)
	user := &verify.User{Dialogs: dialogs, Vault: vault}
	return &app{dev, st, vault, user, webauthn.New(vault, st, user)}, nil
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("no command given")
	}
	a, err := setup()
	if err != nil {
		return err
	}
	switch args[0] {
	case "status":
		return a.status()
	case "pin":
		if len(args) == 2 {
			return a.pin(ctx, args[1])
		}
	case "list":
		return a.list()
	case "create":
		return a.create(ctx, args[1:])
	case "sign":
		if len(args) >= 2 && len(args) <= 4 {
			return a.sign(ctx, args[1:])
		}
	}
	fmt.Fprint(os.Stderr, usage)
	return errors.New("bad arguments")
}

func (a *app) status() error {
	has, err := a.vault.HasPIN()
	if err != nil {
		return err
	}
	l, err := a.vault.Lockout()
	if err != nil {
		return err
	}
	fmt.Printf("TPM:                %s\n", a.tpm.Path())
	fmt.Printf("PIN set:            %v\n", has)
	fmt.Printf("failed PIN tries:   %d of %d (whole TPM)\n", l.Failed, l.Max)
	fmt.Printf("one try returns in: %d s\n", l.Interval)
	return nil
}

func (a *app) pin(ctx context.Context, what string) error {
	ask := func(text string) (string, error) {
		return a.user.Dialogs.AskPIN(ctx, verify.Dialog{Description: text})
	}
	askNew := func() (string, error) {
		first, err := ask("Choose a PIN for your passkeys.")
		if err != nil {
			return "", err
		}
		second, err := ask("Repeat the new PIN.")
		if err == nil && first != second {
			err = errors.New("the PINs differ")
		}
		return first, err
	}
	switch what {
	case "set":
		pin, err := askNew()
		if err != nil {
			return err
		}
		return a.vault.SetPIN(pin)
	case "change":
		old, err := ask("Enter your current PIN.")
		if err != nil {
			return err
		}
		pin, err := askNew()
		if err != nil {
			return err
		}
		return a.vault.ChangePIN(old, pin)
	}
	return errors.New("use: pin set or pin change")
}

func (a *app) list() error {
	creds, err := a.store.List("")
	if err != nil {
		return err
	}
	for _, c := range creds {
		fmt.Printf("%s  %s  %s  %s\n", c.Created.Format("2006-01-02"), c.RPID, c.UserName, b64.EncodeToString(c.ID))
	}
	return nil
}

var b64 = base64.RawURLEncoding

func (a *app) create(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("create", flag.ContinueOnError)
	resident := flags.Bool("rk", false, "store as a resident credential")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 2 {
		return errors.New("use: create [-rk] RPID USER")
	}
	rsp, err := a.auth.MakeCredential(ctx, webauthn.MakeCredentialRequest{
		RPID: flags.Arg(0), UserID: []byte(flags.Arg(1)), UserName: flags.Arg(1),
		ResidentKey: *resident, Algorithms: []int64{webauthn.AlgES256},
	})
	if err != nil {
		return err
	}
	pub, err := x509.MarshalPKIXPublicKey(rsp.PublicKey)
	if err != nil {
		return err
	}
	fmt.Printf("id:     %s\npubkey: %s\n", b64.EncodeToString(rsp.CredentialID), b64.EncodeToString(pub))
	return nil
}

func (a *app) sign(ctx context.Context, args []string) error {
	req := webauthn.GetAssertionRequest{RPID: args[0]}
	if _, err := rand.Read(req.ClientDataHash[:]); err != nil {
		return err
	}
	if len(args) > 1 {
		id, err := b64.DecodeString(args[1])
		if err != nil {
			return err
		}
		req.AllowList = [][]byte{id}
	}
	rsp, err := a.auth.GetAssertion(ctx, req)
	if err != nil {
		return err
	}
	fmt.Printf("id:        %s\nuser:      %s\nsignature: %s\n",
		b64.EncodeToString(rsp.CredentialID), rsp.UserHandle, b64.EncodeToString(rsp.Signature))
	if len(args) < 3 {
		return nil
	}
	der, err := b64.DecodeString(args[2])
	if err != nil {
		return err
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return err
	}
	pub, ok := key.(*ecdsa.PublicKey)
	digest := sha256.Sum256(append(rsp.AuthData, req.ClientDataHash[:]...))
	if !ok || !ecdsa.VerifyASN1(pub, digest[:], rsp.Signature) {
		return errors.New("signature does NOT verify")
	}
	fmt.Println("signature verifies")
	return nil
}
