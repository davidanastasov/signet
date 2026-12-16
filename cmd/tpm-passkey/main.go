// Command tpm-passkey sets the PIN and tries the authenticator by hand. It is a
// client of the service and touches neither the TPM nor the state itself.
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
	"os/user"
	"strconv"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"github.com/davidanastasov/tpm-passkey/internal/dbusapi"
	"github.com/davidanastasov/tpm-passkey/internal/prompt"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

const usage = `usage:
  tpm-passkey status                      PIN state
  tpm-passkey pin set|change              set or change the PIN
  tpm-passkey list                        your passkeys
  tpm-passkey create [-rk] RPID USER      create a credential
  tpm-passkey sign RPID [ID [PUBKEY]]     sign in, and check the signature
  tpm-passkey unblock USER                (root) allow PIN entry again after too many wrong PINs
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
	c *dbusapi.Client
}

func (a *app) dialogs() (prompt.Pinentry, error) { return prompt.FindPinentry() }

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return errors.New("no command given")
	}
	// The PIN passes through this process.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}
	a := &app{dbusapi.NewClient(conn)}
	defer func() { _ = a.c.Close() }()

	switch args[0] {
	case "status":
		return a.status(ctx)
	case "pin":
		if len(args) == 2 {
			return a.pin(ctx, args[1])
		}
	case "list":
		return a.list(ctx)
	case "create":
		return a.create(ctx, args[1:])
	case "sign":
		if len(args) >= 2 && len(args) <= 4 {
			return a.sign(ctx, args[1:])
		}
	case "unblock":
		if len(args) == 2 {
			return a.unblock(ctx, args[1])
		}
	}
	fmt.Fprint(os.Stderr, usage)
	return errors.New("bad arguments")
}

func (a *app) status(ctx context.Context) error {
	var info map[string]dbus.Variant
	if err := a.c.Call(ctx, "GetInfo", &info); err != nil {
		return err
	}
	fmt.Printf("PIN set:            %v\n", info["pinSet"].Value())
	fmt.Printf("blocked:            %v\n", info["blocked"].Value())
	fmt.Printf("wrong PINs allowed: %v\n", info["triesLeft"].Value())
	return nil
}

func (a *app) pin(ctx context.Context, what string) error {
	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}
	switch what {
	case "set":
		pin, err := prompt.NewPIN(ctx, dialogs)
		if err != nil {
			return err
		}
		return a.c.CallWithPINs(ctx, "SetPIN", nil, nil, pin)
	case "change":
		old, err := dialogs.AskPIN(ctx, prompt.Dialog{Description: "Enter your current PIN."})
		if err != nil {
			return err
		}
		pin, err := prompt.NewPIN(ctx, dialogs)
		if err != nil {
			return err
		}
		return a.c.CallWithPINs(ctx, "ChangePIN", nil, nil, old, pin)
	}
	return errors.New("use: pin set or pin change")
}

func (a *app) list(ctx context.Context) error {
	var list []map[string]dbus.Variant
	if err := a.c.Call(ctx, "ListCredentials", &list); err != nil {
		return err
	}
	for _, c := range list {
		created, _ := c["created"].Value().(int64)
		id, _ := c["credentialId"].Value().([]byte)
		fmt.Printf("%s  %v  %v  %s\n", time.Unix(created, 0).Format("2006-01-02"),
			c["rpId"].Value(), c["userName"].Value(), b64.EncodeToString(id))
	}
	return nil
}

var b64 = base64.RawURLEncoding

// verify asks for the PIN until the service accepts it.
func (a *app) verify(ctx context.Context, c prompt.Ceremony, call func(pin string) error) error {
	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}
	return prompt.Verify(ctx, dialogs, c, func(pin string) error {
		err := call(pin)
		if dbusapi.ErrorName(err) != "PinInvalid" {
			return err
		}
		var info map[string]dbus.Variant
		left := -1
		if a.c.Call(ctx, "GetInfo", &info) == nil {
			if n, ok := info["triesLeft"].Value().(uint32); ok {
				left = int(n)
			}
		}
		return prompt.WrongPIN{Left: left}
	})
}

func (a *app) create(ctx context.Context, args []string) error {
	flags := flag.NewFlagSet("create", flag.ContinueOnError)
	resident := flags.Bool("rk", false, "store as a resident credential")
	if err := flags.Parse(args); err != nil {
		return err
	}
	if flags.NArg() != 2 {
		return errors.New("use: create [-rk] RPID USER")
	}
	request := map[string]any{
		"rpId": flags.Arg(0), "clientDataHash": make([]byte, 32),
		"userId": []byte(flags.Arg(1)), "userName": flags.Arg(1),
		"residentKey": *resident, "algorithms": []int64{webauthn.AlgES256},
	}
	var out map[string]dbus.Variant
	err := a.verify(ctx, prompt.Ceremony{Register: true, RPID: flags.Arg(0), Account: flags.Arg(1)}, func(pin string) error {
		return a.c.CallWithPINs(ctx, "MakeCredential", &out, []any{request}, pin)
	})
	if err != nil {
		return err
	}
	id, _ := out["credentialId"].Value().([]byte)
	pub, _ := out["publicKey"].Value().([]byte)
	fmt.Printf("id:     %s\npubkey: %s\n", b64.EncodeToString(id), b64.EncodeToString(pub))
	return nil
}

func (a *app) sign(ctx context.Context, args []string) error {
	rpID := args[0]
	allow := [][]byte{}
	if len(args) > 1 {
		id, err := b64.DecodeString(args[1])
		if err != nil {
			return err
		}
		allow = append(allow, id)
	}
	var found []map[string]dbus.Variant
	if err := a.c.Call(ctx, "FindCredentials", &found, rpID, allow); err != nil {
		return err
	}
	if len(found) == 0 {
		return errors.New("no passkey for this site")
	}
	choice := 0
	names := make([]string, len(found))
	for i, f := range found {
		names[i], _ = f["account"].Value().(string)
	}
	if len(found) > 1 {
		dialogs, err := a.dialogs()
		if err != nil {
			return err
		}
		if choice, err = prompt.Choose(ctx, dialogs, rpID, names); err != nil {
			return err
		}
	}
	var hash [32]byte
	if _, err := rand.Read(hash[:]); err != nil {
		return err
	}
	request := map[string]any{"rpId": rpID, "clientDataHash": hash[:], "credentialId": found[choice]["credentialId"].Value()}
	var out map[string]dbus.Variant
	err := a.verify(ctx, prompt.Ceremony{RPID: rpID, Account: names[choice]}, func(pin string) error {
		return a.c.CallWithPINs(ctx, "GetAssertion", &out, []any{request}, pin)
	})
	if err != nil {
		return err
	}
	id, _ := out["credentialId"].Value().([]byte)
	authData, _ := out["authData"].Value().([]byte)
	signature, _ := out["signature"].Value().([]byte)
	userHandle, _ := out["userHandle"].Value().([]byte)
	fmt.Printf("id:        %s\nuser:      %s\nsignature: %s\n", b64.EncodeToString(id), userHandle, b64.EncodeToString(signature))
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
	digest := sha256.Sum256(append(authData, hash[:]...))
	if !ok || !ecdsa.VerifyASN1(pub, digest[:], signature) {
		return errors.New("signature does NOT verify")
	}
	fmt.Println("signature verifies")
	return nil
}

func (a *app) unblock(ctx context.Context, name string) error {
	uid, err := strconv.ParseUint(name, 10, 32)
	if err != nil {
		u, err := user.Lookup(name)
		if err != nil {
			return err
		}
		if uid, err = strconv.ParseUint(u.Uid, 10, 32); err != nil {
			return err
		}
	}
	return a.c.Call(ctx, "Unblock", nil, uint32(uid))
}
