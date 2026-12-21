// Command signet sets the PIN and tries the authenticator by hand. It is a
// client of the service and touches neither the TPM nor the state itself.
package main

import (
	"bufio"
	"bytes"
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
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"davidanastasov.com/signet/dbusapi"
	"github.com/godbus/dbus/v5"
	"golang.org/x/sys/unix"

	"davidanastasov.com/signet/client/internal/prompt"
	"davidanastasov.com/signet/client/internal/tpmcheck"
)

const usage = `usage:
  signet status                      PIN state
  signet tpm                         check how the TPM is set up; exits 1 if a check fails
  signet pin set|change              set or change the PIN
  signet list                        your passkeys
  signet create [-rk] RPID USER      create a credential
  signet sign RPID [ID [PUBKEY]]     sign in, and check the signature
  signet delete ID                   delete a passkey (ID from signet list)
  signet unblock USER                (root) allow PIN entry again after too many wrong PINs
  signet reset USER                  (root) delete the PIN and every passkey of USER
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		if dbusapi.ErrorName(err) == "LockInvalid" {
			err = errors.New(lockHint())
		}
		fmt.Fprintln(os.Stderr, "signet:", err)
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
	case "tpm":
		if len(args) == 1 {
			return a.tpm(ctx)
		}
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
	case "delete":
		if len(args) == 2 {
			return a.delete(ctx, args[1])
		}
	case "unblock":
		if len(args) == 2 {
			return a.unblock(ctx, args[1])
		}
	case "reset":
		if len(args) == 2 {
			return a.reset(ctx, args[1])
		}
	}
	fmt.Fprint(os.Stderr, usage)
	return errors.New("bad arguments")
}

func (a *app) status(ctx context.Context) error {
	info, err := a.c.Info(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("PIN set:            %v\n", info.PINSet)
	fmt.Printf("blocked:            %v\n", info.Blocked)
	fmt.Printf("wrong PINs allowed: %v\n", info.TriesLeft)
	if !info.LockValid {
		fmt.Printf("PIN lock:           invalid: %s\n", lockHint())
	}
	return nil
}

// lockHint tells a user whose PIN lock can never be used again how to start over.
func lockHint() string {
	name := "USER"
	if u, err := user.Current(); err == nil {
		name = u.Username
	}
	return "the PIN lock is no longer valid and your passkeys cannot be used; an administrator must run: sudo signet reset " + name
}

func (a *app) tpm(ctx context.Context) error {
	f, err := a.c.TPMConfig(ctx)
	if err != nil {
		return err
	}
	_, err = unix.IoctlGetTermios(int(os.Stdout.Fd()), unix.TCGETS) //nolint:gosec // descriptors fit
	color := err == nil && os.Getenv("NO_COLOR") == ""
	if tpmcheck.Print(os.Stdout, tpmcheck.Check(f), color) {
		return errors.New("a TPM check failed")
	}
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
		return a.c.SetPIN(ctx, pin)
	case "change":
		old, err := dialogs.AskPIN(ctx, prompt.Dialog{Description: "Enter your current PIN."})
		if err != nil {
			return err
		}
		pin, err := prompt.NewPIN(ctx, dialogs)
		if err != nil {
			return err
		}
		return a.c.ChangePIN(ctx, old, pin)
	}
	return errors.New("use: pin set or pin change")
}

func (a *app) list(ctx context.Context) error {
	list, err := a.c.List(ctx)
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Println("no passkeys")
		return nil
	}
	// Errors come back from Flush: the writer only buffers.
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "CREATED\tSITE\tACCOUNT\tID")
	for _, c := range list {
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", c.Created.Format("2006-01-02"), prompt.Clean(c.RPID), prompt.Clean(c.UserName), b64.EncodeToString(c.CredentialID))
	}
	return w.Flush()
}

var b64 = base64.RawURLEncoding

func (a *app) delete(ctx context.Context, arg string) error {
	id, err := b64.DecodeString(arg)
	if err != nil {
		return err
	}
	list, err := a.c.List(ctx)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(list, func(c dbusapi.Credential) bool { return bytes.Equal(c.CredentialID, id) })
	if i < 0 {
		return errors.New("no passkey with this ID; see signet list")
	}
	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}
	c := list[i]
	err = prompt.Verify(ctx, dialogs, prompt.Ceremony{Delete: true, RPID: c.RPID, Account: c.UserName}, func(pin string) error {
		return a.c.DeleteCredential(ctx, id, pin)
	})
	if err == nil {
		fmt.Printf("deleted: %s  %s\n", c.RPID, c.UserName)
	}
	return err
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
	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}
	request := dbusapi.MakeCredentialRequest{
		RPID: flags.Arg(0), ClientDataHash: make([]byte, 32), UserID: []byte(flags.Arg(1)), UserName: flags.Arg(1),
		ResidentKey: *resident, Algorithms: []int64{-7}, // ES256
	}
	var reg *dbusapi.Registration
	err = prompt.Verify(ctx, dialogs, prompt.Ceremony{Register: true, RPID: flags.Arg(0), Account: flags.Arg(1)}, func(pin string) (err error) {
		reg, err = a.c.MakeCredential(ctx, request, pin)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("id:     %s\npubkey: %s\n", b64.EncodeToString(reg.CredentialID), b64.EncodeToString(reg.PublicKey))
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
	found, err := a.c.Find(ctx, rpID, allow)
	if err != nil {
		return err
	}
	if len(found) == 0 {
		return errors.New("no passkey for this site")
	}
	names := make([]string, len(found))
	for i, f := range found {
		names[i] = f.Name
	}
	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}
	choice, err := prompt.Choose(ctx, dialogs, rpID, names)
	if err != nil {
		return err
	}
	var hash [32]byte
	if _, err := rand.Read(hash[:]); err != nil {
		return err
	}
	request := dbusapi.GetAssertionRequest{RPID: rpID, ClientDataHash: hash[:], CredentialID: found[choice].CredentialID}
	var got *dbusapi.Assertion
	err = prompt.Verify(ctx, dialogs, prompt.Ceremony{RPID: rpID, Account: names[choice]}, func(pin string) (err error) {
		got, err = a.c.GetAssertion(ctx, request, pin)
		return err
	})
	if err != nil {
		return err
	}
	fmt.Printf("id:        %s\nuser:      %s\nsignature: %s\n", b64.EncodeToString(got.CredentialID), got.UserHandle, b64.EncodeToString(got.Signature))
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
	digest := sha256.Sum256(append(got.AuthData, hash[:]...))
	if !ok || !ecdsa.VerifyASN1(pub, digest[:], got.Signature) {
		return errors.New("signature does NOT verify")
	}
	fmt.Println("signature verifies")
	return nil
}

func (a *app) unblock(ctx context.Context, name string) error {
	uid, err := lookupUID(name)
	if err != nil {
		return err
	}
	return a.c.Unblock(ctx, uid)
}

// reset asks on the terminal, because root may have no desktop for a dialog.
func (a *app) reset(ctx context.Context, name string) error {
	uid, err := lookupUID(name)
	if err != nil {
		return err
	}
	fmt.Printf("This deletes the PIN and every passkey of %s (uid %d). Sites are not told.\nType yes to go on: ", name, uid)
	answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
	if strings.TrimSpace(answer) != "yes" {
		return errors.New("not reset")
	}
	if err := a.c.Reset(ctx, uid); err != nil {
		return err
	}
	fmt.Println("reset; the user can set a new PIN")
	return nil
}

func lookupUID(name string) (uint32, error) {
	uid, err := strconv.ParseUint(name, 10, 32)
	if err != nil {
		u, err := user.Lookup(name)
		if err != nil {
			return 0, err
		}
		if uid, err = strconv.ParseUint(u.Uid, 10, 32); err != nil {
			return 0, err
		}
	}
	return uint32(uid), nil
}
