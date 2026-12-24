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

const usage = `Usage: signet <command>

  status                       show your PIN, passkeys and the TPM at a glance

  pin set                      set your PIN
  pin change                   change your PIN

  convenience on|off           sign in with your face instead of the PIN, for passkeys made for it

  passkey list                 list your passkeys
  passkey create <site> <account> [--discoverable] [--convenience]
                               create a passkey by hand, for a site like example.com
  passkey sign <site> [<id>]   sign in by hand and check the signature
  passkey delete <id>          delete a passkey; <id> comes from passkey list

  user unblock <user>          allow a user to enter their PIN again after too many wrong tries   (sudo)
  user reset <user>            delete a user's PIN and all their passkeys                         (sudo)

  tpm                          check that the TPM is set up safely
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
	client *dbusapi.Client
}

func (a *app) dialogs() (prompt.Pinentry, error) { return prompt.FindPinentry() }

func run(ctx context.Context, args []string) error {
	if len(args) == 0 || slices.Contains([]string{"help", "-h", "--help"}, args[0]) {
		fmt.Print(usage)
		return nil
	}

	// The PIN passes through this process.
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return err
	}

	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return err
	}

	a := &app{client: dbusapi.NewClient(conn)}
	defer func() { _ = a.client.Close() }()

	switch n := len(args); args[0] + " " + arg(args, 1) {
	case "status ":
		return a.status(ctx)
	case "tpm ":
		return a.tpm(ctx)
	case "pin set", "pin change":
		if n == 2 {
			return a.pin(ctx, args[1])
		}
	case "convenience on", "convenience off":
		if n == 2 {
			return a.convenience(ctx, args[1])
		}
	case "passkey list":
		if n == 2 {
			return a.list(ctx)
		}
	case "passkey delete":
		if n == 3 {
			return a.delete(ctx, args[2])
		}
	case "passkey create":
		return a.create(ctx, args[2:])
	case "passkey sign":
		if n >= 3 && n <= 5 {
			return a.sign(ctx, args[2:])
		}
	case "user unblock":
		if n == 3 {
			return a.unblock(ctx, args[2])
		}
	case "user reset":
		if n == 3 {
			return a.reset(ctx, args[2])
		}
	}

	fmt.Fprint(os.Stderr, usage)

	return errors.New("bad arguments")
}

// arg is args[i], or "" past the end.
func arg(args []string, i int) string {
	if i < len(args) {
		return args[i]
	}

	return ""
}

func (a *app) status(ctx context.Context) error {
	info, err := a.client.Info(ctx)
	if err != nil {
		return err
	}

	pin := tpmcheck.Finding{Name: "PIN", Result: tpmcheck.OK, Value: fmt.Sprintf("set, %d wrong PINs left", info.TriesLeft)}
	switch {
	case !info.LockValid:
		pin = tpmcheck.Finding{
			Name: "PIN", Result: tpmcheck.Fail, Value: "no longer valid",
			Why: "Your passkeys cannot be used.", Fix: "sudo signet user reset " + userName(),
		}
	case !info.PINSet:
		pin = tpmcheck.Finding{Name: "PIN", Result: tpmcheck.Warn, Value: "not set", Fix: "signet pin set"}
	case info.Blocked:
		pin = tpmcheck.Finding{
			Name: "PIN", Result: tpmcheck.Fail, Value: "blocked after too many wrong PINs",
			Fix: "sudo signet user unblock " + userName(),
		}
	}

	list, err := a.client.List(ctx)
	if err != nil {
		return err
	}

	f, err := a.client.TPMConfig(ctx)
	if err != nil {
		return err
	}

	tpm := tpmcheck.Finding{Name: "TPM", Result: tpmcheck.OK, Value: "set up safely"}
	switch fails, warns := tpmcheck.Count(tpmcheck.Check(f)); {
	case fails > 0:
		tpm = tpmcheck.Finding{Name: "TPM", Result: tpmcheck.Fail, Value: fmt.Sprintf("%d failed checks", fails), Fix: "signet tpm"}
	case warns > 0:
		tpm = tpmcheck.Finding{Name: "TPM", Result: tpmcheck.Warn, Value: fmt.Sprintf("%d warnings", warns), Fix: "signet tpm"}
	}

	conv := tpmcheck.Finding{Name: "Convenience", Result: tpmcheck.Info, Value: "off: every sign-in takes the PIN"}
	switch {
	case info.Armed:
		conv.Value = "on: your face can replace the PIN"
	case info.Convenience:
		conv.Value = "on, after your next PIN entry"
	}

	tpmcheck.Rows(os.Stdout, []tpmcheck.Finding{
		pin, conv,
		{Name: "Passkeys", Result: tpmcheck.Info, Value: strconv.Itoa(len(list))},
		tpm,
	}, colorful())

	return nil
}

// userName is the caller's login name, for commands an administrator runs for them.
func userName() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}

	return "USER"
}

// colorful reports whether to color the output: on a terminal, unless NO_COLOR is set.
func colorful() bool {
	_, err := unix.IoctlGetTermios(int(os.Stdout.Fd()), unix.TCGETS)
	return err == nil && os.Getenv("NO_COLOR") == ""
}

// lockHint tells a user whose PIN lock can never be used again how to start over.
func lockHint() string {
	return "the PIN lock is no longer valid and your passkeys cannot be used; an administrator must run: sudo signet user reset " + userName()
}

func (a *app) tpm(ctx context.Context) error {
	f, err := a.client.TPMConfig(ctx)
	if err != nil {
		return err
	}

	if tpmcheck.Print(os.Stdout, tpmcheck.Check(f), colorful()) {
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

		return a.client.SetPIN(ctx, pin)
	case "change":
		old, err := dialogs.AskPIN(ctx, prompt.Dialog{Description: "Enter your current PIN."})
		if err != nil {
			return err
		}

		pin, err := prompt.NewPIN(ctx, dialogs)
		if err != nil {
			return err
		}

		return a.client.ChangePIN(ctx, old, pin)
	}

	return nil
}

func (a *app) convenience(ctx context.Context, what string) error {
	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}

	err = prompt.Verify(ctx, dialogs, prompt.Ceremony{Convenience: what}, func(pin string) error {
		return a.client.SetConvenience(ctx, what == "on", pin)
	})
	if err != nil {
		return err
	}

	fmt.Println("convenience is " + what)
	if what == "on" {
		fmt.Println("It works for passkeys you make from now on as \"PIN or face\". While it is on, any program\n" +
			"running as you can sign in with those passkeys when you are in front of the camera.")
	}

	return nil
}

func (a *app) list(ctx context.Context) error {
	list, err := a.client.List(ctx)
	if err != nil {
		return err
	}

	if len(list) == 0 {
		fmt.Println("no passkeys")
		return nil
	}

	// Errors come back from Flush: the writer only buffers.
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "CREATED\tSITE\tACCOUNT\tMETHOD\tID")
	for _, c := range list {
		method := "PIN"
		if c.Convenience {
			method = "PIN or face"
		}

		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Created.Format("2006-01-02"), prompt.Clean(c.RPID), prompt.Clean(c.UserName), method, b64.EncodeToString(c.CredentialID))
	}

	return w.Flush()
}

var b64 = base64.RawURLEncoding

func (a *app) delete(ctx context.Context, arg string) error {
	id, err := b64.DecodeString(arg)
	if err != nil {
		return err
	}

	list, err := a.client.List(ctx)
	if err != nil {
		return err
	}

	i := slices.IndexFunc(list, func(c dbusapi.Credential) bool { return bytes.Equal(c.CredentialID, id) })
	if i < 0 {
		return errors.New("no passkey with this ID; see signet passkey list")
	}

	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}

	c := list[i]
	err = prompt.Verify(ctx, dialogs, prompt.Ceremony{Delete: true, RPID: c.RPID, Account: c.UserName}, func(pin string) error {
		return a.client.DeleteCredential(ctx, id, pin)
	})
	if err == nil {
		fmt.Printf("deleted: %s  %s\n", c.RPID, c.UserName)
	}

	return err
}

func (a *app) create(ctx context.Context, args []string) error {
	resident, convenient := slices.Contains(args, "--discoverable"), slices.Contains(args, "--convenience")
	args = slices.DeleteFunc(args, func(s string) bool { return s == "--discoverable" || s == "--convenience" })
	if len(args) != 2 {
		return errors.New("use: signet passkey create <site> <account> [--discoverable] [--convenience]")
	}

	if convenient { // before a PIN is typed for nothing
		if info, err := a.client.Info(ctx); err != nil || !info.Convenience {
			return errors.Join(err, errors.New("convenience is off; turn it on first: signet convenience on"))
		}
	}

	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}

	request := dbusapi.MakeCredentialRequest{
		RPID: args[0], ClientDataHash: make([]byte, 32), UserID: []byte(args[1]), UserName: args[1],
		ResidentKey: resident, Algorithms: []int64{-7}, // ES256
		Convenience: convenient,
	}
	var reg *dbusapi.Registration
	err = prompt.Verify(ctx, dialogs, prompt.Ceremony{Register: true, RPID: args[0], Account: args[1]}, func(pin string) (err error) {
		reg, err = a.client.MakeCredential(ctx, request, pin)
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

	found, err := a.client.Find(ctx, rpID, allow)
	if err != nil {
		return err
	}

	if len(found) == 0 {
		return errors.New("no passkey for this site")
	}

	if len(found) > 1 {
		w := tabwriter.NewWriter(os.Stderr, 0, 0, 2, ' ', 0)
		_, _ = fmt.Fprintln(w, "ACCOUNT\tID")
		for _, f := range found {
			_, _ = fmt.Fprintf(w, "%s\t%s\n", prompt.Clean(f.Name), b64.EncodeToString(f.CredentialID))
		}

		_ = w.Flush()

		return errors.New("several passkeys for this site; name one: signet passkey sign <site> <id>")
	}

	dialogs, err := a.dialogs()
	if err != nil {
		return err
	}

	var hash [32]byte
	if _, err := rand.Read(hash[:]); err != nil {
		return err
	}

	request := dbusapi.GetAssertionRequest{RPID: rpID, ClientDataHash: hash[:], CredentialID: found[0].CredentialID}
	var got *dbusapi.Assertion
	if found[0].Biometric {
		fmt.Fprintln(os.Stderr, "Look at the camera.")
		if got, err = a.client.GetAssertionWithoutPIN(ctx, request); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}

			fmt.Fprintln(os.Stderr, "That did not work. Enter your PIN.")
			got = nil
		}
	}

	if got == nil {
		err = prompt.Verify(ctx, dialogs, prompt.Ceremony{RPID: rpID, Account: found[0].Name}, func(pin string) (err error) {
			got, err = a.client.GetAssertion(ctx, request, pin)
			return err
		})
		if err != nil {
			return err
		}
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

	return a.client.Unblock(ctx, uid)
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

	if err := a.client.Reset(ctx, uid); err != nil {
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
