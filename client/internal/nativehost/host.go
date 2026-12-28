// Package nativehost is the browser side of the service: it takes WebAuthn
// requests from the extension, does the client part of WebAuthn (origin check
// and client data), asks the user, and calls the D-Bus service.
package nativehost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"davidanastasov.com/signet/dbusapi"
	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/client/internal/prompt"
)

// maxMessage bounds what we read from the extension.
const maxMessage = 1 << 20

// Host answers requests.
type Host struct {
	// Connect opens the system bus. It is only called for valid requests.
	Connect func() (*dbus.Conn, error)
	// Dialogs finds the PIN dialog program. It is only called when a dialog is
	// needed.
	Dialogs func() (prompt.Pinentry, error)
}

// Serve answers one request. The extension starts one host per request, so that
// closing the pipe cancels the request: the context ends, which closes the
// dialog, and the host exits.
func (h *Host) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	msg, err := readMessage(in)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The only later messages are answers to a question of ours; this ends when the extension hangs up.
	replies := make(chan []byte, 1)
	go func() {
		defer cancel()
		for {
			m, err := readMessage(in)
			if err != nil {
				return
			}

			select {
			case replies <- m:
			default:
			}
		}
	}()
	ext := extension{out: out, replies: replies}

	var req Request
	var rsp Response
	if err := json.Unmarshal(msg, &req); err != nil {
		rsp.Error = toError(fmt.Errorf("%w: %w", errType, err))
	} else if rsp.Result, err = h.handle(ctx, req, ext); err != nil {
		rsp.Error = toError(err)
	}

	return writeMessage(out, rsp)
}

// extension is the other end of the port, for questions before the answer.
type extension struct {
	out     io.Writer
	replies <-chan []byte
}

func (e extension) ask(ctx context.Context, q Question) (Answer, error) {
	if err := writeMessage(e.out, q); err != nil {
		return Answer{}, err
	}

	return e.answer(ctx)
}

func (e extension) answer(ctx context.Context) (a Answer, err error) {
	select {
	case m := <-e.replies:
		if err := json.Unmarshal(m, &a); err != nil {
			return a, fmt.Errorf("%w: %w", errType, err)
		}

		return a, nil
	case <-ctx.Done():
		return a, ctx.Err()
	}
}

// account returns the answer's index into n accounts. It takes the results of ask or answer.
func account(n int, a Answer, err error) (int, error) {
	if err != nil {
		return 0, err
	}

	if a.Choice == nil {
		return 0, prompt.ErrCancelled
	}

	if *a.Choice < 0 || *a.Choice >= n {
		return 0, fmt.Errorf("%w: no account %d", errType, *a.Choice)
	}

	return *a.Choice, nil
}

// allowedRPID returns the RP ID the page may use. If the page may use it only
// because the RP ID's own site lists it as related, site names the page, to be
// shown to the user.
func allowedRPID(ctx context.Context, ext extension, origin, rpID string) (id, site string, err error) {
	id, err = checkRPID(origin, rpID)
	if !errors.Is(err, errOtherSite) {
		return id, "", err
	}

	a, err := ext.ask(ctx, Question{Related: &RelatedRequest{RPID: rpID}})
	if err != nil || !isRelated(origin, a.Origins) {
		return "", "", errSecurity
	}

	return rpID, strings.TrimPrefix(origin, "https://"), nil
}

func (h *Host) handle(ctx context.Context, req Request, ext extension) (any, error) {
	switch req.Command {
	case "info":
		return h.info(ctx)
	case "create":
		return h.create(ctx, req, ext)
	case "get", "conditional":
		return h.get(ctx, req, ext)
	}

	return nil, fmt.Errorf("%w: unknown command", errType)
}

func (h *Host) info(ctx context.Context) (any, error) {
	c, err := h.client()
	if err != nil {
		return nil, err
	}

	defer func() { _ = c.Close() }()
	info, err := c.Info(ctx)
	if err != nil {
		return nil, err
	}

	return map[string]any{"pinSet": info.PINSet}, nil
}

func (h *Host) create(ctx context.Context, req Request, ext extension) (any, error) {
	var opt createOptions
	if err := json.Unmarshal(req.Options, &opt); err != nil {
		return nil, fmt.Errorf("%w: %w", errType, err)
	}

	if len(opt.Challenge) == 0 || len(opt.User.ID) == 0 || len(opt.User.ID) > 64 {
		return nil, fmt.Errorf("%w: challenge or user ID", errType)
	}

	rpID, site, err := allowedRPID(ctx, ext, req.Origin, opt.RP.ID)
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

	c, err := h.client()
	if err != nil {
		return nil, err
	}

	defer func() { _ = c.Close() }()
	info, err := c.Info(ctx)
	if err != nil {
		return nil, err
	}

	if !info.PINSet {
		return nil, errNoPIN
	}

	if info.Blocked {
		return nil, errBlocked
	}

	// Before any dialog: the user should not type a PIN for a key we cannot make.
	if !slices.ContainsFunc(algs, func(a int64) bool { return slices.Contains(info.Algorithms, a) }) {
		return nil, errAlgorithm
	}

	dialogs, err := h.dialogs()
	if err != nil {
		return nil, err
	}

	request := dbusapi.MakeCredentialRequest{
		RPID: rpID, RPName: opt.RP.Name, ClientDataHash: hash[:], UserID: opt.User.ID,
		UserName: opt.User.Name, DisplayName: opt.User.DisplayName,
		ResidentKey: resident, Algorithms: algs, ExcludeList: ids(opt.Exclude),
	}
	account := opt.User.Name
	if account == "" {
		account = opt.User.DisplayName
	}

	var reg *dbusapi.Registration
	ceremony := prompt.Ceremony{Register: true, RPID: rpID, Site: site, Account: account}
	err = prompt.Verify(ctx, dialogs, ceremony, func(pin string) (err error) {
		reg, err = c.MakeCredential(ctx, request, pin)
		return err
	})
	if err != nil {
		return nil, err
	}

	cred := credential{
		ID: reg.CredentialID, RawID: reg.CredentialID, Type: "public-key", Attachment: "platform",
		Response: registration{
			ClientData:  clientData,
			AuthData:    reg.AuthData,
			Attestation: reg.AttestationObject,
			PublicKey:   reg.PublicKey,
			Algorithm:   -7,
			Transports:  []string{"internal"},
		},
		Extensions: map[string]any{},
	}
	if opt.Extensions.CredProps {
		cred.Extensions["credProps"] = map[string]any{"rk": resident}
	}

	return cred, nil
}

func (h *Host) get(ctx context.Context, req Request, ext extension) (any, error) {
	var opt getOptions
	if err := json.Unmarshal(req.Options, &opt); err != nil {
		return nil, fmt.Errorf("%w: %w", errType, err)
	}

	if len(opt.Challenge) == 0 {
		return nil, fmt.Errorf("%w: challenge", errType)
	}

	rpID, site, err := allowedRPID(ctx, ext, req.Origin, opt.RPID)
	if err != nil {
		return nil, err
	}

	allow := ids(opt.Allow)
	if len(opt.Allow) > 0 && len(allow) == 0 {
		// Only unknown credential types. An empty list would mean "any".
		return nil, errNoCredentials
	}

	clientData := encodeClientData("webauthn.get", opt.Challenge, req.Origin)

	c, err := h.client()
	if err != nil {
		return nil, err
	}

	defer func() { _ = c.Close() }()
	found, err := c.Find(ctx, rpID, allow)
	if err != nil {
		return nil, err
	}

	if len(found) == 0 {
		return nil, errNoCredentials
	}

	// Before any question: nobody should pick an account for a PIN dialog that cannot open.
	dialogs, err := h.dialogs()
	if err != nil {
		return nil, err
	}

	accounts := chooseRequest(rpID, site, found)
	sign := func(ctx context.Context, choice int) (any, error) {
		return h.sign(ctx, c, dialogs, rpID, site, found[choice], clientData)
	}
	if req.Command == "conditional" {
		return offer(ctx, ext, accounts, sign)
	}

	choice := 0
	if len(found) > 1 {
		a, err := ext.ask(ctx, Question{Choose: &accounts})
		if choice, err = account(len(found), a, err); err != nil {
			return nil, err
		}
	}

	return sign(ctx, choice)
}

// offer shows nothing until the user picks an account. The offer stands until a
// sign-in succeeds: after a cancel or wrong PINs the user can pick again, and a pick
// while the PIN dialog is open replaces it.
func offer(ctx context.Context, ext extension, q ChooseRequest, sign func(context.Context, int) (any, error)) (any, error) {
	n := len(q.Accounts)
	a, err := ext.ask(ctx, Question{Offer: &q})
	choice, err := account(n, a, err)
	for err == nil {
		signing, stop := context.WithCancel(ctx)
		next, nextErr := 0, error(nil)
		listened := make(chan struct{})
		go func() {
			defer close(listened)
			defer stop()
			a, err := ext.answer(signing)
			next, nextErr = account(n, a, err)
		}()
		cred, signErr := sign(signing, choice)
		stop()
		<-listened
		if signErr == nil {
			return cred, nil
		}

		var wrong dbusapi.WrongPIN
		switch {
		case nextErr == nil:
			choice = next
		case errors.Is(signErr, prompt.ErrCancelled), errors.As(signErr, &wrong):
			a, err = ext.answer(ctx)
			choice, err = account(n, a, err)
		default:
			return nil, signErr
		}
	}

	return nil, err
}

// sign asks for the PIN and signs with one passkey.
func (h *Host) sign(ctx context.Context, c *dbusapi.Client, dialogs prompt.Pinentry, rpID, site string, account dbusapi.Account, clientData []byte) (any, error) {
	hash := sha256.Sum256(clientData)
	request := dbusapi.GetAssertionRequest{RPID: rpID, ClientDataHash: hash[:], CredentialID: account.CredentialID}
	var got *dbusapi.Assertion
	ceremony := prompt.Ceremony{RPID: rpID, Site: site, Account: account.Name}
	err := prompt.Verify(ctx, dialogs, ceremony, func(pin string) (err error) {
		got, err = c.GetAssertion(ctx, request, pin)
		return err
	})
	if err != nil {
		return nil, err
	}

	a := assertion{ClientData: clientData, AuthData: got.AuthData, Signature: got.Signature}
	if got.UserHandle != nil {
		u := b64(got.UserHandle)
		a.UserHandle = &u
	}

	return credential{
		ID: got.CredentialID, RawID: got.CredentialID, Type: "public-key", Attachment: "platform",
		Response: a, Extensions: map[string]any{},
	}, nil
}

// The names come from websites: cleaned as for the PIN dialog.
func chooseRequest(rpID, site string, found []dbusapi.Account) ChooseRequest {
	q := ChooseRequest{RPID: rpID, Site: prompt.Clean(site), Accounts: make([]ChooseAccount, len(found))}
	for i, f := range found {
		if q.RPName == "" {
			q.RPName = prompt.Clean(f.RPName)
		}

		q.Accounts[i] = ChooseAccount{UserName: prompt.Clean(f.UserName), DisplayName: prompt.Clean(f.DisplayName)}
		if f.UserName == "" && f.DisplayName == "" {
			q.Accounts[i].UserName = prompt.Clean(f.Name) // a service that sends only the account name
		}
	}

	return q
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

func (h *Host) client() (*dbusapi.Client, error) {
	conn, err := h.Connect()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnavailable, err)
	}

	return dbusapi.NewClient(conn), nil
}

func (h *Host) dialogs() (prompt.Pinentry, error) {
	find := h.Dialogs
	if find == nil {
		find = prompt.FindPinentry
	}

	p, err := find()
	if err != nil {
		return p, fmt.Errorf("%w: %w", errUnavailable, err)
	}

	return p, nil
}
