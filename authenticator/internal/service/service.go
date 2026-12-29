// Package service serves the authenticator on the system bus; the contract is
// in dbusapi. The service runs as its own system user; each caller's data is
// chosen by the caller's user ID, which the bus takes from the kernel. It shows
// no dialogs: callers ask the user and pass the PIN in through a pipe.
package service

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"davidanastasov.com/signet/dbusapi"
	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"davidanastasov.com/signet/authenticator/internal/store"
	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/verify"
	"davidanastasov.com/signet/authenticator/internal/webauthn"
)

// Service serves the authenticator on a bus.
type Service struct {
	tpm  *tpm.TPM
	root string // one folder per user ID below this
	// uidOf returns the user ID of a bus connection. Tests replace it.
	uidOf func(sender string) (uint32, error)
	// check asks signet-verify whether the user is there; present, whether their
	// desktop session is in use. Tests replace both.
	check   func(ctx context.Context, uid uint32) (bool, error)
	present func(uid uint32) error

	checks sync.Mutex // one biometric check at a time; taken before mu

	mu   sync.Mutex // one operation at a time; the TPM is serial anyway
	last time.Time  // end of the last call, for the idle exit
}

// New returns a service for a TPM and a state folder.
func New(dev *tpm.TPM, root string) *Service {
	return &Service{tpm: dev, root: root, last: time.Now()}
}

// Serve exports the service on conn and takes its name.
func (s *Service) Serve(conn *dbus.Conn) error {
	s.uidOf = func(sender string) (uint32, error) { return callerUID(conn, sender) }
	socket := verifySocket
	s.present = func(uid uint32) error { return atMachine(conn, uid) }
	if test := testVerifySocket(); test != "" {
		socket, s.present = test, func(uint32) error { return nil }
	}

	s.check = func(ctx context.Context, uid uint32) (bool, error) { return askVerifier(ctx, socket, uid) }
	if err := conn.ExportMethodTable(s.methods(), dbusapi.Path, dbusapi.Interface); err != nil {
		return err
	}

	if err := conn.Export(introspect.Introspectable(dbusapi.Introspection), dbusapi.Path, "org.freedesktop.DBus.Introspectable"); err != nil {
		return err
	}

	reply, err := conn.RequestName(dbusapi.Name, dbus.NameFlagDoNotQueue)
	if err != nil {
		return err
	}

	if reply != dbus.RequestNameReplyPrimaryOwner {
		return fmt.Errorf("%s is already running", dbusapi.Name)
	}

	return nil
}

// methods are the calls of the interface.
func (s *Service) methods() map[string]any {
	return map[string]any{
		"GetInfo":                s.getInfo,
		"GetAssertionWithoutPIN": s.getAssertionWithoutPIN,
		"SetConvenience":         s.setConvenience,
		"GetTPMConfig":           s.getTPMConfig,
		"FindCredentials":        s.findCredentials,
		"MakeCredential":         s.makeCredential,
		"GetAssertion":           s.getAssertion,
		"SetPIN":                 s.setPIN,
		"ChangePIN":              s.changePIN,
		"ListCredentials":        s.listCredentials,
		"Unblock":                s.unblock,
		"DeleteCredential":       s.deleteCredential,
		"Reset":                  s.reset,
	}
}

// WaitIdle returns once no call has come for the given time. It then gives up
// the name, so that the next call starts a new instance instead of reaching one
// that is exiting, and waits for calls already on their way.
func (s *Service) WaitIdle(conn *dbus.Conn, idle time.Duration) {
	for {
		s.mu.Lock()
		wait := idle - time.Since(s.last)
		s.mu.Unlock()
		if wait <= 0 {
			break
		}

		time.Sleep(wait)
	}

	_, _ = conn.ReleaseName(dbusapi.Name)
	time.Sleep(time.Second)
	s.checks.Lock() // a check under way may still sign
	s.mu.Lock()     // not released: the process exits
}

// callerUID asks the bus who is calling. The answer comes from the kernel, so a
// caller cannot choose it.
func callerUID(conn *dbus.Conn, sender string) (uint32, error) {
	var creds map[string]dbus.Variant
	err := conn.BusObject().Call("org.freedesktop.DBus.GetConnectionCredentials", 0, sender).Store(&creds)
	if err != nil {
		return 0, fmt.Errorf("caller credentials: %w", err)
	}

	uid, ok := creds["UnixUserID"].Value().(uint32)
	if !ok {
		return 0, errors.New("caller has no user ID")
	}

	return uid, nil
}

// user is everything that belongs to one caller.
type user struct {
	uid   uint32
	store *store.Store
	vault *verify.Vault
	auth  *webauthn.Authenticator
}

// serve runs fn for the calling user, one call at a time.
func (s *Service) serve(method string, sender dbus.Sender, fn func(u *user) error) *dbus.Error {
	s.mu.Lock()
	defer func() {
		s.last = time.Now()
		s.mu.Unlock()
	}()
	uid, err := s.uidOf(string(sender))
	if err != nil {
		slog.Warn("rejected", "method", method, "sender", sender, "reason", err)
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []any{"unknown caller"})
	}

	st, err := store.ForUser(s.root, uid)
	if err == nil {
		vault := verify.NewVault(s.tpm, st)
		err = fn(&user{uid, st, vault, webauthn.New(vault, st)})
	}

	if err != nil {
		// No site or account names in the log: the uid and the error are enough.
		slog.Warn("failed", "method", method, "uid", uid, "error", err)
		return dbusError(err)
	}

	slog.Info("done", "method", method, "uid", uid)

	return nil
}

// dbusError hides details the caller has no use for.
func dbusError(err error) *dbus.Error {
	for _, known := range []struct {
		err  error
		name string
	}{
		{webauthn.ErrNoCredentials, "NoCredentials"},
		{webauthn.ErrCredentialExcluded, "CredentialExcluded"},
		{webauthn.ErrUnsupportedAlgorithm, "NotSupported"},
		{webauthn.ErrInvalidRequest, "InvalidRequest"},
		{webauthn.ErrNotVerified, "InvalidRequest"},
		{verify.ErrNoPIN, "PinNotSet"},
		{verify.ErrNotArmed, "PinNeeded"},
		{verify.ErrConvenienceOff, "InvalidRequest"},
		{errCheckFailed, "VerificationFailed"},
		{verify.ErrBlocked, "Blocked"},
		{store.ErrPINExists, "PinExists"},
		{tpm.ErrWrongPIN, "PinInvalid"},
		{tpm.ErrLockout, "PinBlocked"},
		{tpm.ErrDifferentTPM, "DifferentTPM"},
	} {
		if errors.Is(err, known.err) {
			return dbus.NewError(dbusapi.ErrorPrefix+known.name, []any{known.err.Error()})
		}
	}

	if errors.Is(err, tpm.ErrLockInvalid) { // nothing the user can do but ask for a reset
		return dbus.NewError(dbusapi.ErrorPrefix+"LockInvalid", []any{tpm.ErrLockInvalid.Error() + ": an administrator must run signet user reset"})
	}

	if errors.Is(err, errNotRoot) {
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []any{err.Error()})
	}

	if errors.Is(err, verify.ErrBadPIN) { // the rule broken is no secret
		return dbus.NewError(dbusapi.ErrorPrefix+"PinPolicy", []any{err.Error()})
	}

	return dbus.NewError(dbusapi.ErrorPrefix+"Failed", []any{"operation failed"})
}

func (s *Service) getInfo(sender dbus.Sender) (out map[string]dbus.Variant, derr *dbus.Error) {
	derr = s.serve("GetInfo", sender, func(u *user) error {
		pinSet, err := u.vault.HasPIN()
		if err != nil {
			return err
		}

		blocked, err := u.vault.Blocked()
		if err != nil {
			return err
		}

		left, err := u.vault.TriesLeft()
		if err != nil {
			return err
		}

		on, armed, err := u.vault.Convenience()
		if err != nil {
			return err
		}

		// Only a lock proven dead counts; GetInfo must keep working to report it.
		lockValid := !errors.Is(u.vault.CheckLock(), tpm.ErrLockInvalid)
		out = map[string]dbus.Variant{
			"aaguid":           dbus.MakeVariant(webauthn.AAGUID[:]),
			"algorithms":       dbus.MakeVariant([]int64{webauthn.AlgES256}),
			"pinSet":           dbus.MakeVariant(pinSet),
			"blocked":          dbus.MakeVariant(blocked),
			"triesLeft":        dbus.MakeVariant(uint32(left)), //nolint:gosec // 0 to MaxFailures
			"lockValid":        dbus.MakeVariant(lockValid),
			"convenience":      dbus.MakeVariant(on),
			"convenienceArmed": dbus.MakeVariant(armed),
			"residentKey":      dbus.MakeVariant(true),
			"userVerification": dbus.MakeVariant(true),
		}

		return nil
	})

	return out, derr
}

// getTPMConfig reports how the TPM is set up. It reads nothing of any user, and
// anyone who can open the TPM could read the same, so any caller may ask.
func (s *Service) getTPMConfig() (map[string]dbus.Variant, *dbus.Error) {
	s.mu.Lock()
	defer func() {
		s.last = time.Now()
		s.mu.Unlock()
	}()
	f, err := s.tpm.Facts()
	if err != nil {
		slog.Warn("failed", "method", "GetTPMConfig", "error", err)
		return nil, dbusError(err)
	}

	return map[string]dbus.Variant{
		"manufacturer":    dbus.MakeVariant(f.Manufacturer),
		"firmwareVersion": dbus.MakeVariant(f.FirmwareVersion),
		"specRevision":    dbus.MakeVariant(f.SpecRevision),
		"ownerAuthSet":    dbus.MakeVariant(f.OwnerAuthSet),
		"lockoutAuthSet":  dbus.MakeVariant(f.LockoutAuthSet),
		"inLockout":       dbus.MakeVariant(f.InLockout),
		"lockoutCounter":  dbus.MakeVariant(f.Lockout.Failed),
		"maxAuthFail":     dbus.MakeVariant(f.Lockout.Max),
		"lockoutInterval": dbus.MakeVariant(f.LockoutInterval),
		"lockoutRecovery": dbus.MakeVariant(f.LockoutRecovery),
		"missingCommands": dbus.MakeVariant(append([]string{}, f.Missing...)),
	}, nil
}

func (s *Service) findCredentials(sender dbus.Sender, rpID string, allow [][]byte) (out []map[string]dbus.Variant, derr *dbus.Error) {
	derr = s.serve("FindCredentials", sender, func(u *user) error {
		found, err := u.auth.Find(rpID, allow)
		if err != nil {
			return err
		}

		_, armed, err := u.vault.Convenience()
		out = []map[string]dbus.Variant{}
		for _, a := range found {
			methods := []string{"pin"}
			if armed && a.Convenience {
				methods = append(methods, "biometric")
			}

			out = append(out, map[string]dbus.Variant{
				"credentialId":    dbus.MakeVariant(a.CredentialID),
				"account":         dbus.MakeVariant(a.Name),
				"userName":        dbus.MakeVariant(a.UserName),
				"userDisplayName": dbus.MakeVariant(a.DisplayName),
				"rpName":          dbus.MakeVariant(a.RPName),
				"methods":         dbus.MakeVariant(methods),
			})
		}

		return err
	})

	return out, derr
}

func (s *Service) makeCredential(sender dbus.Sender, request map[string]dbus.Variant, pinFD dbus.UnixFD) (out map[string]dbus.Variant, derr *dbus.Error) {
	pin, err := readPIN(pinFD)
	if err != nil {
		return nil, dbusError(err)
	}

	derr = s.serve("MakeCredential", sender, func(u *user) error {
		d := decoder{in: request}
		req := webauthn.MakeCredentialRequest{
			RPID:           get[string](&d, "rpId", true),
			RPName:         get[string](&d, "rpName", false),
			ClientDataHash: d.hash("clientDataHash"),
			UserID:         get[[]byte](&d, "userId", true),
			UserName:       get[string](&d, "userName", false),
			DisplayName:    get[string](&d, "userDisplayName", false),
			ResidentKey:    get[bool](&d, "residentKey", false),
			Algorithms:     get[[]int64](&d, "algorithms", true),
			ExcludeList:    get[[][]byte](&d, "excludeList", false),
			Convenience:    get[bool](&d, "convenience", false),
		}
		if d.err != nil {
			return d.err
		}

		rsp, err := u.auth.MakeCredential(req, pin)
		if err != nil {
			return err
		}

		spki, err := x509.MarshalPKIXPublicKey(rsp.PublicKey)
		if err != nil {
			return err
		}

		out = map[string]dbus.Variant{
			"credentialId":      dbus.MakeVariant(rsp.CredentialID),
			"authData":          dbus.MakeVariant(rsp.AuthData),
			"attestationObject": dbus.MakeVariant(rsp.AttestationObject),
			"publicKey":         dbus.MakeVariant(spki),
		}

		return nil
	})

	return out, derr
}

func (s *Service) getAssertion(sender dbus.Sender, request map[string]dbus.Variant, pinFD dbus.UnixFD) (out map[string]dbus.Variant, derr *dbus.Error) {
	pin, err := readPIN(pinFD)
	if err != nil {
		return nil, dbusError(err)
	}

	derr = s.serve("GetAssertion", sender, func(u *user) error {
		req, err := assertionRequest(request)
		if err != nil {
			return err
		}

		rsp, err := u.auth.GetAssertion(req, pin)
		if err != nil {
			return err
		}

		out = assertionAnswer(rsp)

		return nil
	})

	return out, derr
}

func assertionRequest(request map[string]dbus.Variant) (webauthn.GetAssertionRequest, error) {
	d := decoder{in: request}
	req := webauthn.GetAssertionRequest{
		RPID:           get[string](&d, "rpId", true),
		ClientDataHash: d.hash("clientDataHash"),
		CredentialID:   get[[]byte](&d, "credentialId", true),
	}

	return req, d.err
}

func assertionAnswer(rsp *webauthn.GetAssertionResponse) map[string]dbus.Variant {
	out := map[string]dbus.Variant{
		"credentialId": dbus.MakeVariant(rsp.CredentialID),
		"authData":     dbus.MakeVariant(rsp.AuthData),
		"signature":    dbus.MakeVariant(rsp.Signature),
	}
	if rsp.UserHandle != nil {
		out["userHandle"] = dbus.MakeVariant(rsp.UserHandle)
	}

	return out
}

func (s *Service) setPIN(sender dbus.Sender, pinFD dbus.UnixFD) *dbus.Error {
	pin, err := readPIN(pinFD)
	if err != nil {
		return dbusError(err)
	}

	return s.serve("SetPIN", sender, func(u *user) error { return u.vault.SetPIN(pin) })
}

func (s *Service) changePIN(sender dbus.Sender, oldFD, newFD dbus.UnixFD) *dbus.Error {
	oldPIN, err1 := readPIN(oldFD)
	newPIN, err2 := readPIN(newFD)
	if err := errors.Join(err1, err2); err != nil {
		return dbusError(err)
	}

	return s.serve("ChangePIN", sender, func(u *user) error { return u.vault.ChangePIN(oldPIN, newPIN) })
}

func (s *Service) listCredentials(sender dbus.Sender) (out []map[string]dbus.Variant, derr *dbus.Error) {
	derr = s.serve("ListCredentials", sender, func(u *user) error {
		list, err := u.store.List("")
		out = []map[string]dbus.Variant{}
		for _, c := range list {
			out = append(out, map[string]dbus.Variant{
				"credentialId":    dbus.MakeVariant(c.ID),
				"rpId":            dbus.MakeVariant(c.RPID),
				"userName":        dbus.MakeVariant(c.UserName),
				"userDisplayName": dbus.MakeVariant(c.DisplayName),
				"created":         dbus.MakeVariant(c.Created.Unix()),
				"convenience":     dbus.MakeVariant(u.vault.AllowsConvenience(c.Key, sha256.Sum256([]byte(c.RPID)))),
			})
		}

		return err
	})

	return out, derr
}

// deleteCredential removes one of the caller's passkeys. It takes the PIN, so
// a program running as the user cannot quietly delete passkeys.
func (s *Service) deleteCredential(sender dbus.Sender, id []byte, pinFD dbus.UnixFD) *dbus.Error {
	pin, err := readPIN(pinFD)
	if err != nil {
		return dbusError(err)
	}

	return s.serve("DeleteCredential", sender, func(u *user) error {
		list, err := u.store.List("")
		if err != nil {
			return err
		}

		// Checked before the PIN: the list is no secret, and a missing ID should not cost an attempt.
		if !slices.ContainsFunc(list, func(c store.Credential) bool { return bytes.Equal(c.ID, id) }) {
			return webauthn.ErrNoCredentials
		}

		if pin == "" {
			return webauthn.ErrNotVerified
		}

		if err := u.vault.CheckPIN(pin); err != nil {
			return err
		}

		return u.store.Delete(id)
	})
}

var errNotRoot = errors.New("only root may unblock or reset")

func (s *Service) unblock(sender dbus.Sender, uid uint32) *dbus.Error {
	return s.serve("Unblock", sender, func(u *user) error {
		if u.uid != 0 {
			return errNotRoot
		}

		st, err := store.ForUser(s.root, uid)
		if err != nil {
			return err
		}

		return verify.NewVault(s.tpm, st).Unblock()
	})
}

// reset deletes a user's PIN lock, epoch counter and passkeys, for a forgotten
// PIN or a lock that can no longer be used.
func (s *Service) reset(sender dbus.Sender, uid uint32) *dbus.Error {
	return s.serve("Reset", sender, func(u *user) error {
		if u.uid != 0 {
			return errNotRoot
		}

		st, err := store.ForUser(s.root, uid)
		if err != nil {
			return err
		}

		return verify.NewVault(s.tpm, st).Reset()
	})
}

// decoder reads request fields and remembers the first problem.
type decoder struct {
	in  map[string]dbus.Variant
	err error
}

func get[T any](d *decoder, key string, required bool) (out T) {
	v, ok := d.in[key]
	if !ok {
		if required && d.err == nil {
			d.err = fmt.Errorf("%w: %s is missing", webauthn.ErrInvalidRequest, key)
		}

		return out
	}

	out, ok = v.Value().(T)
	if !ok && d.err == nil {
		d.err = fmt.Errorf("%w: %s has type %s", webauthn.ErrInvalidRequest, key, v.Signature())
	}

	return out
}

func (d *decoder) hash(key string) (out [32]byte) {
	b := get[[]byte](d, key, true)
	if len(b) != len(out) {
		if d.err == nil {
			d.err = fmt.Errorf("%w: %s must be 32 bytes", webauthn.ErrInvalidRequest, key)
		}

		return out
	}

	return [32]byte(b)
}
