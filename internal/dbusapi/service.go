// Package dbusapi offers the authenticator on D-Bus.
package dbusapi

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"sync"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"github.com/davidanastasov/tpm-passkey/internal/store"
	"github.com/davidanastasov/tpm-passkey/internal/tpm"
	"github.com/davidanastasov/tpm-passkey/internal/verify"
	"github.com/davidanastasov/tpm-passkey/internal/webauthn"
)

// Names on the bus.
const (
	Name      = "io.github.davidanastasov.TpmPasskey1"
	Interface = Name
	Path      = dbus.ObjectPath("/io/github/davidanastasov/TpmPasskey1")

	errorPrefix = Name + ".Error."
)

// Service serves the authenticator on a bus.
type Service struct {
	conn    *dbus.Conn
	callers *Callers
	auth    *webauthn.Authenticator
	store   *store.Store
	vault   *verify.Vault

	busy sync.Mutex // one ceremony at a time, so dialogs cannot pile up

	mu      sync.Mutex
	current string // unique name of the caller being served
	cancel  context.CancelFunc
}

// Serve exports the service and takes its name. It returns at once.
func Serve(conn *dbus.Conn, callers *Callers, auth *webauthn.Authenticator, s *store.Store, v *verify.Vault) (*Service, error) {
	svc := &Service{conn: conn, callers: callers, auth: auth, store: s, vault: v}

	if err := conn.ExportMethodTable(map[string]any{
		"GetInfo":         svc.getInfo,
		"MakeCredential":  svc.makeCredential,
		"GetAssertion":    svc.getAssertion,
		"ListCredentials": svc.listCredentials,
	}, Path, Interface); err != nil {
		return nil, err
	}
	if err := conn.Export(introspect.NewIntrospectable(node), Path, "org.freedesktop.DBus.Introspectable"); err != nil {
		return nil, err
	}
	// Tells us when a caller disconnects in the middle of a ceremony.
	if err := conn.AddMatchSignal(
		dbus.WithMatchSender("org.freedesktop.DBus"),
		dbus.WithMatchInterface("org.freedesktop.DBus"),
		dbus.WithMatchMember("NameOwnerChanged"),
	); err != nil {
		return nil, err
	}
	signals := make(chan *dbus.Signal, 64)
	conn.Signal(signals)
	go svc.watch(signals)

	reply, err := conn.RequestName(Name, dbus.NameFlagDoNotQueue)
	if err != nil {
		return nil, err
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		return nil, fmt.Errorf("%s is already running", Name)
	}
	return svc, nil
}

func (s *Service) watch(signals <-chan *dbus.Signal) {
	for sig := range signals {
		if sig.Name != "org.freedesktop.DBus.NameOwnerChanged" || len(sig.Body) != 3 {
			continue
		}
		name, _ := sig.Body[0].(string)
		owner, _ := sig.Body[2].(string)
		s.mu.Lock()
		if owner == "" && name == s.current && s.cancel != nil {
			s.cancel()
		}
		s.mu.Unlock()
	}
}

var node = &introspect.Node{
	Name: string(Path),
	Interfaces: []introspect.Interface{
		introspect.IntrospectData,
		{
			Name: Interface,
			Methods: []introspect.Method{
				{Name: "GetInfo", Args: []introspect.Arg{{Name: "info", Type: "a{sv}", Direction: "out"}}},
				{Name: "MakeCredential", Args: []introspect.Arg{
					{Name: "request", Type: "a{sv}", Direction: "in"},
					{Name: "response", Type: "a{sv}", Direction: "out"},
				}},
				{Name: "GetAssertion", Args: []introspect.Arg{
					{Name: "request", Type: "a{sv}", Direction: "in"},
					{Name: "response", Type: "a{sv}", Direction: "out"},
				}},
				{Name: "ListCredentials", Args: []introspect.Arg{{Name: "credentials", Type: "aa{sv}", Direction: "out"}}},
			},
		},
	},
}

// authorize checks the caller. Every method starts with it.
func (s *Service) authorize(method string, sender dbus.Sender) *dbus.Error {
	exe, err := s.callers.check(s.conn, string(sender))
	if err != nil {
		slog.Warn("rejected", "method", method, "sender", sender, "reason", err)
		return dbus.NewError("org.freedesktop.DBus.Error.AccessDenied", []any{"caller not allowed"})
	}
	slog.Info("accepted", "method", method, "caller", exe)
	return nil
}

// ceremony runs fn for a caller, one at a time, until the caller disconnects.
func (s *Service) ceremony(method string, sender dbus.Sender, fn func(context.Context) (map[string]dbus.Variant, error)) (map[string]dbus.Variant, *dbus.Error) {
	if err := s.authorize(method, sender); err != nil {
		return nil, err
	}
	if !s.busy.TryLock() {
		return nil, dbus.NewError(errorPrefix+"Busy", []any{"another request is in progress"})
	}
	defer s.busy.Unlock()

	ctx, cancel := context.WithCancel(context.Background())
	s.mu.Lock()
	s.current, s.cancel = string(sender), cancel
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.current, s.cancel = "", nil
		s.mu.Unlock()
		cancel()
	}()

	out, err := fn(ctx)
	if err != nil {
		slog.Warn("failed", "method", method, "error", err)
		return nil, dbusError(err)
	}
	return out, nil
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
		{verify.ErrNoPIN, "PinNotSet"},
		{verify.ErrCancelled, "Cancelled"},
		{context.Canceled, "Cancelled"},
		{tpm.ErrWrongPIN, "PinInvalid"},
		{tpm.ErrLockout, "PinBlocked"},
	} {
		if errors.Is(err, known.err) {
			return dbus.NewError(errorPrefix+known.name, []any{known.err.Error()})
		}
	}
	return dbus.NewError(errorPrefix+"Failed", []any{"operation failed"})
}

func (s *Service) getInfo(sender dbus.Sender) (map[string]dbus.Variant, *dbus.Error) {
	if err := s.authorize("GetInfo", sender); err != nil {
		return nil, err
	}
	pinSet, err := s.vault.HasPIN()
	if err != nil {
		return nil, dbusError(err)
	}
	return map[string]dbus.Variant{
		"aaguid":           dbus.MakeVariant(webauthn.AAGUID[:]),
		"algorithms":       dbus.MakeVariant([]int64{webauthn.AlgES256}),
		"pinSet":           dbus.MakeVariant(pinSet),
		"residentKey":      dbus.MakeVariant(true),
		"userVerification": dbus.MakeVariant(true),
	}, nil
}

func (s *Service) makeCredential(sender dbus.Sender, request map[string]dbus.Variant) (map[string]dbus.Variant, *dbus.Error) {
	return s.ceremony("MakeCredential", sender, func(ctx context.Context) (map[string]dbus.Variant, error) {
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
		}
		if d.err != nil {
			return nil, d.err
		}
		rsp, err := s.auth.MakeCredential(ctx, req)
		if err != nil {
			return nil, err
		}
		spki, err := x509.MarshalPKIXPublicKey(rsp.PublicKey)
		if err != nil {
			return nil, err
		}
		return map[string]dbus.Variant{
			"credentialId":      dbus.MakeVariant(rsp.CredentialID),
			"authData":          dbus.MakeVariant(rsp.AuthData),
			"attestationObject": dbus.MakeVariant(rsp.AttestationObject),
			"publicKey":         dbus.MakeVariant(spki),
		}, nil
	})
}

func (s *Service) getAssertion(sender dbus.Sender, request map[string]dbus.Variant) (map[string]dbus.Variant, *dbus.Error) {
	return s.ceremony("GetAssertion", sender, func(ctx context.Context) (map[string]dbus.Variant, error) {
		d := decoder{in: request}
		req := webauthn.GetAssertionRequest{
			RPID:           get[string](&d, "rpId", true),
			ClientDataHash: d.hash("clientDataHash"),
			AllowList:      get[[][]byte](&d, "allowList", false),
		}
		if d.err != nil {
			return nil, d.err
		}
		rsp, err := s.auth.GetAssertion(ctx, req)
		if err != nil {
			return nil, err
		}
		out := map[string]dbus.Variant{
			"credentialId": dbus.MakeVariant(rsp.CredentialID),
			"authData":     dbus.MakeVariant(rsp.AuthData),
			"signature":    dbus.MakeVariant(rsp.Signature),
		}
		if rsp.UserHandle != nil {
			out["userHandle"] = dbus.MakeVariant(rsp.UserHandle)
		}
		return out, nil
	})
}

func (s *Service) listCredentials(sender dbus.Sender) ([]map[string]dbus.Variant, *dbus.Error) {
	if err := s.authorize("ListCredentials", sender); err != nil {
		return nil, err
	}
	list, err := s.store.List("")
	if err != nil {
		return nil, dbusError(err)
	}
	out := []map[string]dbus.Variant{}
	for _, c := range list {
		out = append(out, map[string]dbus.Variant{
			"credentialId":    dbus.MakeVariant(c.ID),
			"rpId":            dbus.MakeVariant(c.RPID),
			"userName":        dbus.MakeVariant(c.UserName),
			"userDisplayName": dbus.MakeVariant(c.DisplayName),
			"created":         dbus.MakeVariant(c.Created.Unix()),
		})
	}
	return out, nil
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
