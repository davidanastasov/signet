package fakes

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"io"
	"os"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"

	"davidanastasov.com/signet/dbusapi"
)

// maxFailures is the real service's limit of wrong PINs.
const maxFailures = 8

// Authenticator stands in for the authenticator service on a test bus: the same
// interface (dbusapi's XML), credentials kept in memory, signatures made in software.
type Authenticator struct {
	pin      string
	mu       sync.Mutex
	creds    []credential
	failures int
	conv     bool // convenience is on, and always armed
	face     string
	broken   bool // the lock can never be used again, as after a rollback
}

// BreakLock puts the fake in the state of a lock that can never be used again:
// every call that needs it fails with LockInvalid until a reset.
func (a *Authenticator) BreakLock() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.broken = true
}

// Answers of the biometric check, for SetFace.
const (
	FacePasses = "pass"
	FaceFails  = "fail"
	FaceHangs  = "hang"
)

// SetFace decides how the next biometric checks end. They pass at first.
func (a *Authenticator) SetFace(result string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.face = result
}

type credential struct {
	conv    bool
	id      []byte
	rpID    string
	rpName  string
	user    string
	display string
	userID  []byte
	key     *ecdsa.PrivateKey
	created time.Time
	counter uint32
}

// StartAuthenticator connects to the bus, serves the interface, and takes the service's name.
func StartAuthenticator(t testing.TB, bus, pin string) *Authenticator {
	t.Helper()
	a := &Authenticator{pin: pin, face: FacePasses}
	conn, err := dbus.Connect(bus)
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() })
	if err := conn.ExportMethodTable(a.methods(), dbusapi.Path, dbusapi.Interface); err != nil {
		t.Fatal(err)
	}

	if err := conn.Export(introspect.Introspectable(dbusapi.Introspection), dbusapi.Path, "org.freedesktop.DBus.Introspectable"); err != nil {
		t.Fatal(err)
	}

	reply, err := conn.RequestName(dbusapi.Name, dbus.NameFlagDoNotQueue)
	if err != nil || reply != dbus.RequestNameReplyPrimaryOwner {
		t.Fatalf("taking %s: %v (reply %v)", dbusapi.Name, err, reply)
	}

	return a
}

func (a *Authenticator) methods() map[string]any {
	return map[string]any{
		"GetInfo": a.getInfo, "FindCredentials": a.find, "MakeCredential": a.make,
		"GetAssertion": a.assert, "SetPIN": a.setPIN, "ChangePIN": a.changePIN,
		"ListCredentials": a.list, "Unblock": a.unblock, "DeleteCredential": a.delete,
		"Reset": a.reset, "GetTPMConfig": a.getTPMConfig,
		"GetAssertionWithoutPIN": a.assertWithoutPIN, "SetConvenience": a.setConvenience,
	}
}

func fail(name string) *dbus.Error { return dbus.NewError(dbusapi.ErrorPrefix+name, []any{name}) }

func readPIN(fd dbus.UnixFD) string {
	f := os.NewFile(uintptr(fd), "pin") //nolint:gosec // descriptors fit
	defer func() { _ = f.Close() }()
	b, _ := io.ReadAll(f)

	return string(b)
}

// check counts a wrong PIN like the real service; the caller holds the lock.
func (a *Authenticator) check(pin string) *dbus.Error {
	if a.broken {
		return fail("LockInvalid")
	}

	if a.failures >= maxFailures {
		return fail("Blocked")
	}

	if pin != a.pin {
		a.failures++
		return fail("PinInvalid")
	}

	a.failures = 0

	return nil
}

func get[T any](req map[string]dbus.Variant, key string) (v T) {
	v, _ = req[key].Value().(T)
	return v
}

func authData(rpID string, counter uint32) []byte {
	h := sha256.Sum256([]byte(rpID))
	return binary.BigEndian.AppendUint32(append(h[:], 0x05), counter)
}

func (a *Authenticator) getInfo() (map[string]dbus.Variant, *dbus.Error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	return map[string]dbus.Variant{
		"pinSet":     dbus.MakeVariant(true),
		"blocked":    dbus.MakeVariant(a.failures >= maxFailures),
		"triesLeft":  dbus.MakeVariant(uint32(max(maxFailures-a.failures, 0))), //nolint:gosec // 0 to 8
		"algorithms": dbus.MakeVariant([]int64{-7}),
		"lockValid":  dbus.MakeVariant(!a.broken),

		"convenience":      dbus.MakeVariant(a.conv),
		"convenienceArmed": dbus.MakeVariant(a.conv),
	}, nil
}

// getTPMConfig reports a TPM set up as Signet recommends.
func (a *Authenticator) getTPMConfig() (map[string]dbus.Variant, *dbus.Error) {
	return map[string]dbus.Variant{
		"manufacturer":    dbus.MakeVariant("FAKE"),
		"firmwareVersion": dbus.MakeVariant(uint64(1) << 48),
		"specRevision":    dbus.MakeVariant(uint32(159)),
		"ownerAuthSet":    dbus.MakeVariant(false),
		"lockoutAuthSet":  dbus.MakeVariant(true),
		"inLockout":       dbus.MakeVariant(false),
		"lockoutCounter":  dbus.MakeVariant(uint32(0)),
		"maxAuthFail":     dbus.MakeVariant(uint32(32)),
		"lockoutInterval": dbus.MakeVariant(uint32(7200)),
		"lockoutRecovery": dbus.MakeVariant(uint32(86400)),
		"missingCommands": dbus.MakeVariant([]string{}),
	}, nil
}

func (a *Authenticator) find(rpID string, allow [][]byte) ([]map[string]dbus.Variant, *dbus.Error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.broken {
		return nil, fail("LockInvalid")
	}

	out := []map[string]dbus.Variant{}
	for _, c := range a.creds {
		listed := len(allow) == 0
		for _, id := range allow {
			listed = listed || bytes.Equal(id, c.id)
		}

		if c.rpID != rpID || !listed {
			continue
		}

		account := c.user
		if account == "" {
			account = c.display
		}

		methods := []string{"pin"}
		if a.conv && c.conv {
			methods = append(methods, "biometric")
		}

		out = append(out, map[string]dbus.Variant{
			"methods":      dbus.MakeVariant(methods),
			"credentialId": dbus.MakeVariant(c.id), "account": dbus.MakeVariant(account),
			"userName": dbus.MakeVariant(c.user), "userDisplayName": dbus.MakeVariant(c.display),
			"rpName": dbus.MakeVariant(c.rpName),
		})
	}

	return out, nil
}

func (a *Authenticator) make(req map[string]dbus.Variant, pinFD dbus.UnixFD) (map[string]dbus.Variant, *dbus.Error) {
	pin := readPIN(pinFD)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(pin); err != nil {
		return nil, err
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fail("Failed")
	}

	spki, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return nil, fail("Failed")
	}

	c := credential{
		id: randomID(), rpID: get[string](req, "rpId"), rpName: get[string](req, "rpName"), userID: get[[]byte](req, "userId"),
		user: get[string](req, "userName"), display: get[string](req, "userDisplayName"),
		key: key, created: time.Now(), conv: get[bool](req, "convenience"),
	}
	a.creds = append(a.creds, c)

	return map[string]dbus.Variant{
		"credentialId":      dbus.MakeVariant(c.id),
		"authData":          dbus.MakeVariant(authData(c.rpID, 0)),
		"attestationObject": dbus.MakeVariant([]byte{0xa0}),
		"publicKey":         dbus.MakeVariant(spki),
	}, nil
}

func (a *Authenticator) assert(req map[string]dbus.Variant, pinFD dbus.UnixFD) (map[string]dbus.Variant, *dbus.Error) {
	pin := readPIN(pinFD)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(pin); err != nil {
		return nil, err
	}

	return a.sign(req, false)
}

func (a *Authenticator) assertWithoutPIN(req map[string]dbus.Variant) (map[string]dbus.Variant, *dbus.Error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	switch {
	case !a.conv:
		return nil, fail("PinNeeded")
	case a.face == FaceHangs:
		a.mu.Unlock()
		time.Sleep(30 * time.Second)
		a.mu.Lock()

		return nil, fail("VerificationFailed")
	case a.face == FaceFails:
		return nil, fail("VerificationFailed")
	}

	return a.sign(req, true)
}

func (a *Authenticator) setConvenience(on bool, fd dbus.UnixFD) *dbus.Error {
	pin := readPIN(fd)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(pin); err != nil {
		return err
	}

	a.conv = on

	return nil
}

// sign signs with a passkey; the caller holds the lock and has checked the user.
func (a *Authenticator) sign(req map[string]dbus.Variant, withoutPIN bool) (map[string]dbus.Variant, *dbus.Error) {
	id, rpID := get[[]byte](req, "credentialId"), get[string](req, "rpId")
	for i := range a.creds {
		c := &a.creds[i]
		if !bytes.Equal(c.id, id) || c.rpID != rpID {
			continue
		}

		if withoutPIN && !c.conv {
			return nil, fail("PinNeeded")
		}

		c.counter++
		data := authData(rpID, c.counter)
		digest := sha256.Sum256(append(data, get[[]byte](req, "clientDataHash")...))
		sig, err := ecdsa.SignASN1(rand.Reader, c.key, digest[:])
		if err != nil {
			return nil, fail("Failed")
		}

		return map[string]dbus.Variant{
			"credentialId": dbus.MakeVariant(id), "authData": dbus.MakeVariant(data),
			"signature": dbus.MakeVariant(sig), "userHandle": dbus.MakeVariant(c.userID),
		}, nil
	}

	return nil, fail("NoCredentials")
}

func (a *Authenticator) setPIN(fd dbus.UnixFD) *dbus.Error {
	pin := readPIN(fd)
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pin = pin

	return nil
}

func (a *Authenticator) changePIN(oldFD, newFD dbus.UnixFD) *dbus.Error {
	oldPIN, newPIN := readPIN(oldFD), readPIN(newFD)
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := a.check(oldPIN); err != nil {
		return err
	}

	a.pin = newPIN

	return nil
}

func (a *Authenticator) delete(id []byte, pinFD dbus.UnixFD) *dbus.Error {
	pin := readPIN(pinFD)
	a.mu.Lock()
	defer a.mu.Unlock()
	i := slices.IndexFunc(a.creds, func(c credential) bool { return bytes.Equal(c.id, id) })
	if i < 0 {
		return fail("NoCredentials")
	}

	if err := a.check(pin); err != nil {
		return err
	}

	a.creds = slices.Delete(a.creds, i, i+1)

	return nil
}

func (a *Authenticator) list() ([]map[string]dbus.Variant, *dbus.Error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := []map[string]dbus.Variant{}
	for _, c := range a.creds {
		out = append(out, map[string]dbus.Variant{
			"credentialId": dbus.MakeVariant(c.id), "rpId": dbus.MakeVariant(c.rpID),
			"userName": dbus.MakeVariant(c.user), "userDisplayName": dbus.MakeVariant(c.display),
			"created": dbus.MakeVariant(c.created.Unix()), "convenience": dbus.MakeVariant(c.conv),
		})
	}

	return out, nil
}

func (a *Authenticator) unblock(uint32) *dbus.Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.failures = 0

	return nil
}

func (a *Authenticator) reset(uint32) *dbus.Error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.pin, a.creds, a.failures, a.broken = "", nil, 0, false

	return nil
}

func randomID() []byte {
	id := make([]byte, 16)
	_, _ = rand.Read(id)

	return id
}
