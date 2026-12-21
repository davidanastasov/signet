package service

import (
	"encoding/xml"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"davidanastasov.com/signet/dbusapi"
	"github.com/godbus/dbus/v5"
	"github.com/godbus/dbus/v5/introspect"
	"golang.org/x/sys/unix"

	"davidanastasov.com/signet/authenticator/internal/tpm"
	"davidanastasov.com/signet/authenticator/internal/tpmtest"
	"davidanastasov.com/signet/authenticator/internal/verify"
)

// newTestService serves callers named by their user ID, without a bus.
func newTestService(t *testing.T) (*Service, *tpmtest.SWTPM) {
	t.Helper()
	sw := tpmtest.Start(t)
	dev, err := tpm.New(sw.Path)
	if err != nil {
		t.Fatal(err)
	}

	s := New(dev, t.TempDir())
	s.uidOf = func(sender string) (uint32, error) {
		var uid uint32
		_, err := fmt.Sscan(sender, &uid)

		return uid, err
	}

	return s, sw
}

// pinFD is what the service receives: its own descriptor for a pipe.
func pinFD(t *testing.T, pin string) dbus.UnixFD {
	t.Helper()
	f, err := dbusapi.PINPipe(pin)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = f.Close() }()
	fd, err := unix.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}

	return dbus.UnixFD(fd)
}

func request(user string) map[string]dbus.Variant {
	return map[string]dbus.Variant{
		"rpId": dbus.MakeVariant("example.com"), "clientDataHash": dbus.MakeVariant(make([]byte, 32)),
		"userId": dbus.MakeVariant([]byte(user)), "userName": dbus.MakeVariant(user),
		"residentKey": dbus.MakeVariant(true), "algorithms": dbus.MakeVariant([]int64{-7}),
	}
}

func wantName(t *testing.T, err *dbus.Error, name string) {
	t.Helper()
	if err == nil || (err.Name != dbusapi.ErrorPrefix+name && err.Name != "org.freedesktop.DBus.Error."+name) {
		t.Fatalf("want %s, got %v", name, err)
	}
}

// Users share the service and the TPM, not their data or their PINs.
func TestUsersAreSeparate(t *testing.T) {
	s, _ := newTestService(t)
	alice, bob := dbus.Sender("1000"), dbus.Sender("1001")
	for sender, pin := range map[dbus.Sender]string{alice: "alice-pin", bob: "bob-pin1"} {
		if err := s.setPIN(sender, pinFD(t, pin)); err != nil {
			t.Fatal(err)
		}
	}

	made, derr := s.makeCredential(alice, request("alice"), pinFD(t, "alice-pin"))
	if derr != nil {
		t.Fatal(derr)
	}

	id := made["credentialId"].Value().([]byte)

	if list, err := s.listCredentials(bob); err != nil || len(list) != 0 {
		t.Fatalf("Bob lists %v, %v", list, err)
	}

	if found, err := s.findCredentials(bob, "example.com", [][]byte{id}); err != nil || len(found) != 0 {
		t.Fatalf("Bob finds %v, %v", found, err)
	}

	req := map[string]dbus.Variant{
		"rpId": dbus.MakeVariant("example.com"), "clientDataHash": dbus.MakeVariant(make([]byte, 32)),
		"credentialId": dbus.MakeVariant(id),
	}
	for _, pin := range []string{"bob-pin1", "alice-pin"} {
		_, derr := s.getAssertion(bob, req, pinFD(t, pin))
		wantName(t, derr, "NoCredentials")
	}

	if _, derr := s.getAssertion(alice, req, pinFD(t, "alice-pin")); derr != nil {
		t.Fatal(derr)
	}

	info, _ := os.Stat(filepath.Join(s.root, "1000"))
	if info == nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("Alice's folder: %v", info)
	}

	fmt.Printf("EVAL\t1c-other-user\tblocked\tanother user's service calls see none of the data, even with the owner's PIN\n")
}

func TestOnlyRootUnblocks(t *testing.T) {
	s, sw := newTestService(t)
	sw.SetMaxTries(t, 32)
	alice := dbus.Sender("1000")
	if err := s.setPIN(alice, pinFD(t, "alice-pin")); err != nil {
		t.Fatal(err)
	}

	for range verify.MaxFailures {
		_, derr := s.makeCredential(alice, request("alice"), pinFD(t, "wrong-pin"))
		wantName(t, derr, "PinInvalid")
	}

	_, derr := s.makeCredential(alice, request("alice"), pinFD(t, "alice-pin"))
	wantName(t, derr, "Blocked")

	wantName(t, s.unblock(alice, 1000), "AccessDenied")
	wantName(t, s.unblock(dbus.Sender("1001"), 1000), "AccessDenied")
	if err := s.unblock(dbus.Sender("0"), 1000); err != nil {
		t.Fatal(err)
	}

	if _, derr := s.makeCredential(alice, request("alice"), pinFD(t, "alice-pin")); derr != nil {
		t.Fatal(derr)
	}
}

// Only root resets; a reset makes way for a new PIN.
func TestOnlyRootResets(t *testing.T) {
	s, _ := newTestService(t)
	alice := dbus.Sender("1000")
	if err := s.setPIN(alice, pinFD(t, "alice-pin")); err != nil {
		t.Fatal(err)
	}

	if _, derr := s.makeCredential(alice, request("alice"), pinFD(t, "alice-pin")); derr != nil {
		t.Fatal(derr)
	}

	wantName(t, s.reset(alice, 1000), "AccessDenied")
	if err := s.reset(dbus.Sender("0"), 1000); err != nil {
		t.Fatal(err)
	}

	if _, err := os.Stat(filepath.Join(s.root, "1000")); !os.IsNotExist(err) {
		t.Fatalf("folder still there: %v", err)
	}

	info, derr := s.getInfo(alice)
	if derr != nil || info["pinSet"].Value().(bool) {
		t.Fatalf("after reset: %v, %v", info, derr)
	}

	if err := s.setPIN(alice, pinFD(t, "alice-pin2")); err != nil {
		t.Fatal(err)
	}

	if list, err := s.listCredentials(alice); err != nil || len(list) != 0 {
		t.Fatalf("after reset: %v, %v", list, err)
	}
}

// One user's wrong PINs do not block another.
func TestLimitIsPerUser(t *testing.T) {
	s, sw := newTestService(t)
	sw.SetMaxTries(t, 32)
	alice, bob := dbus.Sender("1000"), dbus.Sender("1001")
	for sender, pin := range map[dbus.Sender]string{alice: "alice-pin", bob: "bob-pin1"} {
		if err := s.setPIN(sender, pinFD(t, pin)); err != nil {
			t.Fatal(err)
		}
	}

	for range verify.MaxFailures {
		_, _ = s.makeCredential(alice, request("alice"), pinFD(t, "wrong-pin"))
	}

	if _, derr := s.makeCredential(bob, request("bob"), pinFD(t, "bob-pin1")); derr != nil {
		t.Fatal(derr)
	}

	info, derr := s.getInfo(alice)
	if derr != nil || info["blocked"].Value() != true {
		t.Fatalf("Alice: %v, %v", info, derr)
	}

	info, derr = s.getInfo(bob)
	if derr != nil || info["blocked"].Value() != false || info["triesLeft"].Value() != uint32(verify.MaxFailures) {
		t.Fatalf("Bob: %v, %v", info, derr)
	}
}

func TestReadPIN(t *testing.T) {
	if pin, err := readPIN(pinFD(t, "123456")); err != nil || pin != "123456" {
		t.Fatalf("got %q, %v", pin, err)
	}

	for _, bad := range []dbus.UnixFD{pinFD(t, ""), pinFD(t, string(make([]byte, verify.MaxPINLength+1))), -1, 9999} {
		if _, err := readPIN(bad); err == nil {
			t.Errorf("fd %d accepted", bad)
		}
	}

	if pin, err := readPIN(pinFD(t, string(make([]byte, verify.MaxPINLength)))); err != nil || len(pin) != verify.MaxPINLength {
		t.Fatalf("longest PIN: %v", err)
	}
}

// A user who has not set a PIN gets PinNotSet, which the native host turns into
// "let the browser handle it", and nothing is created.
func TestNoPINSet(t *testing.T) {
	s, _ := newTestService(t)
	carol := dbus.Sender("1002")
	info, derr := s.getInfo(carol)
	if derr != nil || info["pinSet"].Value() != false {
		t.Fatalf("GetInfo: %v, %v", info, derr)
	}

	_, derr = s.makeCredential(carol, request("carol"), pinFD(t, "any-pin"))
	wantName(t, derr, "PinNotSet")
	if list, err := s.listCredentials(carol); err != nil || len(list) != 0 {
		t.Fatalf("listed %v, %v", list, err)
	}
}

func TestInterfaceMatchesXML(t *testing.T) {
	var node introspect.Node
	if err := xml.Unmarshal([]byte(dbusapi.Introspection), &node); err != nil {
		t.Fatal(err)
	}

	inXML := map[string]bool{}
	for _, i := range node.Interfaces {
		if i.Name == dbusapi.Interface {
			for _, m := range i.Methods {
				inXML[m.Name] = true
			}
		}
	}

	if len(inXML) == 0 {
		t.Fatalf("interface %s not in the XML", dbusapi.Interface)
	}

	impl := (&Service{}).methods()
	for name := range inXML {
		if _, ok := impl[name]; !ok {
			t.Errorf("%s is in the XML but not implemented", name)
		}
	}

	for name := range impl {
		if !inXML[name] {
			t.Errorf("%s is implemented but not in the XML", name)
		}
	}
}

// Deleting takes the owner's PIN and only reaches the caller's own passkeys.
func TestDeleteCredential(t *testing.T) {
	s, _ := newTestService(t)
	alice, bob := dbus.Sender("1000"), dbus.Sender("1001")
	for sender, pin := range map[dbus.Sender]string{alice: "alice-pin", bob: "bob-pin1"} {
		if err := s.setPIN(sender, pinFD(t, pin)); err != nil {
			t.Fatal(err)
		}
	}

	made, derr := s.makeCredential(alice, request("alice"), pinFD(t, "alice-pin"))
	if derr != nil {
		t.Fatal(derr)
	}

	id := made["credentialId"].Value().([]byte)

	wantName(t, s.deleteCredential(bob, id, pinFD(t, "bob-pin1")), "NoCredentials")
	wantName(t, s.deleteCredential(alice, id, pinFD(t, "wrong-pin")), "PinInvalid")
	wantName(t, s.deleteCredential(alice, id, pinFD(t, "")), "InvalidRequest")
	if list, _ := s.listCredentials(alice); len(list) != 1 {
		t.Fatalf("refused deletes removed the passkey: %v", list)
	}

	if err := s.deleteCredential(alice, id, pinFD(t, "alice-pin")); err != nil {
		t.Fatal(err)
	}

	if list, _ := s.listCredentials(alice); len(list) != 0 {
		t.Fatalf("still listed: %v", list)
	}

	wantName(t, s.deleteCredential(alice, id, pinFD(t, "alice-pin")), "NoCredentials")
}

// A lock that can never be used again, here an old lock.json put back after a
// PIN change: every call that needs it says so by name, before any PIN is
// checked; GetInfo and ListCredentials still answer; root's reset starts over.
func TestInvalidLock(t *testing.T) {
	s, _ := newTestService(t)
	alice := dbus.Sender("1000")
	if err := s.setPIN(alice, pinFD(t, "alice-pin")); err != nil {
		t.Fatal(err)
	}

	made, derr := s.makeCredential(alice, request("alice"), pinFD(t, "alice-pin"))
	if derr != nil {
		t.Fatal(derr)
	}

	id := made["credentialId"].Value().([]byte)
	lockFile := filepath.Join(s.root, "1000", "lock.json")
	saved, err := os.ReadFile(lockFile)
	if err != nil {
		t.Fatal(err)
	}

	if err := s.changePIN(alice, pinFD(t, "alice-pin"), pinFD(t, "alice-pin")); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(lockFile, saved, 0o600); err != nil {
		t.Fatal(err)
	}

	info, derr := s.getInfo(alice)
	if derr != nil || !info["pinSet"].Value().(bool) || info["lockValid"].Value().(bool) {
		t.Fatalf("GetInfo: %v, %v", info, derr)
	}

	left := info["triesLeft"].Value().(uint32)
	if list, derr := s.listCredentials(alice); derr != nil || len(list) != 1 {
		t.Fatalf("ListCredentials: %v, %v", list, derr)
	}

	_, derr = s.findCredentials(alice, "example.com", nil)
	wantName(t, derr, "LockInvalid")
	if msg := derr.Error(); !strings.Contains(msg, "signet user reset") {
		t.Fatalf("message gives no way out: %q", msg)
	}

	req := map[string]dbus.Variant{
		"rpId": dbus.MakeVariant("example.com"), "clientDataHash": dbus.MakeVariant(make([]byte, 32)),
		"credentialId": dbus.MakeVariant(id),
	}
	for _, pin := range []string{"alice-pin", "wrong-pin"} {
		_, derr = s.getAssertion(alice, req, pinFD(t, pin))
		wantName(t, derr, "LockInvalid")
		_, derr = s.makeCredential(alice, request("alice2"), pinFD(t, pin))
		wantName(t, derr, "LockInvalid")
		wantName(t, s.changePIN(alice, pinFD(t, pin), pinFD(t, "alice-pin2")), "LockInvalid")
		wantName(t, s.deleteCredential(alice, id, pinFD(t, pin)), "LockInvalid")
	}

	if info, derr := s.getInfo(alice); derr != nil || info["triesLeft"].Value().(uint32) != left {
		t.Fatalf("an attempt was counted: %v, %v", info, derr)
	}

	wantName(t, s.reset(alice, 1000), "AccessDenied")
	if err := s.reset(dbus.Sender("0"), 1000); err != nil {
		t.Fatal(err)
	}

	if err := s.setPIN(alice, pinFD(t, "alice-pin2")); err != nil {
		t.Fatal(err)
	}

	made, derr = s.makeCredential(alice, request("alice"), pinFD(t, "alice-pin2"))
	if derr != nil {
		t.Fatal(derr)
	}

	req["credentialId"] = made["credentialId"]
	if _, derr := s.getAssertion(alice, req, pinFD(t, "alice-pin2")); derr != nil {
		t.Fatalf("after reset: %v", derr)
	}

	if info, derr := s.getInfo(alice); derr != nil || !info["lockValid"].Value().(bool) {
		t.Fatalf("after reset: %v, %v", info, derr)
	}
}
