package service

import (
	"context"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/authenticator/internal/verify"
)

const (
	alice    = dbus.Sender("1000")
	alicePIN = "alice-pin"
)

// face stands in for signet-verify and the login session.
type face struct {
	ok     bool
	err    error
	during func()
	absent error
	checks int
}

// newFaceService returns a service with convenience on, and one passkey of
// each kind as assertion requests.
func newFaceService(t *testing.T) (s *Service, f *face, pinOnly, convenient map[string]dbus.Variant) {
	t.Helper()
	s, _ = newTestService(t)
	f = &face{ok: true}
	s.present = func(uint32) error { return f.absent }
	s.check = func(context.Context, uint32) (bool, error) {
		f.checks++
		if f.during != nil {
			f.during()
		}

		return f.ok, f.err
	}
	if err := s.setPIN(alice, pinFD(t, alicePIN)); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = s.reset("0", 1000) }) // also empties the keyring entry
	if err := s.setConvenience(alice, true, pinFD(t, alicePIN)); err != nil {
		t.Fatal(err)
	}

	made := map[bool]map[string]dbus.Variant{}
	for _, conv := range []bool{false, true} {
		req := request(fmt.Sprint("alice-", conv))
		req["convenience"] = dbus.MakeVariant(conv)
		out, err := s.makeCredential(alice, req, pinFD(t, alicePIN))
		if err != nil {
			t.Fatal(err)
		}

		made[conv] = map[string]dbus.Variant{
			"rpId": dbus.MakeVariant("example.com"), "clientDataHash": dbus.MakeVariant(make([]byte, 32)), "credentialId": out["credentialId"],
		}
	}

	return s, f, made[false], made[true]
}

func TestSignWithoutPIN(t *testing.T) {
	s, f, pinOnly, convenient := newFaceService(t)
	out, err := s.getAssertionWithoutPIN(alice, convenient)
	if err != nil || len(out["signature"].Value().([]byte)) == 0 {
		t.Fatalf("no signature: %v, %v", out, err)
	}

	found, err := s.findCredentials(alice, "example.com", nil)
	if err != nil || len(found) != 2 {
		t.Fatal(found, err)
	}

	for i, want := range []string{"[pin]", "[pin biometric]"} {
		if got := fmt.Sprint(found[i]["methods"].Value()); got != want {
			t.Errorf("passkey %d: methods %s, want %s", i, got, want)
		}
	}

	list, err := s.listCredentials(alice)
	if err != nil || list[0]["convenience"].Value() != false || list[1]["convenience"].Value() != true {
		t.Errorf("list: %v, %v", list, err)
	}

	// Refused before the camera starts.
	f.checks = 0
	_, err = s.getAssertionWithoutPIN(alice, pinOnly)
	wantName(t, err, "PinNeeded")
	f.absent = verify.ErrNotArmed // locked, remote or switched away
	_, err = s.getAssertionWithoutPIN(alice, convenient)
	wantName(t, err, "PinNeeded")
	f.absent = nil
	_, err = s.getAssertionWithoutPIN("1001", convenient)
	wantName(t, err, "NoCredentials")
	if f.checks != 0 {
		t.Errorf("%d checks ran for refused requests", f.checks)
	}

	// Locked during the check.
	f.during = func() { f.absent = verify.ErrNotArmed }
	_, err = s.getAssertionWithoutPIN(alice, convenient)
	wantName(t, err, "PinNeeded")
	fmt.Printf("EVAL\t6a-convenience-kind\tblocked\ta PIN-only passkey, a locked session and another user get no signature from a face\n")
}

func TestFailedChecksNeedPIN(t *testing.T) {
	s, f, _, convenient := newFaceService(t)
	f.err = errors.New("camera missing") // not the user's failure: not counted
	for range verify.MaxBiometricFailures + 1 {
		_, err := s.getAssertionWithoutPIN(alice, convenient)
		wantName(t, err, "VerificationFailed")
	}

	f.ok, f.err = false, nil
	for range verify.MaxBiometricFailures {
		_, err := s.getAssertionWithoutPIN(alice, convenient)
		wantName(t, err, "VerificationFailed")
	}

	f.ok = true
	_, err := s.getAssertionWithoutPIN(alice, convenient)
	wantName(t, err, "PinNeeded")
	if _, err := s.getAssertion(alice, convenient, pinFD(t, alicePIN)); err != nil {
		t.Fatal(err)
	}

	if _, err := s.getAssertionWithoutPIN(alice, convenient); err != nil {
		t.Fatalf("after the right PIN: %v", err)
	}
}

// A caller that leaves during the check stops it, and nothing is signed or
// counted. Other calls do not wait for a check.
func TestCallerLeavesDuringCheck(t *testing.T) {
	s, f, _, convenient := newFaceService(t)
	uidOf, left := s.uidOf, atomic.Bool{}
	s.uidOf = func(sender string) (uint32, error) {
		if left.Load() && sender == string(alice) {
			return 0, errors.New("gone")
		}

		return uidOf(sender)
	}
	s.check = func(ctx context.Context, _ uint32) (bool, error) {
		if _, err := s.getInfo("1001"); err != nil {
			t.Error(err)
		}

		left.Store(true)
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
			t.Error("the check was not stopped")
		}

		return true, nil // too late
	}
	out, err := s.getAssertionWithoutPIN(alice, convenient)
	wantName(t, err, "AccessDenied")
	if out != nil {
		t.Fatalf("signed for a caller that left: %v", out)
	}

	left.Store(false)
	s.check = func(context.Context, uint32) (bool, error) { return f.ok, nil }
	if _, err := s.getAssertionWithoutPIN(alice, convenient); err != nil {
		t.Fatal(err)
	}
}

// The limit of convenience, stated in docs/design.md: a face proves that the
// user is there, not that they meant this request.
func TestAttackSilentAssertion(t *testing.T) {
	s, _, pinOnly, convenient := newFaceService(t)
	if _, err := s.getAssertionWithoutPIN(alice, convenient); err != nil {
		t.Fatal(err)
	}

	_, err := s.getAssertionWithoutPIN(alice, pinOnly)
	wantName(t, err, "PinNeeded")
	fmt.Printf("EVAL\t6b-silent-face\tpossible\twhile armed, a program of the user gets a signature whenever the user is in front of the camera; never for a PIN-only passkey\n")
}

func TestAskVerifier(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = l.Close() }()
	serve := func(answer string) {
		conn, err := l.Accept()
		if err != nil {
			return
		}

		defer func() { _ = conn.Close() }()
		var uid int
		if _, err := fmt.Fscanln(conn, &uid); err != nil || uid != 1000 {
			t.Errorf("asked for %d, %v", uid, err)
		}

		if answer == "" { // hang until the caller gives up
			_, _ = conn.Read(make([]byte, 1))
		}

		_, _ = fmt.Fprint(conn, answer)
	}
	for answer, want := range map[string]bool{"ok\n": true, "no\n": false, "ok": false, "okay\n": false} {
		go serve(answer)
		if got, _ := askVerifier(t.Context(), socket, 1000); got != want {
			t.Errorf("answer %q: %v", answer, got)
		}
	}

	go serve("")
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if ok, err := askVerifier(ctx, socket, 1000); ok || err == nil {
		t.Fatalf("hung check: %v, %v", ok, err)
	}
}
