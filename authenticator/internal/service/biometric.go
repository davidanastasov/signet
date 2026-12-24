package service

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/godbus/dbus/v5"

	"davidanastasov.com/signet/authenticator/internal/verify"
	"davidanastasov.com/signet/authenticator/internal/webauthn"
)

// verifySocket is where signet-verify answers (packaging/signet-verify.socket).
const verifySocket = "/run/signet-verify.sock"

// checkTimeout is a little more than signet-verify's own limit.
const checkTimeout = 35 * time.Second

var errCheckFailed = errors.New("the face or fingerprint was not recognized")

// askVerifier has signet-verify check a user. Ending ctx hangs up, which stops it.
func askVerifier(ctx context.Context, socket string, uid uint32) (bool, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return false, err
	}

	defer context.AfterFunc(ctx, func() { _ = conn.Close() })()
	defer func() { _ = conn.Close() }()
	if _, err := fmt.Fprintf(conn, "%d\n", uid); err != nil {
		return false, err
	}

	answer, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return false, fmt.Errorf("no answer from signet-verify: %w", err)
	}

	return answer == "ok\n", nil
}

// atMachine reports an error unless the user's graphical session is in front of
// them: active, local, on a seat and unlocked. The caller's own session would
// not do: desktops start browsers outside any.
func atMachine(conn *dbus.Conn, uid uint32) error {
	const login1 = "org.freedesktop.login1"
	var path dbus.ObjectPath
	if err := conn.Object(login1, "/org/freedesktop/login1").Call(login1+".Manager.GetUser", 0, uid).Store(&path); err != nil {
		return fmt.Errorf("%w: %w", verify.ErrNotArmed, err)
	}

	type ref struct {
		ID   string
		Path dbus.ObjectPath
	}
	var display ref
	if err := conn.Object(login1, path).StoreProperty(login1+".User.Display", &display); err != nil {
		return fmt.Errorf("%w: %w", verify.ErrNotArmed, err)
	}

	if display.ID == "" {
		return fmt.Errorf("%w: no graphical session", verify.ErrNotArmed)
	}

	var active, remote, locked bool
	var seat ref
	session := conn.Object(login1, display.Path)
	for name, out := range map[string]any{"Active": &active, "Remote": &remote, "LockedHint": &locked, "Seat": &seat} {
		if err := session.StoreProperty(login1+".Session."+name, out); err != nil {
			return fmt.Errorf("%w: %w", verify.ErrNotArmed, err)
		}
	}

	if !active || remote || locked || seat.ID == "" {
		return fmt.Errorf("%w: session active %v, remote %v, locked %v, seat %q", verify.ErrNotArmed, active, remote, locked, seat.ID)
	}

	return nil
}

// checkCaller runs the biometric check, and stops it when the caller leaves the bus.
func (s *Service) checkCaller(sender string, uid uint32) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), checkTimeout)
	defer cancel()
	go func() {
		tick := time.NewTicker(200 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				if _, err := s.uidOf(sender); err != nil {
					cancel()
				}
			}
		}
	}()

	return s.check(ctx, uid)
}

// getAssertionWithoutPIN signs after a face or fingerprint check. The check
// takes seconds, so it runs outside the service's mutex; checks themselves
// wait for each other, because there is one camera.
func (s *Service) getAssertionWithoutPIN(sender dbus.Sender, request map[string]dbus.Variant) (out map[string]dbus.Variant, derr *dbus.Error) {
	const method = "GetAssertionWithoutPIN"
	s.checks.Lock()
	defer s.checks.Unlock()

	var uid uint32
	var req webauthn.GetAssertionRequest
	derr = s.serve(method, sender, func(u *user) (err error) {
		uid = u.uid
		if req, err = assertionRequest(request); err != nil {
			return err
		}

		found, err := u.auth.Find(req.RPID, [][]byte{req.CredentialID})
		if err != nil {
			return err
		}

		if len(found) == 0 {
			return webauthn.ErrNoCredentials
		}

		_, armed, err := u.vault.Convenience()
		if err != nil || !armed || !found[0].Convenience {
			return errors.Join(err, verify.ErrNotArmed)
		}

		return s.present(uid)
	})
	if derr != nil {
		return nil, derr
	}

	passed, checkErr := s.checkCaller(string(sender), uid)

	// A caller that hung up meanwhile is refused by serve, before anything is signed.
	derr = s.serve(method, sender, func(u *user) error {
		if checkErr != nil { // the check could not run: nobody's failure
			return fmt.Errorf("%w: %w", errCheckFailed, checkErr)
		}

		if err := u.vault.BiometricResult(passed); err != nil {
			return err
		}

		if !passed {
			return errCheckFailed
		}

		if err := s.present(uid); err != nil {
			return err
		}

		rsp, err := u.auth.GetAssertionConvenient(req)
		if err != nil {
			return err
		}

		out = assertionAnswer(rsp)

		return nil
	})

	return out, derr
}

func (s *Service) setConvenience(sender dbus.Sender, on bool, pinFD dbus.UnixFD) *dbus.Error {
	pin, err := readPIN(pinFD)
	if err != nil {
		return dbusError(err)
	}

	return s.serve("SetConvenience", sender, func(u *user) error { return u.vault.SetConvenience(on, pin) })
}
