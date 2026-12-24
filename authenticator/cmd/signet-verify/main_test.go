package main

import (
	"errors"
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func stack(t *testing.T, lines string) string {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "signet"), []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}

	return dir
}

func TestAuthenticate(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, stack string
		ok          bool
	}{
		{"a method passes", "auth sufficient pam_permit.so\nauth required pam_deny.so\n", true},
		{"messages are allowed", "auth optional pam_echo.so hello\nauth required pam_permit.so\n", true},
		{"no method passes", "auth required pam_deny.so\n", false},
		{"module missing", "auth sufficient pam_signet_missing.so\nauth required pam_deny.so\n", false},
	} {
		if err := authenticate(me.Username, stack(t, c.stack)); (err == nil) != c.ok {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// A PAM file that asks for the login password gets no answer from us.
func TestAttackTypedPassword(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	err = authenticate(me.Username, stack(t, "auth required pam_unix.so\n"))
	if !errors.Is(err, errTyped) {
		t.Fatalf("want %v, got %v", errTyped, err)
	}
}

func TestServe(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	for _, c := range []struct {
		name, in, want string
		check          error
	}{
		{"pass", me.Uid + "\n", "ok\n", nil},
		{"fail", me.Uid + "\n", "no\n", errors.New("no match")},
		{"not a number", me.Username + "\n", "no\n", nil},
		{"unknown user", "4294967294\n", "no\n", nil},
		{"endless line", strings.Repeat("0", 100), "no\n", nil},
	} {
		in, w := io.Pipe()
		go func() { _, _ = io.WriteString(w, c.in) }()
		var out strings.Builder
		_ = serve(in, &out, func(name string) error {
			if name != me.Username {
				t.Errorf("%s: checked %q", c.name, name)
			}

			return c.check
		}, func() {})
		_ = in.Close()
		if out.String() != c.want {
			t.Errorf("%s: answered %q", c.name, out.String())
		}
	}
}

func TestHangUpCancels(t *testing.T) {
	me, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	_ = serve(strings.NewReader(me.Uid+"\n"), io.Discard, func(string) error {
		select {
		case <-stop:
		case <-time.After(5 * time.Second):
			t.Error("the check was not cancelled")
		}

		return errors.New("cancelled")
	}, func() { close(stop) })
}
