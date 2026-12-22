package nativehost

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"testing"

	"github.com/godbus/dbus/v5"
)

func TestRPID(t *testing.T) {
	for _, c := range []struct{ origin, rpID, want string }{
		{"https://example.com", "", "example.com"},
		{"https://example.com", "example.com", "example.com"},
		{"https://login.example.com:8443", "example.com", "example.com"},
		{"https://a.b.example.co.uk", "example.co.uk", "example.co.uk"},
		{"http://localhost:3000", "localhost", "localhost"},
		{"https://me.github.io", "me.github.io", "me.github.io"},
		// Private names, as used on home networks.
		{"https://id.pi.internal", "id.pi.internal", "id.pi.internal"},
		{"https://id.pi.internal", "pi.internal", "pi.internal"},

		{"https://example.com", "com", ""},
		{"https://id.pi.internal", "internal", ""},
		{"https://example.co.uk", "co.uk", ""},
		{"https://me.github.io", "github.io", ""},
		{"https://example.com", "login.example.com", ""},
		{"https://evilexample.com", "example.com", ""},
		{"https://example.com.evil.net", "example.com", ""},
		{"https://example.com", "other.com", ""},
		{"https://login.example.com", ".example.com", ""},
		{"http://example.com", "example.com", ""},
		{"https://192.168.1.1", "", ""},
		{"https://192.168.1.1", "1.1", ""},
		{"https://[::1]", "", ""},
		{"https://user@example.com", "example.com", ""},
		{"https://example.com/path", "example.com", ""},
		{"https://example.com@evil.net", "evil.net", ""},
		{"https://example.com.", "example.com", ""},
		{"null", "", ""},
		{"", "example.com", ""},
		{"file://", "", ""},
		{"chrome-extension://abc", "", ""},
	} {
		got, err := checkRPID(c.origin, c.rpID)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("checkRPID(%q, %q) = %q, %v, want %q", c.origin, c.rpID, got, err, c.want)
		}
	}
}

func TestClientData(t *testing.T) {
	got := string(encodeClientData("webauthn.get", []byte{0xfb, 0xff}, "https://example.com"))
	want := `{"type":"webauthn.get","challenge":"-_8","origin":"https://example.com","crossOrigin":false}`
	if got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

// Bad requests are answered without touching the bus.
func TestBadRequests(t *testing.T) {
	h := Host{Connect: func() (*dbus.Conn, error) {
		t.Error("a bad request reached the bus")
		return nil, errors.New("no")
	}}
	for name, c := range map[string]struct{ msg, want string }{
		"not JSON":     {`{`, "TypeError"},
		"unknown":      {`{"command":"x"}`, "TypeError"},
		"no challenge": {`{"command":"get","origin":"https://a.example","options":{}}`, "TypeError"},
		"no user":      {`{"command":"create","origin":"https://a.example","options":{"challenge":"AA"}}`, "TypeError"},
		"bad base64":   {`{"command":"get","origin":"https://a.example","options":{"challenge":"!"}}`, "TypeError"},
		"other site":   {`{"command":"get","origin":"https://a.example","options":{"challenge":"AA","rpId":"b.example"}}`, "SecurityError"},
		"no origin":    {`{"command":"get","options":{"challenge":"AA","rpId":"b.example"}}`, "SecurityError"},
		"other type":   {`{"command":"get","origin":"https://a.com","options":{"challenge":"AA","allowCredentials":[{"type":"x","id":"AA"}]}}`, "NotAllowedError"},
	} {
		var in, out bytes.Buffer
		_ = binary.Write(&in, binary.NativeEndian, uint32(len(c.msg)))
		in.WriteString(c.msg)
		if err := h.Serve(context.Background(), &in, &out); err != nil {
			t.Fatal(err)
		}

		msg, err := readMessage(&out)
		if err != nil {
			t.Fatal(err)
		}

		var rsp Response
		if err := json.Unmarshal(msg, &rsp); err != nil || rsp.Error == nil || rsp.Error.Name != c.want {
			t.Errorf("%s: got %s, want %s", name, msg, c.want)
		} else if c.want == "SecurityError" && !rsp.Error.Fallback {
			t.Errorf("%s: not handed to the browser", name)
		}
	}
}
