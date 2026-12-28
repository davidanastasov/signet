package nativehost

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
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

// Only a plain name of another site is worth asking for its list, and only when
// the page's own origin is valid.
func TestOtherSite(t *testing.T) {
	for _, c := range []struct {
		origin, rpID string
		want         bool
	}{
		{"https://example.com", "other.com", true},
		{"https://example.com", "login.example.com", true},
		{"http://localhost:3000", "other.localhost", true},
		{"https://example.com", "id.pi.internal", true},
		{"https://example.com", "xn--bcher-kva.example", true},

		{"http://example.com", "other.com", false},
		{"https://192.168.1.1", "other.com", false},
		{"null", "other.com", false},
		{"https://example.com", "com", false},
		{"https://example.com", "co.uk", false},
		{"https://example.com", "localhost", false},
		{"https://example.com", "192.168.1.1", false},
		{"https://example.com", "0x7f.1", false},
		{"https://example.com", "a.0x7f", false},
		{"https://example.com", "[::1]", false},
		{"https://example.com", "other.com:8443", false},
		{"https://example.com", "other.com/path", false},
		{"https://example.com", "other.com?x", false},
		{"https://example.com", "me@other.com", false},
		{"https://example.com", "https://other.com", false},
		{"https://example.com", "Other.com", false},
		{"https://example.com", "other.com.", false},
		{"https://example.com", ".other.com", false},
		{"https://example.com", "other..com", false},
		{"https://example.com", "other.com\n", false},
		{"https://example.com", strings.Repeat("a.", 126) + "com", false},
	} {
		if _, err := checkRPID(c.origin, c.rpID); errors.Is(err, errOtherSite) != c.want || !errors.Is(err, errSecurity) {
			t.Errorf("checkRPID(%q, %q): %v, want other site: %v", c.origin, c.rpID, err, c.want)
		}
	}
}

func TestIsRelated(t *testing.T) {
	const page = "https://login.shop.example"
	five := []string{"https://a.com", "https://b.com", "https://c.com", "https://d.com", "https://e.com"}
	for name, c := range map[string]struct {
		origin string
		list   []string
		want   bool
	}{
		"listed":              {page, []string{"https://a.com", page}, true},
		"default port":        {page, []string{page + ":443"}, true},
		"path and case":       {page, []string{"https://LOGIN.shop.example/x"}, true},
		"same port":           {page + ":8443", []string{page + ":8443"}, true},
		"local page":          {"http://app.localhost:3000", []string{"http://app.localhost:3000"}, true},
		"after bad entries":   {page, []string{"", "::", "%", "null", "com", "https://co.uk", "https://1.2.3.4", "https://", page}, true},
		"after relative ones": {page, []string{"//a.com", "//b.com", "//c.com", "//d.com", "//e.com", page}, true},
		"fifth name":          {page, append(five[:4:4], page), true},
		"known name is free":  {"https://x.a.com", append(five[:5:5], "https://f.com", "https://x.a.com"), true},
		"one name, many TLDs": {page, []string{"https://a.com", "https://a.net", "https://a.org", "https://a.co.uk", "https://a.de", "https://a.fr", page}, true},

		"no list":        {page, nil, false},
		"not listed":     {page, five, false},
		"sixth name":     {page, append(five[:5:5], page), false},
		"other port":     {page, []string{page + ":8443"}, false},
		"other scheme":   {page, []string{"http://login.shop.example", "http://login.shop.example:443"}, false},
		"parent":         {page, []string{"https://shop.example"}, false},
		"child":          {page, []string{"https://a.login.shop.example"}, false},
		"wildcard":       {page, []string{"https://*.shop.example", "*"}, false},
		"in user info":   {page, []string{"https://login.shop.example@evil.net"}, false},
		"without scheme": {page, []string{"login.shop.example"}, false},
	} {
		if got := isRelated(c.origin, c.list); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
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
		if name == "other site" { // asks for the list of related origins and gets no answer
			if want := `{"related":{"rpId":"b.example"}}`; string(msg) != want {
				t.Errorf("question %s, want %s", msg, want)
			}

			msg, err = readMessage(&out)
		}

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
