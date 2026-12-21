package nativehost

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// errSecurity means the website may not use this RP ID.
var errSecurity = errors.New("this site may not use this RP ID")

// checkRPID returns the RP ID a website may use, following WebAuthn: the host
// itself, or a parent domain that is not a public suffix. An empty rpID means
// the host. The browser normally does this; the extension replaces the browser.
func checkRPID(origin, rpID string) (string, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme+"://"+u.Host != origin {
		return "", errSecurity // has a path, user info, or is malformed
	}

	host := u.Hostname()
	switch {
	case u.Scheme == "https":
	case u.Scheme == "http" && (host == "localhost" || strings.HasSuffix(host, ".localhost")):
	default:
		return "", errSecurity
	}

	if _, err := netip.ParseAddr(host); err == nil || host == "" || host != strings.ToLower(host) || strings.HasSuffix(host, ".") {
		return "", errSecurity
	}

	if rpID == "" || rpID == host {
		return host, nil
	}

	if !strings.HasSuffix(host, "."+rpID) {
		return "", errSecurity
	}

	// EffectiveTLDPlusOne fails exactly when rpID is itself a public suffix.
	if _, err := publicsuffix.EffectiveTLDPlusOne(rpID); err != nil {
		return "", errSecurity
	}

	return rpID, nil
}
