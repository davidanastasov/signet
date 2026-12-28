package nativehost

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"
)

// errSecurity means the website may not use this RP ID.
var errSecurity = errors.New("this site may not use this RP ID")

// errOtherSite means the RP ID belongs to another site, which may still list
// this one as related.
var errOtherSite = fmt.Errorf("%w: it belongs to another site", errSecurity)

// domainName is a lowercase name with at least two labels. The last starts with a
// letter: URL parsers read names such as 0x7f.1 as IP addresses.
var domainName = regexp.MustCompile(`^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z]([a-z0-9-]*[a-z0-9])?$`)

// maxLabels is how many different names (example in example.co.uk) count in a
// list of related origins; WebAuthn asks for at least five.
const maxLabels = 5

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

	// EffectiveTLDPlusOne fails exactly when rpID is itself a public suffix.
	if _, err := publicsuffix.EffectiveTLDPlusOne(rpID); err != nil {
		return "", errSecurity
	}

	if strings.HasSuffix(host, "."+rpID) {
		return rpID, nil
	}

	if len(rpID) > 253 || !domainName.MatchString(rpID) {
		return "", errSecurity // not a name to fetch a list from
	}

	return "", errOtherSite
}

// isRelated tells whether an RP ID's list of related origins names this origin
// (WebAuthn Level 3, 5.11.1). Origin has passed checkRPID; the list has not.
func isRelated(origin string, list []string) bool {
	page, err := url.Parse(origin)
	if err != nil {
		return false
	}

	seen := map[string]bool{}
	for _, item := range list {
		u, err := url.Parse(item)
		if err != nil || !u.IsAbs() {
			continue
		}

		host := strings.ToLower(u.Hostname())
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}

		domain, err := publicsuffix.EffectiveTLDPlusOne(host)
		if err != nil {
			continue
		}

		label, _, _ := strings.Cut(domain, ".")
		if len(seen) >= maxLabels && !seen[label] {
			continue
		}

		if u.Scheme == page.Scheme && host == page.Hostname() && port(u) == port(page) {
			return true
		}

		seen[label] = true
	}

	return false
}

func port(u *url.URL) string {
	switch p := u.Port(); {
	case p != "":
		return p
	case u.Scheme == "https":
		return "443"
	case u.Scheme == "http":
		return "80"
	}

	return ""
}
