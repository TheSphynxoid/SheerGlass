package api

import (
	"errors"
	"net/url"
	"strings"
)

// maxRedirectURILen caps a redirect URI's length.
const maxRedirectURILen = 2000

// loopbackHosts are the hosts an http redirect URI may name (RFC 8252
// §7.3): a native app's loopback listener, on any port.
var loopbackHosts = map[string]bool{"127.0.0.1": true, "::1": true, "localhost": true}

// validRedirectURI checks a client's redirect URI as registered: an http
// loopback address (127.0.0.1, [::1] or localhost, any port), any https
// address, or a private-use scheme in reverse-DNS form (it contains a dot,
// RFC 8252 §7.1). No fragment, userinfo or wildcard; javascript:, data: and
// file: are refused. The error says what is wrong, never echoing the URI.
func validRedirectURI(raw string) error {
	if raw == "" {
		return errors.New("a redirect URI is empty")
	}
	if len(raw) > maxRedirectURILen {
		return errors.New("a redirect URI is too long")
	}
	if strings.ContainsAny(raw, "#*") {
		return errors.New("a redirect URI may not carry a fragment or a wildcard")
	}
	for _, r := range raw {
		if r <= ' ' || r == 0x7f {
			return errors.New("a redirect URI may not carry spaces or control characters")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" {
		return errors.New("a redirect URI must be an absolute URI")
	}
	if u.User != nil {
		return errors.New("a redirect URI may not carry userinfo")
	}
	switch u.Scheme { // url.Parse lowercases the scheme
	case "javascript", "data", "file", "vbscript", "blob", "about":
		return errors.New("a redirect URI may not use the " + u.Scheme + ": scheme")
	case "https":
		if u.Host == "" || u.Hostname() == "" || u.Opaque != "" {
			return errors.New("an https redirect URI must name a host")
		}
		return nil
	case "http":
		if u.Opaque != "" || !loopbackHosts[strings.ToLower(u.Hostname())] {
			return errors.New("an http redirect URI must be a loopback address (127.0.0.1, [::1] or localhost)")
		}
		return nil
	}
	if !strings.Contains(u.Scheme, ".") {
		return errors.New("a private-use redirect scheme must be in reverse-DNS form, such as com.example.app")
	}
	return nil
}
