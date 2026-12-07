package api

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// joinTokenPrefix starts a join token that carries the private listener's
// pin: "sgj1.<64 hex SHA-256 of the server's SPKI>.<secret>". A token
// without it (every token before pinning) is the secret alone.
const joinTokenPrefix = "sgj1."

const pinPrefix = "sha256:"

// NormalizePin returns pin in its one form, "sha256:" and 64 lower-case hex
// digits. It accepts the bare hex and any letter case.
func NormalizePin(pin string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(pin))
	h = strings.TrimPrefix(h, pinPrefix)
	if raw, err := hex.DecodeString(h); err != nil || len(raw) != 32 {
		return "", errors.New("a pin is sha256: and 64 hex digits (`sheerglassd tls fingerprint` prints it)")
	}
	return pinPrefix + h, nil
}

// joinToken is the form of a join token whose secret is secret: with pin
// ("" for none) it carries the pin.
func joinToken(pin, secret string) string {
	if pin == "" {
		return secret
	}
	return joinTokenPrefix + strings.TrimPrefix(pin, pinPrefix) + "." + secret
}

// ParseJoinToken splits a join token into the pin it carries ("sha256:..."),
// "" for a token from before pinning, and its secret. The whole token is
// still what the server checks, so the agent sends it unchanged. Anything
// that is not exactly the new form is an old token: its own secret.
func ParseJoinToken(tok string) (pin, secret string) {
	rest, ok := strings.CutPrefix(tok, joinTokenPrefix)
	if !ok {
		return "", tok
	}
	h, sec, ok := strings.Cut(rest, ".")
	if !ok || sec == "" || len(h) != 64 || h != strings.ToLower(h) {
		return "", tok
	}
	if _, err := hex.DecodeString(h); err != nil {
		return "", tok
	}
	return pinPrefix + h, sec
}

// PinMismatchError is a server certificate whose key is not any pinned one.
// It names only the first characters of each pin, enough to tell them apart.
type PinMismatchError struct {
	Expected []string // the pinned pins
	Seen     string
	// PublicCA is set when the certificate also verifies against the system
	// roots for the host asked: the pin is then for the wrong server (the
	// public hostname has no pin, only the private listener does).
	PublicCA bool
	leaf     *x509.Certificate
	inter    *x509.CertPool
}

// systemRoots is the pool the PublicCA check verifies against; nil is the
// system roots. Tests replace it.
var systemRoots *x509.CertPool

func shortPin(p string) string {
	if len(p) > len(pinPrefix)+8 {
		return p[:len(pinPrefix)+8]
	}
	return p
}

func (e *PinMismatchError) Error() string {
	if e.PublicCA {
		return "the server's certificate is valid for its name from a public authority, so it has no pin to match: pins are for the private listener; remove --pin / server_pins for the public hostname (nothing was sent)"
	}
	var exp []string
	for _, p := range e.Expected {
		exp = append(exp, shortPin(p)+"...")
	}
	return fmt.Sprintf("the server's key does not match the pin: expected %s, saw %s... (if the server's certificate was rotated, add its new pin; nothing was sent)",
		strings.Join(exp, " or "), shortPin(e.Seen))
}

// pinOnly refuses everything but https, so a pinned client can never be
// downgraded to plain HTTP by its URL or a redirect.
type pinOnly struct{ rt http.RoundTripper }

func (p pinOnly) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Scheme != "https" {
		if req.Body != nil {
			req.Body.Close()
		}
		return nil, errors.New("a pinned client speaks https only; this URL is " + req.URL.Scheme + "://")
	}
	resp, err := p.rt.RoundTrip(req)
	var pm *PinMismatchError
	if err != nil && errors.As(err, &pm) && pm.leaf != nil {
		opts := x509.VerifyOptions{Roots: systemRoots, Intermediates: pm.inter, DNSName: req.URL.Hostname()}
		if _, verr := pm.leaf.Verify(opts); verr == nil {
			pm.PublicCA = true
		}
	}
	return resp, err
}

// PinnedHTTPClient returns a client that trusts exactly the certificates
// whose SPKI hashes to one of pins (any one: a rotation is staged with the
// old and the new pin both listed), whatever the system roots say and
// whatever name the certificate carries. TLS is 1.2 at least. It speaks
// https only and follows no redirect to anything else; base's timeouts and
// transport settings are kept (base may be nil). A mismatch is a
// *PinMismatchError; nothing falls back to plain HTTP.
func PinnedHTTPClient(base *http.Client, pins []string) (*http.Client, error) {
	if len(pins) == 0 {
		return nil, errors.New("no pin")
	}
	want := make(map[string]bool, len(pins))
	list := make([]string, 0, len(pins))
	for _, p := range pins {
		n, err := NormalizePin(p)
		if err != nil {
			return nil, err
		}
		if !want[n] {
			want[n] = true
			list = append(list, n)
		}
	}
	var tr *http.Transport
	out := &http.Client{}
	if base != nil {
		*out = *base
		if t, ok := base.Transport.(*http.Transport); ok {
			tr = t.Clone()
		}
	}
	if tr == nil {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	tr.TLSClientConfig = &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true, // replaced by the pin check below; never the system roots
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("the server sent no certificate")
			}
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if got := Pin(c); !want[got] {
				inter := x509.NewCertPool()
				for _, r := range raw[1:] {
					if ic, err := x509.ParseCertificate(r); err == nil {
						inter.AddCert(ic)
					}
				}
				return &PinMismatchError{Expected: list, Seen: got, leaf: c, inter: inter}
			}
			return nil
		}}
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{} // http/1.1 only, as the server
	out.Transport = pinOnly{tr}
	out.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if req.URL.Scheme != "https" {
			return errors.New("refusing a redirect to " + req.URL.Scheme + "://")
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return out, nil
}
