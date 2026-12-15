// Package testnet keeps test binaries off real GitHub. A package whose
// tests must never reach GitHub calls RefuseGitHub from its TestMain:
// http.DefaultTransport then refuses every GitHub host, through a proxy or
// not, before a packet leaves. Only tests use it.
package testnet

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// gitHubHosts are refused, and so is every host under them.
var gitHubHosts = []string{"github.com", "githubusercontent.com"}

// IsGitHub reports whether host (a name, with or without a port) is a
// GitHub host: github.com, githubusercontent.com or one under them.
func IsGitHub(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, g := range gitHubHosts {
		if host == g || strings.HasSuffix(host, "."+g) {
			return true
		}
	}
	return false
}

func refusal(host string) error {
	return fmt.Errorf("testnet: a test reached for the real GitHub host %q; fake it with httptest", host)
}

// Transport is a clone of base that refuses GitHub's hosts: its Proxy
// refuses a request for one (so no CONNECT goes out), and its DialContext
// refuses a dial to one.
func Transport(base *http.Transport) *http.Transport {
	tr := base.Clone()
	proxy := tr.Proxy
	tr.Proxy = func(r *http.Request) (*url.URL, error) {
		if IsGitHub(r.URL.Host) {
			return nil, refusal(r.URL.Hostname())
		}
		if proxy == nil {
			return nil, nil
		}
		return proxy(r)
	}
	dial := tr.DialContext
	if dial == nil {
		dial = (&net.Dialer{}).DialContext
	}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if IsGitHub(addr) {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				host = addr
			}
			return nil, refusal(host)
		}
		return dial(ctx, network, addr)
	}
	if dialTLS := tr.DialTLSContext; dialTLS != nil {
		tr.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if IsGitHub(addr) {
				return nil, refusal(addr)
			}
			return dialTLS(ctx, network, addr)
		}
	}
	return tr
}

// RefuseGitHub replaces http.DefaultTransport (an *http.Transport still,
// since code clones it) with Transport of it. Call it from TestMain,
// before any test runs.
func RefuseGitHub() {
	http.DefaultTransport = Transport(http.DefaultTransport.(*http.Transport))
}
