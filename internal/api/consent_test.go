package api

import (
	"net/url"
	"testing"
	"time"
)

func TestMatchRedirectURI(t *testing.T) {
	reg := []string{"https://app.example.net/cb", "http://127.0.0.1/callback", "com.example.app:/oauth"}
	cases := map[string]bool{
		"https://app.example.net/cb":        true,
		"https://app.example.net:8443/cb":   false, // https matches exactly
		"https://app.example.net/cb?x=1":    false,
		"https://app.example.net/cb/":       false,
		"http://127.0.0.1/callback":         true,
		"http://127.0.0.1:53111/callback":   true, // loopback: any port
		"http://127.0.0.1:53111/other":      false,
		"http://localhost:53111/callback":   false, // another loopback name is another URI
		"http://[::1]:53111/callback":       false,
		"https://127.0.0.1:53111/callback":  false,
		"com.example.app:/oauth":            true,
		"com.example.app:/oauth2":           false,
		"http://127.0.0.1:53111/callback?x": false,
	}
	for got, want := range cases {
		if m := matchRedirectURI(reg, got); m != want {
			t.Errorf("matchRedirectURI(%q) = %v, want %v", got, m, want)
		}
	}
}

func TestRedirectTarget(t *testing.T) {
	cases := []struct{ uri, origin, dest string }{
		{"https://App.Example.net/cb", "https://app.example.net", "app.example.net"},
		{"https://app.example.net:8443/cb", "https://app.example.net:8443", "app.example.net:8443"},
		{"http://127.0.0.1:53111/cb", "http://127.0.0.1:53111", "this machine"},
		{"http://[::1]:53111/cb", "http://[::1]:53111", "this machine"},
		{"com.example.app:/cb", "com.example.app:", "the app on this device that opens com.example.app: links"},
	}
	for _, c := range cases {
		u, _ := url.Parse(c.uri)
		o, d, err := redirectTarget(u)
		if err != nil || o != c.origin || d != c.dest {
			t.Errorf("redirectTarget(%q) = %q, %q, %v", c.uri, o, d, err)
		}
	}
	// A host a CSP source cannot carry is refused, not pasted into the policy.
	u := &url.URL{Scheme: "https", Host: "a.example;script-src", Path: "/cb"}
	if _, _, err := redirectTarget(u); err == nil {
		t.Error("a host with ';' became a CSP source")
	}
}

func TestLifetimesUnder(t *testing.T) {
	for days, want := range map[int][]time.Duration{
		1:  {8 * time.Hour, 24 * time.Hour},
		3:  {8 * time.Hour, 24 * time.Hour, 72 * time.Hour},
		7:  {8 * time.Hour, 24 * time.Hour, 168 * time.Hour},
		30: {8 * time.Hour, 24 * time.Hour, 168 * time.Hour, 720 * time.Hour},
	} {
		got := lifetimesUnder(time.Duration(days) * 24 * time.Hour)
		if len(got) != len(want) {
			t.Errorf("%d days: %v, want %v", days, got, want)
			continue
		}
		for i := range got {
			if got[i] != want[i] {
				t.Errorf("%d days: %v, want %v", days, got, want)
			}
		}
	}
}
