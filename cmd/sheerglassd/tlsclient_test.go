package main

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

func okHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			io.WriteString(w, "tls")
			return
		}
		io.WriteString(w, "plain")
	})
}

func body(t *testing.T, c *api.Client) (string, error) {
	t.Helper()
	resp, err := c.HTTP.Get(c.BaseURL + "/v1/info")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return string(b), io.ErrUnexpectedEOF
	}
	return string(b), nil
}

func muxServer(t *testing.T, state string, plain bool) string {
	t.Helper()
	wrap, _, err := api.TLSWrap(state, "127.0.0.1", func() bool { return plain })
	if err != nil {
		t.Fatal(err)
	}
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: okHandler()}
	go hs.Serve(wrap(inner))
	t.Cleanup(func() { hs.Close() })
	return inner.Addr().String()
}

func TestUpgradeCheckSpeaksPinnedTLSWhenSetUp(t *testing.T) {
	state := t.TempDir()
	addr := muxServer(t, state, false) // plain refused: only TLS can answer
	got, err := body(t, localAPIClient(state, addr, "tok"))
	if err != nil || got != "tls" {
		t.Fatalf("got %q, %v", got, err)
	}
	// A server with another key is not trusted over TLS; plain is refused too.
	other := t.TempDir()
	addr2 := muxServer(t, other, false)
	if got, err := body(t, localAPIClient(state, addr2, "tok")); err == nil {
		t.Errorf("a server with another key answered %q", got)
	}
}

func TestUpgradeCheckFallsBackToPlainOnlyWhenTheServerHasNoTLS(t *testing.T) {
	state := t.TempDir()
	api.EnsureServerCert(state, "127.0.0.1") // the certificate exists on disk
	srv := httptest.NewServer(okHandler())   // an older release: plain only
	defer srv.Close()
	got, err := body(t, localAPIClient(state, strings.TrimPrefix(srv.URL, "http://"), "tok"))
	if err != nil || got != "plain" {
		t.Fatalf("got %q, %v", got, err)
	}
	// No certificate on disk: plain, as before.
	got, err = body(t, localAPIClient(t.TempDir(), strings.TrimPrefix(srv.URL, "http://"), "tok"))
	if err != nil || got != "plain" {
		t.Fatalf("no cert: got %q, %v", got, err)
	}
}
