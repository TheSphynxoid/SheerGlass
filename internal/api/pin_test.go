package api

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const pinTestHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestParseJoinToken(t *testing.T) {
	pin, secret := ParseJoinToken("sgj1." + pinTestHex + ".abc_DEF-123")
	if pin != "sha256:"+pinTestHex || secret != "abc_DEF-123" {
		t.Fatalf("got %q, %q", pin, secret)
	}
	// An old token has no pin and is its own secret.
	if pin, secret := ParseJoinToken("abc_DEF-123"); pin != "" || secret != "abc_DEF-123" {
		t.Fatalf("old token: %q, %q", pin, secret)
	}
	// A prefix that is not a well-formed pin is not read as one.
	for _, bad := range []string{"sgj1.short.abc", "sgj1." + pinTestHex, "sgj1." + strings.ToUpper(pinTestHex[:63]) + "Z.abc", "sgj1." + pinTestHex + "."} {
		if pin, secret := ParseJoinToken(bad); pin != "" || secret != bad {
			t.Errorf("%q: got %q, %q", bad, pin, secret)
		}
	}
}

type pinFixture struct {
	st  *store.Store
	log *audit.Log
	srv *Server
}

func newPinFixture(t *testing.T) *pinFixture {
	t.Helper()
	st, err := storetest.Open(t, filepath.Join(t.TempDir(), "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	l := audit.New(st)
	return &pinFixture{st: st, log: l, srv: New(Options{Store: st, Audit: l})}
}

func (f *pinFixture) register(t *testing.T, c *Client, tok string) error {
	t.Helper()
	_, err := c.Register(context.Background(), tok, NodeInfo{Name: "box", Arch: "amd64", Location: "home", Availability: "always-on"}, "")
	return err
}

func TestJoinTokenOldFormatStillRegisters(t *testing.T) {
	f := newPinFixture(t)
	hs := httptest.NewServer(f.srv.Handler())
	defer hs.Close()
	tok, err := CreateJoinToken(context.Background(), f.st, f.log, "default", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(tok, "sgj1.") {
		t.Fatalf("a token minted without a pin has the new form: %q", tok)
	}
	if err := f.register(t, NewClient(hs.URL, ""), tok); err != nil {
		t.Fatal(err)
	}
}

func TestJoinTokenCarriesPinAndRegisters(t *testing.T) {
	f := newPinFixture(t)
	hs := httptest.NewServer(f.srv.Handler())
	defer hs.Close()
	pin := "sha256:" + pinTestHex
	tok, err := CreateJoinToken(context.Background(), f.st, f.log, "default", "sheerglass", pin)
	if err != nil {
		t.Fatal(err)
	}
	gotPin, secret := ParseJoinToken(tok)
	if gotPin != pin || secret == "" || tok != "sgj1."+pinTestHex+"."+secret {
		t.Fatalf("token %q parsed as %q, %q", tok, gotPin, secret)
	}
	if err := f.register(t, NewClient(hs.URL, ""), tok); err != nil {
		t.Fatal(err)
	}
	// A replace token carries the pin too.
	repl, err := CreateReplaceJoinToken(context.Background(), f.st, f.log, "default", "box", "sheerglass", pin)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := ParseJoinToken(repl); p != pin {
		t.Errorf("replace token pin %q", p)
	}
	// A malformed pin is refused before anything is stored.
	if _, err := CreateJoinToken(context.Background(), f.st, f.log, "default", "sheerglass", "sha256:zz"); err == nil {
		t.Error("a malformed pin was accepted")
	}
}

// pinnedServer serves the API over TLS only and returns its URL and pin.
func pinnedServer(t *testing.T, f *pinFixture) (url, pin string) {
	t.Helper()
	dir := t.TempDir()
	addr := freeAddr(t)
	_, pin, err := EnsureServerCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	wrap, _, err := TLSWrap(dir, "127.0.0.1", func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, addr, f.srv.Handler(), wrap) }()
	t.Cleanup(func() { cancel(); <-done })
	waitDial(t, addr)
	return "https://" + addr, pin
}

func TestPinnedClientAcceptsAnyOfListedPins(t *testing.T) {
	f := newPinFixture(t)
	url, pin := pinnedServer(t, f)
	other := "sha256:" + pinTestHex
	for _, pins := range [][]string{{pin}, {other, pin}, {pin, other}} {
		hc, err := PinnedHTTPClient(&http.Client{Timeout: testwait.Ceiling}, pins)
		if err != nil {
			t.Fatal(err)
		}
		c := NewClient(url, "")
		c.HTTP = hc
		if _, err := c.Info(context.Background()); err != nil {
			var ae *Error
			if !errors.As(err, &ae) { // a 401 from the API still proves the handshake passed
				t.Errorf("pins %v: %v", pins, err)
			}
		}
	}
}

func TestPinMismatchRefused(t *testing.T) {
	f := newPinFixture(t)
	url, pin := pinnedServer(t, f)
	wrong := "sha256:" + pinTestHex
	hc, err := PinnedHTTPClient(nil, []string{wrong})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(url, "secret-bearer-value")
	c.HTTP = hc
	_, err = c.Info(context.Background())
	var pm *PinMismatchError
	if !errors.As(err, &pm) {
		t.Fatalf("err = %v, want a PinMismatchError", err)
	}
	msg := err.Error()
	if !strings.Contains(msg, wrong[:len("sha256:")+8]) || !strings.Contains(msg, pin[:len("sha256:")+8]) {
		t.Errorf("message does not name both pin prefixes: %q", msg)
	}
	// Prefixes only: not a whole pin, and no credential.
	if strings.Contains(msg, wrong[:len("sha256:")+9]) || strings.Contains(msg, pin[:len("sha256:")+9]) || strings.Contains(msg, "secret-bearer-value") {
		t.Errorf("message names more than a prefix: %q", msg)
	}
}

func TestPinnedClientNeverSpeaksPlainHTTP(t *testing.T) {
	var hits int
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++ }))
	defer hs.Close()
	hc, err := PinnedHTTPClient(nil, []string{"sha256:" + pinTestHex})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := hc.Get(hs.URL); err == nil {
		t.Error("a pinned client fetched an http:// URL")
	}
	// Nor does it follow a redirect to plain http.
	req, _ := http.NewRequest(http.MethodGet, hs.URL, nil)
	if hc.CheckRedirect == nil || hc.CheckRedirect(req, nil) == nil {
		t.Error("a pinned client follows a redirect to plain http")
	}
	if hits != 0 {
		t.Errorf("plain server saw %d requests", hits)
	}
}

func waitDial(t *testing.T, addr string) {
	t.Helper()
	testwait.For(t, addr+" to answer", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
}

func TestPinnedHTTPClientRefusesBadPins(t *testing.T) {
	if _, err := PinnedHTTPClient(nil, nil); err == nil {
		t.Error("no pins accepted")
	}
	if _, err := PinnedHTTPClient(nil, []string{"sha256:12"}); err == nil {
		t.Error("short pin accepted")
	}
	if p, err := NormalizePin(strings.ToUpper("sha256:" + pinTestHex)); err != nil || p != "sha256:"+pinTestHex {
		t.Errorf("NormalizePin = %q, %v", p, err)
	}
	if p, err := NormalizePin(pinTestHex); err != nil || p != "sha256:"+pinTestHex {
		t.Errorf("bare hex: %q, %v", p, err)
	}
}

func TestTLSOnlyEndToEnd(t *testing.T) {
	f := newPinFixture(t)
	url, pin := pinnedServer(t, f)
	tok, err := CreateJoinToken(context.Background(), f.st, f.log, "default", "sheerglass", pin)
	if err != nil {
		t.Fatal(err)
	}
	tokPin, _ := ParseJoinToken(tok)
	hc, err := PinnedHTTPClient(&http.Client{Timeout: testwait.Ceiling}, []string{tokPin})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(url, "")
	c.HTTP = hc
	if err := f.register(t, c, tok); err != nil {
		t.Fatalf("pinned register: %v", err)
	}
	// An unpinned client (system roots) fails against the self-signed cert.
	un := NewClient(url, "")
	un.HTTP = &http.Client{Timeout: testwait.Ceiling}
	if _, err := un.Info(context.Background()); err == nil {
		t.Error("an unpinned client reached the TLS-only server")
	}
	// A plain client gets nothing but the 426.
	plain := NewClient(strings.Replace(url, "https://", "http://", 1), "")
	plain.HTTP = &http.Client{Timeout: testwait.Ceiling}
	if _, err := plain.Info(context.Background()); err == nil {
		t.Error("a plain client was served on a TLS-only server")
	}
}

// lockedBuffer is a bytes.Buffer safe for a writer and a reader at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestPinNeverSentAsCredentialNorLogged(t *testing.T) {
	f := newPinFixture(t)
	// The server's connection goroutines log (a refused handshake) while
	// the test reads, so the buffer is shared under a lock.
	var logs lockedBuffer
	prev := log.Writer()
	log.SetOutput(&logs)
	defer log.SetOutput(prev)
	var sawAuth []string
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawAuth = append(sawAuth, r.Header.Get("Authorization"))
		f.srv.Handler().ServeHTTP(w, r)
	}))
	defer hs.Close()
	pin := "sha256:" + pinTestHex
	tok, err := CreateJoinToken(context.Background(), f.st, f.log, "default", "sheerglass", pin)
	if err != nil {
		t.Fatal(err)
	}
	_, secret := ParseJoinToken(tok)
	// A wrong token over a plain test server, and the real one over a pinned
	// mismatch: neither the secret nor the whole token may reach a log or an
	// error.
	c := NewClient(hs.URL, "")
	err1 := f.register(t, c, tok)
	url, _ := pinnedServer(t, f)
	hc, _ := PinnedHTTPClient(nil, []string{pin})
	pc := NewClient(url, "")
	pc.HTTP = hc
	err2 := f.register(t, pc, tok)
	if err2 == nil {
		t.Fatal("registered over a mismatched pin")
	}
	all := logs.String() + err2.Error()
	if err1 != nil {
		all += err1.Error()
	}
	if strings.Contains(all, secret) {
		t.Errorf("the join token secret reached a log or an error: %q", all)
	}
	for _, h := range sawAuth {
		// The join token goes whole (the server hashes the whole string); the
		// pin is never sent on its own as a credential.
		if h != "Bearer "+tok {
			t.Errorf("Authorization = %q, want the whole join token", h)
		}
	}
	rows, err := store.Unscoped(f.st, "test").QueryContext(context.Background(), `SELECT COALESCE(data,'') FROM audit`)
	if err == nil {
		defer rows.Close()
		for rows.Next() {
			var d string
			rows.Scan(&d)
			if strings.Contains(d, secret) {
				t.Error("the join token secret reached the audit log")
			}
		}
	}
}

func TestMintJoinTokenCarriesTheServerPin(t *testing.T) {
	f := newPinFixture(t)
	if _, err := f.st.EnsureOrg(context.Background(), "default"); err != nil {
		t.Fatal(err)
	}
	pin := "sha256:" + pinTestHex
	actor := OwnerActor("default", audit.SourceCLI)
	for _, c := range []struct {
		pin  func() string
		want string
	}{{nil, ""}, {func() string { return "" }, ""}, {func() string { return pin }, pin}} {
		svc := NewService(Options{Store: f.st, Audit: f.log, ServerPin: c.pin})
		tok, err := svc.MintJoinToken(context.Background(), actor, "")
		if err != nil {
			t.Fatal(err)
		}
		if got, _ := ParseJoinToken(tok); got != c.want {
			t.Errorf("token pin = %q, want %q", got, c.want)
		}
	}
}

// A pin against a server whose certificate a public authority vouches for
// (the public hostname) says the pin is the mistake, not the server.
func TestPinMismatchOnAPubliclyTrustedCertificateSaysSo(t *testing.T) {
	hs := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer hs.Close()
	pool := x509.NewCertPool()
	pool.AddCert(hs.Certificate())
	prev := systemRoots
	systemRoots = pool
	defer func() { systemRoots = prev }()
	hc, err := PinnedHTTPClient(nil, []string{"sha256:" + pinTestHex})
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(hs.URL, "t")
	c.HTTP = hc
	_, err = c.Info(context.Background())
	var pm *PinMismatchError
	if !errors.As(err, &pm) || !pm.PublicCA || !strings.Contains(err.Error(), "remove --pin / server_pins for the public hostname") {
		t.Fatalf("err = %v", err)
	}
	// Not vouched for: the rotation advice stays.
	systemRoots = x509.NewCertPool()
	_, err = c.Info(context.Background())
	if !errors.As(err, &pm) || pm.PublicCA || !strings.Contains(err.Error(), "add its new pin") {
		t.Fatalf("untrusted: %v", err)
	}
}
