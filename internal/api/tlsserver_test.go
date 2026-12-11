package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	a := l.Addr().String()
	l.Close()
	return a
}

// serveTLS runs Serve with the TLS wrapper and returns its address, the pin
// and a switch for plain_http.
func serveTLS(t *testing.T, dir string, initialPlain bool) (addr, pin string, plain *atomic.Bool) {
	t.Helper()
	plain = &atomic.Bool{}
	plain.Store(initialPlain)
	addr = freeAddr(t)
	_, pin, err := EnsureServerCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	wrap, _, err := TLSWrap(dir, "127.0.0.1", plain.Load)
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, addr, h, wrap) }()
	t.Cleanup(func() { cancel(); <-done })
	testwait.For(t, addr+" to accept connections", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	return addr, pin, plain
}

// tlsClient trusts exactly the pinned key, as the agent and CLI will.
func tlsClient(pin string) *http.Client {
	return &http.Client{Timeout: testwait.Ceiling, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
		InsecureSkipVerify: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			c, err := x509.ParseCertificate(raw[0])
			if err != nil {
				return err
			}
			if Pin(c) != pin {
				return io.ErrUnexpectedEOF
			}
			return nil
		}}}}
}

func get(c *http.Client, url string) (int, string, error) {
	resp, err := c.Get(url)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b), nil
}

func TestPlainHTTPUnchangedByDefault(t *testing.T) {
	addr, pin, _ := serveTLS(t, t.TempDir(), true)
	code, body, err := get(&http.Client{Timeout: testwait.Ceiling}, "http://"+addr+"/")
	if err != nil || code != 200 || body != "hello" {
		t.Fatalf("plain: %d %q %v", code, body, err)
	}
	code, body, err = get(tlsClient(pin), "https://"+addr+"/")
	if err != nil || code != 200 || body != "hello" {
		t.Fatalf("tls: %d %q %v", code, body, err)
	}
	if _, _, err := get(tlsClient("sha256:00"), "https://"+addr+"/"); err == nil {
		t.Error("a client pinned to another key connected")
	}
}

func TestSwitchToTLSOnlyAnswers426ToPlain(t *testing.T) {
	addr, pin, _ := serveTLS(t, t.TempDir(), false)
	code, body, err := get(&http.Client{Timeout: testwait.Ceiling}, "http://"+addr+"/")
	if err != nil || code != 426 || body == "hello" || !strings.Contains(body, "TLS") {
		t.Fatalf("plain: %d %q %v", code, body, err)
	}
	if code, body, err = get(tlsClient(pin), "https://"+addr+"/"); err != nil || code != 200 || body != "hello" {
		t.Fatalf("tls: %d %q %v", code, body, err)
	}
}

func TestSettingTakesEffectWithoutRestart(t *testing.T) {
	addr, _, plain := serveTLS(t, t.TempDir(), true)
	c := &http.Client{Timeout: testwait.Ceiling, Transport: &http.Transport{DisableKeepAlives: true}}
	if code, _, err := get(c, "http://"+addr+"/"); err != nil || code != 200 {
		t.Fatalf("before: %d %v", code, err)
	}
	plain.Store(false)
	if code, _, err := get(c, "http://"+addr+"/"); err != nil || code != 426 {
		t.Fatalf("after off: %d %v", code, err)
	}
	plain.Store(true)
	if code, _, err := get(c, "http://"+addr+"/"); err != nil || code != 200 {
		t.Fatalf("after on: %d %v", code, err)
	}
}

func TestCertFileModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes are not meaningful on Windows")
	}
	dir := t.TempDir()
	if _, _, err := EnsureServerCert(dir, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	for p, want := range map[string]os.FileMode{
		filepath.Join(dir, "tls"):               0o700,
		filepath.Join(dir, "tls", "server.key"): 0o600,
	} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != want {
			t.Errorf("%s: %v %v, want %v", p, fi, err, want)
		}
	}
	if _, err := RotateServerCert(dir, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "tls", "server.key")); fi.Mode().Perm() != 0o600 {
		t.Errorf("rotated key mode %v", fi.Mode())
	}
}

func TestCertNamesTheListenIPAndLocalhost(t *testing.T) {
	c, _, err := EnsureServerCert(t.TempDir(), "100.64.0.7")
	if err != nil {
		t.Fatal(err)
	}
	if c.Leaf.VerifyHostname("100.64.0.7") != nil || c.Leaf.VerifyHostname("localhost") != nil {
		t.Errorf("SAN = %v %v", c.Leaf.IPAddresses, c.Leaf.DNSNames)
	}
	if c.Leaf.PublicKeyAlgorithm != x509.ECDSA {
		t.Error("not ECDSA")
	}
	if d := time.Until(c.Leaf.NotAfter); d < 9*365*24*time.Hour {
		t.Errorf("valid for %v", d)
	}
}

func TestRenewalKeepsPin(t *testing.T) {
	dir := t.TempDir()
	_, pin, err := EnsureServerCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	_, again, _ := EnsureServerCert(dir, "127.0.0.1")
	if again != pin {
		t.Fatal("a second start changed the pin")
	}
	// Expired (or lost) certificate: issued again on the same key.
	crt := filepath.Join(dir, "tls", "server.crt")
	old, _ := os.ReadFile(crt)
	os.Remove(crt)
	c, renewed, err := EnsureServerCert(dir, "127.0.0.1")
	if err != nil || renewed != pin {
		t.Fatalf("renewed pin %s (%v), want %s", renewed, err, pin)
	}
	if now, _ := os.ReadFile(crt); bytes.Equal(now, old) || c.Leaf == nil {
		t.Error("the certificate was not issued again")
	}
	// A new listen address: new certificate, same key.
	c2, p2, err := EnsureServerCert(dir, "100.64.0.9")
	if err != nil || p2 != pin || c2.Leaf.VerifyHostname("100.64.0.9") != nil {
		t.Errorf("new host: pin %s (%v)", p2, err)
	}
}

func TestRotateChangesPin(t *testing.T) {
	dir := t.TempDir()
	_, pin, _ := EnsureServerCert(dir, "127.0.0.1")
	np, err := RotateServerCert(dir, "127.0.0.1")
	if err != nil || np == pin || !strings.HasPrefix(np, "sha256:") || len(np) != len("sha256:")+64 {
		t.Fatalf("rotate: %s %v", np, err)
	}
	if _, got, _ := EnsureServerCert(dir, "127.0.0.1"); got != np {
		t.Error("the next start does not serve the rotated certificate")
	}
}

func TestRotationReachesARunningServer(t *testing.T) {
	dir := t.TempDir()
	addr, pin, _ := serveTLS(t, dir, true)
	if _, _, err := get(tlsClient(pin), "https://"+addr+"/"); err != nil {
		t.Fatal(err)
	}
	np, err := RotateServerCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if code, _, err := get(tlsClient(np), "https://"+addr+"/"); err != nil || code != 200 {
		t.Fatalf("after rotation: %d %v", code, err)
	}
}

func TestUnreadableKeyIsAnErrorNotANewKey(t *testing.T) {
	dir := t.TempDir()
	_, pin, _ := EnsureServerCert(dir, "127.0.0.1")
	key := filepath.Join(dir, "tls", "server.key")
	good, _ := os.ReadFile(key)
	os.WriteFile(key, []byte("garbage"), 0o600)
	if _, _, err := EnsureServerCert(dir, "127.0.0.1"); err == nil {
		t.Fatal("a corrupt key was accepted or replaced")
	}
	if w, _, err := TLSWrap(dir, "127.0.0.1", func() bool { return true }); err == nil || w == nil {
		t.Fatal("TLSWrap must report the bad key and still return a wrapper")
	}
	if b, _ := os.ReadFile(key); string(b) != "garbage" {
		t.Error("the corrupt key was overwritten")
	}
	os.WriteFile(key, good, 0o600)
	if _, p, err := EnsureServerCert(dir, "127.0.0.1"); err != nil || p != pin {
		t.Errorf("restored key: %s %v", p, err)
	}
}

func TestTLSKeyNeverInOutput(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	dir := t.TempDir()
	var msgs []string
	_, pin, err := EnsureServerCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "tls", "server.key")
	pemKey, _ := os.ReadFile(keyPath)
	body := strings.TrimSpace(strings.TrimPrefix(strings.SplitN(string(pemKey), "\n", 2)[1], ""))
	body = strings.Split(body, "\n")[0]
	// Every error path: corrupt key, mismatched certificate.
	os.WriteFile(keyPath, append([]byte("-----BEGIN EC PRIVATE KEY-----\n"+body[:20]+"\n"), []byte("x")...), 0o600)
	if _, _, err := EnsureServerCert(dir, "127.0.0.1"); err != nil {
		msgs = append(msgs, err.Error())
	}
	os.WriteFile(keyPath, pemKey, 0o600)
	other := t.TempDir()
	EnsureServerCert(other, "127.0.0.1")
	b, _ := os.ReadFile(filepath.Join(other, "tls", "server.crt"))
	os.WriteFile(filepath.Join(dir, "tls", "server.crt"), b, 0o600)
	if _, _, err := EnsureServerCert(dir, "127.0.0.1"); err != nil {
		msgs = append(msgs, err.Error())
	}
	if len(msgs) != 2 {
		t.Fatalf("expected two errors, got %v", msgs)
	}
	for _, m := range append(msgs, buf.String(), pin) {
		if strings.Contains(m, body[:20]) || strings.Contains(m, "PRIVATE KEY") {
			t.Errorf("key material in output: %q", m)
		}
	}
}

// The mux works on any net.Listener, such as the socket systemd passes.
func TestServeUnixSocketListenerWrapped(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var plain atomic.Bool
	plain.Store(true)
	c, pin, _ := EnsureServerCert(t.TempDir(), "127.0.0.1")
	l := MuxListener(&wrappedListener{Listener: inner}, func() *tls.Certificate { return c }, plain.Load)
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })}
	go hs.Serve(l)
	defer hs.Close()
	addr := inner.Addr().String()
	if code, _, err := get(&http.Client{Timeout: testwait.Ceiling}, "http://"+addr+"/"); err != nil || code != 200 {
		t.Fatalf("plain: %d %v", code, err)
	}
	if code, _, err := get(tlsClient(pin), "https://"+addr+"/"); err != nil || code != 200 {
		t.Fatalf("tls: %d %v", code, err)
	}
}

// wrappedListener stands for a listener that is not a *net.TCPListener.
type wrappedListener struct{ net.Listener }

func TestServeAppliesEveryWrapper(t *testing.T) {
	var n atomic.Int32
	w := func(l net.Listener) net.Listener { n.Add(1); return l }
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, addr, http.NotFoundHandler(), w, w) }()
	testwait.For(t, "both wrappers applied", func() bool { return n.Load() >= 2 })
	cancel()
	<-done
	if n.Load() != 2 {
		t.Errorf("wrappers applied %d times", n.Load())
	}
}

func TestCheckListenStillRefusesWildcard(t *testing.T) {
	for _, a := range []string{":7700", "0.0.0.0:7700", "[::]:7700"} {
		if CheckListen(a) == nil {
			t.Errorf("%s accepted", a)
		}
	}
	err := Serve(context.Background(), "0.0.0.0:0", http.NotFoundHandler(), func(l net.Listener) net.Listener {
		t.Error("a wrapper ran for a refused address")
		return l
	})
	if err == nil {
		t.Error("Serve bound a wildcard")
	}
}

func TestSilentConnectionDoesNotBlockOthers(t *testing.T) {
	addr, _, _ := serveTLS(t, t.TempDir(), true)
	idle, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	if code, _, err := get(&http.Client{Timeout: testwait.Ceiling}, "http://"+addr+"/"); err != nil || code != 200 {
		t.Fatalf("behind an idle connection: %d %v", code, err)
	}
}

// flakyListener returns one temporary error, then works.
type flakyListener struct {
	net.Listener
	failed atomic.Bool
}

type tempErr struct{}

func (tempErr) Error() string   { return "too many open files" }
func (tempErr) Timeout() bool   { return false }
func (tempErr) Temporary() bool { return true }

func (f *flakyListener) Accept() (net.Conn, error) {
	if f.failed.CompareAndSwap(false, true) {
		return nil, tempErr{}
	}
	return f.Listener.Accept()
}

func TestMuxSurvivesAnAcceptError(t *testing.T) {
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l := MuxListener(&flakyListener{Listener: inner}, func() *tls.Certificate { return nil }, func() bool { return true })
	hs := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })}
	go hs.Serve(l)
	defer hs.Close()
	if code, _, err := get(&http.Client{Timeout: testwait.Ceiling}, "http://"+inner.Addr().String()+"/"); err != nil || code != 200 {
		t.Fatalf("after one accept error: %d %v", code, err)
	}
}

func TestMuxEndsWhenTheListenerIsClosed(t *testing.T) {
	inner, _ := net.Listen("tcp", "127.0.0.1:0")
	l := MuxListener(inner, func() *tls.Certificate { return nil }, func() bool { return true })
	l.Close()
	done := make(chan error, 1)
	go func() { _, err := l.Accept(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Accept returned no error")
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("Accept did not end after Close")
	}
}

// A certificate that is expired, or about to be, is issued again on the key
// that is there: the pin holds.
func TestRenewalOfExpiredAndNearlyExpiredCertificates(t *testing.T) {
	for name, age := range map[string]time.Duration{
		"expired":        tlsValidity + 24*time.Hour,
		"within 30 days": tlsValidity - 10*24*time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			tlsNow = func() time.Time { return time.Now().Add(-age) }
			_, pin, err := EnsureServerCert(dir, "127.0.0.1")
			tlsNow = time.Now
			if err != nil {
				t.Fatal(err)
			}
			crt := filepath.Join(dir, "tls", "server.crt")
			old, _ := os.ReadFile(crt)
			c, renewed, err := EnsureServerCert(dir, "127.0.0.1")
			if err != nil || renewed != pin {
				t.Fatalf("renewed pin %s (%v), want %s", renewed, err, pin)
			}
			if now, _ := os.ReadFile(crt); bytes.Equal(now, old) {
				t.Error("the certificate was not issued again")
			}
			if time.Until(c.Leaf.NotAfter) < 9*365*24*time.Hour {
				t.Errorf("renewed certificate valid only until %v", c.Leaf.NotAfter)
			}
		})
	}
}

// A pair that cannot be loaded after a change is logged once, and the
// previous certificate keeps serving.
func TestUnloadablePairIsLoggedOnceAndTheOldOneKeepsServing(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	dir := t.TempDir()
	_, _, err := EnsureServerCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	src := &certSource{dir: filepath.Join(dir, "tls")}
	if src.get() == nil {
		t.Fatal("no certificate loaded")
	}
	first := src.get()
	os.WriteFile(filepath.Join(dir, "tls", "server.key"), []byte("garbage-key-material"), 0o600)
	for i := 0; i < 3; i++ {
		if src.get() != first {
			t.Fatal("the serving certificate changed")
		}
	}
	if n := strings.Count(buf.String(), "cannot be loaded"); n != 1 || strings.Contains(buf.String(), "garbage-key-material") {
		t.Errorf("log (%d lines): %q", n, buf.String())
	}
}

// Close ends the accept loop at once, even while it waits out an error.
func TestCloseCancelsTheBackoffWait(t *testing.T) {
	inner, _ := net.Listen("tcp", "127.0.0.1:0")
	always := &failingListener{Listener: inner}
	l := MuxListener(always, func() *tls.Certificate { return nil }, func() bool { return true })
	// Into the backoff: four failed accepts, so it waits out the fourth.
	testwait.For(t, "four failed accepts", func() bool { return always.n.Load() >= 4 })
	l.Close()
	done := make(chan error, 1)
	go func() { _, err := l.Accept(); done <- err }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("Accept returned no error")
		}
	case <-time.After(testwait.Ceiling):
		t.Fatal("Accept did not end")
	}
}

// failingListener fails every accept with a temporary error; n counts them.
type failingListener struct {
	net.Listener
	n atomic.Int32
}

func (f *failingListener) Accept() (net.Conn, error) { f.n.Add(1); return nil, tempErr{} }

func TestStagedRotationChangesNothingUntilActivated(t *testing.T) {
	dir := t.TempDir()
	addr, pin, _ := serveTLS(t, dir, true)
	staged, err := StageServerCert(dir, "127.0.0.1")
	if err != nil || staged == pin || len(staged) != len("sha256:")+64 {
		t.Fatalf("stage: %q, %v", staged, err)
	}
	// The running server and the next start still have the old key.
	if _, _, err := get(tlsClient(pin), "https://"+addr+"/"); err != nil {
		t.Fatalf("after staging, the old pin no longer works: %v", err)
	}
	if _, got, _ := EnsureServerCert(dir, "127.0.0.1"); got != pin {
		t.Fatal("staging changed the certificate in use")
	}
	// Staging again replaces the staged pair.
	again, err := StageServerCert(dir, "127.0.0.1")
	if err != nil || again == staged {
		t.Fatalf("restage: %q, %v", again, err)
	}
	got, err := ActivateServerCert(dir)
	if err != nil || got != again {
		t.Fatalf("activate: %q, %v; want %q", got, err, again)
	}
	testwait.ForErr(t, "the running server to serve the activated certificate", func() error {
		_, _, err := get(tlsClient(again), "https://"+addr+"/")
		return err
	})
	if _, err := ActivateServerCert(dir); err == nil {
		t.Error("activate with nothing staged succeeded")
	}
	if _, err := os.Stat(filepath.Join(dir, "tls", "next")); err == nil {
		t.Error("the staged pair was left behind")
	}
}
