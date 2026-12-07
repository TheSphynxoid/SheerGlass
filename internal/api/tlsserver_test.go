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
	wrap, err := TLSWrap(dir, "127.0.0.1", plain.Load)
	if err != nil {
		t.Fatal(err)
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "hello") })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, addr, h, wrap) }()
	t.Cleanup(func() { cancel(); <-done })
	for i := 0; i < 100; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	return addr, pin, plain
}

// tlsClient trusts exactly the pinned key, as the agent and CLI will.
func tlsClient(pin string) *http.Client {
	return &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, TLSClientConfig: &tls.Config{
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
	code, body, err := get(&http.Client{Timeout: 5 * time.Second}, "http://"+addr+"/")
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
	code, body, err := get(&http.Client{Timeout: 5 * time.Second}, "http://"+addr+"/")
	if err != nil || code != 426 || body == "hello" || !strings.Contains(body, "TLS") {
		t.Fatalf("plain: %d %q %v", code, body, err)
	}
	if code, body, err = get(tlsClient(pin), "https://"+addr+"/"); err != nil || code != 200 || body != "hello" {
		t.Fatalf("tls: %d %q %v", code, body, err)
	}
}

func TestSettingTakesEffectWithoutRestart(t *testing.T) {
	addr, _, plain := serveTLS(t, t.TempDir(), true)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DisableKeepAlives: true}}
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
	if _, err := TLSWrap(dir, "127.0.0.1", func() bool { return true }); err == nil {
		t.Fatal("TLSWrap succeeded without a usable key")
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
	if code, _, err := get(&http.Client{Timeout: 5 * time.Second}, "http://"+addr+"/"); err != nil || code != 200 {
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
	for i := 0; i < 100 && n.Load() < 2; i++ {
		time.Sleep(20 * time.Millisecond)
	}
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
	if code, _, err := get(&http.Client{Timeout: 3 * time.Second}, "http://"+addr+"/"); err != nil || code != 200 {
		t.Fatalf("behind an idle connection: %d %v", code, err)
	}
}
