package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/agent"
	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// tlsPlane is a control plane that answers TLS only (plain_http off).
type tlsPlane struct {
	st   *store.Store
	log  *audit.Log
	url  string
	pin  string
	addr string
}

func newTLSPlane(t *testing.T) *tlsPlane {
	t.Helper()
	st, err := store.Open(filepath.Join(t.TempDir(), "state.db"), store.Options{Master: storetest.Master})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	log := audit.New(st)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	_, pin, err := api.EnsureServerCert(dir, "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	wrap, _, err := api.TLSWrap(dir, "127.0.0.1", func() bool { return false })
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- api.Serve(ctx, addr, api.New(api.Options{Store: st, Audit: log}).Handler(), wrap) }()
	t.Cleanup(func() { cancel(); <-done })
	testwait.For(t, addr+" to accept connections", func() bool {
		c, err := net.Dial("tcp", addr)
		if err == nil {
			c.Close()
		}
		return err == nil
	})
	return &tlsPlane{st: st, log: log, url: "https://" + addr, pin: pin, addr: addr}
}

func (p *tlsPlane) token(t *testing.T, pin string) string {
	t.Helper()
	tok, err := api.CreateJoinToken(context.Background(), p.st, p.log, "default", "sheerglass", pin)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// agentConf writes an agent.yaml; extra is appended (server_pins, ...).
func agentConf(t *testing.T, server, extra string) (cfg, stateDir string) {
	t.Helper()
	dir := t.TempDir()
	stateDir = filepath.Join(dir, "state")
	cfg = filepath.Join(dir, "agent.yaml")
	body := "node_name: box1\ndata_root: /srv/sheerglass\nserver: " + server + "\nstate_dir: " + filepath.ToSlash(stateDir) +
		"\ntoken_file: " + filepath.ToSlash(filepath.Join(dir, "agent.token")) + "\n" + extra
	if err := os.WriteFile(cfg, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfg, stateDir
}

func TestAgentJoinWritesServerPin(t *testing.T) {
	p := newTLSPlane(t)
	tok := p.token(t, p.pin)
	cfg, stateDir := agentConf(t, p.url, "")
	var out bytes.Buffer
	if err := run([]string{"join", "--config", cfg, "--token", tok}, &out); err != nil {
		t.Fatalf("join over TLS with a pinned token: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(stateDir, agent.ServerPinFile))
	if err != nil || strings.TrimSpace(string(b)) != p.pin {
		t.Fatalf("server-pin = %q, %v; want %s", b, err, p.pin)
	}
	_, secret := api.ParseJoinToken(tok)
	if strings.Contains(out.String(), secret) {
		t.Error("join printed the token secret")
	}
	// run's client reads the file: with no server_pins in agent.yaml it
	// reaches the TLS-only server.
	acfg, err := config.LoadAgent(cfg)
	if err != nil {
		t.Fatal(err)
	}
	c, err := newClient(acfg, "", "", io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Info(context.Background()); err != nil {
		var ae *api.Error
		if !errors.As(err, &ae) {
			t.Fatalf("the pinned agent client: %v", err)
		}
	}
}

func TestAgentConfigPinsServeAnOldToken(t *testing.T) {
	p := newTLSPlane(t)
	tok := p.token(t, "") // before pinning: no pin in the token
	cfg, stateDir := agentConf(t, p.url, "server_pins:\n  - sha256:"+strings.Repeat("00", 32)+"\n  - "+p.pin+"\n")
	if err := run([]string{"join", "--config", cfg, "--token", tok}, &bytes.Buffer{}); err != nil {
		t.Fatalf("join with server_pins listing the pin: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, agent.ServerPinFile)); err == nil {
		t.Error("server-pin written for a token that carries none")
	}
}

func TestAgentPinMismatchRefused(t *testing.T) {
	p := newTLSPlane(t)
	wrong := "sha256:" + strings.Repeat("ab", 32)
	cfg, stateDir := agentConf(t, p.url, "server_pins: ["+wrong+"]\n")
	err := run([]string{"join", "--config", cfg, "--token", p.token(t, "")}, &bytes.Buffer{})
	if err == nil {
		t.Fatal("joined a server whose key is not pinned")
	}
	var pm *api.PinMismatchError
	if !errors.As(err, &pm) {
		t.Fatalf("err = %v, want a pin mismatch", err)
	}
	if !strings.Contains(err.Error(), wrong[:15]) || !strings.Contains(err.Error(), p.pin[:15]) {
		t.Errorf("error does not name both pin prefixes: %v", err)
	}
	if strings.Contains(err.Error(), p.pin[:16]) {
		t.Errorf("error names more than a prefix: %v", err)
	}
	if _, err := os.Stat(filepath.Join(stateDir, agent.NodeIDFile)); err == nil {
		t.Error("a refused join wrote a node id")
	}
}

func TestAgentHTTPSWithoutPinIsRefused(t *testing.T) {
	p := newTLSPlane(t)
	cfg, _ := agentConf(t, p.url, "")
	err := run([]string{"join", "--config", cfg, "--token", p.token(t, "")}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "server_pins") {
		t.Fatalf("err = %v, want a refusal naming server_pins", err)
	}
}

func TestAgentJoinPinnedTokenGoesOverHTTPSEvenFromAnHTTPURL(t *testing.T) {
	p := newTLSPlane(t)
	var plainHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { plainHits.Add(1) }))
	defer plain.Close()
	tok := p.token(t, p.pin)
	// The same host and port, as http://: the pinned token means TLS.
	cfg, stateDir := agentConf(t, strings.Replace(p.url, "https://", "http://", 1), "")
	var out bytes.Buffer
	if err := run([]string{"join", "--config", cfg, "--token", tok}, &out); err != nil {
		t.Fatalf("join from an http:// URL with a pinned token: %v", err)
	}
	if !strings.Contains(out.String(), "https://") {
		t.Errorf("no notice that https:// was used: %q", out.String())
	}
	if _, err := os.Stat(filepath.Join(stateDir, agent.ServerPinFile)); err != nil {
		t.Error("server-pin not written")
	}
	// A server that does not speak TLS gets nothing: the token is not sent in
	// clear, and there is no fallback.
	cfg2, _ := agentConf(t, plain.URL, "")
	_, secret := api.ParseJoinToken(tok)
	err := run([]string{"join", "--config", cfg2, "--token", tok}, &bytes.Buffer{})
	if err == nil || plainHits.Load() != 0 || (err != nil && strings.Contains(err.Error(), secret)) {
		t.Errorf("err = %v, plain hits %d: a pinned token reached a plain http server", err, plainHits.Load())
	}
}

func TestAgentOldTokenStillJoinsOverHTTP(t *testing.T) {
	cp := newControlPlane(t)
	cfg, _ := agentConf(t, cp.srv.URL, "")
	if err := run([]string{"join", "--config", cfg, "--token", cp.joinToken(t)}, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
}

func TestAgentBadServerPinsRefused(t *testing.T) {
	cfg, _ := agentConf(t, "http://127.0.0.1:1", "server_pins: [nonsense]\n")
	err := run([]string{"join", "--config", cfg, "--token", "x"}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "server_pins") {
		t.Fatalf("err = %v", err)
	}
}
