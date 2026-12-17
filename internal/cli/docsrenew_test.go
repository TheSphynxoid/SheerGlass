package cli

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/docs"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// tokenServer answers GETs with answer, and POST /oauth/token with token.
func tokenServer(t *testing.T, answer, token http.HandlerFunc) (url string, asked *atomic.Int32) {
	t.Helper()
	asked = &atomic.Int32{}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			asked.Add(1)
			_, _ = io.ReadAll(r.Body)
			token(w, r)
			return
		}
		answer(w, r)
	}))
	t.Cleanup(hs.Close)
	return hs.URL, asked
}

func endedToken(t *testing.T) string { return agentToken(t, "ended", time.Now().Add(-time.Hour)) }

// The refresh token goes only to what has just answered as SheerGlass does.
func TestDocsRenewsOnlyWithSheerGlass(t *testing.T) {
	says := func(code int, kind, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind)
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
	}
	for name, answer := range map[string]http.HandlerFunc{
		"a portal":                  says(200, "text/html", "<p>portal</p>"),
		"a portal that wants a key": says(401, "text/html", "<p>portal</p>"),
		"another 401":               says(401, "text/plain; charset=utf-8", "sign in"),
		"a markdown file":           says(200, "text/markdown; charset=utf-8", "# Another project\n"),
		"not found":                 says(404, "text/plain", "404 page not found"),
		"a redirect":                func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/login", http.StatusFound) },
		"broken":                    says(502, "text/html", "bad gateway"),
		"a stamp in a portal":       says(200, "text/html", docs.Stamp("")),
	} {
		url, asked := tokenServer(t, answer, func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) })
		for _, args := range [][]string{{"docs", "agents"}, {"docs", "changes"}} {
			h := docsCLI(t, "v0.19.0", url, endedToken(t))
			h.ok(t, args...)
			if asked.Load() != 0 {
				t.Errorf("%s: %v sent the refresh token", name, args)
			}
		}
	}
}

// A command asks for a new token once, whatever comes of it.
func TestDocsRenewsOnce(t *testing.T) {
	url, asked := tokenServer(t, docs.Handler("v0.19.0", func(*http.Request) bool { return false }).ServeHTTP,
		func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	for _, args := range [][]string{{"docs", "agents"}, {"docs", "changes"}} {
		asked.Store(0)
		h := docsCLI(t, "v0.19.0", url, endedToken(t))
		h.ok(t, args...)
		if asked.Load() != 1 {
			t.Errorf("%v asked for a token %d times", args, asked.Load())
		}
	}
}

// Ctrl-C while a new token is on its way: the command says what it waits
// for, saves the token, and ends without doing more.
func TestDocsInterruptedSavesTheToken(t *testing.T) {
	arrived, goOn := make(chan struct{}), make(chan struct{})
	url, _ := tokenServer(t, docs.Handler("v0.19.0", func(*http.Request) bool { return false }).ServeHTTP,
		func(w http.ResponseWriter, r *http.Request) {
			close(arrived)
			<-goOn
			writeJSON(w, map[string]any{"access_token": "renewed", "refresh_token": "r2", "token_type": "Bearer", "expires_in": 3600})
		})
	h := docsCLI(t, "v0.19.0", url, endedToken(t))
	var stderr lockedText
	h.cli.Stderr = &stderr
	ctx, interrupt := context.WithCancel(context.Background())
	defer interrupt()
	release := sync.OnceFunc(func() { close(goOn) })
	defer release() // also when the test ends early, or the server never closes
	done := make(chan int)
	go func() { done <- h.cli.Run(ctx, []string{"docs", "agents"}) }()
	<-arrived
	interrupt()
	testwait.For(t, "the command to say what it waits for", func() bool { return strings.Contains(stderr.String(), "is being renewed") })
	release()
	if code := <-done; code == 0 || h.stdout.Len() != 0 {
		t.Errorf("exit %d, stdout %.200q", code, h.stdout)
	}
	if tf, err := readTokenFile(h.tokenFile); err != nil || tf.Access != "renewed" || tf.Refresh != "r2" {
		t.Errorf("the new token was lost: %v", err)
	}
	if _, err := os.Stat(h.tokenFile + ".lock"); err == nil {
		t.Error("the lock stayed")
	}
}

// A server that lets the renewal wait: the person is told, and the exchange
// goes on.
func TestDocsSaysThatItRenews(t *testing.T) {
	arrived, goOn := make(chan struct{}), make(chan struct{})
	url, _ := tokenServer(t, docs.Handler("v0.19.0", func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer renewed" }).ServeHTTP,
		func(w http.ResponseWriter, r *http.Request) {
			close(arrived)
			<-goOn
			writeJSON(w, map[string]any{"access_token": "renewed", "refresh_token": "r2", "token_type": "Bearer", "expires_in": 3600})
		})
	h := docsCLI(t, "v0.19.0", url, endedToken(t))
	clk := clock.NewFake(time.Now())
	var stderr lockedText
	h.cli.clk, h.cli.Stderr = clk, &stderr
	release := sync.OnceFunc(func() { close(goOn) })
	defer release()
	done := make(chan int)
	go func() { done <- h.run("docs", "agents") }()
	<-arrived
	if stderr.String() != "" {
		t.Errorf("said at once: %q", stderr.String())
	}
	clk.Advance(refreshTell)
	testwait.For(t, "the command to say what it waits for", func() bool { return strings.Contains(stderr.String(), "has not answered yet") })
	release()
	if code := <-done; code != 0 || !strings.HasPrefix(h.stdout.String(), "> For SheerGlass v0.19.0.") {
		t.Errorf("exit %d, stdout %.200q", code, h.stdout)
	}
}

// As long as the refresh token hasn't been sent, Ctrl-C ends the exchange at
// once, and the token is never sent afterwards.
func TestExchangeStopsBeforeTheTokenIsSent(t *testing.T) {
	var got atomic.Value
	got.Store("")
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got.Store(got.Load().(string) + string(b))
	}))
	defer hs.Close()
	ex := &exchange{next: http.DefaultTransport}
	if !ex.stop() {
		t.Fatal("stop found something sent")
	}
	if _, err := (&http.Client{Transport: ex}).Post(hs.URL, "text/plain", strings.NewReader("secret")); err == nil || got.Load() != "" {
		t.Errorf("sent %q after stop: %v", got.Load(), err)
	}
	ex = &exchange{next: http.DefaultTransport}
	res, err := (&http.Client{Transport: ex}).Post(hs.URL, "text/plain", strings.NewReader("secret"))
	if err != nil || got.Load() != "secret" {
		t.Fatalf("%v, sent %q", err, got.Load())
	}
	res.Body.Close()
	if ex.stop() {
		t.Error("stop says that nothing was sent")
	}
}

// docs is what people point at another server, so the token stays with the
// one it was saved for, unless they name a token.
func TestDocsTokenStaysWithItsServer(t *testing.T) {
	var got atomic.Value
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Store(got.Load().(string) + r.Header.Get("Authorization"))
		docs.Handler("v0.19.0", func(*http.Request) bool { return false }).ServeHTTP(w, r)
	}))
	defer other.Close()
	mine := docsServer{version: "v0.19.0"}.start(t)
	for _, tc := range []struct {
		name, server, token string
		args                []string
		sent                bool
	}{
		{"another server", mine.url, ownerToken, []string{"--server", other.URL}, false},
		{"another server, an agent", mine.url, endedToken(t), []string{"--server", other.URL}, false},
		{"no server in the configuration", "", ownerToken, []string{"--server", other.URL}, false},
		{"the configured server", other.URL, ownerToken, nil, true},
		{"the configured server, named", other.URL, ownerToken, []string{"--server", other.URL + "/"}, true},
		{"a token for it", mine.url, ownerToken, []string{"--server", other.URL, "--token-file", "FILE"}, true},
	} {
		for _, doc := range []string{"agents", "changes"} {
			h := docsCLI(t, "v0.19.0", tc.server, tc.token)
			got.Store("")
			args := append([]string{"docs", doc}, tc.args...)
			if args[len(args)-1] == "FILE" {
				args[len(args)-1] = h.tokenFile
			}
			out := h.ok(t, args...)
			if sent := strings.Contains(got.Load().(string), ownerToken); sent != tc.sent || !sent && got.Load() != "" {
				t.Errorf("%s: docs %s sent %v", tc.name, doc, got.Load() != "")
			}
			if said := strings.Contains(out, "--token-file"); doc == "changes" && said == tc.sent {
				t.Errorf("%s: says why: %v\n%.500s", tc.name, said, out)
			}
		}
	}
}

// A password in the server's address is not printed, whatever is wrong with
// the address.
func TestPasswordInTheAddressStaysOut(t *testing.T) {
	for _, server := range []string{"http://opal:hunter22@sheerglass.example.net", "ftp://opal:hunter22@192.0.2.1", "http://opal:hunter 22@192.0.2.1", "opal:hunter22@192.0.2.1",
		"http://opal:hunter22@127.0.0.1:1", "opal:hunter22://x@192.0.2.1"} {
		h := docsCLI(t, "v0.19.0", "", ownerToken)
		for _, args := range [][]string{{"docs", "agents"}, {"docs", "changes"}, {"docs", "changes", "--json"}, {"apps"}} {
			h.stdout.Reset()
			h.stderr.Reset()
			h.run(append(args, "--server", server)...)
			if all := h.stdout.String() + h.stderr.String(); strings.Contains(all, "hunter") || args[0] == "docs" && strings.Contains(all, "opal") || all == "" {
				t.Errorf("%v --server %s: %.400s", args, server, all)
			}
		}
	}
}

// lockedText is a buffer that a test reads while the command writes.
type lockedText struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *lockedText) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedText) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}
