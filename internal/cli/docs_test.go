package cli

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/docs"
)

// docsServer is a fake server for the documents. A new one serves them as
// sheerglassd does; old is one from before v0.19.0: the bare files, and no
// list of changes.
type docsServer struct {
	version string
	old     bool
	public  bool              // strangers are not told the version
	replace map[string]string // documents that differ from this program's
}

// runningDocs is a docsServer that runs.
type runningDocs struct {
	docsServer
	token   atomic.Value // the valid token
	renewed atomic.Int32
	asked   atomic.Int32
	url     string
}

func (d docsServer) start(t *testing.T) *runningDocs {
	t.Helper()
	s := &runningDocs{docsServer: d}
	s.token.Store(ownerToken)
	signedIn := func(r *http.Request) bool { return r.Header.Get("Authorization") == "Bearer "+s.token.Load().(string) }
	tell := signedIn
	if !s.public {
		tell = nil
	}
	served := docs.Handler(s.version, tell)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.asked.Add(1)
		p := strings.TrimPrefix(r.URL.Path, "/")
		switch {
		case p == "oauth/token":
			s.renewed.Add(1)
			s.token.Store("renewed")
			writeJSON(w, map[string]any{"access_token": "renewed", "refresh_token": "r2", "token_type": "Bearer", "expires_in": 3600})
		case p == "v1/info":
			if !signedIn(r) {
				http.Error(w, `{"error":"unauthorized","code":"unauthenticated"}`, http.StatusUnauthorized)
				return
			}
			if !s.old {
				w.Header().Set(api.ServerVersionHeader, s.version)
			}
			writeJSON(w, api.Info{Version: s.version})
		case strings.HasPrefix(p, "v1/"):
			http.Error(w, `{"error":"not found","code":"unknown_route"}`, http.StatusNotFound)
		case s.replace[p] != "":
			w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
			if strings.HasSuffix(p, ".txt") {
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			}
			if p == docs.ChangesPath && tell != nil && !tell(r) {
				http.Error(w, "sign in", http.StatusUnauthorized)
				return
			}
			v := s.version
			if tell != nil && !tell(r) {
				v = ""
			}
			if !s.old {
				_, _ = io.WriteString(w, docs.Stamp(v))
			}
			_, _ = io.WriteString(w, s.replace[p])
		case s.old:
			b, err := fs.ReadFile(docs.FS(), p)
			if err != nil || p == docs.ChangesPath {
				http.NotFound(w, r)
				return
			}
			kind := map[string]string{".md": "text/markdown; charset=utf-8", ".json": "application/json"}[filepath.Ext(p)]
			if kind == "" {
				kind = "text/plain; charset=utf-8"
			}
			w.Header().Set("Content-Type", kind)
			_, _ = w.Write(b)
		default:
			served.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(hs.Close)
	s.url = hs.URL
	return s
}

// docsCLI is a CLI of some version whose config names server ("" for none)
// and whose token file holds token.
func docsCLI(t *testing.T, version, server, token string) *harness {
	t.Helper()
	h := &harness{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, runner: &fakeRunner{}}
	dir := t.TempDir()
	h.tokenFile = filepath.Join(dir, "token")
	if token != "" {
		if err := os.WriteFile(h.tokenFile, []byte(token+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := filepath.Join(dir, "cli.yaml")
	line := "token_file: " + h.tokenFile + "\n"
	if server != "" {
		line += "server: " + server + "\n"
	}
	if err := os.WriteFile(cfg, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	h.cli = &CLI{Stdin: strings.NewReader(""), Stdout: h.stdout, Stderr: h.stderr, Runner: h.runner, ConfigPath: cfg, Version: version}
	return h
}

// deadServer is the address of a server that is gone.
func deadServer(t *testing.T) string {
	t.Helper()
	hs := httptest.NewServer(http.NotFoundHandler())
	hs.Close()
	return hs.URL
}

func firstLine(s string) string { l, _, _ := strings.Cut(s, "\n"); return l }

func (h *harness) ok(t *testing.T, args ...string) string {
	t.Helper()
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.run(args...); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, h.stderr)
	}
	return h.stdout.String()
}

// Without a server, config or network the documents are still there, under
// a first line that says whose they are.
func TestDocsWorkOffline(t *testing.T) {
	own, _ := fs.ReadFile(docs.FS(), "docs/agents.md")
	list := docsCLI(t, "v1.2.0", "", "").ok(t, "docs")
	for _, w := range []string{"agents", "install", "llms", "changes", "galerie-takeover", "sheerglass docs <topic>", "docs changes --since"} {
		if !strings.Contains(list, w) {
			t.Errorf("topic list lacks %q:\n%s", w, list)
		}
	}
	h := docsCLI(t, "v1.2.0", "", "")
	if code := h.run("docs", "nope"); code == 0 || !strings.Contains(h.stderr.String(), "no topic") {
		t.Errorf("docs nope: exit %d, %s", code, h.stderr)
	}
	if code := h.run("docs", "agents", "--since", "v0.18.0"); code != exitUsage {
		t.Errorf("docs agents --since: exit %d", code)
	}
	for name, server := range map[string]string{"no server is set": "", "can't be reached": deadServer(t), "can't be used": "http://box.example.net"} {
		h := docsCLI(t, "v1.2.0", server, ownerToken)
		out := h.ok(t, "docs", "agents")
		l := firstLine(out)
		if !strings.HasPrefix(l, "> Not from the server: ") || !strings.Contains(l, name) || !strings.Contains(l, "(v1.2.0)") {
			t.Errorf("%s: first line %q", name, l)
		}
		if !strings.Contains(out, "> For SheerGlass v1.2.0.") || !strings.HasSuffix(out, string(own)) || h.stderr.Len() != 0 {
			t.Errorf("%s: %.400q, stderr %q", name, out, h.stderr)
		}
	}
	// A config file that can't be read doesn't matter here.
	h = docsCLI(t, "v1.2.0", "", "")
	if err := os.WriteFile(h.cli.ConfigPath, []byte("nonsense: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := h.ok(t, "docs", "agents"); !strings.Contains(firstLine(out), "config file") {
		t.Errorf("first line %q", firstLine(out))
	}
}

// --offline asks nobody and needs no excuse.
func TestDocsOfflineFlag(t *testing.T) {
	s := docsServer{version: "v1.3.0"}.start(t)
	h := docsCLI(t, "v1.2.0", s.url, ownerToken)
	if out := h.ok(t, "docs", "agents", "--offline"); !strings.HasPrefix(out, "> For SheerGlass v1.2.0.") {
		t.Errorf("first line %q", firstLine(out))
	}
	h.ok(t, "docs", "changes", "--offline")
	if s.asked.Load() != 0 {
		t.Error("--offline asked the server")
	}
}

// The server's document is printed, not the program's, whichever of the two
// is newer, and the first line says what it is for.
func TestDocsFromTheServer(t *testing.T) {
	const theirs = "# Operating SheerGlass\n\nThe server's own words.\n"
	for _, tc := range []struct {
		name, cli string
		s         docsServer
		token     string
		first     string
	}{
		{"an older program", "v1.2.0", docsServer{version: "v1.3.0"}, "", "> For SheerGlass v1.3.0."},
		{"a newer program", "v1.4.0", docsServer{version: "v1.3.0"}, ownerToken, "> For SheerGlass v1.3.0."},
		{"a public address, signed in", "v1.3.0", docsServer{version: "v1.3.0", public: true}, ownerToken, "> For SheerGlass v1.3.0."},
		{"a public address, a stranger", "v1.3.0", docsServer{version: "v1.3.0", public: true}, "", "> Fingerprint of the documents: "},
		{"a public address, a revoked token", "v1.3.0", docsServer{version: "v1.3.0", public: true}, "gone", "> Fingerprint of the documents: "},
		{"a server from before v0.19.0", "v0.19.0", docsServer{version: "v0.18.0", old: true}, ownerToken, "> From the server, which does not say for which release"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.s.replace = map[string]string{"docs/agents.md": theirs}
			s := tc.s.start(t)
			h := docsCLI(t, tc.cli, s.url, tc.token)
			out := h.ok(t, "docs", "agents")
			if !strings.HasPrefix(out, tc.first) || !strings.HasSuffix(out, "\n\n"+theirs) {
				t.Errorf("%q", out)
			}
			if strings.Contains(out, "Not from the server") || h.stderr.Len() != 0 {
				t.Errorf("stderr %q, stdout %q", h.stderr, out)
			}
		})
	}
}

// What a machine reads stays readable by one: a note goes to stderr.
func TestDocsForMachinesStayClean(t *testing.T) {
	s := docsServer{version: "v1.3.0"}.start(t)
	for _, server := range []string{s.url, deadServer(t), ""} {
		for _, topic := range []string{"openapi", "spec-schema"} {
			h := docsCLI(t, "v1.2.0", server, "")
			if out := h.ok(t, "docs", topic); !json.Valid([]byte(out)) {
				t.Errorf("%s from %q is no JSON: %.80q", topic, server, out)
			}
			if said := strings.Contains(h.stderr.String(), "Not from the server"); said != (server != s.url) {
				t.Errorf("%s from %q: stderr %q", topic, server, h.stderr)
			}
		}
	}
}

// A document from a server is text from outside: it can't act on a terminal
// or hide something, has a limit, and may not come from elsewhere.
func TestDocsFromTheServerAreText(t *testing.T) {
	h := docsCLI(t, "v1.2.0", "", "")
	var answer http.HandlerFunc
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere++ }))
	defer other.Close()
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		answer(w, r)
	}))
	defer hs.Close()
	answer = func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "a\x1b[2Jb\x07c\r\nd\u202ee\u009bf\tg\xffh\u200bi")
	}
	out := h.ok(t, "docs", "agents", "--server", hs.URL)
	if want := "a[2Jbc\ndef\tg\uFFFDhi"; !strings.HasSuffix(out, want) {
		t.Errorf("printed %q, want %q", out, want)
	}
	for name, a := range map[string]http.HandlerFunc{
		"too long": func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write(bytes.Repeat([]byte("x"), docsMax+1)) },
		"not a document": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<p>Sign in to this Wi-Fi</p>")
		},
		"answered 302": func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) },
		"answered 500": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(500) },
		"broke off": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, "x")
		},
	} {
		answer = a
		if out := h.ok(t, "docs", "agents", "--server", hs.URL); !strings.HasPrefix(out, "> Not from the server: ") || !strings.Contains(firstLine(out), name) {
			t.Errorf("%s: first line %q", name, firstLine(out))
		}
	}
	if elsewhere != 0 {
		t.Error("followed the server elsewhere")
	}
	// The shipped documents come through unchanged.
	err := fs.WalkDir(docs.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := fs.ReadFile(docs.FS(), p)
		if !bytes.Equal(plainText(b), b) {
			t.Errorf("%s loses something when it is printed", p)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A server that takes a connection and says nothing costs docsLimit, once.
func TestDocsSlowServer(t *testing.T) {
	asked := make(chan struct{}, 9)
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- struct{}{}
		<-r.Context().Done()
	}))
	defer hs.Close()
	for _, args := range [][]string{{"docs", "agents"}, {"docs", "changes"}} {
		h := docsCLI(t, "v1.2.0", hs.URL, ownerToken)
		clk := clock.NewFake(time.Date(2026, 12, 16, 9, 0, 0, 0, time.UTC))
		h.cli.clk = clk
		done := make(chan int)
		go func() { done <- h.run(args...) }()
		<-asked
		clk.Advance(docsLimit)
		if code := <-done; code != 0 || !strings.Contains(h.stdout.String(), "it took too long") {
			t.Errorf("%v: exit %d: %.300s", args, code, h.stdout)
		}
		if len(asked) != 0 {
			t.Errorf("%v: asked a slow server again", args)
		}
	}
}

// agentToken is an agent's token file that ends at end.
func agentToken(t *testing.T, access string, end time.Time) string {
	t.Helper()
	b, err := json.Marshal(agentFileJSON{AccessToken: access, RefreshToken: "r1", ExpiresAt: end})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// At the start of a session an agent's token has ended. It is renewed where
// the server would otherwise keep something back, and only there: not for a
// server that can't be reached, and not when the server tells everybody.
func TestDocsRenewsAnAgentsToken(t *testing.T) {
	ended := agentToken(t, "ended", time.Now().Add(-time.Hour))
	s := docsServer{version: "v0.19.0", public: true}.start(t)
	h := docsCLI(t, "v0.19.0", s.url, ended)
	if out := h.ok(t, "docs", "changes", "--since", "v0.18.0"); !strings.Contains(out, "server:      v0.19.0\n") || strings.Contains(out, "Not the server's") {
		t.Errorf("docs changes:\n%.600s", out)
	}
	if s.renewed.Load() != 1 {
		t.Errorf("renewed %d times", s.renewed.Load())
	}
	if tf, err := readTokenFile(h.tokenFile); err != nil || tf.Access != "renewed" || tf.Refresh != "r2" {
		t.Errorf("the token file holds %v, %v", tf.Access == "renewed", err)
	}
	private := docsServer{version: "v0.19.0"}.start(t)
	docsCLI(t, "v0.19.0", private.url, ended).ok(t, "docs", "agents")
	if private.renewed.Load() != 0 {
		t.Error("renewed though the server had told everything")
	}
	h = docsCLI(t, "v0.19.0", deadServer(t), ended)
	h.ok(t, "docs", "agents")
	if b, _ := os.ReadFile(h.tokenFile); strings.TrimSpace(string(b)) != ended {
		t.Error("touched the token file without a server")
	}
}

func TestDocsChanges(t *testing.T) {
	const theirs = "# What changed\n\n## v0.21.0\n\n- Twenty-one.\n\n## v0.20.1\n\n- Twenty one.\n\n## v0.20.0\n\n- Twenty.\n\n## v0.19.0\n\n- Nineteen.\n"
	newer := docsServer{version: "v0.21.0", public: true, replace: map[string]string{docs.ChangesPath: theirs}}
	print := docs.Fingerprint()
	for _, tc := range []struct {
		name, cli, token string
		s                docsServer
		args             []string
		want             []string
		not              []string
		older, from      string
	}{
		{"an old program, a new server", "v0.19.0", ownerToken, newer, []string{"--since", "v0.19.0"},
			[]string{"server:      v0.21.0", "sheerglass:  v0.19.0", print, "ask them before you run sheerglass self-update", "## v0.21.0", "## v0.20.1", "## v0.20.0"},
			[]string{"## v0.19.0", "Not the server's"}, "cli", "server"},
		{"without the v", "v0.21.0", ownerToken, newer, []string{"--since", "0.20.1"}, []string{"## v0.21.0"}, []string{"## v0.20.1", "older"}, "none", "server"},
		{"everything", "v0.21.0", ownerToken, newer, nil, []string{"## v0.21.0", "## v0.19.0"}, nil, "none", "server"},
		{"nothing new", "v0.21.0", ownerToken, newer, []string{"--since", "v0.21.0"}, []string{"nothing newer than v0.21.0"}, []string{"## "}, "none", "server"},
		{"too old to tell", "v0.21.0", ownerToken, newer, []string{"--since", "v0.14.0"}, []string{"begins with v0.19.0", "read the guide", "## v0.19.0"}, nil, "none", "server"},
		{"a reader from a newer server", "v0.21.0", ownerToken, newer, []string{"--since", "v0.22.0"}, []string{"which is older", "docs agents"}, []string{"## "}, "none", "server"},
		{"the same fingerprint", "v0.21.0", ownerToken, newer, []string{"--since", print}, []string{"The guide is the one you noted", "## v0.21.0"}, []string{"## v0.20.1", "nothing"}, "none", "server"},
		{"another fingerprint", "v0.21.0", ownerToken, newer, []string{"--since", "0123456789ab"}, []string{"not the ones you noted", "## v0.19.0"}, nil, "none", "server"},
		{"a stranger on a public address", "v0.19.0", "", newer, []string{"--since", "v0.18.0"},
			[]string{"server:      not known", "Not the server's list: it gives this only to somebody who is signed in", "ends with v0.21.0", print, "## v0.19.0"},
			[]string{"Twenty-one.", "## v0.18.0"}, "", "cli"},
		{"a new program, an old server", "v0.19.0", ownerToken, docsServer{version: "v0.17.4", old: true}, []string{"--since", "v0.17.0"},
			[]string{"server:      v0.17.4", "Not the server's list", "older than this sheerglass", "## v0.17.4", "## v0.17.1", "fingerprint: not known"},
			[]string{"## v0.19.0", "## v0.18.0", "## v0.17.0"}, "server", "cli"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.s.start(t)
			h := docsCLI(t, tc.cli, s.url, tc.token)
			out := h.ok(t, append([]string{"docs", "changes"}, tc.args...)...)
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("lacks %q:\n%.1500s", w, out)
				}
			}
			for _, w := range tc.not {
				if strings.Contains(out, w) {
					t.Errorf("has %q:\n%.1500s", w, out)
				}
			}
			if h.stderr.Len() != 0 {
				t.Errorf("stderr %q", h.stderr)
			}
			var v changesView
			if err := json.Unmarshal([]byte(h.ok(t, append([]string{"docs", "changes", "--json"}, tc.args...)...)), &v); err != nil {
				t.Fatal(err)
			}
			if v.Older != tc.older || v.From != tc.from || v.CLI != tc.cli || v.Releases == nil || v.Notes == nil {
				t.Errorf("JSON: %+v", v)
			}
		})
	}
	h := docsCLI(t, "v0.19.0", "", "")
	if code := h.run("docs", "changes", "--since", "yesterday"); code != exitUsage {
		t.Errorf("--since yesterday: exit %d, %s", code, h.stderr)
	}
}

// An agent is told that its program is older: on stderr, without a
// terminal, once a day, and never with --json.
func TestAgentIsToldItIsBehind(t *testing.T) {
	const line = "sheerglass v1.2.0 is older than your server (v1.3.0). The documents have changed since: run sheerglass docs changes --since v1.2.0. " +
		"To update sheerglass, ask your person first, then: sheerglass self-update --yes\n"
	s := newSelf(t, "v1.2.0")
	server := "v1.3.0"
	s.serves(&server)
	stderrTerminal(t, false)
	start := s.clk.now
	token := func(tok string) {
		if err := os.WriteFile(s.tokenFile, []byte(tok), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	agent := agentToken(t, ownerToken, start.Add(1000*time.Hour))
	for _, step := range []struct {
		name  string
		at    time.Duration
		token string
		args  []string
		want  string
	}{
		{"a person's script", 0, ownerToken, []string{"apps"}, ""},
		{"an agent that reads JSON", 0, agent, []string{"apps", "--json"}, ""},
		{"an agent", 0, agent, []string{"apps"}, line},
		{"again", time.Minute, agent, []string{"apps"}, ""},
		{"the next day", 24 * time.Hour, agent, []string{"apps"}, line},
	} {
		s.clk.now = start.Add(step.at)
		token(step.token)
		s.stderr.Reset()
		s.stdout.Reset()
		s.cli.agent = false // each is a program of its own
		if code := s.run(step.args...); code != 0 || s.stderr.String() != step.want {
			t.Errorf("%s: exit %d, stderr %q, want %q", step.name, code, s.stderr, step.want)
		}
		if strings.Contains(s.stdout.String(), "older") {
			t.Errorf("%s: stdout %q", step.name, s.stdout)
		}
	}
	// The agent's line doesn't use up its person's, and the other way round.
	stderrTerminal(t, true)
	token(ownerToken)
	s.cli.agent = false
	s.stderr.Reset()
	if code := s.run("apps"); code != 0 || s.stderr.String() != reminder {
		t.Errorf("the person, after the agent: %q", s.stderr)
	}
	// auto is the person's: without a terminal nothing is downloaded.
	stderrTerminal(t, false)
	s.config(t, "self_update: auto")
	s.clk.now = start.Add(72 * time.Hour)
	token(agent)
	s.stderr.Reset()
	if code := s.run("apps"); code != 0 || s.stderr.String() != line || s.rel.asked() != 0 {
		t.Errorf("auto, for an agent: %q, %d requests for releases", s.stderr, s.rel.asked())
	}
	off, err := os.ReadFile(s.cli.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.cli.ConfigPath, bytes.Replace(off, []byte("self_update: auto"), []byte("self_update: off"), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	s.clk.now = start.Add(120 * time.Hour)
	s.stderr.Reset()
	if code := s.run("apps"); code != 0 || s.stderr.Len() != 0 {
		t.Errorf("off, for an agent: %q", s.stderr)
	}
}

// What the program or the server doesn't know: the message says which of
// the two is older, as far as that is known, and where to read on.
func TestUnknownSaysWhoIsOlder(t *testing.T) {
	for _, tc := range []struct {
		name, cli string
		s         docsServer
		args      []string
		code      int
		want      []string
	}{
		{"a command of a newer server", "v0.19.0", docsServer{version: "v0.20.0"}, []string{"previews"}, exitOther,
			[]string{`unknown command "previews"`, "This may be why: this sheerglass (v0.19.0) is older than the server (v0.20.0)", "docs changes --since v0.19.0"}},
		{"a flag of a newer server", "v0.19.0", docsServer{version: "v0.20.0"}, []string{"apps", "--since", "x"}, exitUsage,
			[]string{"older than the server (v0.20.0)"}},
		{"a command that is gone", "v0.20.0", docsServer{version: "v0.20.0"}, []string{"previews"}, exitOther, []string{"not older than the server", "docs changes"}},
		{"a route of a newer program", "v0.20.0", docsServer{version: "v0.18.0", old: true}, []string{"zones"}, exitOther,
			[]string{"does not know this command", "it is older (v0.18.0) than this sheerglass (v0.20.0)", "docs changes"}},
		{"a route of the private address", "v0.19.0", docsServer{version: "v0.20.0", public: true}, []string{"zones"}, exitOther,
			[]string{"It is not older (v0.20.0)", "private address", "docs changes"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := tc.s.start(t)
			h := docsCLI(t, tc.cli, s.url, ownerToken)
			h.ok(t, "docs", "agents") // it has talked to the server before
			asked := s.asked.Load()
			for _, args := range [][]string{tc.args, append(slices.Clone(tc.args), "--json")} {
				h.stderr.Reset()
				if code := h.run(args...); code != tc.code {
					t.Errorf("%v: exit %d, want %d", args, code, tc.code)
				}
				for _, w := range tc.want {
					if args[len(args)-1] == "--json" {
						var e errorJSON
						if err := json.Unmarshal(h.stderr.Bytes(), &e); err != nil {
							t.Fatalf("%v: %v: %s", args, err, h.stderr)
						}
						if !strings.Contains(e.Error, w) {
							t.Errorf("%v: %q lacks %q", args, e.Error, w)
						}
					} else if !strings.Contains(h.stderr.String(), w) {
						t.Errorf("%v: %q lacks %q", args, h.stderr, w)
					}
				}
			}
			if tc.args[0] != "zones" && s.asked.Load() != asked {
				t.Error("a wrong command line asked the server")
			}
		})
	}
	// Nothing known: it says so, and asks nobody.
	h := docsCLI(t, "v0.19.0", deadServer(t), ownerToken)
	if code := h.run("previews"); code != exitOther || !strings.Contains(h.stderr.String(), "may be older or newer") {
		t.Errorf("exit %d, %s", code, h.stderr)
	}
	// Another server than the last one.
	s := docsServer{version: "v0.20.0"}.start(t)
	h = docsCLI(t, "v0.19.0", s.url, ownerToken)
	h.ok(t, "docs", "agents")
	h.stderr.Reset()
	u, _ := url.Parse(deadServer(t))
	if h.run("previews", "--server", u.String()); strings.Contains(h.stderr.String(), "v0.20.0") {
		t.Errorf("another server's version: %s", h.stderr)
	}
}
