package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// answerTo is h's answer to a request for a route's pattern with token.
func answerTo(h http.Handler, pattern, token string) *httptest.ResponseRecorder {
	method, path, _ := strings.Cut(pattern, " ")
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") {
			path = strings.Replace(path, seg, "x1", 1)
		}
	}
	r := httptest.NewRequest(method, path, nil)
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// The server tells its version, with an answer that succeeds, to a caller it
// has let in, on either listener and on every such route, and to nobody else:
// not without a valid token, and not on a refusal.
func TestServerVersionOnlyToSignedInCallers(t *testing.T) {
	f := newFixtureWith(t, 0, func(o *fixtureConf) { o.Version = "v1.2.3" })
	reader := putMember(t, f.st, org, "rita", RoleViewer, false)
	agent := putAgent(t, f.st, org, reader.ID, []string{string(ScopeRead)}, time.Now().Add(time.Hour))

	// Real handlers: a success tells it, the handler's own refusal doesn't.
	priv := NewServer(f.srv.Service(), PrivateSurface()).Handler()
	if w := answerTo(priv, "GET /v1/apps", f.owner.Token); w.Code != http.StatusOK || w.Header().Get(ServerVersionHeader) != "v1.2.3" {
		t.Errorf("a list: %d, version %q", w.Code, w.Header().Get(ServerVersionHeader))
	}
	if w := answerTo(priv, "GET /v1/apps/nosuch", f.owner.Token); w.Code != http.StatusNotFound || w.Header().Get(ServerVersionHeader) != "" {
		t.Errorf("an unknown app: %d, version %q", w.Code, w.Header().Get(ServerVersionHeader))
	}

	stubbed(t)
	priv = NewServer(f.srv.Service(), PrivateSurface()).Handler()
	pub := withClient(NewServer(f.srv.Service(), PublicSurface(func() bool { return true })).Handler())
	told, toldAgent, refusedAgent, toldPublic := 0, 0, 0, 0
	for _, rt := range routeTable {
		for who, token := range map[string]string{"nobody": "", "a wrong token": "x" + f.owner.Token, "a node": f.nodeTok} {
			w := answerTo(priv, rt.pattern, token)
			if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
				t.Errorf("%s: %s: Cache-Control %q", rt.pattern, who, cc)
			}
			if w.Header().Get(ServerVersionHeader) != "" {
				t.Errorf("%s: %s is told the version (status %d)", rt.pattern, who, w.Code)
			}
		}
		for who, token := range map[string]string{"nobody": "", "a wrong token": "x" + f.owner.Token, "a node": f.nodeTok} {
			if w := answerTo(pub, rt.pattern, token); w.Header().Get(ServerVersionHeader) != "" {
				t.Errorf("%s on the public listener: %s is told the version (status %d)", rt.pattern, who, w.Code)
			}
		}
		for who, token := range map[string]string{"the owner": f.owner.Token, "an agent": agent.Token} {
			w := answerTo(pub, rt.pattern, token)
			if cc := w.Header().Get("Cache-Control"); cc != "no-store" {
				t.Errorf("%s on the public listener: %s: Cache-Control %q", rt.pattern, who, cc)
			}
			want := ""
			if w.Code == http.StatusOK && rt.access.kind != byNobody {
				want = "v1.2.3"
				toldPublic++
			}
			if got := w.Header().Get(ServerVersionHeader); got != want {
				t.Errorf("%s on the public listener: %s is told %q (status %d), want %q", rt.pattern, who, got, w.Code, want)
			}
			w = answerTo(priv, rt.pattern, token)
			want = ""
			if w.Code == http.StatusOK && rt.access.kind != byNobody {
				want = "v1.2.3"
				told++
				if who == "an agent" {
					toldAgent++
				}
			} else if who == "an agent" && w.Code == http.StatusForbidden {
				refusedAgent++
			}
			if got := w.Header().Get(ServerVersionHeader); got != want {
				t.Errorf("%s: %s is told %q (status %d), want %q", rt.pattern, who, got, w.Code, want)
			}
		}
	}
	if told < 50 || toldPublic < 30 || toldAgent == 0 || refusedAgent == 0 {
		t.Errorf("the test proves little: %d answers told, %d to the agent, %d refusals of it, %d told on the public listener", told, toldAgent, refusedAgent, toldPublic)
	}
}

// SignedIn is who may know the version where strangers ask too.
func TestSignedIn(t *testing.T) {
	f := newFixture(t, 0)
	reader := putMember(t, f.st, org, "rita", RoleViewer, false)
	agent := putAgent(t, f.st, org, reader.ID, []string{string(ScopeRead)}, time.Now().Add(time.Hour))
	ended := putAgent(t, f.st, org, reader.ID, []string{string(ScopeRead)}, time.Now().Add(-time.Hour))
	for who, tc := range map[string]struct {
		token string
		want  bool
	}{"the owner": {f.owner.Token, true}, "an agent": {agent.Token, true}, "an agent whose access ended": {ended.Token, false},
		"nobody": {"", false}, "a wrong token": {"x" + f.owner.Token, false}, "a node": {f.nodeTok, false}} {
		r := httptest.NewRequest("GET", "/llms.txt", nil)
		if tc.token != "" {
			r.Header.Set("Authorization", "Bearer "+tc.token)
		}
		if got := f.srv.SignedIn(r); got != tc.want {
			t.Errorf("%s: %v", who, got)
		}
	}
}

// The client passes on the version of an answer that worked.
func TestClientHearsTheServersVersion(t *testing.T) {
	status := http.StatusOK
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(ServerVersionHeader, "v1.2.3")
		w.Header().Set(HeaderCopyKind, CopyFile)
		w.WriteHeader(status)
		_, _ = w.Write([]byte("{}"))
	}))
	defer hs.Close()
	var heard []string
	c := testClient(t, hs.URL, "t")
	c.ServerVersion = func(v string) { heard = append(heard, v) }
	ctx := context.Background()
	calls := map[string]func() error{
		"info": func() error { _, err := c.Info(ctx); return err },
		"logs": func() error {
			b, err := c.Logs(ctx, "a", "", time.Hour, false)
			if err == nil {
				b.Close()
			}
			return err
		},
		"cp": func() error {
			b, _, err := c.CopyOut(ctx, "a", "v", "", 0)
			if err == nil {
				b.Close()
			}
			return err
		},
	}
	for name, call := range calls {
		heard, status = nil, http.StatusOK
		if err := call(); err != nil || len(heard) != 1 || heard[0] != "v1.2.3" {
			t.Errorf("%s: heard %q, %v", name, heard, err)
		}
		heard, status = nil, http.StatusForbidden
		if err := call(); err == nil || len(heard) != 0 {
			t.Errorf("%s refused: heard %q, %v", name, heard, err)
		}
	}
}
