package api

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// pollFrom sends f's node's poll from remote to local (both host:port),
// over TLS or not, straight to the server's handler.
func pollFrom(t *testing.T, f *fixture, remote, local string, overTLS bool) {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment?after=1000000&seal=1&rolling=1&rename=1&version=v0.19.1", nil)
	r.RemoteAddr = remote
	if local != "" {
		la, err := net.ResolveTCPAddr("tcp", local)
		if err != nil {
			t.Fatal(err)
		}
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, la))
	}
	if overTLS {
		r.TLS = &tls.ConnectionState{HandshakeComplete: true}
	}
	r.Header.Set("Authorization", "Bearer "+f.nodeTok)
	w := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK && w.Code != http.StatusNoContent {
		t.Fatalf("poll from %s: %d %s", remote, w.Code, w.Body)
	}
}

// plainAt is when f's node was last seen polling over plain HTTP from
// another machine (zero: it was not).
func plainAt(t *testing.T, f *fixture) time.Time {
	t.Helper()
	ns, err := f.st.AllNodes(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(ns, func(n store.Node) bool { return n.ID == f.nodeID })
	if i < 0 {
		t.Fatal("no node")
	}
	return ns[i].PlainHTTPAt
}

// insecureEvents counts the node.insecure events raised for node.
func insecureEvents(t *testing.T, f *fixture) int {
	t.Helper()
	var n int
	if err := store.Unscoped(f.st, "test: the events raised").QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM notify_events WHERE kind=? AND box=1`, string(notify.NodeInsecure)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// A node that polls over plain HTTP from another machine (one that joined
// before its join token carried the server's pin) is marked: the status of
// its organisations and the operators' overview say so, with the fix, and
// the operators get node.insecure once. Plain HTTP on the server's own
// machine, or TLS, marks nothing, and a poll over TLS clears the mark.
func TestNodeOverPlainHTTPIsMarked(t *testing.T) {
	f := newFixture(t, 10*time.Millisecond)
	ctx := context.Background()
	svc := f.srv.Service()
	pollFrom(t, f, "127.0.0.1:4000", "127.0.0.1:7700", false)
	pollFrom(t, f, "100.64.0.1:4000", "100.64.0.1:7700", false) // the box's own agent, on its tailnet address
	pollFrom(t, f, "100.64.0.2:4000", "100.64.0.1:7700", true)
	if at := plainAt(t, f); !at.IsZero() || insecureEvents(t, f) != 0 {
		t.Fatalf("marked at %v, %d events, after polls over loopback, the same machine and TLS", at, insecureEvents(t, f))
	}
	for range 3 {
		pollFrom(t, f, "100.64.0.2:4000", "100.64.0.1:7700", false)
	}
	if plainAt(t, f).IsZero() {
		t.Fatal("a poll over plain HTTP from another machine left no mark")
	}
	if n := insecureEvents(t, f); n != 1 {
		t.Errorf("%d node.insecure events, want 1", n)
	}
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(st.Nodes, func(n NodeStatus) bool { return n.ID == f.nodeID })
	if i < 0 || !st.Nodes[i].PlainHTTP {
		t.Errorf("status nodes %+v, want box over plain HTTP", st.Nodes)
	}
	w := slices.IndexFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnNodePlainHTTP && w.Key == "box" })
	if w < 0 || !strings.Contains(st.Warnings[w].Message, "join-token --replace box") {
		t.Errorf("status warnings %+v, want the node's plain HTTP with its fix", st.Warnings)
	}
	o, err := svc.PlatformOverview(ctx, operatorOf(org))
	if err != nil {
		t.Fatal(err)
	}
	n := slices.IndexFunc(o.Nodes, func(n PlatformNode) bool { return n.ID == f.nodeID })
	if n < 0 || !o.Nodes[n].PlainHTTP {
		t.Errorf("overview nodes %+v, want box over plain HTTP", o.Nodes)
	}
	a := slices.IndexFunc(o.Attention, func(a PlatformAttention) bool { return a.Kind == AttentionInsecure && a.Node == "box" })
	if a < 0 || !strings.Contains(o.Attention[a].Message, "join-token --replace box") {
		t.Errorf("attention %+v, want the node's plain HTTP with its fix", o.Attention)
	}
	// Over TLS again: the mark goes, and nothing more is raised.
	pollFrom(t, f, "100.64.0.2:4000", "100.64.0.1:7700", true)
	if at := plainAt(t, f); !at.IsZero() {
		t.Errorf("still marked at %v after a poll over TLS", at)
	}
	if st, err := svc.Status(ctx, OwnerActor(org, SourceCLI)); err != nil || slices.ContainsFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnNodePlainHTTP }) {
		t.Errorf("status warnings after TLS: %+v %v", st.Warnings, err)
	}
	if n := insecureEvents(t, f); n != 1 {
		t.Errorf("%d node.insecure events, want 1", n)
	}
}
