package api

import (
	"context"
	"encoding/json"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"net/http"
	"strings"
	"testing"
	"time"
)

// POST /v1/join-tokens mints a token that registers a node; the audit entry
// names the owner and never the token; the response is not cacheable.
func TestJoinTokenEndpoint(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	tok, err := f.owner.JoinToken(ctx, "")
	if err != nil || tok == "" {
		t.Fatalf("JoinToken = %q, %v", tok, err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, tok, NodeInfo{Name: "edge", Arch: "arm64", Location: "home"}, "")
	if err != nil || reg.NodeID == "" {
		t.Fatalf("register with the minted token: %+v, %v", reg, err)
	}
	// The fixture's own join token was minted by "sheerglass"; find the owner's.
	var e audit.Entry
	var owner bool
	for _, en := range f.auditActions(t) {
		if en.Action == "token.join.create" && en.Actor == ActorOwner {
			owner, e = true, en
		}
	}
	if !owner {
		t.Fatalf("no token.join.create by %q", ActorOwner)
	}
	if e.Source != audit.SourceCLI {
		t.Errorf("audit source %q, want %q", e.Source, audit.SourceCLI)
	}
	if b, _ := json.Marshal(e); strings.Contains(string(b), tok) {
		t.Error("the audit entry carries the token")
	}

	// no-store on the raw response.
	req, _ := http.NewRequest(http.MethodPost, f.http.URL+"/v1/join-tokens", strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+f.owner.Token)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" {
		t.Errorf("status %d, Cache-Control %q", res.StatusCode, res.Header.Get("Cache-Control"))
	}

	// A node token may not mint.
	_, err = f.node.JoinToken(ctx, "")
	wantStatus(t, err, http.StatusForbidden)
}

func TestJoinTokenReplaceUnknown404(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	_, err := f.owner.JoinToken(ctx, "nosuch")
	wantStatus(t, err, http.StatusNotFound)
	tok, err := f.owner.JoinToken(ctx, "box")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, tok, NodeInfo{Name: "box", Arch: "amd64"}, "")
	if err != nil || reg.NodeID != f.nodeID {
		t.Errorf("replace register = %+v, %v", reg, err)
	}
}

// A node's name is the box's: a join token of another organisation cannot
// register a name a node of the default organisation holds, and a token
// minted to replace that name keeps the node's id and grants the node to
// the token's organisation too.
func TestRegisterNameFreeBoxWide(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acme, err := f.st.CreateOrg(ctx, "acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	c := NewClient(f.http.URL, "")
	join, err := CreateJoinToken(ctx, f.st, f.log, acme.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Register(ctx, join, NodeInfo{Name: "box", Arch: "amd64"}, "")
	wantStatus(t, err, http.StatusConflict)
	if g, err := f.st.NodeGrants(ctx, f.nodeID); err != nil || len(g) != 1 || g[0] != org {
		t.Errorf("grants after a refused registration = %v, %v; want the default organisation's alone", g, err)
	}

	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := c.Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if reg.NodeID != f.nodeID {
		t.Errorf("replaced node id = %s, want %s", reg.NodeID, f.nodeID)
	}
	g, err := f.st.NodeGrants(ctx, f.nodeID)
	if err != nil || len(g) != 2 || !strings.Contains(strings.Join(g, ","), acme.ID) || !strings.Contains(strings.Join(g, ","), org) {
		t.Errorf("grants after the replace = %v, %v; want the default organisation's and acme's", g, err)
	}

	// A new name registers with the other organisation's token, granted to
	// it alone.
	join2, err := CreateJoinToken(ctx, f.st, f.log, acme.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg2, err := c.Register(ctx, join2, NodeInfo{Name: "acme-box", Arch: "amd64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if g, err := f.st.NodeGrants(ctx, reg2.NodeID); err != nil || len(g) != 1 || g[0] != acme.ID {
		t.Errorf("grants of acme's new node = %v, %v; want acme's alone", g, err)
	}
}
