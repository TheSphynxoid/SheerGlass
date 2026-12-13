package api

import (
	"context"
	"encoding/json"
	"errors"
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
// register a name a node of the default organisation holds, and no replace
// token can be minted for it: the refusal is an unknown name's. The node's
// grants and key are unchanged. A new name registers, granted to the
// token's organisation alone, and its own replace token keeps its id and
// adds no grant.
func TestRegisterNameFreeBoxWide(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acme, err := f.st.CreateOrg(ctx, "acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	p1, id1 := newKey(t)
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: p1}); err != nil {
		t.Fatal(err)
	}
	unchanged := func(what string) {
		t.Helper()
		if g, err := f.st.NodeGrants(ctx, f.nodeID); err != nil || len(g) != 1 || g[0] != org {
			t.Errorf("%s: grants = %v, %v; want the default organisation's alone", what, g, err)
		}
		if p, k, err := f.st.NodeKey(ctx, f.nodeID); err != nil || p != p1 || k != id1 {
			t.Errorf("%s: key = %q %q %v, want the node's own", what, p, k, err)
		}
	}
	c := NewClient(f.http.URL, "")
	join, err := CreateJoinToken(ctx, f.st, f.log, acme.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Register(ctx, join, NodeInfo{Name: "box", Arch: "amd64"}, "")
	wantStatus(t, err, http.StatusConflict)
	unchanged("after a refused registration")

	_, errOther := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	_, errUnknown := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "nosuch", "sheerglass", "")
	if !errors.Is(errOther, errNoSuchNode) || !errors.Is(errUnknown, errNoSuchNode) {
		t.Fatalf("replace token for another organisation's node: %v; for an unknown name: %v; want errNoSuchNode both", errOther, errUnknown)
	}
	if strings.ReplaceAll(errOther.Error(), `"box"`, `"X"`) != strings.ReplaceAll(errUnknown.Error(), `"nosuch"`, `"X"`) {
		t.Errorf("refusals differ: %q and %q", errOther, errUnknown)
	}
	unchanged("after a refused replace token")

	// A new name registers with acme's token, granted to acme alone; its
	// own replace token keeps the id and grants nothing more.
	join2, err := CreateJoinToken(ctx, f.st, f.log, acme.ID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg2, err := c.Register(ctx, join2, NodeInfo{Name: "acme-box", Arch: "amd64"}, "")
	if err != nil {
		t.Fatal(err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "acme-box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	again, err := c.Register(ctx, repl, NodeInfo{Name: "acme-box", Arch: "amd64"}, "")
	if err != nil || again.NodeID != reg2.NodeID {
		t.Fatalf("replace of acme-box = %+v, %v; want id %s", again, err, reg2.NodeID)
	}
	if g, err := f.st.NodeGrants(ctx, reg2.NodeID); err != nil || len(g) != 1 || g[0] != acme.ID {
		t.Errorf("grants of acme's node = %v, %v; want acme's alone", g, err)
	}
	// The default organisation cannot mint a replace token for acme's node.
	if _, err := CreateReplaceJoinToken(ctx, f.st, f.log, org, "acme-box", "sheerglass", ""); !errors.Is(err, errNoSuchNode) {
		t.Errorf("default's replace token for acme's node: %v, want errNoSuchNode", err)
	}
	unchanged("at the end")
}

// A replace token whose node lost its organisation's grant after it was
// minted re-registers nothing, and adds no grant.
func TestReplaceTokenNeedsGrantAtUse(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	acme, err := f.st.CreateOrg(ctx, "acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, org, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	// The node moves to acme between mint and use.
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := f.st.RevokeNodeGrant(ctx, f.nodeID, org); err != nil {
		t.Fatal(err)
	}
	_, err = NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, "")
	wantStatus(t, err, http.StatusConflict)
	if g, err := f.st.NodeGrants(ctx, f.nodeID); err != nil || len(g) != 1 || g[0] != acme.ID {
		t.Errorf("grants = %v, %v; want acme's alone", g, err)
	}
}

// Authenticate answers a node token whose node has no single grant as an
// unknown token, never an internal error.
func TestAuthenticateNodeWithoutOneGrant(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	if err := f.st.RevokeNodeGrant(ctx, f.nodeID, org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.srv.Service().Authenticate(ctx, f.nodeTok); !IsUnauthenticated(err) {
		t.Errorf("Authenticate(node token, no grant) = %v, want unauthenticated", err)
	}
}
