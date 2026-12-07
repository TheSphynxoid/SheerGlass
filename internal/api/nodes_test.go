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
