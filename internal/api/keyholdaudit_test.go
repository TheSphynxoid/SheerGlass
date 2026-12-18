package api

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
)

// orgEntries is orgID's log entries of action.
func orgEntries(t *testing.T, f *fixture, orgID, action string) []audit.Entry {
	t.Helper()
	es, err := f.log.List(context.Background(), allApps(f.st, orgID), audit.Filter{Action: action})
	if err != nil {
		t.Fatal(err)
	}
	return es
}

// Every step of a node's key and its grants is in the log of every
// organisation it concerns, naming no other organisation: an approval in the
// log of each organisation granted the node, a grant that waits in the
// granting organisation's log too, a refused move in both organisations', and
// a re-registration under another organisation's token, with the same key, in
// the log of each organisation granted the node.
func TestKeyHoldStepsAreInEveryLog(t *testing.T) {
	ctx := context.Background()
	noOtherOrg := func(t *testing.T, es []audit.Entry, slug string) {
		t.Helper()
		for _, e := range es {
			if strings.Contains(e.Actor+e.Target+fmtData(e.Data), slug) {
				t.Errorf("an entry names %s: %+v", slug, e)
			}
		}
	}
	t.Run("an approval", func(t *testing.T) {
		f, acme := sharedKeyedNode(t)
		k2, _ := seal.GenerateKey()
		repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, seal.EncodePublic(k2.Public)); err != nil {
			t.Fatal(err)
		}
		if err := f.srv.Service().ApproveNodeKey(ctx, OwnerActor(org, SourceCLI), "box", k2.KeyID()); err != nil {
			t.Fatal(err)
		}
		es := orgEntries(t, f, acme.ID, "node.key_approve")
		if len(es) != 1 || es[0].Data["key_id"] != k2.KeyID() {
			t.Errorf("acme's log of the default organisation's approval: %+v", es)
		}
		noOtherOrg(t, es, DefaultOrg)
	})
	t.Run("a grant that waits", func(t *testing.T) {
		f, acme := twoOrgs(t, false)
		k, _ := seal.GenerateKey()
		id, _ := registerKeyedNode(t, f, org, "aaa", k)
		if err := grantOnly(f.srv.Service().GrantNode(ctx, grantOp(), "aaa", "acme")); err != nil {
			t.Fatal(err)
		}
		es := orgEntries(t, f, org, "node.grant")
		if len(es) != 1 || es[0].Target != id || es[0].Data["key_approval"] != "awaited" {
			t.Errorf("the granting organisation's log: %+v", es)
		}
		noOtherOrg(t, es, "acme")
		if es := orgEntries(t, f, acme.ID, "node.grant"); len(es) != 1 {
			t.Errorf("acme's log: %+v", es)
		}
	})
	t.Run("a refused move", func(t *testing.T) {
		r := newMoveRig(t, nil)
		if err := grantOnly(r.svc.GrantNode(ctx, grantOp(), "box", "acme")); err != nil {
			t.Fatal(err)
		}
		r.planErr(t, r.op, "galerie", "acme")
		for name, orgID := range map[string]string{"the source's": org, "the target's": r.acme.ID} {
			es := orgEntries(t, r.fixture, orgID, "app.move_refused")
			if len(es) != 1 || !strings.Contains(fmtData(es[0].Data), "approve-key box") {
				t.Errorf("%s log of the refused move: %+v", name, es)
			}
		}
	})
	t.Run("a re-registration with the same key", func(t *testing.T) {
		f, acme := sharedKeyedNode(t)
		_, keyID, err := f.st.NodeKey(ctx, f.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		pub, _, _ := f.st.NodeKey(ctx, f.nodeID)
		repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, pub); err != nil {
			t.Fatal(err)
		}
		es := orgEntries(t, f, org, "node.reregister")
		if len(es) != 1 || es[0].Data["key_id"] != keyID {
			t.Errorf("the default organisation's log of acme's re-registration: %+v", es)
		}
		noOtherOrg(t, es, "acme")
	})
}

// fmtData is d as text, for a search.
func fmtData(d map[string]any) string { return fmt.Sprint(d) }
