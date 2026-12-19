package api

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// openAll opens every sealed value of a with ring and returns the plain
// values it opened, and every value already in the clear: what a node with
// that ring reads of a.
func openAll(ring *seal.KeyRing, a *model.Assignment) []string {
	var out []string
	for _, c := range a.Containers {
		for n, v := range c.Env {
			if !seal.IsSealed(v) {
				out = append(out, v)
				continue
			}
			if p, err := ring.Open(c.Name, n, v); err == nil {
				out = append(out, p)
			}
		}
	}
	for _, j := range a.Backups {
		for _, t := range j.Targets {
			if !t.PasswordSealed {
				out = append(out, t.Password)
				continue
			}
			if p, err := ring.Open(seal.BackupBinding(t.Name), seal.BackupPasswordName, t.Password); err == nil {
				out = append(out, p)
			}
		}
	}
	return out
}

// sharedKeyedNode is a node granted to the default organisation and acme,
// with apps of both and a key of its own; acme is where the re-registration's
// token is minted.
func sharedKeyedNode(t *testing.T) (*fixture, store.Org) {
	t.Helper()
	f, acme := twoOrgsDeployed(t)
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.node.Report(context.Background(), f.nodeID, Report{PublicKey: seal.EncodePublic(k.Public)}); err != nil {
		t.Fatal(err)
	}
	return f, acme
}

// A join token minted in one organisation to replace a shared node seals
// nothing of another organisation's to the key it registers, nor sends it in
// the clear: the default organisation's backup password never reaches the
// new key's holder, with a key or without one.
func TestReplaceTokenOfOneOrgOpensNothingOfAnother(t *testing.T) {
	f, acme := sharedKeyedNode(t)
	ctx := context.Background()
	k2, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, seal.EncodePublic(k2.Public))
	if err != nil {
		t.Fatal(err)
	}
	a, err := NewClient(f.http.URL, reg.NodeToken).Assignment(ctx, reg.NodeID, 0)
	if err == nil && a != nil {
		for _, v := range openAll(&seal.KeyRing{Current: k2}, a) {
			if v == defaultNASPassword {
				t.Fatal("the default organisation's backup password was sealed to a key acme's token registered")
			}
		}
	}
	// Without a key, a node that had one is refused: never plaintext.
	repl2, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg2, err := NewClient(f.http.URL, "").Register(ctx, repl2, NodeInfo{Name: "box", Arch: "amd64"}, "")
	if err == nil {
		if a, err := NewClient(f.http.URL, reg2.NodeToken).Assignment(ctx, reg2.NodeID, 0); err == nil && a != nil {
			for _, v := range openAll(&seal.KeyRing{}, a) {
				if v == defaultNASPassword {
					t.Fatal("the default organisation's backup password went in the clear to a node re-registered with no key")
				}
			}
		}
		t.Error("a node with a key re-registered with none")
	}
}

// Until an owner of every other organisation granted the node approves the key
// a replace token registered, the node is sent nothing and keeps what it
// runs; each organisation's log has the change, its owners are told, and once
// approved the node is served sealed to the key.
func TestReplacedKeyWaitsForEachOrgsApproval(t *testing.T) {
	f, acme := sharedKeyedNode(t)
	ctx := context.Background()
	before, gen := nodeAssignment(t, f, f.nodeID)
	k2, _ := seal.GenerateKey()
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, seal.EncodePublic(k2.Public))
	if err != nil {
		t.Fatal(err)
	}
	node := NewClient(f.http.URL, reg.NodeToken)
	_, err = node.Assignment(ctx, reg.NodeID, 0)
	wantStatus(t, err, http.StatusConflict)
	if err == nil || !strings.Contains(err.Error(), "approve-key box") {
		t.Errorf("the refusal does not say what to run: %v", err)
	}
	// A deploy to the node is refused alike, and changes nothing stored.
	if _, err := f.owner.Deploy(ctx, "shop", exposedSpec("shop", "shop.example.test"), nil); err == nil ||
		!errors.Is(err, store.ErrKeyHeld) && !strings.Contains(err.Error(), "approve") {
		t.Errorf("deploy to a held node = %v, want the hold", err)
	}
	if after, g := nodeAssignment(t, f, f.nodeID); g != gen || after.SealedTo != before.SealedTo {
		t.Errorf("the stored assignment changed while held: generation %d -> %d", gen, g)
	}
	// The default organisation's log, and the platform log, have the change;
	// its owners have a critical event naming the node and the key.
	e, ok := findEntry(f.auditActions(t), "node.key_replace")
	if !ok || !strings.Contains(toJSON(t, e.Data), "awaited") || !strings.Contains(toJSON(t, e.Data), k2.KeyID()) ||
		strings.Contains(toJSON(t, e.Data), acme.ID) {
		t.Errorf("default organisation's node.key_replace = %+v %v (want the key, awaited, no other organisation)", e.Data, ok)
	}
	if f.platformCount(t, "node.key_replace") != 1 {
		t.Error("no node.key_replace in the platform log")
	}
	var n int
	if err := store.Unscoped(f.st, "test: the event raised").QueryRowContext(ctx,
		`SELECT COUNT(*) FROM notify_events WHERE org_id=? AND kind='node.key_changed' AND severity='critical'`, org).Scan(&n); err != nil || n != 1 {
		t.Errorf("%d critical node.key_changed in the default organisation (%v), want 1", n, err)
	}
	st, err := f.owner.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Nodes[0].KeyApproval != k2.KeyID() || !hasWarning(st.Warnings, WarnNodeKeyHeld) {
		t.Errorf("status: key approval %q, warnings %+v", st.Nodes[0].KeyApproval, st.Warnings)
	}
	// acme's own token was its consent: nothing awaits acme.
	if holds, _ := f.st.NodeKeyHolds(ctx, f.nodeID); len(holds) != 1 || holds[org] != k2.KeyID() {
		t.Errorf("holds = %v, want the default organisation's alone", holds)
	}
	// An agent, a non-owner, a wrong key id: refused.
	svc := f.srv.Service()
	if err := svc.ApproveNodeKey(ctx, OwnerActor(org, SourceCLI), "box", "k-other"); err == nil {
		t.Error("approved a key id that is not the node's")
	}
	if err := svc.ApproveNodeKey(ctx, OwnerActor(acme.ID, SourceCLI), "box", k2.KeyID()); err == nil {
		t.Error("acme approved a hold that is not its own")
	}
	if err := svc.ApproveNodeKey(ctx, OwnerActor(org, SourceCLI), "box", k2.KeyID()); err != nil {
		t.Fatal(err)
	}
	a, err := node.Assignment(ctx, reg.NodeID, 0)
	if err != nil || a == nil || a.SealedTo != k2.KeyID() {
		t.Fatalf("after the approval: %+v %v, want sealed to the new key", a, err)
	}
	found := false
	for _, v := range openAll(&seal.KeyRing{Current: k2}, a) {
		found = found || v == defaultNASPassword
	}
	if !found {
		t.Error("the approved key does not open the default organisation's password")
	}
	if _, ok := findEntry(f.auditActions(t), "node.key_approve"); !ok {
		t.Error("no node.key_approve entry")
	}
}

// A node whose key changed by proof (a rotation) needs no approval, but
// every organisation granted it reads the change in its own log.
func TestKeyRotationAuditedInEveryGrantedOrg(t *testing.T) {
	f, acme := twoOrgsDeployed(t)
	ctx := context.Background()
	k1, _ := seal.GenerateKey()
	k2, _ := seal.GenerateKey()
	if err := f.node.Report(ctx, f.nodeID, Report{PublicKey: seal.EncodePublic(k1.Public)}); err != nil {
		t.Fatal(err)
	}
	f.rotateTo(t, k1, k2)
	for _, o := range []string{org, acme.ID} {
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{Action: "node.key_rotate"})
		if err != nil || len(es) != 1 {
			t.Errorf("%s: %d node.key_rotate entries (%v), want 1", o, len(es), err)
		}
	}
	if holds, _ := f.st.NodeKeyHolds(ctx, f.nodeID); len(holds) != 0 {
		t.Errorf("a proved rotation awaits approvals: %v", holds)
	}
}

func hasWarning(ws []Warning, kind string) bool {
	for _, w := range ws {
		if w.Kind == kind {
			return true
		}
	}
	return false
}

// A deploy to a node whose re-registered key awaits an approval is refused
// alike for every organisation, the one that must approve it included: a
// conflict (409, exit 5) that names the command.
func TestHeldNodeRefusalIsOneConflict(t *testing.T) {
	f, acme := sharedKeyedNode(t)
	ctx := context.Background()
	svc := f.srv.Service()
	k2, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, seal.EncodePublic(k2.Public)); err != nil {
		t.Fatal(err)
	}
	const spec = "name: fresh\nservices:\n  web:\n    image: nginx:1.27\n"
	for name, orgID := range map[string]string{"the organisation that must approve": org, "the token's organisation": acme.ID} {
		_, err := svc.Deploy(ctx, OwnerActor(orgID, SourceCLI), "fresh", DeployRequest{Spec: spec})
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindConflict || !strings.Contains(se.Message, "approve-key box") {
			t.Errorf("%s: deploy = %v, want a conflict naming approve-key", name, err)
		}
	}
}

// A held node's poll, as its agent sends it (every capability it has,
// whose change recomposes the node), answers the same 409 as a plain
// request for its assignment, never an internal error.
func TestHeldNodePollIsAConflict(t *testing.T) {
	f, acme := sharedKeyedNode(t)
	ctx := context.Background()
	k2, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, seal.EncodePublic(k2.Public))
	if err != nil {
		t.Fatal(err)
	}
	node := NewClient(f.http.URL, reg.NodeToken)
	_, plain := node.Assignment(ctx, reg.NodeID, 0)
	wantStatus(t, plain, http.StatusConflict)
	for _, stats := range []bool{false, true, false} {
		node.Stats = stats
		_, err := node.Poll(ctx, reg.NodeID, 0, "v0.20.0")
		wantStatus(t, err, http.StatusConflict)
		if err == nil || plain == nil || err.Error() != plain.Error() {
			t.Errorf("poll (stats %v) = %v, want %v", stats, err, plain)
		}
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE nodes SET rolling=0, renames=0 WHERE id=?`, reg.NodeID); err != nil {
		t.Fatal(err)
	}
	_, err = node.Poll(ctx, reg.NodeID, 0, "v0.20.0")
	wantStatus(t, err, http.StatusConflict)
}

// A held node whose poll says a capability other than the stored one is
// still heard from: the poll answers 409, and the node is not taken for
// down (its last_seen moves), whatever the recompose its capability asks
// for meets.
func TestHeldNodeWithAChangedCapabilityStaysAlive(t *testing.T) {
	f, acme := sharedKeyedNode(t)
	ctx := context.Background()
	k2, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, acme.ID, "box", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, repl, NodeInfo{Name: "box", Arch: "amd64"}, seal.EncodePublic(k2.Public))
	if err != nil {
		t.Fatal(err)
	}
	node := NewClient(f.http.URL, reg.NodeToken)
	for _, col := range []string{"rolling", "renames"} {
		if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE nodes SET `+col+`=0, last_seen=1 WHERE id=?`, reg.NodeID); err != nil {
			t.Fatal(err)
		}
		_, err = node.Poll(ctx, reg.NodeID, 0, "v0.20.0")
		wantStatus(t, err, http.StatusConflict)
		var seen int64
		if err := store.Unscoped(f.st, "test").QueryRowContext(ctx, `SELECT last_seen FROM nodes WHERE id=?`, reg.NodeID).Scan(&seen); err != nil {
			t.Fatal(err)
		}
		if seen <= 1 {
			t.Errorf("%s changed: the held node's poll left last_seen at %d", col, seen)
		}
	}
}
