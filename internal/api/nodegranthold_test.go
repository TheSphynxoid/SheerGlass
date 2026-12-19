package api

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// registerKeyedNode registers a new node name with a join token of org, with
// key's public half (none when key is nil), and lets it rename (so that it
// may be granted to a second organisation). It returns the node's id and a
// client with its token.
func registerKeyedNode(t *testing.T, f *fixture, orgID, name string, key *seal.KeyPair) (string, *Client) {
	t.Helper()
	ctx := context.Background()
	tok, err := CreateJoinToken(ctx, f.st, f.log, orgID, "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	return joinWith(t, f, tok, name, key)
}

// joinWith registers name with join token tok and key (none when nil).
func joinWith(t *testing.T, f *fixture, tok, name string, key *seal.KeyPair) (string, *Client) {
	t.Helper()
	ctx := context.Background()
	pub := ""
	if key != nil {
		pub = seal.EncodePublic(key.Public)
	}
	reg, err := NewClient(f.http.URL, "").Register(ctx, tok, NodeInfo{Name: name, Arch: "amd64"}, pub)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodeRenames(ctx, reg.NodeID, true); err != nil {
		t.Fatal(err)
	}
	return reg.NodeID, NewClient(f.http.URL, reg.NodeToken)
}

// acmeVolumeSpec is an app of acme's with a volume (so a backup job with
// acme's off-box target and its password) and no domain.
const acmeVolumeSpec = `name: shop
services:
  web:
    image: nginx:1.27
    mounts:
      /data: files
resources:
  files:
    volume:
      owner: "1000:1000"
`

// openedBy is what a node holding ring reads of its assignment now: the
// values in the clear and those it can open. A node that is refused its
// assignment reads nothing.
func openedBy(t *testing.T, c *Client, nodeID string, ring *seal.KeyRing) []string {
	t.Helper()
	a, err := c.Assignment(context.Background(), nodeID, 0)
	if err != nil || a == nil {
		return nil
	}
	return openAll(ring, a)
}

// A node registered in another organisation and granted to acme by an
// operator is no place for acme's apps until an owner of acme approves its
// key: a deploy is refused with the command that approves it, nothing of
// acme's is sealed to the key, and once approved the deploy goes there.
func TestGrantedNodeWaitsForTheOrgsApproval(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	svc := f.srv.Service()
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	id, node := registerKeyedNode(t, f, org, "aaa", k)
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "aaa", "acme")); err != nil {
		t.Fatal(err)
	}
	_, err = svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeVolumeSpec})
	if err == nil || !strings.Contains(err.Error(), "approve-key aaa "+k.KeyID()) {
		t.Errorf("acme's deploy onto a node whose key it never approved = %v, want the hold and its command", err)
	}
	if v := openedBy(t, node, id, &seal.KeyRing{Current: k}); slices.Contains(v, acmeNASPassword) {
		t.Fatal("acme's backup password was sealed to the key of a node acme never approved")
	}
	if fs, err := appFragments(ctx, allApps(f.st, acme.ID), "shop"); err != nil || len(fs) != 0 {
		t.Errorf("acme's shop has fragments %+v (%v) before its approval", fs, err)
	}
	// acme's owners hear of it, and its status says what to run.
	st, err := svc.Status(ctx, OwnerActor(acme.ID, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !hasWarning(st.Warnings, WarnNodeKeyHeld) {
		t.Errorf("acme's status has no node-key-held warning: %+v", st.Warnings)
	}
	if i := slices.IndexFunc(st.Nodes, func(n NodeStatus) bool { return n.Name == "aaa" }); i < 0 || st.Nodes[i].KeyApproval != k.KeyID() {
		t.Errorf("acme's nodes %+v, want aaa awaiting %s", st.Nodes, k.KeyID())
	}
	// The organisation that registered it is not held, nor warned.
	if st, err := svc.Status(ctx, OwnerActor(org, SourceCLI)); err != nil || hasWarning(st.Warnings, WarnNodeKeyHeld) {
		t.Errorf("the registering organisation's status: %+v %v", st.Warnings, err)
	}
	if err := svc.ApproveNodeKey(ctx, OwnerActor(acme.ID, SourceCLI), "aaa", k.KeyID()); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeVolumeSpec}); err != nil {
		t.Fatalf("deploy after the approval: %v", err)
	}
	if v := openedBy(t, node, id, &seal.KeyRing{Current: k}); !slices.Contains(v, acmeNASPassword) {
		t.Error("after acme's approval its backup password is not sealed to the node it chose")
	}
}

// Revoking a grant and granting it again, after the node re-registered under
// another organisation's join token, holds it again; a grant back to the
// organisation whose token registered the key is not held.
func TestRegrantAfterAReRegistrationIsHeld(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	svc := f.srv.Service()
	k1, _ := seal.GenerateKey()
	k2, _ := seal.GenerateKey()
	registerKeyedNode(t, f, acme.ID, "aaa", k1)
	// The default organisation is granted acme's node, and approves it.
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "aaa", org)); err != nil {
		t.Fatal(err)
	}
	if err := svc.ApproveNodeKey(ctx, OwnerActor(org, SourceCLI), "aaa", k1.KeyID()); err != nil {
		t.Errorf("the default organisation's approval of acme's node: %v", err)
	}
	// acme leaves it (it has nothing there); the node is re-registered under
	// the default organisation's token, and granted back to acme.
	if err := svc.RevokeNodeGrant(ctx, grantOp(), "aaa", "acme"); err != nil {
		t.Fatal(err)
	}
	repl, err := CreateReplaceJoinToken(ctx, f.st, f.log, org, "aaa", "sheerglass", "")
	if err != nil {
		t.Fatal(err)
	}
	id, node := joinWith(t, f, repl, "aaa", k2)
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "aaa", "acme")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeVolumeSpec}); err == nil {
		t.Error("acme deployed onto the node re-registered under another organisation's token")
	}
	if v := openedBy(t, node, id, &seal.KeyRing{Current: k2}); slices.Contains(v, acmeNASPassword) {
		t.Fatal("acme's backup password was sealed to a key another organisation's token registered")
	}
	holds, err := f.st.NodeKeyHolds(ctx, id)
	if err != nil || holds[acme.ID] != k2.KeyID() {
		t.Errorf("holds %v (%v), want acme's of %s", holds, err, k2.KeyID())
	}
	// The default organisation's own token registered k2: its grant again
	// is not held.
	if err := svc.RevokeNodeGrant(ctx, grantOp(), "aaa", org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.st.SetNodeRenames(ctx, id, true); err != nil { // the poll above said it can't
		t.Fatal(err)
	}
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "aaa", org)); err != nil {
		t.Fatal(err)
	}
	if holds, err := f.st.NodeKeyHolds(ctx, id); err != nil || holds[org] != "" {
		t.Errorf("the registering organisation's grant again is held: %v %v", holds, err)
	}
}

// A node with no key, granted to an organisation that did not register it,
// gets nothing of that organisation in the clear until an owner approves it
// as it is (key id "none").
func TestKeylessGrantSendsNoPlainText(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	svc := f.srv.Service()
	id, node := registerKeyedNode(t, f, org, "nokey", nil)
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "nokey", "acme")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeVolumeSpec}); err == nil ||
		!strings.Contains(err.Error(), "approve-key nokey "+store.NoKeyHold) {
		t.Errorf("acme's deploy onto a keyless node it never approved = %v", err)
	}
	if v := openedBy(t, node, id, &seal.KeyRing{}); slices.Contains(v, acmeNASPassword) {
		t.Fatal("acme's backup password went in the clear to a node acme never approved")
	}
	if err := svc.ApproveNodeKey(ctx, OwnerActor(acme.ID, SourceCLI), "nokey", store.NoKeyHold); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Deploy(ctx, OwnerActor(acme.ID, SourceCLI), "shop", DeployRequest{Spec: acmeVolumeSpec}); err != nil {
		t.Errorf("deploy after the approval: %v", err)
	}
}

// While an organisation's approval of a node's key is awaited, the node is
// sent none of that organisation's log reads, volume copies, backup or
// import requests; another organisation's still go.
func TestHeldOrgIsSentNothing(t *testing.T) {
	f, acme := sharedKeyedNode(t)
	ctx := context.Background()
	svc := f.srv.Service()
	runID, err := f.owner.RunBackup(ctx, "galerie", "db")
	if err != nil {
		t.Fatal(err)
	}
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
	// The default organisation's approval is awaited; acme's token was its
	// consent.
	svc.copies.add(newPending[NodeCopy, copyAnswer](org, f.nodeID, "cp-held", NodeCopy{ID: "cp-held"}))
	svc.logReads.add(newPending[NodeLogs, outsideText](org, f.nodeID, "lg-held", NodeLogs{ID: "lg-held"}))
	svc.copies.add(newPending[NodeCopy, copyAnswer](acme.ID, f.nodeID, "cp-acme", NodeCopy{ID: "cp-acme"}))
	nr, err := node.NodeRuns(ctx, reg.NodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range nr.Copies {
		if c.ID == "cp-held" {
			t.Error("a copy of the held organisation's volume went to the node")
		}
	}
	if len(nr.Logs) != 0 {
		t.Errorf("log reads %+v went to the node", nr.Logs)
	}
	if !slices.ContainsFunc(nr.Copies, func(c NodeCopy) bool { return c.ID == "cp-acme" }) {
		t.Errorf("acme's copy, whose organisation approved the key, was not sent: %+v", nr.Copies)
	}
	reqs, err := node.BackupRequests(ctx, reg.NodeID)
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(reqs, func(r BackupRequest) bool { return r.ID == runID || r.Org == org }) {
		t.Errorf("the held organisation's backup requests went to the node: %+v", reqs)
	}
	// Once approved, they go.
	if err := svc.ApproveNodeKey(ctx, OwnerActor(org, SourceCLI), "box", k2.KeyID()); err != nil {
		t.Fatal(err)
	}
	if reqs, err := node.BackupRequests(ctx, reg.NodeID); err != nil || !slices.ContainsFunc(reqs, func(r BackupRequest) bool { return r.ID == runID }) {
		t.Errorf("after the approval: %+v %v", reqs, err)
	}
}

// A move never makes a hold wider than it was, nor carries one
// organisation's hold to another: another organisation's grant hold stays its
// own (the node goes on), and a target whose approval of the node's key is
// awaited, by its own grant or by a re-registration, is refused the move with
// the command that approves it, changing nothing.
func TestMoveNeverWidensAKeyHold(t *testing.T) {
	ctx := context.Background()
	keyOf := func(t *testing.T, r *moveRig) string {
		t.Helper()
		_, id, err := r.st.NodeKey(ctx, r.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if id == "" {
			return store.NoKeyHold
		}
		return id
	}
	t.Run("another organisation's grant hold stays its own", func(t *testing.T) {
		r := newMoveRig(t, nil)
		if _, err := r.st.CreateOrg(ctx, "yonder", "Yonder"); err != nil {
			t.Fatal(err)
		}
		if err := grantOnly(r.svc.GrantNode(ctx, grantOp(), "box", "yonder")); err != nil {
			t.Fatal(err)
		}
		r.move(t, "")
		if _, _, err := r.st.SealKey(ctx, r.nodeID); err != nil {
			t.Errorf("after the move the node is sealed to for nobody: %v", err)
		}
		holds, err := r.st.NodeKeyHolds(ctx, r.nodeID)
		if err != nil {
			t.Fatal(err)
		}
		if h, ok := holds[r.acme.ID]; ok {
			t.Errorf("the move left acme awaiting %s, another organisation's hold", h)
		}
	})
	t.Run("the target's own grant awaits its approval", func(t *testing.T) {
		r := newMoveRig(t, nil)
		if err := grantOnly(r.svc.GrantNode(ctx, grantOp(), "box", "acme")); err != nil {
			t.Fatal(err)
		}
		k := keyOf(t, r)
		if holds, err := r.st.NodeKeyHolds(ctx, r.nodeID); err != nil || holds[r.acme.ID] != k {
			t.Fatalf("acme's grant holds %v (%v), want %s", holds, err, k)
		}
		before := dumpDB(t, r.st)
		se := r.planErr(t, r.op, "galerie", "acme")
		if se.Kind != KindConflict || !strings.Contains(se.Message, "`sheerglass nodes approve-key box "+k+"`") {
			t.Errorf("= %v %q, want a conflict naming the approval", se.Kind, se.Message)
		}
		sameDB(t, "held grant", withoutAudit(before), withoutAudit(dumpDB(t, r.st)))
		if err := r.svc.ApproveNodeKey(ctx, OwnerActor(r.acme.ID, SourceCLI), "box", k); err != nil {
			t.Fatal(err)
		}
		r.move(t, "")
	})
	t.Run("a re-registration awaits another organisation", func(t *testing.T) {
		r := newMoveRig(t, nil)
		y, err := r.st.CreateOrg(ctx, "yonder", "Yonder")
		if err != nil {
			t.Fatal(err)
		}
		if err := r.st.GrantNode(ctx, r.nodeID, y.ID, "op", time.Now()); err != nil {
			t.Fatal(err)
		}
		k := keyOf(t, r)
		if _, err := r.st.HoldNodeKey(ctx, r.nodeID, org, k); err != nil {
			t.Fatal(err)
		}
		before := dumpDB(t, r.st)
		se := r.planErr(t, r.op, "galerie", "acme")
		if se.Kind != KindConflict || !strings.Contains(se.Message, "`sheerglass nodes approve-key box "+k+"`") {
			t.Errorf("= %v %q, want a conflict naming the approval", se.Kind, se.Message)
		}
		sameDB(t, "re-registration", withoutAudit(before), withoutAudit(dumpDB(t, r.st)))
		if err := r.st.ApproveNodeKey(ctx, r.nodeID, y.ID, k); err != nil {
			t.Fatal(err)
		}
		r.move(t, "")
		if holds, err := r.st.NodeKeyHolds(ctx, r.nodeID); err != nil || len(holds) != 0 {
			t.Errorf("after the approval and the move: holds %v (%v)", holds, err)
		}
	})
}

// withoutAudit is d without the audit log's tables: a refused move is
// audited (TestKeyHoldStepsAreInEveryLog), and changes nothing else.
func withoutAudit(d map[string][]string) map[string][]string {
	for k := range d {
		if strings.HasPrefix(k, "audit") {
			delete(d, k)
		}
	}
	return d
}

// An organisation whose grant of a node awaits its approval of the node's
// key mints no replace token for it: re-registering the node would take
// the key as approved without anyone approving it. Once approved it may.
func TestReplaceTokenNeedsAnApprovedGrant(t *testing.T) {
	f, acme := twoOrgs(t, false)
	ctx := context.Background()
	svc := f.srv.Service()
	k, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	registerKeyedNode(t, f, org, "aaa", k)
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "aaa", "acme")); err != nil {
		t.Fatal(err)
	}
	owner := OwnerActor(acme.ID, SourceCLI)
	if _, err := svc.MintJoinToken(ctx, owner, "aaa"); kindOf(err) != KindConflict || !strings.Contains(err.Error(), "approve-key aaa "+k.KeyID()) {
		t.Errorf("a replace token on a held grant = %v, want 409 naming the approval", err)
	}
	if es := auditEntries(t, f, acme.ID, "token.join.create"); len(es) != 0 {
		t.Errorf("token.join.create entries %+v", es)
	}
	if err := svc.ApproveNodeKey(ctx, owner, "aaa", k.KeyID()); err != nil {
		t.Fatal(err)
	}
	tok, err := svc.MintJoinToken(ctx, owner, "aaa")
	if err != nil {
		t.Fatalf("a replace token once the key is approved: %v", err)
	}
	// A token minted then, whose grant was held again since, re-registers
	// nothing.
	if err := svc.RevokeNodeGrant(ctx, grantOp(), "aaa", "acme"); err != nil {
		t.Fatal(err)
	}
	if err := grantOnly(svc.GrantNode(ctx, grantOp(), "aaa", "acme")); err != nil {
		t.Fatal(err)
	}
	k2, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewClient(f.http.URL, "").Register(ctx, tok, NodeInfo{Name: "aaa", Arch: "amd64"}, seal.EncodePublic(k2.Public)); err == nil {
		t.Error("a replace token re-registered a node whose grant awaits its organisation's approval")
	}
	if pub, _, err := f.st.NodeKey(ctx, f.mustNodeID(t, "aaa")); err != nil || pub != seal.EncodePublic(k.Public) {
		t.Errorf("the node's key changed: %v", err)
	}
}

func (f *fixture) mustNodeID(t *testing.T, name string) string {
	t.Helper()
	id, err := f.st.NodeIDByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return id
}
