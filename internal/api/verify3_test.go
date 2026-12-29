package api

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A token replaced while its app's fragment couldn't be opened stays
// refused once the fragment opens again: the closed gate holds until a
// deploy, and status says so in its fixed word. (With a data key missing
// for a while, withoutKey, no secret of the organisation can be set at
// all: its audit entry needs the same records key; so the fragment's own
// cell is altered here, then put back as it was.)
func TestClosedGateStaysClosedOnceItsRecordOpens(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	q := store.Unscoped(f.st, "alter a fragment, then put it back")
	var cell []byte
	if err := q.QueryRowContext(ctx, `SELECT fragment_enc FROM app_fragments WHERE org_id=? AND app=? AND node_id=?`, org, "gate", f.nodeID).Scan(&cell); err != nil {
		t.Fatal(err)
	}
	damageFragmentOf(t, f, org, "gate")
	svc := f.srv.Service()
	if _, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "n3w-while-closed-0123456789abcdef01234567"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE app_fragments SET fragment_enc=? WHERE org_id=? AND app=? AND node_id=?`, cell, org, "gate", f.nodeID); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	// The node still has a table (the route's list has a token): one that
	// was emptied would pass the check below for no reason.
	if a.Verify == nil {
		t.Fatal("the node has no verifier table")
	}
	if slices.ContainsFunc(onNode(a.Verify, domain), func(e model.VerifyEntry) bool {
		return e.MAC == macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue)
	}) {
		t.Fatal("the replaced token is admitted again once its record opens")
	}
	wantGateWord(t, f, "gate", GateClosedUntilDeploy)
}

// A token the deployed list names and the gate no longer admits (a value
// that can be no token) is said in status, on the app and the node.
func TestTokenNotAdmittedIsSaid(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	if _, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "sh0rt"); err != nil {
		t.Fatal(err)
	}
	st, err := f.srv.Service().Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Warnings, func(w Warning) bool {
		return w.Kind == WarnGateClosed && w.Key == "gate" && strings.Contains(w.Message, "("+GateTokenNotAdmitted+")")
	}) {
		t.Errorf("Status warns %+v", st.Warnings)
	}
	if i := slices.IndexFunc(st.Nodes, func(n NodeStatus) bool { return n.ID == f.nodeID }); i < 0 || st.Nodes[i].Gate != GateTokenNotAdmitted {
		t.Errorf("the node says %+v", st.Nodes)
	}
}

// A set of a gate token while the app's spec can't be read (its fragment
// can) closes the app's gate there, says so and why, and status says it.
func TestSetWithTheSpecUnreadableClosesAndSays(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	damageSpecOf(t, f, org, "gate")
	notice, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "s3t-unread-spec-0123456789abcdef01234567")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notice, "closed") || !strings.Contains(notice, "spec can't be read") || strings.Contains(notice, "is a gate token") {
		t.Errorf("notice %q", notice)
	}
	if es := bearerEntries(t, f, domain); len(es) != 0 {
		t.Errorf("entries %+v", es)
	}
	st, err := f.srv.Service().Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Warnings, func(w Warning) bool {
		return w.Kind == WarnGateClosed && strings.Contains(w.Message, "("+GateClosedUntilDeploy+")")
	}) {
		t.Errorf("Status warns %+v", st.Warnings)
	}
}

// A deletion and a fill-in whose recompose failed say so in their answer.
func TestFailedRecomposeAfterDeleteIsSaid(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	svc := f.srv.Service()
	own := OwnerActor(org, SourceCLI)
	p, err := svc.PlanDeleteSecret(ctx, own, "gate", "GATE")
	if err != nil {
		t.Fatal(err)
	}
	fail := func() error { return errTestRecompose }
	svc.beforeRegatedRecompose.Store(&fail)
	notice, err := svc.DeleteSecret(ctx, own, "gate", "GATE", p.Digest)
	svc.beforeRegatedRecompose.Store(nil)
	// The deletion stands: a success, with a notice that says the deleted
	// value is admitted until the node is told.
	if err != nil || !strings.Contains(notice, "is deleted") || !strings.Contains(notice, "the old value is still admitted") || !strings.Contains(notice, "at each poll") {
		t.Errorf("the deletion's answer: %q, %v", notice, err)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, org), "gate", "GATE"); err == nil {
		t.Error("the secret is still there")
	}
	wantGatePending(t, f, true)
	// The API answers it as done, the notice in its header.
	p, err = svc.PlanDeleteSecret(ctx, own, "gate", "OPS")
	if err != nil {
		t.Fatal(err)
	}
	svc.beforeRegatedRecompose.Store(&fail)
	code, hdr, out := f.call(t, f.owner.Token, "DELETE", "/v1/apps/gate/secrets/OPS?plan="+url.QueryEscape(p.Digest), "", nil)
	svc.beforeRegatedRecompose.Store(nil)
	if code != 204 || !strings.Contains(hdr.Get("Sheerglass-Notice"), "the old value is still admitted") {
		t.Errorf("DELETE = %d %q %s", code, hdr.Get("Sheerglass-Notice"), out)
	}
	// The node's poll composes it, and status says so no more.
	gateServed(t, f)
	wantGatePending(t, f, false)
}

// wantGatePending fails unless the ingress node is due a recompose in the
// database, and status says gate-pending on it, exactly when pending.
func wantGatePending(t *testing.T, f *fixture, pending bool) {
	t.Helper()
	ctx := context.Background()
	due, err := f.st.RecomposeDue(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	if (due > 0) != pending {
		t.Errorf("due %d, want pending %v", due, pending)
	}
	st, err := f.srv.Service().Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	said := slices.ContainsFunc(st.Warnings, func(w Warning) bool {
		// Node-wide: it claims nothing of the reader's own tokens, nor tells
		// of another organisation's change.
		return w.Kind == WarnGatePending && strings.Contains(w.Message, "(gate-pending)") &&
			strings.Contains(w.Message, "this node's gate table is waiting for an update") && !strings.Contains(w.Message, "token")
	})
	flagged := slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.ID == f.nodeID && n.GatePending })
	if said != pending || flagged != pending {
		t.Errorf("status warns %v, node flagged %v; want %v: %+v", said, flagged, pending, st.Warnings)
	}
}

// A pending recompose is kept in the database, not in the server's memory:
// a server started again on it still says gate-pending, and its start's
// recompose of every node clears it. A fill-in whose node could not be
// told answers its value set, with the same notice. Another organisation
// with no gate on the node is told nothing.
func TestPendingRecomposeOutlivesARestart(t *testing.T) {
	h := newHoldFixture(t)
	f := h.fixture
	f.keyNode(t)
	announceVerifier(t, f)
	setGateTokens(t, f, org, "gate")
	ctx := context.Background()
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	id := h.heldID(t, "POST", "/v1/apps/gate/secrets/GATE/fill", "")
	if _, err := store.Unscoped(h.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, h.person.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.st.SetReauth(ctx, "sh", time.Now()); err != nil {
		t.Fatal(err)
	}
	person := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, h.person.ID, RoleAdmin, "read", "secrets")}
	svc := f.srv.Service()
	fail := func() error { return errTestRecompose }
	svc.beforeRegatedRecompose.Store(&fail)
	notice, err := svc.FillSecret(ctx, person, "sh", id, "f1lled-gate-t0ken-0123456789abcdef012345")
	svc.beforeRegatedRecompose.Store(nil)
	if err != nil || !strings.Contains(notice, "is set") || !strings.Contains(notice, "still admitted") {
		t.Fatalf("the fill-in's answer: %q, %v", notice, err)
	}
	// A server with nothing in memory: a new Service on the same store.
	again := New(f.opts).Service()
	st, err := again.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnGatePending }) {
		t.Errorf("a server started again forgot the pending recompose: %+v", st.Warnings)
	}
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if err := f.st.GrantNode(ctx, f.nodeID, acme.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if st, err := again.Status(ctx, OwnerActor(acme.ID, SourceCLI)); err != nil || slices.ContainsFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnGatePending }) {
		t.Errorf("an organisation with no gate on the node is told: %+v, %v", st.Warnings, err)
	}
	if _, err := again.RecomposeStale(ctx, org); err != nil {
		t.Fatal(err)
	}
	wantGatePending(t, f, false)
}

// regate's writes touch only the caller's app in the caller's
// organisation: two organisations of two gated apps each, one token set
// over a readable fragment, then over a damaged one.
func TestRegateWritesOnlyItsOwnRow(t *testing.T) {
	f, acme := twoOrgs(t, true)
	f.keyNode(t)
	announceVerifier(t, f)
	ctx := context.Background()
	for _, o := range []string{org, acme.ID} {
		for _, app := range []string{"gate", "other"} {
			setGateTokens(t, f, o, app)
			deployAs(t, f, o, app, gatedSpec(app, app+"."+map[string]string{org: "example.test", acme.ID: "acme.test"}[o]), nil)
		}
	}
	opened := func() map[string]string {
		out := map[string]string{}
		for _, o := range []string{org, acme.ID} {
			rows, err := fragmentRows(ctx, allApps(f.st, o))
			if err != nil {
				t.Fatal(err)
			}
			for _, r := range rows {
				out[o+"/"+r.app] = r.fragment
			}
		}
		return out
	}
	closed := func() map[string]int {
		out := map[string]int{}
		rows, err := store.Unscoped(f.st, "read the closing marks").QueryContext(ctx, `SELECT org_id, app, verify_closed FROM app_fragments`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var o, a string
			var c int
			if err := rows.Scan(&o, &a, &c); err != nil {
				t.Fatal(err)
			}
			out[o+"/"+a] += c
		}
		return out
	}
	was := opened()
	if _, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "own-r0w-gate-t0ken-0123456789abcdef012345"); err != nil {
		t.Fatal(err)
	}
	now := opened()
	for k, v := range now {
		if (k == org+"/gate") == (v == was[k]) {
			t.Errorf("%s changed: %v", k, v != was[k])
		}
	}
	damageFragmentOf(t, f, org, "gate")
	damageFragmentOf(t, f, acme.ID, "gate")
	if _, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "own-r0w-gate-t0ken-0123456789abcdef0123ab"); err != nil {
		t.Fatal(err)
	}
	for k, c := range closed() {
		if (k == org+"/gate") != (c > 0) {
			t.Errorf("%s has verify_closed %d", k, c)
		}
	}
}

// A replaced verifier key whose node can't be composed right then is
// replaced all the same: the answer is a success with a notice, status says
// gate-pending, and a retry answers success too (the key was replaced
// already), never "nothing to replace". Once the node is composed, a key
// that can be read is not replaced again.
func TestKeyReplacedWhileTheNodeCantBeTold(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	svc := f.srv.Service()
	op := OwnerActor(org, SourceCLI)
	damageCell(t, f, "secrets", "value_enc", "app=? AND name=?", backup.PlatformApp, verifierKeyName(f.nodeID))
	if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	fail := func() error { return errTestRecompose }
	svc.beforeKeyRecompose.Store(&fail)
	res, err := svc.ReplaceVerifierKey(ctx, op, "box")
	if err != nil || res.Was != GateKeyUnreadable || !strings.Contains(res.Notice, "not composed yet") || !strings.Contains(res.Notice, "gate-pending") {
		t.Errorf("the replacement = %+v, %v", res, err)
	}
	wantGatePending(t, f, true)
	res, err = svc.ReplaceVerifierKey(ctx, op, "box")
	if err != nil || res.Was != "" || !strings.Contains(res.Notice, "replaced already") || !strings.Contains(res.Notice, "not composed yet") {
		t.Errorf("a retry while the node can't be told = %+v, %v", res, err)
	}
	svc.beforeKeyRecompose.Store(nil)
	res, err = svc.ReplaceVerifierKey(ctx, op, "box")
	if err != nil || !strings.Contains(res.Notice, "replaced already") || !strings.Contains(res.Notice, "is composed now") {
		t.Errorf("a retry once the node can be told = %+v, %v", res, err)
	}
	wantGatePending(t, f, false)
	if _, err := svc.ReplaceVerifierKey(ctx, op, "box"); err == nil || !strings.Contains(err.Error(), "can be read") {
		t.Errorf("once composed, replacing a key that can be read = %v", err)
	}
}
