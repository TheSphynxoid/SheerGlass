package api

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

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
	if a.Verify != nil && slices.ContainsFunc(a.Verify.Routes[domain], func(e model.VerifyEntry) bool {
		return e.MAC == macOf(key, domain, "Authorization", gateValue)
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
	err = svc.DeleteSecret(ctx, own, "gate", "GATE", p.Digest)
	svc.beforeRegatedRecompose.Store(nil)
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindUnavailable || !strings.Contains(err.Error(), "deleted") || !strings.Contains(err.Error(), "next poll") {
		t.Errorf("the deletion's answer: %v", err)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, org), "gate", "GATE"); err == nil {
		t.Error("the secret is still there")
	}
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
