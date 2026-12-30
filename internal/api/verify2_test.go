package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// bearerEntries are the Authorization entries of route in the node's
// stored table.
func bearerEntries(t *testing.T, f *fixture, route string) []model.VerifyEntry {
	t.Helper()
	a, _ := nodeAssignment(t, f, f.nodeID)
	if a.Verify == nil {
		return nil
	}
	var out []model.VerifyEntry
	for _, e := range onNode(a.Verify, route) {
		if e.Header == "Authorization" {
			out = append(out, e)
		}
	}
	return out
}

// A set racing the deploy that first makes its secret a gate token: the
// deploy commits between the set's start and its transaction, with a
// hash of the old value. The set's transaction finds the token there and
// makes it the new value's: the old one is refused afterwards.
func TestTokenSetRacingTheFirstGatingDeploy(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", ipsSpec("gate", domain), nil)
	svc := f.srv.Service()
	const next = "r4ce-gate-t0ken-0123456789abcdef012345678"
	hook := func(stage, app string) {
		if stage == heldTx && app == "gate" {
			svc.beforeHeldTx.Store(nil)
			deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
		}
	}
	svc.beforeHeldTx.Store(&hook)
	notice, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next)
	svc.beforeHeldTx.Store(nil)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	es := bearerEntries(t, f, domain)
	if len(es) != 1 || es[0].MAC != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next) {
		t.Errorf("after the racing set the entries are %+v, want the new value's alone", es)
	}
	if !strings.Contains(notice, "admits the new value") {
		t.Errorf("notice %q", notice)
	}
}

// What the set says is what it did: a value that can be no token is
// refused, as a deploy refuses it, and the token keeps its value; a set
// after a delete admits the token again, as the deployed list names it.
func TestTokenSetSaysWhatItDid(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	svc := f.srv.Service()
	own := OwnerActor(org, SourceCLI)
	before := bearerEntries(t, f, domain)
	for _, v := range []string{"sh0rt", strings.Repeat("a", 40) + ",b"} {
		_, err := svc.SetSecret(ctx, own, "gate", "GATE", v)
		var se *ServiceError
		if !errors.As(err, &se) || se.Kind != KindInvalid || !strings.Contains(se.Message, `service "web": expose.allow names the secret GATE`) ||
			strings.Contains(se.Message, v) {
			t.Errorf("a value that can be no token: %v", err)
		}
		if got, err := f.vault.Resolve(ctx, allApps(f.st, org), "gate", "GATE"); err != nil || got != gateValue {
			t.Errorf("the token's value after a refused set: %v", err)
		}
		if es := bearerEntries(t, f, domain); fmt.Sprint(es) != fmt.Sprint(before) {
			t.Errorf("a refused set changed the entries: %+v, were %+v", es, before)
		}
	}
	if _, err := svc.SetSecret(ctx, own, "gate", "GATE", "sh0rt"); err == nil || !strings.Contains(err.Error(), "which is 5 bytes; a gate token needs 32 or more") {
		t.Errorf("a short value: %v", err)
	}
	var notice string
	var err error
	p, err := svc.PlanDeleteSecret(ctx, own, "gate", "GATE")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteSecret(ctx, own, "gate", "GATE", p.Digest); err != nil {
		t.Fatal(err)
	}
	const back = "b4ck-gate-t0ken-0123456789abcdef012345678"
	if notice, err = svc.SetSecret(ctx, own, "gate", "GATE", back); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	es := bearerEntries(t, f, domain)
	if len(es) != 1 || es[0].MAC != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", back) {
		t.Errorf("a set after a delete left the entries %+v", es)
	}
	if !strings.Contains(notice, "admits the new value") {
		t.Errorf("a set after a delete says %q", notice)
	}
}

// A damaged fragment blocks no secret's set or delete. A gate token whose
// app's fragment on the ingress node can't be read is closed there (the
// entries carried from the node's stored table are dropped), said, and
// opened again by a deploy. A fragment and a secret both damaged have a
// way out: the secret is set again, then the app deployed.
func TestDamagedFragmentBlocksNoSecret(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	svc := f.srv.Service()
	own := OwnerActor(org, SourceCLI)
	if es := bearerEntries(t, f, domain); len(es) != 1 {
		t.Fatalf("before: %+v", es)
	}
	damageFragmentOf(t, f, org, "gate")
	damageCell(t, f, "secrets", "value_enc", "org_id=? AND app=? AND name=?", org, "gate", "OPS")
	if _, err := svc.SetSecret(ctx, own, "gate", "PLAIN", "a-plain-value"); err != nil {
		t.Errorf("a plain secret's set over a damaged fragment: %v", err)
	}
	p, err := svc.PlanDeleteSecret(ctx, own, "gate", "PLAIN")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteSecret(ctx, own, "gate", "PLAIN", p.Digest); err != nil {
		t.Errorf("a plain secret's delete over a damaged fragment: %v", err)
	}
	const next = "d4mage-gate-t0ken-0123456789abcdef0123456"
	notice, err := svc.SetSecret(ctx, own, "gate", "GATE", next)
	if err != nil {
		t.Fatalf("a gate token's set over a damaged fragment: %v", err)
	}
	if !strings.Contains(notice, "can't be read") || strings.Contains(notice, "admits the new value") {
		t.Errorf("notice %q", notice)
	}
	if es := bearerEntries(t, f, domain); len(es) != 0 {
		t.Errorf("the carried entries stay: %+v", es)
	}
	// The damaged OPS: set again, then the deploy goes through.
	if _, err := svc.SetSecret(ctx, own, "gate", "OPS", opsValue); err != nil {
		t.Fatalf("setting the damaged secret again: %v", err)
	}
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	if es := bearerEntries(t, f, domain); len(es) != 1 {
		t.Errorf("after the deploy: %+v", es)
	}
}

// A recompose that fails after a set is not left to a person: the notice
// says the ingress node is told at its next poll, and that poll composes
// it before it answers.
func TestFailedRecomposeAfterSetIsRetried(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	svc := f.srv.Service()
	fail := func() error { return errTestRecompose }
	svc.beforeRegatedRecompose.Store(&fail)
	const next = "p3nding-gate-t0ken-0123456789abcdef01234"
	notice, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next)
	svc.beforeRegatedRecompose.Store(nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(notice, "the old value is still admitted") || !strings.Contains(notice, "at each poll") || !strings.Contains(notice, "gate-pending") {
		t.Errorf("notice %q", notice)
	}
	a := gateServed(t, f)
	key := openVerifyKey(t, k, a.Verify)
	if !slices.ContainsFunc(onNode(a.Verify, domain), func(e model.VerifyEntry) bool {
		return e.MAC == macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next)
	}) {
		t.Errorf("the next poll served %+v, not the new value's entry", onNode(a.Verify, domain))
	}
}

// A deploy whose verifier key was replaced while it ran is refused: its
// hashes are under the old key.
func TestDeployOverAReplacedKeyIsRefused(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	svc := f.srv.Service()
	hook := func() {
		svc.beforeDeployTx.Store(nil)
		if _, err := store.Unscoped(f.st, "lose the key").ExecContext(ctx, `DELETE FROM secrets WHERE app=? AND name=?`,
			backup.PlatformApp, verifierKeyName(f.nodeID)); err != nil {
			t.Error(err)
		}
		if _, err := svc.ReplaceVerifierKey(ctx, OwnerActor(org, SourceCLI), "box"); err != nil {
			t.Error(err)
		}
	}
	svc.beforeDeployTx.Store(&hook)
	_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "gate", DeployRequest{Spec: gatedSpec("gate", domain)})
	svc.beforeDeployTx.Store(nil)
	if err == nil || !strings.Contains(err.Error(), "verifier key") {
		t.Errorf("a deploy over a replaced key = %v", err)
	}
}

// A replacement racing a deploy that made the key while it was gone is
// refused, so no hashes stay under a key that was overwritten.
func TestReplaceRacingADeployIsRefused(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", ipsSpec("gate", domain), nil)
	if _, err := store.Unscoped(f.st, "lose the key").ExecContext(ctx, `DELETE FROM secrets WHERE app=? AND name=?`,
		backup.PlatformApp, verifierKeyName(f.nodeID)); err != nil {
		t.Fatal(err)
	}
	svc := f.srv.Service()
	hook := func() {
		svc.beforeReplaceTx.Store(nil)
		deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	}
	svc.beforeReplaceTx.Store(&hook)
	_, err := svc.ReplaceVerifierKey(ctx, OwnerActor(org, SourceCLI), "box")
	svc.beforeReplaceTx.Store(nil)
	if err == nil || !strings.Contains(err.Error(), "changed while") {
		t.Errorf("a replacement racing a deploy = %v", err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	if gateMAC(t, f, domain) != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue) {
		t.Error("the deploy's hashes are not under the key the node has")
	}
}

var errTestRecompose = errorString("a recompose that fails, for the test")

type errorString string

func (e errorString) Error() string { return string(e) }
