package api

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// twoGatesSpec is app gate with three exposed services: admin behind the
// token GATE alone, api behind an address range or the token OPS, and www
// behind an address range alone.
func twoGatesSpec() string {
	return `version: 2
name: gate
services:
  admin:
    image: nginx:1.27
    expose:
      port: 8080
      domain: admin.example.test
      allow:
        - token: GATE
  api:
    image: nginx:1.27
    expose:
      port: 8080
      domain: api.example.test
      allow:
        - ips: [203.0.113.0/24]
        - token: OPS
  www:
    image: nginx:1.27
    expose:
      port: 8080
      domain: www.example.test
      allow:
        - ips: [198.51.100.0/24]
`
}

// gatesOf are the gate words of gate's services, as AppAccess and the app's
// page give them, which must agree.
func gatesOf(t *testing.T, f *fixture) map[string]string {
	t.Helper()
	ctx := context.Background()
	owner := OwnerActor(org, SourceCLI)
	as, err := f.srv.Service().AppAccess(ctx, owner, "gate")
	if err != nil {
		t.Fatal(err)
	}
	d, err := f.srv.Service().App(ctx, owner, "gate")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for i, a := range as {
		if a.Gate != "" {
			out[a.Service] = a.Gate
		}
		if i >= len(d.Exposed) || d.Exposed[i].Service != a.Service || d.Exposed[i].Access.Gate != a.Gate {
			t.Errorf("the app's page and AppAccess disagree on %s: %+v", a.Service, d.Exposed)
		}
	}
	return out
}

// Each exposed service says, in a fixed word, why the gate of its own
// tokens refuses them: a token of the app not admitted marks only the
// service that names it; the ingress node unable to check tokens marks
// every service with a token, whose whole host is the fixed 403; a service
// of addresses alone is never marked.
func TestServiceGateWordsArePerService(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	deployAs(t, f, org, "gate", twoGatesSpec(), nil)
	if got := gatesOf(t, f); len(got) != 0 {
		t.Fatalf("gate words with every token admitted: %v", got)
	}
	if _, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "sh0rt"); err != nil {
		t.Fatal(err)
	}
	if got := gatesOf(t, f); len(got) != 1 || got["admin"] != GateTokenNotAdmitted {
		t.Errorf("GATE not admitted: gate words %v, want admin alone with %s", got, GateTokenNotAdmitted)
	}
	if err := f.srv.noteVerify(ctx, f.nodeID, "node", false); err != nil {
		t.Fatal(err)
	}
	if got := gatesOf(t, f); len(got) != 2 || got["admin"] != GateAgentTooOld || got["api"] != GateAgentTooOld {
		t.Errorf("an agent too old: gate words %v, want admin and api with %s", got, GateAgentTooOld)
	}
}

// pastedToken is a token's value shaped like a secret's name: it passes the
// name's form, so only its absence from the vault refuses it.
const pastedToken = "SKLIVE7Q2R9X4M1N8B5V3C6Z0L"

// A token that names no secret of the app is refused by its place, never
// by what was written there, which may be a value pasted for a name: in a
// change of the list (plan, set, a member who may not read secrets) and in
// a deploy of a file that names it.
func TestMissingTokenNeverRepeatsWhatWasWritten(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	svc := f.srv.Service()
	owner := OwnerActor(org, SourceCLI)
	deployAs(t, f, org, "gate", ipsSpec("gate", "gate.example.test"), nil)
	pasted := listOf(AccessEntry{IPs: []string{"203.0.113.0/24"}}, AccessEntry{Token: pastedToken})
	check := func(what string, err error, want string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s went through", what)
		}
		if strings.Contains(err.Error(), pastedToken) || strings.Contains(err.Error(), pastedToken[:8]) {
			t.Errorf("%s repeats what was written: %v", what, err)
		}
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want %q", what, err, want)
		}
	}
	_, err := svc.PlanAccessChange(ctx, owner, "gate", "web", &pasted, "")
	check("the plan", err, "the token of entry 2 of service web names no secret of app gate")
	_, err = svc.SetAccess(ctx, owner, "gate", "web", pasted)
	check("the change", err, "the token of entry 2 of service web names no secret of app gate")
	deployer := Actor{Org: org, Name: "dee", Account: "dee", Access: testAccess(org, "dee", RoleDeployer)}
	_, err = svc.SetAccess(ctx, deployer, "gate", "web", pasted)
	check("a deployer's change", err, "entry 2 of service web")
	file := strings.Replace(gatedSpec("gate", "gate.example.test"), "token: OPS", "token: "+pastedToken, 1)
	_, err = svc.Deploy(ctx, owner, "gate", DeployRequest{Spec: file})
	check("a deploy", err, "the token of entry 3 of service web names no secret of app gate")
	_, err = svc.Deploy(ctx, deployer, "gate", DeployRequest{Spec: file})
	check("a deployer's deploy", err, "the token of entry 3 of service web")
}

// A gate the server closed on a node that can't check tokens at all: the
// whole host is the fixed 403, so the node's word wins over the app's,
// which would say only its tokens are refused.
func TestNodeWordWinsOverAClosedGate(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	q := store.Unscoped(f.st, "alter a fragment, then put it back")
	var cell []byte
	if err := q.QueryRowContext(ctx, `SELECT fragment_enc FROM app_fragments WHERE org_id=? AND app=? AND node_id=?`, org, "gate", f.nodeID).Scan(&cell); err != nil {
		t.Fatal(err)
	}
	damageFragmentOf(t, f, org, "gate")
	if _, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "n3w-while-closed-0123456789abcdef01234567"); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ExecContext(ctx, `UPDATE app_fragments SET fragment_enc=? WHERE org_id=? AND app=? AND node_id=?`, cell, org, "gate", f.nodeID); err != nil {
		t.Fatal(err)
	}
	if got := gatesOf(t, f); got["web"] != GateClosedUntilDeploy {
		t.Fatalf("the closed gate: gate words %v, want web with %s", got, GateClosedUntilDeploy)
	}
	if err := f.srv.noteVerify(ctx, f.nodeID, "node", false); err != nil {
		t.Fatal(err)
	}
	if got := gatesOf(t, f); len(got) != 1 || got["web"] != GateAgentTooOld {
		t.Errorf("a closed gate on a node too old: gate words %v, want web with %s", got, GateAgentTooOld)
	}
}
