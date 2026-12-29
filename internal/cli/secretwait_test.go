package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// decideWhenHeld waits for a pending hold and calls decide with its id,
// then moves the CLI's clock past the wait's next look at the approval.
func (e *agentEnv) decideWhenHeld(t *testing.T, decide func(id string)) {
	t.Helper()
	mark := e.clk.Mark()
	go func() {
		for end := time.Now().Add(testwait.Ceiling); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
			hs, err := allApps(e.st, api.DefaultOrg).Holds(context.Background(), "", "pending")
			if err == nil && len(hs) > 0 {
				decide(hs[0].ID)
				e.clk.BlockUntilNew(mark, 1)
				e.clk.Advance(time.Minute)
				return
			}
		}
	}()
}

// An agent's command that is held says where to approve (on stderr) and
// waits; once the person approves it runs.
func TestAgentCommandWaitsForApproval(t *testing.T) {
	approvalPoll = 5 * time.Millisecond
	t.Cleanup(func() { approvalPoll = 0 })
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleAdmin)
	e.agentLogin(t, "dana", "read", "secrets")
	// A copy of another secret is held; the value is never read here.
	if _, err := e.svc.SetSecret(context.Background(), api.OwnerActor(api.DefaultOrg, "cli"), "api", "KEY", "source-value-1"); err != nil {
		t.Fatal(err)
	}
	e.decideWhenHeld(t, func(id string) {
		_ = allApps(e.st, api.DefaultOrg).DecideHold(context.Background(), id, "approved", time.Now().Add(5*time.Minute))
	})
	e.h.stdout.Reset()
	e.h.stderr.Reset()
	if code := e.h.run("secret", "set", "web", "KEY", "--from", "api/KEY"); code != 0 {
		t.Fatalf("exit %d: %s", code, e.h.stderr)
	}
	if !strings.Contains(e.h.stderr.String(), "approval needed: /approvals/") {
		t.Errorf("stderr = %q", e.h.stderr)
	}
	if strings.Contains(e.h.stdout.String(), "approval needed") || strings.Contains(e.h.stdout.String()+e.h.stderr.String(), "source-value-1") {
		t.Errorf("stdout = %q, stderr = %q", e.h.stdout, e.h.stderr)
	}
	if got := e.h.stdout.String(); !strings.Contains(got, "secret KEY of web set") {
		t.Errorf("stdout = %q", got)
	}
}

// A denied request ends the command with the person's answer.
func TestAgentCommandDenied(t *testing.T) {
	approvalPoll = 5 * time.Millisecond
	t.Cleanup(func() { approvalPoll = 0 })
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleAdmin)
	e.agentLogin(t, "dana", "read", "secrets")
	e.h.cli.Stdin = strings.NewReader("a-value\n")
	e.decideWhenHeld(t, func(id string) {
		_ = allApps(e.st, api.DefaultOrg).DecideHold(context.Background(), id, "denied", time.Time{})
	})
	e.h.stderr.Reset()
	if code := e.h.run("secret", "set", "_platform", "TUNNEL_TOKEN"); code == 0 {
		t.Fatal("a denied command succeeded")
	}
	if !strings.Contains(e.h.stderr.String(), "the person refused") {
		t.Errorf("stderr = %q", e.h.stderr)
	}
}

// A fill-in request ends when the person has typed the value.
func TestSecretFillWaitsForThePerson(t *testing.T) {
	approvalPoll = 5 * time.Millisecond
	t.Cleanup(func() { approvalPoll = 0 })
	e := newAgentEnv(t, true)
	e.account(t, "dana", api.RoleAdmin)
	e.agentLogin(t, "dana", "read", "secrets")
	e.decideWhenHeld(t, func(id string) { _ = allApps(e.st, api.DefaultOrg).FinishHold(context.Background(), id) })
	e.h.stdout.Reset()
	e.h.stderr.Reset()
	if code := e.h.run("secret", "fill", "web", "CARD_KEY"); code != 0 {
		t.Fatalf("exit %d: %s", code, e.h.stderr)
	}
	if !strings.Contains(e.h.stderr.String(), "approval needed:") || !strings.Contains(e.h.stdout.String(), "set by the person") {
		t.Errorf("stdout = %q, stderr = %q", e.h.stdout, e.h.stderr)
	}
}

// A person's own token never waits: no writer is set, so nothing is held
// and nothing is printed.
func TestPlainTokenSetsNoApprovalWait(t *testing.T) {
	h := newHarness(t)
	cl, err := h.cli.client(h.cli.newFlags("x", "x"))
	if err != nil {
		t.Fatal(err)
	}
	if cl.ApprovalWait != nil {
		t.Error("a plain token's client waits for approvals")
	}
}
