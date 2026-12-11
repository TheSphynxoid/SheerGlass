package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// operatorServer is realServer with olive an operator (TOTP confirmed) and
// dana a viewer of the default org with TOTP confirmed.
func operatorServer(t *testing.T) (*harness, *store.Store) {
	t.Helper()
	h, st := realServer(t)
	ctx := context.Background()
	if _, err := store.Unscoped(st, "test").ExecContext(ctx, `UPDATE accounts SET operator=1, totp=2 WHERE name='olive'`); err != nil {
		t.Fatal(err)
	}
	acc, err := st.CreateAccount(ctx, "dana", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetAccountTOTP(ctx, acc.ID, 2); err != nil {
		t.Fatal(err)
	}
	if err := allApps(st, api.DefaultOrg).SetMember(ctx, acc.ID, string(api.RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	return h, st
}

func TestPlatformOrgsAndAccounts(t *testing.T) {
	h, _ := operatorServer(t)
	if code := h.run("platform", "orgs"); code != 0 {
		t.Fatalf("platform orgs: exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, api.DefaultOrg) || !strings.Contains(out, "olive (owner)") {
		t.Errorf("platform orgs = %q", out)
	}
	h.stdout.Reset()
	if code := h.run("platform", "accounts"); code != 0 {
		t.Fatalf("platform accounts: exit %d: %s", code, h.stderr)
	}
	if out := h.stdout.String(); !strings.Contains(out, "dana") || !strings.Contains(out, "olive") {
		t.Errorf("platform accounts = %q", out)
	}
	h.stdout.Reset()
	if code := h.run("platform", "audit"); code != 0 {
		t.Fatalf("platform audit: exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "platform.orgs") {
		t.Errorf("platform audit = %q", h.stdout)
	}
}

// The account writes need --reason; it is recorded in the platform log.
func TestPlatformAccountWritesNeedReason(t *testing.T) {
	h, st := operatorServer(t)
	ctx := context.Background()
	for _, args := range [][]string{
		{"platform", "accounts", "unlock", "dana"},
		{"platform", "accounts", "operator", "dana", "on"},
		{"platform", "accounts", "reset-totp", "dana"},
		{"platform", "accounts", "unlock", "dana", "--reason", "  "},
	} {
		if code := h.run(args...); code == 0 || !strings.Contains(h.stderr.String(), "--reason") {
			t.Errorf("%v: exit %d, stderr %q; want a refusal naming --reason", args, code, h.stderr)
		}
		h.stderr.Reset()
	}
	if es, _ := audit.New(st).List(ctx, allApps(st, "_platform"), audit.Filter{Action: "account.unlock"}); len(es) != 0 {
		t.Fatalf("a refused write was sent: %+v", es)
	}
	for _, args := range [][]string{
		{"platform", "accounts", "unlock", "dana", "--reason", "ticket 7"},
		{"platform", "accounts", "operator", "dana", "on", "--reason", "ticket 7"},
		{"platform", "accounts", "operator", "dana", "off", "--reason", "ticket 7"},
		{"platform", "accounts", "reset-totp", "dana", "--reason", "ticket 7"},
	} {
		if code := h.run(args...); code != 0 {
			t.Errorf("%v: exit %d: %s", args, code, h.stderr)
		}
	}
	es, err := audit.New(st).List(ctx, allApps(st, "_platform"), audit.Filter{Target: "dana"})
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range es {
		if e.Data["reason"] != "ticket 7" {
			t.Errorf("%s: reason %v", e.Action, e.Data["reason"])
		}
		actions = append(actions, e.Action)
	}
	if strings.Join(actions, ",") != "account.unlock,account.operator,account.operator,account.totp.reset" {
		t.Errorf("platform log = %v", actions)
	}
	acc, _ := st.AccountByName(ctx, "dana")
	if acc.TOTP != 0 || acc.Operator {
		t.Errorf("dana = %+v", acc)
	}
	if code := h.run("platform", "accounts", "operator", "dana", "maybe", "--reason", "x"); code == 0 {
		t.Error("operator with neither on nor off accepted")
	}
}
