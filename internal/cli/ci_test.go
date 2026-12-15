package cli

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ciauth/citest"
)

// ci rules add, list, show, set, workflow and rm against a real server, as
// an admin signed in with login: each write takes the authenticator code
// from --code; a wrong one is refused as forbidden and changes nothing.
func TestCIRulesCommands(t *testing.T) {
	b := newCIBox(t)
	s := b.s
	secret := s.account(t, "dana", api.RoleAdmin)
	s.h.cli.Stdin = strings.NewReader("dana\n" + loginPassword + "\n" + totpCode(secret, s.clock.Now()) + "\n")
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login: exit %d: %s", code, s.h.stderr)
	}
	// code is a fresh authenticator code: the server never takes one twice.
	code := func() string {
		s.clock.Add(30 * time.Second)
		return totpCode(secret, s.clock.Now())
	}
	run := func(want int, args ...string) string {
		t.Helper()
		s.h.stdout.Reset()
		s.h.stderr.Reset()
		if got := s.h.run(args...); got != want {
			t.Fatalf("%q: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", args, got, want, s.h.stdout, s.h.stderr)
		}
		return s.h.stdout.String()
	}
	list := func() []api.CIRuleView {
		t.Helper()
		var rules []api.CIRuleView
		if err := json.Unmarshal([]byte(run(0, "ci", "rules", "list", "--json")), &rules); err != nil {
			t.Fatal(err)
		}
		return rules
	}

	if rules := list(); len(rules) != 0 {
		t.Fatalf("rules before any add: %+v", rules)
	}
	added := code()
	out := run(0, "ci", "rules", "add", "deploy-shop", "--repo", citest.Repository, "--ref", "refs/heads/main",
		"--workflow", citest.Workflow, "--env", "production", "--app", "shop",
		"--repo-id", citest.RepoID, "--owner-id", citest.OwnerID, "--code", added)
	if !strings.Contains(out, "deploy-shop") || strings.Contains(out+s.h.stderr.String(), added) {
		t.Errorf("add printed %q", out)
	}
	rules := list()
	if len(rules) != 1 {
		t.Fatalf("rules = %+v", rules)
	}
	r := rules[0]
	if r.Name != "deploy-shop" || r.Repository != citest.Repository || !r.Pinned || r.RepositoryID != citest.RepoID ||
		len(r.Refs) != 1 || r.Refs[0] != "refs/heads/main" || r.Workflow != citest.Workflow || r.Environment != "production" ||
		len(r.Apps) != 1 || r.Apps[0] != "shop" || r.Mode != "images" || r.MaxPerHour != 30 || r.Audience != ciAudience {
		t.Errorf("rule = %+v", r)
	}
	if out := run(0, "ci", "rules", "list"); !strings.Contains(out, "deploy-shop") || !strings.Contains(out, citest.Repository) {
		t.Errorf("list = %q", out)
	}

	// set changes the flags given and keeps the rest.
	run(0, "ci", "rules", "set", "deploy-shop", "--max-per-hour", "10", "--mode", "spec", "--expires", "2027-06-01", "--code", code())
	var shown api.CIRuleView
	if err := json.Unmarshal([]byte(run(0, "ci", "rules", "show", r.ID, "--json")), &shown); err != nil {
		t.Fatal(err)
	}
	if shown.MaxPerHour != 10 || shown.Mode != "spec" || !shown.ExpiresAt.Equal(time.Date(2027, 6, 1, 0, 0, 0, 0, time.UTC)) ||
		shown.Workflow != citest.Workflow || shown.Environment != "production" || len(shown.Apps) != 1 || !shown.Pinned ||
		shown.Version <= r.Version {
		t.Errorf("after set: %+v", shown)
	}
	if out := run(0, "ci", "rules", "show", "deploy-shop"); !strings.Contains(out, "deploy-shop") || !strings.Contains(out, "refs/heads/main") {
		t.Errorf("show = %q", out)
	}
	if out := run(0, "ci", "rules", "workflow", "deploy-shop"); !strings.Contains(out, "id-token: write") || !strings.Contains(out, "on:") {
		t.Errorf("workflow = %q", out)
	}
	run(exitNotFound, "ci", "rules", "show", "no-such-rule")

	// A wrong code is refused; the rule stays.
	right, err := strconv.Atoi(code())
	if err != nil {
		t.Fatal(err)
	}
	run(exitDenied, "ci", "rules", "rm", "deploy-shop", "--code", fmt.Sprintf("%06d", (right+1)%1000000))
	if rules := list(); len(rules) != 1 {
		t.Fatalf("a refused rm deleted the rule: %+v", rules)
	}
	// Off a terminal a write without --code asks for it.
	if got := s.h.run("ci", "rules", "rm", "deploy-shop"); got != exitUsage {
		t.Errorf("rm without --code off a terminal: exit %d, want %d", got, exitUsage)
	}
	run(0, "ci", "rules", "rm", "deploy-shop", "--code", code())
	if rules := list(); len(rules) != 0 {
		t.Errorf("rules after rm: %+v", rules)
	}
}
