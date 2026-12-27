package cli

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
)

// groupsTakingNames are the groups where any other word is an app's name,
// not an unknown command.
var groupsTakingNames = []string{"env", "runs"}

// groupsUsage2 are the groups that answer a word they don't know with
// exitUsage, as they always did; the others with exitOther.
var groupsUsage2 = []string{"account email", "apps", "audit", "platform audit", "notify channels", "notify rules", "platform accounts", "platform cleanup",
	"platform hosts", "platform nodes", "platform notify channels", "platform verifier-key", "nodes"}

// Every group of commands says of a subcommand it doesn't know which side
// is older, and keeps its exit code. The groups come from the usage text.
func TestEveryGroupKnowsAnUnknownSubcommand(t *testing.T) {
	groups := map[string]bool{}
	for _, c := range usageCommands(usage, "commands:") {
		words := strings.Fields(c)
		for i := 1; i < len(words); i++ {
			groups[strings.Join(words[:i], " ")] = true
		}
	}
	if len(groups) < 25 {
		t.Fatalf("only %d groups: %v", len(groups), groups)
	}
	for _, list := range [][]string{groupsTakingNames, groupsUsage2} {
		for _, g := range list {
			if !groups[g] {
				t.Errorf("%q is no group", g)
			}
		}
	}
	s := docsServer{version: "v0.20.0"}.start(t)
	older, same := docsCLI(t, "v0.19.0", s.url, ownerToken), docsCLI(t, "v0.20.0", s.url, ownerToken)
	older.ok(t, "docs", "agents") // both have talked to the server before
	same.ok(t, "docs", "agents")
	asked := s.asked.Load()
	for _, g := range slices.Sorted(maps.Keys(groups)) {
		if slices.Contains(groupsTakingNames, g) {
			continue
		}
		args := append(strings.Fields(g), "made-up")
		want := exitOther
		if slices.Contains(groupsUsage2, g) {
			want = exitUsage
		}
		for _, h := range []struct {
			name string
			h    *harness
			want string
		}{
			{"an older program", older, "This may be why: this sheerglass (v0.19.0) is older than the server (v0.20.0). What changed: sheerglass docs changes --since v0.19.0"},
			{"one as new as the server", same, "This sheerglass (v0.20.0) is not older than the server (v0.20.0), so it is gone or never was. What changed: sheerglass docs changes"},
		} {
			h.h.stdout.Reset()
			h.h.stderr.Reset()
			code := h.h.run(args...)
			got := h.h.stderr.String()
			if code != want || !strings.Contains(got, h.want) || g != "docs" && strings.Contains(got, "made-up") || h.h.stdout.Len() != 0 {
				t.Errorf("%s: %v: exit %d (want %d), %q", h.name, args, code, want, got)
			}
		}
	}
	// The group alone, a flag first, or a known subcommand given wrongly is an
	// ordinary mistake: nothing is gone.
	plain := errors.New("usage")
	for _, args := range [][]string{nil, {"--json"}, {"grant"}} {
		if got := unknownSub(args, plain, "grant"); got != plain {
			t.Errorf("%v: %#v", args, got)
		}
	}
	if s.asked.Load() != asked {
		t.Error("a wrong command line asked the server")
	}
}
