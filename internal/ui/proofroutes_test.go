package ui

import (
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
)

// proofAsk is how a route asks for the proof of its person: the words of
// install.md's list ("The proof of who you are") that name what it covers,
// and whether its form takes the code typed with it (proveTyped,
// proveTypedOperator) or the page sends the person to the Env page's.
type proofAsk struct {
	words string
	code  bool
}

// proofRoutes are the web UI's routes on which the proof is asked.
var proofRoutes = map[string]proofAsk{
	"POST /apps/{app}/secrets/{name}/show":         {"showing a secret's value", false},
	"POST /apps/{app}/secrets/export":              {"`.env` file", false},
	"POST /apps/{app}/resources/{resource}/query":  {"querying a database", true},
	"POST /apps/{app}/volumes/{volume}/copy":       {"copying files out of a volume", true},
	"POST /apps/{app}/runs":                        {"a run given secrets", true},
	"GET /apps/{app}/runs/{id}":                    {"reading the output of a run", false},
	"GET /apps/{app}/runs/{id}/output":             {"reading the output of a run", false},
	"POST /apps/{app}/runs/{id}/stop":              {"reading the output of a run", false},
	"POST /tokens":                                 {"making a token", true},
	"POST /device":                                 {"an agent's access", true},
	"POST /oauth/authorize":                        {"an agent's access", true},
	"POST /members/invite":                         {"an invite", true},
	"POST /members/{account}/access":               {"a role given to a member", true},
	"POST /nodes/join-token":                       {"a join token", true},
	"POST /nodes/{node}/approve-key":               {"approving a node's new key", true},
	"POST /platform/invites":                       {"an operator invite", true},
	"POST /platform/accounts/{account}/operator":   {"making an account an operator", true},
	"POST /platform/nodes/{node}/grant":            {"granting a node", true},
	"POST /platform/accounts/{account}/unlock":     {"unlocking it", true},
	"POST /platform/accounts/{account}/reset-totp": {"resetting its authenticator", true},
	"POST /apps/{app}/move":                        {"moving an app into another organisation", true},
	"POST /notify/channels":                        {"a webhook channel", true},
	"POST /platform/notify/channels":               {"a webhook channel", true},
	"POST /notify/channels/{name}/secret":          {"a new secret for one", true},
	"POST /platform/notify/channels/{name}/secret": {"a new secret for one", true},
	"POST /settings/{group}":                       {"a backup target that is new", true},
}

// proofNotAsked are the routes that reach what could lead to a credential
// (proofReach) and ask for no proof, grouped, each group with why.
var proofNotAsked = []struct{ why, routes string }{
	{"reach a method that asks for the proof on another path only: a job runs with its service's env (RunJob; install.md: what an app's own code does), a plan writes nothing and a move grants nodes in the store, not through GrantNode (PlanMove), a checklist item and a preview save no backup destination (SaveSettings)", `
		POST /apps/{app}/jobs/{job}/run
		GET /apps/{app}/move
		POST /checklist/{item}/dismiss
		POST /checklist/{item}/restore
		POST /settings/{group}/preview
	`},
	{"take away and give nothing: leaving, revoking, removing and deleting (LeaveOrg, RevokeInvite, RemoveMember, RevokeToken, RevokeNodeGrant, DeleteChannel and the like)", `
		POST /org/leave
		POST /members/invites/{id}/revoke
		POST /members/{account}/access/remove
		POST /members/{account}/remove
		POST /tokens/{id}/revoke
		POST /grants/{id}/revoke
		POST /platform/nodes/{node}/revoke
		POST /platform/hosts/{host}/unassign
		POST /platform/notify/channels/{name}/delete
		POST /platform/invites/{id}/revoke
		POST /secrets/box/{name}/delete
		POST /notify/channels/{name}/delete
		POST /notify/rules/{name}/delete
		POST /notifications/mutes/{id}/delete
	`},
	{"decide an agent's request, which asks for a code of its own within 5 minutes whatever the proof (ApproveHold, DenyHold; install.md names it)", `
		POST /approvals/{id}/approve
		POST /approvals/{id}/deny
	`},
	{"say where notifications go and which: a message holds no secret's value, and a channel's own secret is shown only when made or rotated (UpdateChannel, TestChannel, SaveRule, SetMute and the box's)", `
		POST /notify/channels/{name}
		POST /notify/channels/{name}/test
		POST /notify/rules
		POST /notify/rules/{name}
		POST /notifications/mutes
		POST /platform/notify/channels/{name}
		POST /platform/notify/channels/{name}/test
	`},
	{"an operator's work on the box that shows no credential: accepting a break in the audit log, assigning a host, a cleanup, an update and its check, setting a box secret, whose value is never shown, and replacing a verifier key that can't be read, which nobody is shown and which only makes keyed hashes of tokens already set (AcceptAuditBreak, AssignHost, RequestCleanup, RequestUpdate, SetPlatformSecret, ReplaceVerifierKey)", `
		POST /platform/audit/accept
		POST /platform/hosts
		POST /platform/cleanup/{node}
		POST /platform/nodes/{node}/verifier-key
		POST /settings/updates
		POST /settings/updates/check
		POST /platform/secrets
	`},
}

// proofReach is what makes a route lead to a credential: the service
// methods that ask for the proof (they reach needProof), every write that
// an operator, a member or one of these permissions makes, and every read
// of secrets.read. The proof itself (Reauthenticate, ProveOperator) is not.
var proofPerms = []authz.Permission{authz.SecretsRead, authz.TokensManage, authz.MembersInvite, authz.MembersManage, authz.NotifyManage, authz.SettingsWrite}

func proofReach(t *testing.T) (asks, leads []string) {
	t.Helper()
	apiFiles := parsePackage(t, filepath.Join("..", "api"))
	aix := astcheck.NewIndex(apiFiles, "Service")
	for _, m := range astcheck.ExportedMethods(apiFiles, "Service") {
		if m == "Reauthenticate" || m == "ProveOperator" {
			continue
		}
		if h, _ := aix.Reaches("Service."+m, []string{"needProof"}); h != "" {
			asks = append(asks, m)
			leads = append(leads, m)
			continue
		}
		c := api.MethodPerms[m]
		write := !api.MethodReads[m] && (c.Kind == api.CheckOperator || c.Kind == api.CheckMember || slices.Contains(proofPerms, c.Perm))
		if write || api.MethodReads[m] && c.Perm == authz.SecretsRead {
			leads = append(leads, m)
		}
	}
	return asks, leads
}

// install.md's list of what the proof covers is the web UI's, route by
// route: every route that leads to a credential (proofReach) asks for the
// proof and names what it covers there, or is in proofNotAsked with why; a
// route that asks reaches a method that does, and one that takes a code
// reaches prove or proveTyped; every item of the list is some route's. A new route
// to a credential fails here until it is put on a side.
func TestProofDocMatchesRoutes(t *testing.T) {
	asks, leads := proofReach(t)
	ix := uiIndex(t)
	plain := astcheck.NewIndex(parsePackage(t, "."), "UI")
	names := slices.Sorted(maps.Keys(api.MethodPerms))
	notAsked := map[string]string{}
	for _, g := range proofNotAsked {
		if len(strings.Fields(g.why)) < 6 || !strings.Contains(g.why, "(") {
			t.Errorf("the reason %q names no code that holds it", g.why)
		}
		for _, line := range strings.Split(g.routes, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				if _, ok := notAsked[line]; ok {
					t.Errorf("%s is listed twice", line)
				}
				if _, ok := proofRoutes[line]; ok {
					t.Errorf("%s is both asked and not", line)
				}
				notAsked[line] = g.why
			}
		}
	}
	seen := map[string]bool{}
	for _, rt := range routes {
		key := routeKey(rt.Route)
		seen[key] = true
		h := "UI." + handlerName(rt.h)
		reached := ix.ReachesAll(h, names)
		var asked, led []string
		for _, m := range slices.Sorted(maps.Keys(reached)) {
			if slices.Contains(asks, m) {
				asked = append(asked, m)
			}
			if slices.Contains(leads, m) {
				led = append(led, m)
			}
		}
		ask, isAsk := proofRoutes[key]
		_, isNot := notAsked[key]
		switch {
		case len(led) == 0 && (isAsk || isNot):
			t.Errorf("%s is listed, and reaches nothing that leads to a credential", key)
		case len(led) > 0 && !isAsk && !isNot:
			t.Errorf("%s reaches %v, which can lead to a credential: ask for the proof there and add it to proofRoutes with install.md's words, or put it in proofNotAsked with why", key, led)
		case isAsk && len(asked) == 0:
			t.Errorf("%s is in proofRoutes and reaches no method that asks for the proof (it reaches %v)", key, led)
		}
		if isAsk && ask.code {
			if hit, _ := plain.Reaches(h, []string{"prove", "proveTyped", "proveTypedOperator"}); hit == "" {
				t.Errorf("%s asks for the proof and takes no code typed with it (prove, proveTyped)", key)
			}
		}
	}
	for k := range proofRoutes {
		if !seen[k] {
			t.Errorf("proofRoutes names %s, which is no route", k)
		}
	}
	for k := range notAsked {
		if !seen[k] {
			t.Errorf("proofNotAsked names %s, which is no route", k)
		}
	}

	b, err := os.ReadFile(filepath.Join("..", "..", "docs", "install.md"))
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.ReplaceAll(string(b), "\r\n", "\n")
	start := strings.Index(doc, "**The proof of who you are.**")
	if start < 0 {
		t.Fatal(`install.md has no "The proof of who you are"`)
	}
	covers, _, ok := strings.Cut(doc[start:], "It doesn't cover:")
	if !ok {
		t.Fatal(`install.md's proof has no "It doesn't cover:"`)
	}
	_, covers, _ = strings.Cut(covers, "\n\n")
	flat := func(s string) string { return strings.Join(strings.Fields(s), " ") }
	for k, a := range proofRoutes {
		if !strings.Contains(flat(covers), a.words) {
			t.Errorf("%s: install.md's list of what the proof covers lacks %q", k, a.words)
		}
	}
	for _, it := range strings.Split("\n"+strings.TrimSpace(covers), "\n- ")[1:] {
		if !slices.ContainsFunc(slices.Collect(maps.Values(proofRoutes)), func(a proofAsk) bool { return strings.Contains(flat(it), a.words) }) {
			t.Errorf("install.md says the proof covers what no route asks it for: %q", flat(it))
		}
	}
}
