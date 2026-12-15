package ui

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The Proposals page: a person sees their agents' proposals and approves
// some of the actions, or rejects the whole proposal.

// putProposal stores an open proposal of grant's agent for account on
// galerie, with n runs of its nightly job, and answers galerie's id.
func putProposal(t *testing.T, f *uiFixture, id, grant, account string, n int) string {
	t.Helper()
	ctx := context.Background()
	sc := allApps(f.st, fixtureOrg)
	app, err := sc.EnsureApp(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	now := f.clock.Now()
	p := store.Proposal{ID: id, AppID: app.ID, GrantID: grant, AccountID: account, Label: "laptop", ClientName: "Claude Code",
		Diagnosis: "the nightly job failed at 03:00", State: store.ProposalOpen, Basis: json.RawMessage(`{"app_id":"` + app.ID + `"}`),
		CreatedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
	for i := range n {
		p.Actions = append(p.Actions, store.ProposalAction{Idx: i, AppID: app.ID, Method: "RunJob",
			Pattern:     "POST /v1/apps/{app}/jobs/{job}/run",
			Request:     json.RawMessage(`{"method":"POST","pattern":"POST /v1/apps/{app}/jobs/{job}/run","path":{"app":"galerie","job":"nightly"},"query":{},"body":{}}`),
			RequestHash: fmt.Sprintf("h%d", i), Why: fmt.Sprintf("run %d of the nightly job", i+1), Summary: "run the job nightly of galerie",
			Risky: true, State: store.ActionWaiting})
	}
	if err := sc.PutProposal(ctx, p); err != nil {
		t.Fatal(err)
	}
	return app.ID
}

func proposalStates(t *testing.T, f *uiFixture, id string) (string, []string) {
	t.Helper()
	p, err := allApps(f.st, fixtureOrg).Proposal(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, a := range p.Actions {
		out = append(out, a.State)
	}
	return p.State, out
}

// Ticking actions 1 and 3 of three approves indexes 0 and 2 and rejects
// the rest.
func TestProposalsPageDecide(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "write"})
	putProposal(t, f, "pr1", "g1", dana.ID, 3)
	c := f.signIn(t)
	f.reauth(t, dana, "", "")

	res := f.get(t, c, "/proposals", nil)
	b := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "/proposals/pr1") || !strings.Contains(b, "galerie") {
		t.Fatalf("GET /proposals = %d, the proposal not listed", res.StatusCode)
	}
	res = f.get(t, c, "/proposals/pr1", nil)
	b = body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET /proposals/pr1 = %d", res.StatusCode)
	}
	for _, want := range []string{"the nightly job failed at 03:00", "run 3 of the nightly job", "laptop (Claude Code, careful)",
		`action="/proposals/pr1/decide"`, "Reject the proposal"} {
		if !strings.Contains(b, want) {
			t.Errorf("the proposal's page lacks %q", want)
		}
	}
	if strings.Contains(b, `name="code"`) {
		t.Error("the page asks for a code within 5 minutes of the last one")
	}
	if n := len(regexp.MustCompile(`name="approve"`).FindAllString(b, -1)); n != 3 {
		t.Errorf("the page has %d boxes to tick, want 3", n)
	}

	res = f.post(t, "/proposals/pr1/decide", url.Values{"approve": {"0", "2"}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/proposals/pr1" {
		t.Fatalf("decide = %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	state, acts := proposalStates(t, f, "pr1")
	if state != store.ProposalApproved || strings.Join(acts, ",") != "approved,rejected,approved" {
		t.Errorf("after ticking 1 and 3: %s %v, want approved [approved rejected approved]", state, acts)
	}
	// Decided: no form any more.
	if b := body(t, f.get(t, c, "/proposals/pr1", nil)); strings.Contains(b, `name="approve"`) {
		t.Error("a decided proposal still offers its boxes")
	}
}

// Approving with no code from the last 5 minutes asks for one and decides
// nothing; rejecting needs none.
func TestProposalsPageNeedsCode(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "write"})
	putProposal(t, f, "pr1", "g1", dana.ID, 2)
	c := f.signIn(t)

	if b := body(t, f.get(t, c, "/proposals/pr1", nil)); !strings.Contains(b, `name="code"`) {
		t.Error("the page does not ask for a code with none entered")
	}
	res := f.post(t, "/proposals/pr1/decide", url.Values{"approve": {"0"}})
	if res.StatusCode < 400 {
		t.Fatalf("approve without a code = %d", res.StatusCode)
	}
	if state, _ := proposalStates(t, f, "pr1"); state != store.ProposalOpen {
		t.Fatalf("after a refused approve: %s", state)
	}
	// A box ticked with none: refused, nothing decided.
	if res := f.post(t, "/proposals/pr1/decide", url.Values{}); res.StatusCode < 400 {
		t.Fatalf("decide with nothing ticked = %d", res.StatusCode)
	}
	res = f.post(t, "/proposals/pr1/decide", url.Values{"reject": {"yes"}, "approve": {"0"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("reject = %d", res.StatusCode)
	}
	state, acts := proposalStates(t, f, "pr1")
	if state != store.ProposalRejected || strings.Join(acts, ",") != "rejected,rejected" {
		t.Errorf("after reject: %s %v", state, acts)
	}
}

// The sidebar counts the proposals waiting for this person beside
// Proposals, and not another person's.
func TestTopBarProposalCount(t *testing.T) {
	f := newUIFixture(t)
	dana := f.defaultAccount(t)
	putUIGrant(t, f, "g1", dana.ID, []string{"read", "write"})
	c := f.signIn(t)
	count := regexp.MustCompile(`href="/proposals"[^>]*>(?s:.*?)</a>`)
	countOf := func() string {
		t.Helper()
		m := count.FindString(body(t, f.get(t, c, "/apps", nil)))
		if m == "" {
			t.Fatal("no Proposals entry in the sidebar")
		}
		if n := regexp.MustCompile(`nav-count">\s*(\d+)`).FindStringSubmatch(m); n != nil {
			return n[1]
		}
		return ""
	}
	if got := countOf(); got != "" {
		t.Errorf("count with no proposal = %q", got)
	}
	putProposal(t, f, "pr1", "g1", dana.ID, 1)
	if got := countOf(); got != "1" {
		t.Errorf("count with one open proposal = %q, want 1", got)
	}
	// Another person's agent's proposal is not this person's to decide.
	ann := f.account(t, "ann", api.RoleAdmin)
	putUIGrant(t, f, "g2", ann.ID, []string{"read", "write"})
	putProposal(t, f, "pr2", "g2", ann.ID, 1)
	if got := countOf(); got != "1" {
		t.Errorf("count with another person's proposal = %q, want 1", got)
	}
	f.post(t, "/proposals/pr1/decide", url.Values{"reject": {"yes"}})
	if got := countOf(); got != "" {
		t.Errorf("count after rejecting = %q, want none", got)
	}
}

// A proposal's page shows its request as stored (no secret value is ever
// proposed) and none of the box's secrets.
func TestNoSecretsInProposalPage(t *testing.T) {
	f := newSecretsFixture(t)
	acc := f.defaultAccount(t)
	putUIGrant(t, f.uiFixture, "g1", acc.ID, []string{"read", "write", "secrets"})
	putProposal(t, f.uiFixture, "pr1", "g1", acc.ID, 1)
	for _, path := range []string{"/proposals", "/proposals/pr1", "/apps/galerie"} {
		req, err := http.NewRequest(http.MethodGet, f.hs.URL+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		s := fetch(t, f.client, req)
		if s.status != http.StatusOK {
			t.Errorf("GET %s = %d", path, s.status)
		}
		if l := f.leaks(s); len(l) > 0 {
			t.Errorf("GET %s leaks %v", path, l)
		}
	}
}
