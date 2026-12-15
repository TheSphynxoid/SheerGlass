package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// decideFixture is galerie with dana (an admin) and her careful agent,
// and dana signed in to the web UI with a code entered just now.
type decideFixture struct {
	f     *fixture
	agent agentCred
	dana  Actor
	at    time.Time // when dana entered her code
}

func newDecideFixture(t *testing.T) *decideFixture {
	t.Helper()
	ctx := context.Background()
	f := jobsGalerie(t, hourlyJob)
	f.srv.Service()
	acc := putMember(t, f.st, org, "dana", RoleAdmin, false)
	d := &decideFixture{f: f, agent: putAgent(t, f.st, org, acc.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{}),
		dana: Actor{Org: org, Name: "dana", Account: acc.ID, SessionHash: "sh-dana", Source: "ui", Access: testAccess(org, acc.ID, RoleAdmin)},
		at:   time.Now()}
	putSession(t, f.st, "sh-dana", acc.ID)
	if err := f.st.SetReauth(ctx, "sh-dana", d.at); err != nil {
		t.Fatal(err)
	}
	return d
}

// putSession records a web UI session of account.
func putSession(t *testing.T, st *store.Store, hash, account string) {
	t.Helper()
	if _, err := store.Unscoped(st, "test").ExecContext(context.Background(),
		`INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`, org, hash, 1, 1, account); err != nil {
		t.Fatal(err)
	}
}

// propose has the agent propose n runs of the nightly job and answers the
// proposal.
func (d *decideFixture) propose(t *testing.T, n int) ProposalView {
	t.Helper()
	var acts []ProposedAction
	for i := range n {
		acts = append(acts, runNightly(fmt.Sprintf("run %d", i+1)))
	}
	code, body := propose(t, d.f, d.agent.Token, "galerie", proposeBody(t, "the job failed overnight", acts...))
	var v ProposalView
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &v) != nil || v.ID == "" {
		t.Fatalf("propose = %d %s", code, body)
	}
	return v
}

func actionStates(v ProposalView) []string {
	var out []string
	for _, a := range v.Actions {
		out = append(out, a.State)
	}
	return out
}

func TestOnlyGrantsPersonDecides(t *testing.T) {
	d := newDecideFixture(t)
	ctx := context.Background()
	svc := d.f.srv.Service()
	p := d.propose(t, 1)
	// The organisation's owner, signed in with a fresh code, is not the
	// agent's person: the proposal is unknown to them.
	olga := putMember(t, d.f.st, org, "olga", RoleOwner, false)
	putSession(t, d.f.st, "sh-olga", olga.ID)
	if err := d.f.st.SetReauth(ctx, "sh-olga", time.Now()); err != nil {
		t.Fatal(err)
	}
	owner := Actor{Org: org, Name: "olga", Account: olga.ID, SessionHash: "sh-olga", Source: "ui", Access: testAccess(org, olga.ID, RoleOwner)}
	_, unknown := svc.DecideProposal(ctx, owner, "nosuch-0123456789", DecideRequest{Approve: []int{0}})
	wantKind(t, "an unknown proposal", unknown, KindNotFound)
	_, err := svc.DecideProposal(ctx, owner, p.ID, DecideRequest{Approve: []int{0}})
	if err == nil || err.Error() != unknown.Error() || kindOf(err) != KindNotFound {
		t.Fatalf("the owner's decision = %v, want %v", err, unknown)
	}
	// The owner still reads it.
	if v, err := svc.ProposalByID(ctx, owner, p.ID); err != nil || v.State != store.ProposalOpen {
		t.Fatalf("owner reads = %+v, %v", v, err)
	}
	v, err := svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{Approve: []int{0}})
	if err != nil || v.State != store.ProposalApproved || !slices.Equal(actionStates(v), []string{store.ActionApproved}) {
		t.Fatalf("dana's decision = %+v, %v", v, err)
	}
	if v.DecidedBy != d.dana.Account {
		t.Errorf("decided by %q", v.DecidedBy)
	}
	// Decided once: a second decision is a conflict.
	_, err = svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{Approve: []int{0}})
	wantKind(t, "a second decision", err, KindConflict)
}

func TestDecideNeedsFreshCode(t *testing.T) {
	d := newDecideFixture(t)
	ctx := context.Background()
	svc := d.f.srv.Service()
	p := d.propose(t, 2)
	svc.clock = func() time.Time { return d.at.Add(reauthFor + time.Second) }
	_, err := svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{Approve: []int{0}})
	if err != errReauthNeeded {
		t.Fatalf("a code 5m01s old: %v, want errReauthNeeded", err)
	}
	// A token with no session needs a code in the request.
	tok := d.dana
	tok.SessionHash, tok.TokenHash = "", "th-dana"
	if _, err := svc.DecideProposal(ctx, tok, p.ID, DecideRequest{Approve: []int{0}}); err != errReauthNeeded {
		t.Fatalf("a token without a code: %v, want errReauthNeeded", err)
	}
	// A wrong code is refused, and never echoed.
	_, err = svc.DecideProposal(ctx, tok, p.ID, DecideRequest{Approve: []int{0}, Code: "918273"})
	if err != errReauthRefuse || strings.Contains(err.Error(), "918273") {
		t.Fatalf("a wrong code: %v, want errReauthRefuse", err)
	}
	for _, e := range auditActions(t, d.f, "approval.reauth.refused") {
		if strings.Contains(fmt.Sprint(e.Data), "918273") {
			t.Errorf("the code reached the audit log: %v", e.Data)
		}
	}
	// Nothing changed; within 5 minutes the session decides.
	if v, err := svc.ProposalByID(ctx, d.dana, p.ID); err != nil || v.State != store.ProposalOpen {
		t.Fatalf("after refusals: %+v, %v", v, err)
	}
	// Rejecting needs no code.
	if v, err := svc.DecideProposal(ctx, tok, p.ID, DecideRequest{}); err != nil || v.State != store.ProposalRejected {
		t.Fatalf("reject with no code = %+v, %v", v, err)
	}
	p = d.propose(t, 1)
	svc.clock = func() time.Time { return d.at.Add(reauthFor - time.Second) }
	if v, err := svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{Approve: []int{0}}); err != nil || v.State != store.ProposalApproved {
		t.Fatalf("a code 4m59s old: %+v, %v", v, err)
	}
	// Past its 24 hours a proposal is no longer decided.
	p = d.propose(t, 1)
	svc.clock = func() time.Time { return p.ExpiresAt.Add(time.Second) }
	if v, err := svc.ProposalByID(ctx, d.dana, p.ID); err != nil || v.State != store.ProposalExpired {
		t.Fatalf("expired reads as %+v, %v", v, err)
	}
	_, err = svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{})
	wantKind(t, "an expired proposal", err, KindConflict)
}

func TestDecideSome(t *testing.T) {
	d := newDecideFixture(t)
	ctx := context.Background()
	svc := d.f.srv.Service()
	p := d.propose(t, 3)
	for _, bad := range [][]int{{0, 0}, {3}, {-1}} {
		_, err := svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{Approve: bad})
		wantKind(t, fmt.Sprintf("approve %v", bad), err, KindInvalid)
	}
	v, err := svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{Approve: []int{2, 0}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{store.ActionApproved, store.ActionRejected, store.ActionApproved}
	if v.State != store.ProposalApproved || !slices.Equal(actionStates(v), want) {
		t.Fatalf("decided = %s %v, want approved %v", v.State, actionStates(v), want)
	}
	es := auditActions(t, d.f, "proposal.decided")
	if len(es) != 1 || es[0].Target != p.ID ||
		fmt.Sprint(es[0].Data["approved"]) != "[0 2]" || fmt.Sprint(es[0].Data["rejected"]) != "[1]" {
		t.Fatalf("audit = %+v", es)
	}
	// Approving none rejects the whole.
	p = d.propose(t, 2)
	if v, err := svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{Approve: []int{}}); err != nil || v.State != store.ProposalRejected ||
		!slices.Equal(actionStates(v), []string{store.ActionRejected, store.ActionRejected}) {
		t.Fatalf("reject = %+v, %v", v, err)
	}
	// An action dana's own access no longer allows is not approved.
	p = d.propose(t, 1)
	viewer := d.dana
	if err := allApps(d.f.st, org).SetBindings(ctx, viewer.Account, []store.RoleBinding{{RoleID: string(RoleViewer), ScopeKind: store.ScopeKindOrg}}); err != nil {
		t.Fatal(err)
	}
	viewer.Access = testAccess(org, viewer.Account, RoleViewer)
	_, err = svc.DecideProposal(ctx, viewer, p.ID, DecideRequest{Approve: []int{0}})
	if err != errActionNotAllowed {
		t.Fatalf("dana as a viewer: %v, want errActionNotAllowed", err)
	}
}

func TestDecideNeverForAgents(t *testing.T) {
	d := newDecideFixture(t)
	p := d.propose(t, 1)
	code, _, body := d.f.call(t, d.agent.Token, "POST", "/v1/proposals/"+p.ID+"/decide", `{"approve":[0]}`, nil)
	if code != http.StatusForbidden || !strings.Contains(body, CodeAgentRefused) {
		t.Fatalf("the agent deciding = %d %s, want 403 %s", code, body, CodeAgentRefused)
	}
	if v, err := d.f.srv.Service().ProposalByID(context.Background(), d.dana, p.ID); err != nil || v.State != store.ProposalOpen {
		t.Fatalf("after the agent's try: %+v, %v", v, err)
	}
}

func TestDiagnosisNeedsLogsRead(t *testing.T) {
	d := newDecideFixture(t)
	ctx := context.Background()
	svc := d.f.srv.Service()
	p := d.propose(t, 1)
	vera := putMember(t, d.f.st, org, "vera", RoleViewer, false)
	reader := Actor{Org: org, Name: "vera", Account: vera.ID, Source: "cli", TokenHash: "th-vera",
		Access: testAccess(org, vera.ID, RoleViewer)}
	if v, err := svc.ProposalByID(ctx, reader, p.ID); err != nil || v.Diagnosis != "the job failed overnight" || v.DiagnosisOmitted != "" {
		t.Fatalf("a viewer = %+v, %v", v, err)
	}
	reader.Access.Limits = []authz.Limit{{Perms: authz.SetOf(authz.AppRead, authz.OrgRead)}}
	v, err := svc.ProposalByID(ctx, reader, p.ID)
	if err != nil || v.Diagnosis != "" || v.DiagnosisOmitted != "needs logs.read" || len(v.Actions) != 1 {
		t.Fatalf("without logs.read = %+v, %v", v, err)
	}
	vs, err := svc.Proposals(ctx, reader, ProposalQuery{App: "galerie", Open: true})
	if err != nil || len(vs) != 1 || vs[0].Diagnosis != "" || vs[0].DiagnosisOmitted == "" {
		t.Fatalf("list without logs.read = %+v, %v", vs, err)
	}
	// The list's filters: open only, one app.
	if _, err := svc.DecideProposal(ctx, d.dana, p.ID, DecideRequest{}); err != nil {
		t.Fatal(err)
	}
	if vs, err := svc.Proposals(ctx, d.dana, ProposalQuery{Open: true}); err != nil || len(vs) != 0 {
		t.Errorf("open = %+v, %v", vs, err)
	}
	if vs, err := svc.Proposals(ctx, d.dana, ProposalQuery{}); err != nil || len(vs) != 1 || vs[0].State != store.ProposalRejected {
		t.Errorf("all = %+v, %v", vs, err)
	}
	_, err = svc.Proposals(ctx, d.dana, ProposalQuery{App: "nosuch"})
	wantKind(t, "an unknown app", err, KindNotFound)
}

func TestWithdrawOnlyOwnGrant(t *testing.T) {
	d := newDecideFixture(t)
	ctx := context.Background()
	svc := d.f.srv.Service()
	p := d.propose(t, 1)
	// dana's second agent, another grant: the proposal is unknown to it.
	other := putAgent(t, d.f.st, org, d.dana.Account, []string{"read"}, time.Time{})
	code, _, unknownBody := d.f.call(t, other.Token, "POST", "/v1/proposals/nosuch-0123456789/withdraw", "", nil)
	if code != http.StatusNotFound {
		t.Fatalf("unknown id = %d %s", code, unknownBody)
	}
	if code, _, body := d.f.call(t, other.Token, "POST", "/v1/proposals/"+p.ID+"/withdraw", "", nil); code != http.StatusNotFound || body != unknownBody {
		t.Fatalf("another grant = %d %s, want %s", code, body, unknownBody)
	}
	// The person rejects; they do not withdraw.
	err := svc.WithdrawProposal(ctx, d.dana, p.ID)
	wantKind(t, "the person withdrawing", err, KindForbidden)
	// The agent that made it withdraws it, unheld, once.
	if code, _, body := d.f.call(t, d.agent.Token, "POST", "/v1/proposals/"+p.ID+"/withdraw", "", nil); code != http.StatusNoContent {
		t.Fatalf("own withdraw = %d %s", code, body)
	}
	if v, err := svc.ProposalByID(ctx, d.dana, p.ID); err != nil || v.State != store.ProposalWithdrawn {
		t.Fatalf("after withdraw: %+v, %v", v, err)
	}
	if code, _, body := d.f.call(t, d.agent.Token, "POST", "/v1/proposals/"+p.ID+"/withdraw", "", nil); code != http.StatusConflict {
		t.Fatalf("second withdraw = %d %s", code, body)
	}
	if es := auditActions(t, d.f, "proposal.withdrawn"); len(es) != 1 || es[0].Target != p.ID {
		t.Errorf("audit = %+v", es)
	}
}

// The agent reads its proposals over HTTP, and the CLI's routes answer.
func TestProposalsRoutes(t *testing.T) {
	d := newDecideFixture(t)
	p := d.propose(t, 1)
	code, _, body := d.f.call(t, d.agent.Token, "GET", "/v1/proposals?app=galerie&open=true", "", nil)
	var vs []ProposalView
	if code != http.StatusOK || json.Unmarshal([]byte(body), &vs) != nil || len(vs) != 1 || vs[0].ID != p.ID {
		t.Fatalf("list = %d %s", code, body)
	}
	if code, _, body := d.f.call(t, d.agent.Token, "GET", "/v1/proposals?open=maybe", "", nil); code != http.StatusBadRequest {
		t.Errorf("open=maybe = %d %s", code, body)
	}
	if code, _, body := d.f.call(t, d.agent.Token, "GET", "/v1/proposals/"+p.ID, "", nil); code != http.StatusOK || !strings.Contains(body, p.ID) {
		t.Errorf("show = %d %s", code, body)
	}
}
