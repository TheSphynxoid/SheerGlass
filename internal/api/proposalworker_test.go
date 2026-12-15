package api

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The proposal worker's tests: dana's careful agent proposes on galerie,
// dana approves, and RunProposals is ticked by hand. A deployment is ended
// by the test (markDone, failLatest), and a restarted container by a node
// report (reportWebStarted).

func redeployAct(why string) ProposedAction {
	return ProposedAction{Method: "POST", Path: "/v1/apps/galerie/redeploy", Body: json.RawMessage(`{}`), Why: why}
}

func redeployToAct(id, why string) ProposedAction {
	b, _ := json.Marshal(RedeployRequest{DeploymentID: id})
	return ProposedAction{Method: "POST", Path: "/v1/apps/galerie/redeploy", Body: b, Why: why}
}

func restartWebAct(why string) ProposedAction {
	return ProposedAction{Method: "POST", Path: "/v1/apps/galerie/services/web/restart", Why: why}
}

// proposeActs has the agent propose acts on galerie.
func (d *decideFixture) proposeActs(t *testing.T, acts ...ProposedAction) ProposalView {
	t.Helper()
	return proposeAs(t, d.f, d.agent.Token, acts...)
}

func proposeAs(t *testing.T, f *fixture, token string, acts ...ProposedAction) ProposalView {
	t.Helper()
	code, body := propose(t, f, token, "galerie", proposeBody(t, "the app is unwell", acts...))
	var v ProposalView
	if code != http.StatusCreated || json.Unmarshal([]byte(body), &v) != nil || v.ID == "" {
		t.Fatalf("propose = %d %s", code, body)
	}
	return v
}

// approveAll has dana approve every action of p.
func (d *decideFixture) approveAll(t *testing.T, p ProposalView) {
	t.Helper()
	var all []int
	for i := range p.Actions {
		all = append(all, i)
	}
	if _, err := d.f.srv.Service().DecideProposal(context.Background(), d.dana, p.ID, DecideRequest{Approve: all}); err != nil {
		t.Fatal(err)
	}
}

// work is one tick of the proposal worker.
func work(t *testing.T, f *fixture) {
	t.Helper()
	if err := f.srv.Service().RunProposals(context.Background(), time.Now()); err != nil {
		t.Fatalf("RunProposals: %v", err)
	}
}

// stored is proposal id as the store holds it.
func stored(t *testing.T, f *fixture, id string) store.Proposal {
	t.Helper()
	p, err := allApps(f.st, org).Proposal(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func storedStates(p store.Proposal) []string {
	var out []string
	for _, a := range p.Actions {
		out = append(out, a.State)
	}
	return out
}

// wantStates fails unless proposal id and its actions are in these states.
func wantStates(t *testing.T, f *fixture, id, state string, actions ...string) store.Proposal {
	t.Helper()
	p := stored(t, f, id)
	if p.State != state || !slices.Equal(storedStates(p), actions) {
		var results []string
		for _, a := range p.Actions {
			results = append(results, a.Result)
		}
		t.Fatalf("proposal = %s %v (results %q), want %s %v", p.State, storedStates(p), results, state, actions)
	}
	return p
}

// failLatest ends galerie's latest deployment as failed.
func failLatest(t *testing.T, f *fixture) {
	t.Helper()
	ctx := context.Background()
	deps, err := allApps(f.st, org).Deployments(ctx, "galerie")
	if err != nil || len(deps) == 0 {
		t.Fatalf("deployments: %v %v", deps, err)
	}
	dep := deps[0]
	dep.State, dep.Error, dep.FinishedAt = DeployFailed, "the image would not start", time.Now()
	if err := allApps(f.st, org).PutDeployment(ctx, dep); err != nil {
		t.Fatal(err)
	}
}

func deploymentCount(t *testing.T, f *fixture) int {
	t.Helper()
	deps, err := allApps(f.st, org).Deployments(context.Background(), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	return len(deps)
}

// reportWebStarted has the node report galerie running, its web container
// started at at.
func reportWebStarted(t *testing.T, f *fixture, at time.Time) {
	t.Helper()
	ctx := context.Background()
	a, err := f.node.Assignment(ctx, f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	rep := healthyGalerie(t, f, a.Generation)
	for i := range rep.Containers {
		rep.Containers[i].StartedAt = at.Add(-time.Hour)
		if strings.HasSuffix(rep.Containers[i].Name, "-web") {
			rep.Containers[i].StartedAt = at
		}
	}
	if err := f.node.Report(ctx, f.nodeID, rep); err != nil {
		t.Fatal(err)
	}
}

// runCount is the number of runs of every app, under any name.
func runCount(t *testing.T, f *fixture) int {
	t.Helper()
	var n int
	if err := store.Unscoped(f.st, "test").QueryRowContext(context.Background(), `SELECT COUNT(*) FROM runs`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestChainStopsAtFirstFailure(t *testing.T) {
	d := newDecideFixture(t)
	p := d.proposeActs(t, runNightly("run the job again"), redeployAct("redeploy"), restartWebAct("restart web"))
	d.approveAll(t, p)
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalRunning, store.ActionDone, store.ActionRunning, store.ActionApproved)
	if n := len(d.f.jobRuns(t, "nightly")); n != 1 {
		t.Fatalf("job runs = %d, want 1", n)
	}
	failLatest(t, d.f)
	work(t, d.f)
	got := wantStates(t, d.f, p.ID, store.ProposalFailed, store.ActionDone, store.ActionFailed, store.ActionSkipped)
	if r := got.Actions[1].Result; r != "the deployment failed: the image would not start" {
		t.Errorf("redeploy result = %q", r)
	}
	if r := got.Actions[2].Result; r != resultSkipped {
		t.Errorf("restart result = %q", r)
	}
	// The run is audited through its handler as the agent, with the
	// proposal and the action's number.
	es := auditActions(t, d.f, "run.started")
	if len(es) != 1 || es[0].Data["proposal_id"] != p.ID || es[0].Data["action"] != float64(1) ||
		es[0].Data["grant"] != d.agent.GrantID {
		t.Fatalf("run.started audit = %+v", es)
	}
	// Nothing runs again.
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalFailed, store.ActionDone, store.ActionFailed, store.ActionSkipped)
	if n := len(d.f.jobRuns(t, "nightly")); n != 1 {
		t.Fatalf("job runs after = %d, want 1", n)
	}
}

func TestChainCarriesOwnChanges(t *testing.T) {
	d := newDecideFixture(t)
	ctx := context.Background()
	first, err := allApps(d.f.st, org).Deployments(ctx, "galerie")
	if err != nil || len(first) != 1 {
		t.Fatalf("deployments: %v %v", first, err)
	}
	images2 := map[string]string{"api": "ghcr.io/x/galerie-api@sha256:a2", "web": "ghcr.io/x/galerie-web@sha256:b2",
		"caddy": "ghcr.io/x/galerie-caddy@sha256:c2"}
	if _, err := d.f.owner.Deploy(ctx, "galerie", galerieSpec(t)+"\n"+hourlyJob, images2); err != nil {
		t.Fatal(err)
	}
	markDone(t, d.f, "galerie")
	p := d.proposeActs(t, redeployToAct(first[0].ID, "go back to the first deployment"), restartWebAct("restart web"))
	d.approveAll(t, p)
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalRunning, store.ActionRunning, store.ActionApproved)
	markDone(t, d.f, "galerie")
	work(t, d.f)
	// The new deployment is the redeploy's own: the restart is not voided.
	wantStates(t, d.f, p.ID, store.ProposalRunning, store.ActionDone, store.ActionRunning)
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalRunning, store.ActionDone, store.ActionRunning)
	reportWebStarted(t, d.f, time.Now().Add(time.Second))
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalDone, store.ActionDone, store.ActionDone)
}

func TestForeignChangeVoids(t *testing.T) {
	d := newDecideFixture(t)
	p := d.proposeActs(t, redeployAct("redeploy"), runNightly("then run the job"))
	d.approveAll(t, p)
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalRunning, store.ActionRunning, store.ActionApproved)
	if err := d.f.owner.SetEnv(context.Background(), "galerie", "api.WARN_DAYS", "45"); err != nil {
		t.Fatal(err)
	}
	markDone(t, d.f, "galerie")
	work(t, d.f)
	got := wantStates(t, d.f, p.ID, store.ProposalVoided, store.ActionDone, store.ActionVoided)
	if r := got.Actions[1].Result; r != "env changed since" {
		t.Errorf("result = %q, want env changed since", r)
	}
	if n := len(d.f.jobRuns(t, "nightly")); n != 0 {
		t.Fatalf("job runs = %d, want 0", n)
	}
}

func TestBasisFieldVoidsEach(t *testing.T) {
	ctx := context.Background()
	db := func(f *fixture, q string, args ...any) error {
		_, err := store.Unscoped(f.st, "test").ExecContext(ctx, q, args...)
		return err
	}
	images2 := map[string]string{"api": "ghcr.io/x/galerie-api@sha256:a2", "web": "ghcr.io/x/galerie-web@sha256:b2",
		"caddy": "ghcr.io/x/galerie-caddy@sha256:c2"}
	cases := []struct {
		name   string
		before func(d *decideFixture) error // before the proposal
		change func(d *decideFixture) error // after the approval
		want   string
	}{
		{name: "a new deploy", change: func(d *decideFixture) error {
			_, err := d.f.owner.Deploy(ctx, "galerie", galerieSpec(t)+"\n"+hourlyJob, images2)
			return err
		}, want: "the app was deployed since"},
		{name: "a changed spec", change: func(d *decideFixture) error {
			_, err := allApps(d.f.st, org).PutSpec(ctx, "galerie", []byte(galerieSpec(t)+"\n"+hourlyJob+"\n# changed\n"), "sha256:s2")
			return err
		}, want: "the app's spec changed since"},
		{name: "an env override", change: func(d *decideFixture) error {
			return d.f.owner.SetEnv(ctx, "galerie", "api.WARN_DAYS", "45")
		}, want: "env changed since"},
		{name: "a secret name", change: func(d *decideFixture) error {
			return d.f.vault.Set(ctx, allApps(d.f.st, org), "galerie", "NEWNAME", "a-new-secret-value", "owner")
		}, want: "the app's secrets changed since"},
		{name: "a scope narrowed", change: func(d *decideFixture) error {
			return db(d.f, `UPDATE agent_access SET scopes=? WHERE id=?`, "read,deploy,write", d.agent.GrantID)
		}, want: "the agent's access changed since"},
		{name: "a binding lowered", change: func(d *decideFixture) error {
			return allApps(d.f.st, org).SetBindings(ctx, d.dana.Account, []store.RoleBinding{{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindOrg}})
		}, want: "your roles changed since"},
		{name: "agents.extra_risky", change: func(d *decideFixture) error {
			_, err := d.f.srv.Service().SaveSettings(ctx, OwnerActor(org, SourceCLI), settingsRequest(t, map[string]any{"agents.extra_risky": []string{"ResetEnv"}}), false)
			return err
		}, want: "the organisation's agent settings changed since"},
		{name: "the grant's mode lowered", before: func(d *decideFixture) error {
			return db(d.f, `UPDATE agent_access SET mode=? WHERE id=?`, store.ModeAuto, d.agent.GrantID)
		}, change: func(d *decideFixture) error {
			return db(d.f, `UPDATE agent_access SET mode=? WHERE id=?`, store.ModeCareful, d.agent.GrantID)
		}, want: "the agent's access changed since"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newDecideFixture(t)
			if c.before != nil {
				if err := c.before(d); err != nil {
					t.Fatal(err)
				}
			}
			p := d.proposeActs(t, runNightly("run the job again"))
			d.approveAll(t, p)
			if err := c.change(d); err != nil {
				t.Fatal(err)
			}
			work(t, d.f)
			got := wantStates(t, d.f, p.ID, store.ProposalVoided, store.ActionVoided)
			if r := got.Actions[0].Result; r != c.want {
				t.Errorf("result = %q, want %q", r, c.want)
			}
			if n := len(d.f.jobRuns(t, "nightly")); n != 0 {
				t.Errorf("job runs = %d, want 0", n)
			}
		})
	}
}

func TestBasisDiffNamesEveryField(t *testing.T) {
	var b Basis
	fields := basisFieldMap(b)
	for _, r := range basisChangeReasons {
		if _, ok := fields[r.field]; !ok {
			t.Errorf("basisChangeReasons names %q, not a basis field", r.field)
		}
	}
	for f := range fields {
		if basisReason(f) == "" {
			t.Errorf("basis field %q has no reason", f)
		}
	}
}

// RunJob is safe; agents.extra_risky gaining it after the approval voids
// the approved action. The basis sees the change first (the agents
// settings are in it); the gate's verdict is checked again after it.
func TestRiskVerdictChangeVoids(t *testing.T) {
	d := newDecideFixture(t)
	p := d.proposeActs(t, runNightly("run the job again"))
	if p.Actions[0].Tag != "safe" {
		t.Fatalf("RunJob tag = %q, want safe", p.Actions[0].Tag)
	}
	d.approveAll(t, p)
	if _, err := d.f.srv.Service().SaveSettings(context.Background(), OwnerActor(org, SourceCLI),
		settingsRequest(t, map[string]any{"agents.extra_risky": []string{"RunJob"}}), false); err != nil {
		t.Fatal(err)
	}
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalVoided, store.ActionVoided)
	if n := len(d.f.jobRuns(t, "nightly")); n != 0 {
		t.Fatalf("job runs = %d, want 0", n)
	}
}

func TestRenameVoidsProposal(t *testing.T) {
	d := newDecideFixture(t)
	p := d.proposeActs(t, runNightly("run the job again"), redeployAct("redeploy"))
	d.approveAll(t, p)
	before := deploymentCount(t, d.f)
	if _, err := d.f.owner.RenameApp(context.Background(), "galerie", "perline"); err != nil {
		t.Fatal(err)
	}
	work(t, d.f)
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalVoided, store.ActionVoided, store.ActionVoided)
	if n := runCount(t, d.f); n != 0 {
		t.Fatalf("runs = %d, want 0", n)
	}
	deps, err := allApps(d.f.st, org).Deployments(context.Background(), "perline")
	if err != nil || len(deps) != before {
		t.Fatalf("deployments = %d %v, want %d", len(deps), err, before)
	}
}

func TestRevokeVoidsProposals(t *testing.T) {
	d := newDecideFixture(t)
	p := d.proposeActs(t, runNightly("run the job again"))
	d.approveAll(t, p)
	if err := d.f.srv.Service().RevokeGrant(context.Background(), d.dana, d.agent.GrantID); err != nil {
		t.Fatal(err)
	}
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalVoided, store.ActionVoided)
	if n := runCount(t, d.f); n != 0 {
		t.Fatalf("runs = %d, want 0", n)
	}
}

func TestMoveVoidsOpenProposals(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	agent := putAgent(t, r.st, org, r.olga.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})
	putSession(t, r.st, "sh-olga", r.olga.ID)
	if err := r.st.SetReauth(ctx, "sh-olga", time.Now()); err != nil {
		t.Fatal(err)
	}
	olga := r.actor(t, org, r.olga.ID, "olga", false)
	olga.SessionHash, olga.Source = "sh-olga", "ui"
	p := proposeAs(t, r.fixture, agent.Token, redeployAct("redeploy"))
	if _, err := r.svc.DecideProposal(ctx, olga, p.ID, DecideRequest{Approve: []int{0}}); err != nil {
		t.Fatal(err)
	}
	before := deploymentCount(t, r.fixture)
	r.move(t, "perline")
	work(t, r.fixture)
	wantStates(t, r.fixture, p.ID, store.ProposalVoided, store.ActionVoided)
	deps, err := allApps(r.st, r.acme.ID).Deployments(ctx, "perline")
	if err != nil || len(deps) != before {
		t.Fatalf("deployments = %d %v, want %d", len(deps), err, before)
	}
}

// A server that stops while an action runs never runs it again: the next
// server's first pass fails it, and skips the rest.
func TestWorkerRestartNeverReruns(t *testing.T) {
	d := newDecideFixture(t)
	p := d.proposeActs(t, redeployAct("redeploy"), runNightly("then run the job"))
	d.approveAll(t, p)
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalRunning, store.ActionRunning, store.ActionApproved)
	n := deploymentCount(t, d.f)
	d.f.srv.Service().proposalsStarted.Store(false) // the server restarted
	work(t, d.f)
	got := wantStates(t, d.f, p.ID, store.ProposalFailed, store.ActionFailed, store.ActionSkipped)
	if r := got.Actions[0].Result; r != resultRestarted {
		t.Errorf("result = %q, want %q", r, resultRestarted)
	}
	markDone(t, d.f, "galerie")
	work(t, d.f)
	wantStates(t, d.f, p.ID, store.ProposalFailed, store.ActionFailed, store.ActionSkipped)
	if got := deploymentCount(t, d.f); got != n {
		t.Fatalf("deployments = %d, want %d (the redeploy ran once)", got, n)
	}
	if runs := len(d.f.jobRuns(t, "nightly")); runs != 0 {
		t.Fatalf("job runs = %d, want 0", runs)
	}
}
