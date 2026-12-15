package store

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func proposalWorld(t *testing.T) (*Scoped, string, string) {
	t.Helper()
	ctx := context.Background()
	s := openTest(t)
	if _, err := s.EnsureOrg(ctx, "o"); err != nil {
		t.Fatal(err)
	}
	sc := scopeAll(s, "o")
	for _, app := range []string{"a", "b"} {
		if _, err := sc.EnsureApp(ctx, app); err != nil {
			t.Fatal(err)
		}
	}
	aID, _ := sc.AppIDByName(ctx, "a")
	bID, _ := sc.AppIDByName(ctx, "b")
	return sc, aID, bID
}

func testProposal(id, appID, grant string, at time.Time, n int) Proposal {
	p := Proposal{ID: id, AppID: appID, GrantID: grant, AccountID: "acc", Label: "laptop", ClientName: "Claude Code",
		Diagnosis: "web is down", State: ProposalOpen, Basis: json.RawMessage(`{"app_id":"x"}`), CreatedAt: at,
		ExpiresAt: at.Add(24 * time.Hour)}
	for i := 0; i < n; i++ {
		p.Actions = append(p.Actions, ProposalAction{Idx: i, AppID: appID, Method: "RunJob", Pattern: "POST /v1/apps/{app}/jobs/{job}/run",
			Request: json.RawMessage(`{"method":"POST"}`), RequestHash: "h", Why: "why", Summary: "run job", State: ActionWaiting})
	}
	return p
}

func TestProposalsStoreRoundTrip(t *testing.T) {
	ctx := context.Background()
	sc, aID, bID := proposalWorld(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	if err := sc.PutProposal(ctx, testProposal("p1", aID, "g1", at, 2)); err != nil {
		t.Fatal(err)
	}
	got, err := sc.Proposal(ctx, "p1")
	if err != nil || got.State != ProposalOpen || len(got.Actions) != 2 || got.Actions[1].Idx != 1 || !got.CreatedAt.Equal(at) {
		t.Fatalf("proposal = %+v, %v", got, err)
	}
	// The same grant's next proposal for the app supersedes it; another
	// grant's, or another app's, does not.
	if err := sc.PutProposal(ctx, testProposal("p2", aID, "g2", at.Add(time.Second), 1)); err != nil {
		t.Fatal(err)
	}
	if err := sc.PutProposal(ctx, testProposal("p3", bID, "g1", at.Add(2*time.Second), 1)); err != nil {
		t.Fatal(err)
	}
	if err := sc.PutProposal(ctx, testProposal("p4", aID, "g1", at.Add(3*time.Second), 1)); err != nil {
		t.Fatal(err)
	}
	for id, want := range map[string]string{"p1": ProposalSuperseded, "p2": ProposalOpen, "p3": ProposalOpen, "p4": ProposalOpen} {
		if p, err := sc.Proposal(ctx, id); err != nil || p.State != want {
			t.Errorf("%s = %q, %v; want %q", id, p.State, err, want)
		}
	}
	list, err := sc.Proposals(ctx, ProposalFilter{AppID: aID, States: []string{ProposalOpen}})
	if err != nil || len(list) != 2 || list[0].ID != "p4" || list[1].ID != "p2" {
		t.Fatalf("open proposals of a = %v, %v", list, err)
	}
	// State changes start from the state they name.
	if err := sc.SetProposalState(ctx, "p4", ProposalApproved, ProposalRunning, at, ""); !errors.Is(err, ErrConflict) {
		t.Errorf("from the wrong state: %v, want ErrConflict", err)
	}
	if err := sc.SetProposalState(ctx, "nope", ProposalOpen, ProposalApproved, at, ""); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v, want ErrNotFound", err)
	}
	if err := sc.SetProposalState(ctx, "p4", ProposalOpen, ProposalApproved, at, "ada"); err != nil {
		t.Fatal(err)
	}
	if err := sc.SetActionState(ctx, "p4", 0, ActionWaiting, ActionDone, "ok", "dp-1", json.RawMessage(`{"a":1}`), at); err != nil {
		t.Fatal(err)
	}
	if err := sc.SetActionState(ctx, "p4", 0, ActionWaiting, ActionDone, "", "", nil, at); !errors.Is(err, ErrConflict) {
		t.Errorf("action from the wrong state: %v", err)
	}
	p4, _ := sc.Proposal(ctx, "p4")
	if p4.DecidedBy != "ada" || p4.Actions[0].MadeID != "dp-1" || string(p4.Actions[0].CarriedBasis) != `{"a":1}` {
		t.Errorf("p4 = %+v", p4)
	}
	// Voids end the live proposals of an app or a grant, and their
	// actions still to run.
	if n, err := sc.VoidGrantProposals(ctx, "g2", at); err != nil || n != 1 {
		t.Errorf("void grant g2: %d, %v", n, err)
	}
	if n, err := sc.VoidAppProposals(ctx, bID, at); err != nil || n != 1 {
		t.Errorf("void app b: %d, %v", n, err)
	}
	if p3, _ := sc.Proposal(ctx, "p3"); p3.State != ProposalVoided || p3.Actions[0].State != ActionVoided {
		t.Errorf("p3 = %+v", p3)
	}
}

func TestExpireProposals(t *testing.T) {
	ctx := context.Background()
	sc, aID, bID := proposalWorld(t)
	at := time.Unix(1_800_000_000, 0).UTC()
	if err := sc.PutProposal(ctx, testProposal("old", aID, "g", at, 1)); err != nil {
		t.Fatal(err)
	}
	if err := sc.PutProposal(ctx, testProposal("new", bID, "g", at.Add(time.Hour), 1)); err != nil {
		t.Fatal(err)
	}
	n, err := sc.st.ExpireProposals(ctx, at.Add(24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("expired %d, %v", n, err)
	}
	if p, _ := sc.Proposal(ctx, "old"); p.State != ProposalExpired {
		t.Errorf("old = %q", p.State)
	}
	if p, _ := sc.Proposal(ctx, "new"); p.State != ProposalOpen {
		t.Errorf("new = %q", p.State)
	}
}
