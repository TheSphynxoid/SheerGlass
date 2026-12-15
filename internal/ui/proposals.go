package ui

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Proposals page: what an agent proposes to fix on an app, as a
// diagnosis and a list of actions. The proposal's own person ticks the
// actions to approve (the rest are rejected), with a recent authenticator
// code; the server then runs them in order. The page shows each request as
// stored: a proposal carries no secret value.

const secProposals = "proposals"

// reauthWindow is how long a code entered in this session covers a
// decision (the service checks it; the page only asks for a code when the
// session's is older).
const reauthWindow = 5 * time.Minute

// proposalAgent is how the page names a proposal's agent: "<label>
// (<client>, <mode>) for <person>".
func proposalAgent(v api.ProposalView) string {
	s := v.Label
	if s == "" {
		s = v.Client
	}
	s += " (" + v.Client
	if v.Mode != "" {
		s += ", " + v.Mode
	}
	s += ")"
	if v.Person != "" {
		s += " for " + v.Person
	}
	return s
}

func proposalRow(v api.ProposalView) pages.ProposalRow {
	return pages.ProposalRow{ID: v.ID, App: v.App, Agent: proposalAgent(v), State: v.State, Actions: len(v.Actions),
		Created: stamp(v.CreatedAt, ""), Expires: stamp(v.ExpiresAt, ""), CanDecide: v.CanDecide}
}

// indented is the stored request, formatted ("" when it is not JSON).
func indented(raw json.RawMessage) string {
	var out bytes.Buffer
	if json.Indent(&out, raw, "", "  ") != nil {
		return ""
	}
	return out.String()
}

func proposalActions(v api.ProposalView) []pages.ProposalAction {
	var out []pages.ProposalAction
	for _, a := range v.Actions {
		pa := pages.ProposalAction{Number: a.Idx + 1, Idx: strconv.Itoa(a.Idx), Route: a.Route, Tag: a.Tag, Reason: a.Reason,
			Why: a.Why, Request: indented(a.Request), State: a.State, Result: a.Result,
			Waiting: a.State == "waiting", ToAgent: a.Method == "StartRun"}
		if ims, ok := a.Plan.([]api.HoldImage); ok {
			for _, im := range ims {
				pa.Images = append(pa.Images, pages.ApprovalImage{Service: im.Service, Old: im.Old, New: im.New, Change: im.Change})
			}
		}
		out = append(out, pa)
	}
	return out
}

// proposalsPage lists the proposals on the apps the member reads.
func (u *UI) proposalsPage(w http.ResponseWriter, r *http.Request, q *request) {
	vs, err := u.svc.Proposals(r.Context(), q.actor, api.ProposalQuery{})
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.ProposalsProps{Layout: u.shell(r, q, "Proposals", "proposals")}
	for _, v := range vs {
		p.Rows = append(p.Rows, proposalRow(v))
	}
	render(w, r, http.StatusOK, pages.Proposals(p))
}

// proposalPage is one proposal, and the decision form for its person.
func (u *UI) proposalPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.proposalPageWith(w, r, q, r.PathValue("id"), http.StatusOK, nil)
}

func (u *UI) proposalPageWith(w http.ResponseWriter, r *http.Request, q *request, id string, code int, n *pages.Notice) {
	v, err := u.svc.ProposalByID(r.Context(), q.actor, id)
	var se *api.ServiceError
	if errors.As(err, &se) && se.Kind == api.KindNotFound {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	p := pages.ProposalProps{Layout: u.shell(r, q, "Proposal", "proposals"), CSRF: q.csrf(), Notice: n,
		Row: proposalRow(v), Diagnosis: v.Diagnosis, DiagnosisOmitted: v.DiagnosisOmitted, Actions: proposalActions(v),
		NeedCode: q.sess.ReauthAt.IsZero() || time.Since(q.sess.ReauthAt) > reauthWindow}
	render(w, r, code, pages.Proposal(p))
}

// decideProposal approves the ticked actions of the person's proposal and
// rejects the rest (none ticked rejects it). The code is never echoed.
func (u *UI) decideProposal(w http.ResponseWriter, r *http.Request, q *request) {
	id := r.PathValue("id")
	req := api.DecideRequest{Approve: []int{}, Code: formValue(r, "code")}
	if formValue(r, "reject") == "" {
		for _, s := range r.PostForm["approve"] {
			i, err := strconv.Atoi(s)
			if err != nil {
				u.proposalAgain(w, r, q, id, &api.ServiceError{Kind: api.KindInvalid, Message: "An action to approve is a number. Nothing was decided."})
				return
			}
			req.Approve = append(req.Approve, i)
		}
		if len(req.Approve) == 0 {
			u.proposalAgain(w, r, q, id, &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the actions to approve, or reject the proposal. Nothing was decided."})
			return
		}
	} else {
		req.Code = ""
	}
	if _, err := u.svc.DecideProposal(r.Context(), u.actor(q), id, req); err != nil {
		u.proposalAgain(w, r, q, id, err)
		return
	}
	redirect(w, r, "/proposals/"+id)
}

// proposalAgain shows the proposal's page with the answer.
func (u *UI) proposalAgain(w http.ResponseWriter, r *http.Request, q *request, id string, err error) {
	u.refused(w, r, q, secProposals, err, func(code int, n *pages.Notice) {
		u.proposalPageWith(w, r, q, id, code, n)
	})
}
