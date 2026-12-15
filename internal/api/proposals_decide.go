package api

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// ProposalQuery narrows Proposals: one app (by name; "" is every app the
// caller reads), and only proposals still open.
type ProposalQuery struct {
	App  string
	Open bool
}

// DecideRequest is the person's decision on a proposal: the indexes (from
// 0) of the actions they approve. Empty rejects the whole proposal. Code
// is an authenticator code, for a caller with no web UI session (a
// personal or sign-in token); a session uses the code it entered in the
// last 5 minutes. Rejecting needs no code. The code reaches no log, error
// or audit entry.
type DecideRequest struct {
	Approve []int  `json:"approve"`
	Code    string `json:"code,omitempty"`
}

var (
	errNoProposal       = serviceErr(KindNotFound, "no such proposal")
	errProposalDecided  = serviceErr(KindConflict, "This proposal is no longer waiting for a decision: it was decided, withdrawn, replaced or it ran out.")
	errActionNotAllowed = serviceErr(KindForbidden,
		"forbidden: your access no longer allows one of these actions, so it cannot be approved")
)

func (s *Server) handleProposals(w http.ResponseWriter, r *http.Request, p principal) {
	open, ok := boolParam(w, r, "open")
	if !ok {
		return
	}
	res, err := s.Proposals(r.Context(), p.as(r.Context()), ProposalQuery{App: r.URL.Query().Get("app"), Open: open})
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleProposal(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.ProposalByID(r.Context(), p.as(r.Context()), r.PathValue("id"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDecideProposal(w http.ResponseWriter, r *http.Request, p principal) {
	var req DecideRequest
	if !readJSON(w, r, &req) {
		return
	}
	res, err := s.DecideProposal(r.Context(), p.as(r.Context()), r.PathValue("id"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleWithdrawProposal(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.WithdrawProposal(r.Context(), p.as(r.Context()), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// Proposals lists the proposals on the apps a reads (app.read), newest
// first: on one app when f names it (an app a does not read is not found,
// as an unknown one is), and only open ones when f.Open. A proposal past
// its 24 hours reads as expired. The diagnosis is left out, with
// diagnosis_omitted, on an app where a lacks logs.read.
func (s *Service) Proposals(ctx context.Context, a Actor, f ProposalQuery) ([]ProposalView, error) {
	ctx = a.with(ctx)
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	var filter store.ProposalFilter
	if f.App != "" {
		if err := checkApp(f.App); err != nil {
			return nil, err
		}
		id, err := readAppID(ctx, sc, f.App)
		if err != nil {
			return nil, err
		}
		if id == "" {
			return nil, serviceErr(KindNotFound, "app %q not found", f.App)
		}
		filter.AppID = id
	}
	if f.Open {
		filter.States = []string{store.ProposalOpen}
	}
	ps, err := sc.Proposals(ctx, filter)
	if err != nil {
		return nil, err
	}
	names, err := appNamesByID(ctx, sc)
	if err != nil {
		return nil, err
	}
	now := s.now()
	out := []ProposalView{}
	for _, p := range ps {
		v := s.readProposal(ctx, sc, a, p, names[p.AppID], now)
		if f.Open && v.State != store.ProposalOpen {
			continue
		}
		out = append(out, v)
	}
	return out, nil
}

// ProposalByID is one proposal on an app a reads (app.read); any other is
// not found, as an unknown id is.
func (s *Service) ProposalByID(ctx context.Context, a Actor, id string) (ProposalView, error) {
	ctx = a.with(ctx)
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return ProposalView{}, err
	}
	p, err := sc.Proposal(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ProposalView{}, errNoProposal
	}
	if err != nil {
		return ProposalView{}, err
	}
	names, err := appNamesByID(ctx, sc)
	if err != nil {
		return ProposalView{}, err
	}
	return s.readProposal(ctx, sc, a, p, names[p.AppID], s.now()), nil
}

// readProposal is p as a reads it: without its diagnosis where a lacks
// logs.read on its app.
func (s *Service) readProposal(ctx context.Context, sc *store.Scoped, a Actor, p store.Proposal, app string, now time.Time) ProposalView {
	v := proposalView(p, app, now)
	if acc, err := s.st.Account(ctx, p.AccountID); err == nil {
		v.Person = acc.Name
	}
	if g, err := s.st.Grant(ctx, p.GrantID); err == nil {
		v.Mode = g.Mode
		if v.Mode == "" {
			v.Mode = store.ModeCareful
		}
	}
	v.CanDecide = v.State == store.ProposalOpen && p.AccountID == a.Account && a.Account != ""
	if v.State == store.ProposalOpen {
		// What a deploy or a redeploy would change, judged now: the
		// images per service, as an approval shows them.
		for i, act := range p.Actions {
			if act.State != store.ActionWaiting {
				continue
			}
			if im := s.holdImages(ctx, sc, store.ApprovalHold{Method: act.Method, MaskedRequest: act.Request}); len(im) > 0 {
				v.Actions[i].Plan = im
			}
		}
	}
	if !authorizer.Can(ctx, authz.Request{Principal: a.Access, Permission: authz.LogsRead, Org: a.Org, App: p.AppID}).Allow {
		v.Diagnosis, v.DiagnosisOmitted = "", "needs logs.read"
	}
	return v
}

// appNamesByID maps the ids of sc's apps to their names.
func appNamesByID(ctx context.Context, sc *store.Scoped) (map[string]string, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(apps))
	for _, ap := range apps {
		m[ap.ID] = ap.Name
	}
	return m, nil
}

// DecideProposal is the person's decision on their agent's open proposal
// id: the actions req approves become approved, every other waiting action
// rejected, and the proposal approved (the worker runs it) or, when req
// approves none, rejected. Only the proposal's own person decides (Call
// 3); anyone else's id is not found, as an unknown one is. Approving needs
// the person's authenticator: a web UI session that entered a code in the
// last 5 minutes, or a code in req. Each approved action must still be one
// the person's own access allows. Never for an agent. Audited as
// proposal.decided, with the indexes, never the code.
func (s *Service) DecideProposal(ctx context.Context, a Actor, id string, req DecideRequest) (ProposalView, error) {
	if err := refuseAgent(a, "DecideProposal"); err != nil {
		return ProposalView{}, err
	}
	if err := needMember(a); err != nil {
		return ProposalView{}, err
	}
	if a.Account == "" || (a.SessionHash == "" && a.TokenHash == "") {
		return ProposalView{}, serviceErr(KindForbidden, "forbidden: a proposal is decided by its person, with their own sign-in or token")
	}
	ctx = a.with(ctx)
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return ProposalView{}, err
	}
	// The person's own proposal, open: read first, so that a code is
	// spent only on a decision that can be made.
	p, err := sc.Proposal(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && p.AccountID != a.Account) {
		return ProposalView{}, errNoProposal
	}
	if err != nil {
		return ProposalView{}, err
	}
	now := s.now()
	if p.State != store.ProposalOpen || !p.ExpiresAt.After(now) {
		return ProposalView{}, errProposalDecided
	}
	approve := slices.Clone(req.Approve)
	slices.Sort(approve)
	if len(slices.Compact(slices.Clone(approve))) != len(approve) {
		return ProposalView{}, serviceErr(KindInvalid, "an action is approved at most once")
	}
	waiting := map[int]store.ProposalAction{}
	for _, act := range p.Actions {
		if act.State == store.ActionWaiting {
			waiting[act.Idx] = act
		}
	}
	for _, i := range approve {
		if _, ok := waiting[i]; !ok {
			return ProposalView{}, serviceErr(KindInvalid, "action %d (index %d) is not one waiting for a decision", i+1, i)
		}
	}
	if len(approve) > 0 {
		switch {
		case req.Code != "":
			if err := s.checkCode(ctx, a, req.Code); err != nil {
				return ProposalView{}, err
			}
		case a.SessionHash != "":
			// checked in the transaction below
		default:
			return ProposalView{}, errReauthNeeded
		}
	}
	var rejected []int
	for _, act := range p.Actions {
		if act.State == store.ActionWaiting && !slices.Contains(approve, act.Idx) {
			rejected = append(rejected, act.Idx)
		}
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if len(approve) > 0 {
			if req.Code == "" {
				if err := s.reauthFresh(ctx, tx, a.SessionHash, now); err != nil {
					return err
				}
			}
			acc, err := freshAccess(ctx, tx, a)
			if notAMember(err) {
				return errActionNotAllowed
			}
			if err != nil {
				return err
			}
			for _, i := range approve {
				if !holdAllowed(ctx, acc, a.Org, waiting[i].Method, waiting[i].AppID) {
					return errActionNotAllowed
				}
			}
		}
		txc := sc.In(tx)
		to := store.ProposalRejected
		if len(approve) > 0 {
			to = store.ProposalApproved
		}
		if err := txc.SetProposalState(ctx, id, store.ProposalOpen, to, now, a.Account); err != nil {
			return err
		}
		for _, i := range approve {
			if err := txc.SetActionState(ctx, id, i, store.ActionWaiting, store.ActionApproved, "", "", nil, now); err != nil {
				return err
			}
		}
		for _, i := range rejected {
			if err := txc.SetActionState(ctx, id, i, store.ActionWaiting, store.ActionRejected, "", "", nil, now); err != nil {
				return err
			}
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "proposal.decided", Target: id,
			App: appNameOr(ctx, sc, p.AppID), Data: map[string]any{"approved": indexes(approve), "rejected": indexes(rejected)}})
		return err
	})
	if errors.Is(err, store.ErrConflict) {
		return ProposalView{}, errProposalDecided
	}
	if errors.Is(err, store.ErrNotFound) {
		return ProposalView{}, errNoProposal
	}
	if err != nil {
		return ProposalView{}, memberErr("decide proposal", err)
	}
	return s.ProposalByID(ctx, a, id)
}

// WithdrawProposal is an agent taking back its own open proposal id. Only
// the grant that made it withdraws it; a person rejects instead. Audited
// as proposal.withdrawn.
func (s *Service) WithdrawProposal(ctx context.Context, a Actor, id string) error {
	if err := needMember(a); err != nil {
		return err
	}
	if !a.IsAgent() {
		return serviceErr(KindForbidden, "forbidden: only the agent that made a proposal withdraws it; a person rejects it")
	}
	ctx = a.with(ctx)
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return err
	}
	p, err := sc.Proposal(ctx, id)
	if errors.Is(err, store.ErrNotFound) || (err == nil && p.GrantID != a.GrantID) {
		return errNoProposal
	}
	if err != nil {
		return err
	}
	now := s.now()
	if p.State != store.ProposalOpen || !p.ExpiresAt.After(now) {
		return errProposalDecided
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := sc.In(tx).SetProposalState(ctx, id, store.ProposalOpen, store.ProposalWithdrawn, now, ""); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "proposal.withdrawn", Target: id,
			App: appNameOr(ctx, sc, p.AppID)})
		return err
	})
	if errors.Is(err, store.ErrConflict) {
		return errProposalDecided
	}
	if errors.Is(err, store.ErrNotFound) {
		return errNoProposal
	}
	return err
}

// appNameOr is the name of sc's app id, or "" when sc cannot read it.
func appNameOr(ctx context.Context, sc *store.Scoped, id string) string {
	names, err := appNamesByID(ctx, sc)
	if err != nil {
		return ""
	}
	return names[id]
}

// indexes is idx, or an empty list for none.
func indexes(idx []int) []int {
	if idx == nil {
		return []int{}
	}
	return idx
}
