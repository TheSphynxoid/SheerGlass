package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// Proposals. An agent's saved plan for one app: a diagnosis and ordered
// actions, each a stored request bound to a basis, that the grant's person
// approves in whole or in part (internal/api/proposals.go).

// ErrConflict is a state change asked from a state the row is not in.
var ErrConflict = errors.New("store: the row is not in the state the change starts from")

// Proposal is one agent proposal with its actions (in order).
type Proposal struct {
	ID, AppID, GrantID, AccountID, Label, ClientName, Diagnosis, State string
	Basis                                                              json.RawMessage
	CreatedAt, ExpiresAt, DecidedAt, FinishedAt                        time.Time
	DecidedBy                                                          string
	Actions                                                            []ProposalAction
}

// ProposalAction is one action of a proposal: the request it makes (in
// full, canonical JSON: it is run by the server), its state and outcome.
// MadeID is what it made (a deployment id); CarriedBasis the basis the
// next action is checked against.
type ProposalAction struct {
	Idx                               int
	AppID, Method, Pattern            string
	Request                           json.RawMessage
	RequestHash, Why, Summary         string
	Risky                             bool
	AutoReason, State, Result, MadeID string
	CarriedBasis                      json.RawMessage
	StartedAt, FinishedAt             time.Time
}

// Proposal states.
const (
	ProposalOpen       = "open"
	ProposalApproved   = "approved"
	ProposalRunning    = "running"
	ProposalDone       = "done"
	ProposalFailed     = "failed"
	ProposalRejected   = "rejected"
	ProposalVoided     = "voided"
	ProposalWithdrawn  = "withdrawn"
	ProposalSuperseded = "superseded"
	ProposalExpired    = "expired"
)

// Action states.
const (
	ActionWaiting  = "waiting"
	ActionApproved = "approved"
	ActionRejected = "rejected"
	ActionRunning  = "running"
	ActionDone     = "done"
	ActionFailed   = "failed"
	ActionVoided   = "voided"
	ActionSkipped  = "skipped"
	ActionAuto     = "auto"
)

// ProposalFilter narrows Proposals: an app id, a person's account, a
// grant, states (any of them), and at most Limit rows (0 is no limit).
type ProposalFilter struct {
	AppID, AccountID, GrantID string
	States                    []string
	Limit                     int
}

// PutProposal stores p and its actions, in one transaction that first marks
// the grant's open proposal for the same app superseded. p's app must be
// one of the handle's apps (ErrNotFound).
func (sc *Scoped) PutProposal(ctx context.Context, p Proposal) error {
	if p.ID == "" || p.AppID == "" || p.GrantID == "" {
		return errors.New("store: put proposal: id, app and grant required")
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		var one int
		err := tx.Q().QueryRowContext(ctx, `SELECT 1 FROM apps
			WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`,
			sql.Named("id", p.AppID)).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: put proposal: %w", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `UPDATE agent_proposals SET state=@to, finished_at=@at
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND app_id=@app_id AND grant_id=@grant AND state=@from`,
			sql.Named("to", ProposalSuperseded), sql.Named("at", ts(p.CreatedAt)), sql.Named("app_id", p.AppID),
			sql.Named("grant", p.GrantID), sql.Named("from", ProposalOpen)); err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `INSERT INTO agent_proposals(org_id, id, app_id, grant_id, account_id, label,
			client_name, diagnosis, state, basis, created_at, expires_at, decided_at, decided_by, finished_at)
			VALUES(@sg_org, @id, @app_id, @grant, @account, @label, @client, @diagnosis, @state, @basis, @created,
			@expires, @decided, @decided_by, @finished)`,
			sql.Named("id", p.ID), sql.Named("app_id", p.AppID), sql.Named("grant", p.GrantID),
			sql.Named("account", p.AccountID), sql.Named("label", p.Label), sql.Named("client", p.ClientName),
			sql.Named("diagnosis", p.Diagnosis), sql.Named("state", p.State), sql.Named("basis", string(p.Basis)),
			sql.Named("created", ts(p.CreatedAt)), sql.Named("expires", ts(p.ExpiresAt)),
			sql.Named("decided", ts(p.DecidedAt)), sql.Named("decided_by", p.DecidedBy),
			sql.Named("finished", ts(p.FinishedAt))); err != nil {
			return err
		}
		for _, a := range p.Actions {
			if a.AppID != p.AppID {
				return fmt.Errorf("store: put proposal: action %d is on another app", a.Idx)
			}
			if _, err := tx.Q().ExecContext(ctx, `INSERT INTO agent_proposal_actions(org_id, proposal_id, idx, app_id,
				method, pattern, request, request_hash, why, summary, risky, auto_reason, state, result, made_id,
				carried_basis, started_at, finished_at)
				VALUES(@sg_org, @pid, @idx, @app_id, @method, @pattern, @request, @hash, @why, @summary, @risky,
				@auto, @state, @result, @made, @carried, @started, @finished)`,
				sql.Named("pid", p.ID), sql.Named("idx", a.Idx), sql.Named("app_id", a.AppID),
				sql.Named("method", a.Method), sql.Named("pattern", a.Pattern), sql.Named("request", string(a.Request)),
				sql.Named("hash", a.RequestHash), sql.Named("why", a.Why), sql.Named("summary", a.Summary),
				sql.Named("risky", a.Risky), sql.Named("auto", a.AutoReason), sql.Named("state", a.State),
				sql.Named("result", a.Result), sql.Named("made", a.MadeID), sql.Named("carried", string(a.CarriedBasis)),
				sql.Named("started", ts(a.StartedAt)), sql.Named("finished", ts(a.FinishedAt))); err != nil {
				return err
			}
		}
		return nil
	})
}

const proposalCols = `id, app_id, grant_id, account_id, label, client_name, diagnosis, state, basis, created_at,
	expires_at, decided_at, decided_by, finished_at`

func scanProposal(row interface{ Scan(...any) error }) (Proposal, error) {
	var p Proposal
	var basis string
	var created, expires, decided, finished int64
	if err := row.Scan(&p.ID, &p.AppID, &p.GrantID, &p.AccountID, &p.Label, &p.ClientName, &p.Diagnosis, &p.State,
		&basis, &created, &expires, &decided, &p.DecidedBy, &finished); err != nil {
		return Proposal{}, err
	}
	p.Basis = json.RawMessage(basis)
	p.CreatedAt, p.ExpiresAt, p.DecidedAt, p.FinishedAt = fromTS(created), fromTS(expires), fromTS(decided), fromTS(finished)
	return p, nil
}

// actions reads proposal id's actions in order.
func (sc *Scoped) proposalActions(ctx context.Context, id string) ([]ProposalAction, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT idx, app_id, method, pattern, request, request_hash, why, summary, risky,
		auto_reason, state, result, made_id, carried_basis, started_at, finished_at FROM agent_proposal_actions
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND proposal_id=@pid ORDER BY idx`, sql.Named("pid", id))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ProposalAction
	for rows.Next() {
		var a ProposalAction
		var req, carried string
		var started, finished int64
		if err := rows.Scan(&a.Idx, &a.AppID, &a.Method, &a.Pattern, &req, &a.RequestHash, &a.Why, &a.Summary, &a.Risky,
			&a.AutoReason, &a.State, &a.Result, &a.MadeID, &carried, &started, &finished); err != nil {
			return nil, err
		}
		a.Request = json.RawMessage(req)
		if carried != "" {
			a.CarriedBasis = json.RawMessage(carried)
		}
		a.StartedAt, a.FinishedAt = fromTS(started), fromTS(finished)
		out = append(out, a)
	}
	return out, rows.Err()
}

// Proposal reads the proposal id with its actions; ErrNotFound when it is
// not of the handle's organisation and apps.
func (sc *Scoped) Proposal(ctx context.Context, id string) (Proposal, error) {
	p, err := scanProposal(sc.Q().QueryRowContext(ctx, `SELECT `+proposalCols+` FROM agent_proposals
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`, sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return Proposal{}, ErrNotFound
	}
	if err != nil {
		return Proposal{}, err
	}
	if p.Actions, err = sc.proposalActions(ctx, id); err != nil {
		return Proposal{}, err
	}
	return p, nil
}

// Proposals lists the handle's proposals that f admits, newest first, each
// with its actions.
func (sc *Scoped) Proposals(ctx context.Context, f ProposalFilter) ([]Proposal, error) {
	q := `SELECT ` + proposalCols + ` FROM agent_proposals WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))`
	args := []any{}
	if f.AppID != "" {
		q += ` AND app_id=@f_app`
		args = append(args, sql.Named("f_app", f.AppID))
	}
	if f.AccountID != "" {
		q += ` AND account_id=@f_account`
		args = append(args, sql.Named("f_account", f.AccountID))
	}
	if f.GrantID != "" {
		q += ` AND grant_id=@f_grant`
		args = append(args, sql.Named("f_grant", f.GrantID))
	}
	if len(f.States) > 0 {
		states, err := json.Marshal(f.States)
		if err != nil {
			return nil, err
		}
		q += ` AND state IN (SELECT value FROM json_each(@f_states))`
		args = append(args, sql.Named("f_states", string(states)))
	}
	q += ` ORDER BY created_at DESC, id DESC`
	if f.Limit > 0 {
		q += ` LIMIT @f_limit`
		args = append(args, sql.Named("f_limit", f.Limit))
	}
	rows, err := sc.Q().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	var out []Proposal
	for rows.Next() {
		p, err := scanProposal(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, p)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i := range out {
		if out[i].Actions, err = sc.proposalActions(ctx, out[i].ID); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// SetProposalState moves proposal id from state from to state to at at,
// recording by as the decider when to is a decision (approved or
// rejected) and at as the end when to ends it. ErrConflict when the
// proposal is not in from; ErrNotFound when it is not the handle's.
func (sc *Scoped) SetProposalState(ctx context.Context, id, from, to string, at time.Time, by string) error {
	decide := to == ProposalApproved || to == ProposalRejected
	var finish bool
	switch to {
	case ProposalRejected, ProposalDone, ProposalFailed, ProposalVoided, ProposalWithdrawn, ProposalSuperseded, ProposalExpired:
		finish = true
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `UPDATE agent_proposals SET state=@to,
			decided_at=CASE WHEN @decide THEN @at ELSE decided_at END, decided_by=CASE WHEN @decide THEN @by ELSE decided_by END,
			finished_at=CASE WHEN @finish THEN @at ELSE finished_at END
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id AND state=@from`,
			sql.Named("to", to), sql.Named("decide", decide), sql.Named("finish", finish), sql.Named("at", ts(at)),
			sql.Named("by", by), sql.Named("id", id), sql.Named("from", from))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return err
		}
		return tx.proposalMissOrConflict(ctx, `SELECT 1 FROM agent_proposals WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`, sql.Named("id", id))
	})
}

// proposalMissOrConflict answers a state change that changed nothing:
// ErrConflict when the row (q) exists, ErrNotFound when it does not.
func (sc *Scoped) proposalMissOrConflict(ctx context.Context, q string, args ...any) error {
	var one int
	err := sc.Q().QueryRowContext(ctx, q, args...).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil {
		return err
	}
	return ErrConflict
}

// SetActionState moves action idx of proposal proposalID from state from
// to state to, with its result, what it made and the basis it carries on.
// Running records at as its start; done, failed, voided, skipped and
// rejected record it as its end. ErrConflict when the action is not in
// from; ErrNotFound when it is not the handle's.
func (sc *Scoped) SetActionState(ctx context.Context, proposalID string, idx int, from, to, result, madeID string, carried json.RawMessage, at time.Time) error {
	start := to == ActionRunning
	var finish bool
	switch to {
	case ActionDone, ActionFailed, ActionVoided, ActionSkipped, ActionRejected:
		finish = true
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `UPDATE agent_proposal_actions SET state=@to,
			started_at=CASE WHEN @start THEN @at ELSE started_at END, finished_at=CASE WHEN @finish THEN @at ELSE finished_at END,
			result=CASE WHEN @result<>'' THEN @result ELSE result END, made_id=CASE WHEN @made<>'' THEN @made ELSE made_id END,
			carried_basis=CASE WHEN @carried<>'' THEN @carried ELSE carried_basis END
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND proposal_id=@pid AND idx=@idx AND state=@from`,
			sql.Named("to", to), sql.Named("start", start), sql.Named("finish", finish), sql.Named("at", ts(at)),
			sql.Named("result", result), sql.Named("made", madeID), sql.Named("carried", string(carried)),
			sql.Named("pid", proposalID), sql.Named("idx", idx), sql.Named("from", from))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 1 {
			return err
		}
		return tx.proposalMissOrConflict(ctx, `SELECT 1 FROM agent_proposal_actions WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND proposal_id=@pid AND idx=@idx`, sql.Named("pid", proposalID), sql.Named("idx", idx))
	})
}

// liveProposalStates are the states a void ends: a proposal still waiting
// for its decision or for the worker.
var liveProposalStates = `'` + ProposalOpen + `','` + ProposalApproved + `'`

// voidProposals voids the handle's live proposals that where (with args)
// selects, and their waiting and approved actions, at at.
func (sc *Scoped) voidProposals(ctx context.Context, at time.Time, where string, args ...any) (int, error) {
	var n int
	err := sc.Tx(ctx, func(tx *Scoped) error {
		all := append([]any{sql.Named("at", ts(at)), sql.Named("voided", ActionVoided)}, args...)
		if _, err := tx.Q().ExecContext(ctx, `UPDATE agent_proposal_actions SET state=@voided, finished_at=@at
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND state IN ('`+ActionWaiting+`','`+ActionApproved+`')
			AND proposal_id IN (SELECT id FROM agent_proposals WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND state IN (`+liveProposalStates+`) AND `+where+`)`,
			all...); err != nil {
			return err
		}
		all = append([]any{sql.Named("at", ts(at)), sql.Named("to", ProposalVoided)}, args...)
		res, err := tx.Q().ExecContext(ctx, `UPDATE agent_proposals SET state=@to, finished_at=@at
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND state IN (`+liveProposalStates+`) AND `+where, all...)
		if err != nil {
			return err
		}
		c, err := res.RowsAffected()
		n = int(c)
		return err
	})
	return n, err
}

// VoidAppProposals voids the handle's open and approved proposals of the
// app appID (its permanent id), as a move of it does, and returns how
// many.
func (sc *Scoped) VoidAppProposals(ctx context.Context, appID string, at time.Time) (int, error) {
	return sc.voidProposals(ctx, at, `app_id=@v_app`, sql.Named("v_app", appID))
}

// VoidGrantProposals voids the handle's open and approved proposals of the
// grant grantID, as a revoke of it does, and returns how many.
func (sc *Scoped) VoidGrantProposals(ctx context.Context, grantID string, at time.Time) (int, error) {
	return sc.voidProposals(ctx, at, `grant_id=@v_grant`, sql.Named("v_grant", grantID))
}

// ExpireProposals marks every organisation's open proposals past their
// time expired, and returns how many there were.
func (s *Store) ExpireProposals(ctx context.Context, now time.Time) (int, error) {
	return s.execCount(ctx, `UPDATE agent_proposals SET state='expired', finished_at=? WHERE state='open' AND expires_at<=?`,
		ts(now), ts(now))
}
