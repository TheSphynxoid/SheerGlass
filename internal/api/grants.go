package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// GrantView is an agent grant as listings show it: who gave it, to which
// client, for which scopes and apps (null: every app; an app the caller
// does not reach is not named) and until when. Never a token.
type GrantView struct {
	ID       string    `json:"id"`
	ClientID string    `json:"client_id"`
	Client   string    `json:"client"`
	Account  string    `json:"account"`
	Scopes   []string  `json:"scopes"`
	Apps     []string  `json:"apps"`
	Created  time.Time `json:"created"`
	LastUsed time.Time `json:"last_used,omitzero"`
	Expires  time.Time `json:"expires"`
	// Label names the agent; Mode is careful or auto; AutoActions are the
	// auto entries the person ticked. SetByUpgrade marks a careful access
	// the upgrade made from a grant, until its person sets its mode.
	Label        string   `json:"label"`
	Mode         string   `json:"mode"`
	AutoActions  []string `json:"auto_actions"`
	SetByUpgrade bool     `json:"set_by_upgrade"`
}

func grantView(g store.AgentGrant, client, account string, appNames func([]string) []string) GrantView {
	auto := slices.Clone(g.AutoActions)
	if auto == nil {
		auto = []string{}
	}
	label := g.Label
	if label == "" {
		label = client // a grant stored before labels: named by its client
	}
	return GrantView{ID: g.ID, ClientID: g.ClientID, Client: client, Account: account, Scopes: g.Scopes, Apps: appNames(g.Apps),
		Created: g.CreatedAt, LastUsed: g.LastUsed, Expires: g.ExpiresAt,
		Label: label, Mode: grantModeOf(g.Mode), AutoActions: auto, SetByUpgrade: g.SetByUpgrade}
}

// Grants lists the caller's own agent grants in its organisation; with
// tokens.manage, every grant of the organisation.
func (s *Service) Grants(ctx context.Context, a Actor) ([]GrantView, error) {
	if err := needMember(a); err != nil {
		return nil, err
	}
	account := a.Account
	manager, err := isManager(ctx, s.st, a)
	if err != nil {
		return nil, fmt.Errorf("api: grants: %w", err)
	}
	if manager {
		account = ""
	} else if account == "" {
		return []GrantView{}, nil // an integration token holds no grants of its own
	}
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return nil, err
	}
	gs, err := sc.Grants(ctx, account)
	if err != nil {
		return nil, fmt.Errorf("api: grants: %w", err)
	}
	appNames, err := appNamesIn(ctx, sc)
	if err != nil {
		return nil, fmt.Errorf("api: grants: %w", err)
	}
	out := []GrantView{}
	clients := map[string]string{}
	accounts := map[string]string{}
	for _, g := range gs {
		cn, ok := clients[g.ClientID]
		if !ok {
			cn = g.ClientID
			if c, err := s.st.OAuthClient(ctx, g.ClientID); err == nil {
				cn = c.Name
			}
			clients[g.ClientID] = cn
		}
		an, ok := accounts[g.AccountID]
		if !ok {
			an = g.AccountID
			if acc, err := s.st.Account(ctx, g.AccountID); err == nil {
				an = acc.Name
			}
			accounts[g.AccountID] = an
		}
		out = append(out, grantView(g, cn, an, appNames))
	}
	return out, nil
}

// RevokeGrant ends grant id in a's organisation with its access and
// refresh tokens. A person may revoke its own grants; with tokens.manage,
// any of the organisation's. Another's grant is KindNotFound to anyone
// else. Never for an agent. Audited as oauth.revoke.
func (s *Service) RevokeGrant(ctx context.Context, a Actor, id string) error {
	if err := refuseAgent(a, "RevokeGrant"); err != nil {
		return err
	}
	if err := needMember(a); err != nil {
		return err
	}
	ctx = a.with(ctx)
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		g, err := tx.Grant(ctx, id)
		if err == nil && g.OrgID != a.Org {
			err = store.ErrNotFound
		}
		if errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindNotFound, "no grant %q", id)
		}
		if err != nil {
			return err
		}
		if a.Account == "" || g.AccountID != a.Account {
			manager, err := isManager(ctx, tx, a)
			if err != nil {
				return err
			}
			if !manager {
				return serviceErr(KindNotFound, "no grant %q", id)
			}
		}
		name := g.ClientID
		if c, err := tx.OAuthClient(ctx, g.ClientID); err == nil {
			name = c.Name
		}
		if err := sc.In(tx).DeleteGrant(ctx, g.ID); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(audit.WithAgent(ctx, g.ClientID, name, g.ID, g.Label, g.Mode), audit.Entry{OrgID: a.Org, Actor: a.Name,
			Action: "oauth.revoke", Target: g.ID, Data: map[string]any{"token": "grant", "account": g.AccountID}})
		return err
	})
	return memberErr("revoke grant", err)
}

// GrantModeRequest lowers an agent's access: Mode careful (from auto),
// or DropAuto, auto entries it holds to take away. Either may be empty,
// not both.
type GrantModeRequest struct {
	Mode     string   `json:"mode,omitempty"`
	DropAuto []string `json:"drop_auto,omitempty"`
}

var errRaise = serviceErr(KindInvalid, "asking for more is a new consent: run sheerglass login --agent again, or approve the agent's next request")

// lowered is g's mode and auto entries after req, or errRaise when req
// asks for nothing or for more than g holds.
func lowered(g store.AgentGrant, req GrantModeRequest) (mode string, auto, dropped []string, err error) {
	mode = grantModeOf(g.Mode)
	auto = slices.Clone(g.AutoActions)
	if req.Mode == "" && len(req.DropAuto) == 0 {
		return "", nil, nil, errRaise
	}
	switch req.Mode {
	case "", mode:
	case store.ModeCareful:
		dropped = append(dropped, auto...)
		mode, auto = store.ModeCareful, nil
	default:
		return "", nil, nil, errRaise
	}
	for _, e := range req.DropAuto {
		if mode == store.ModeCareful && slices.Contains(dropped, e) {
			continue
		}
		i := slices.Index(auto, e)
		if i < 0 {
			return "", nil, nil, errRaise
		}
		auto = slices.Delete(auto, i, i+1)
		dropped = append(dropped, e)
	}
	if auto == nil {
		auto = []string{}
	}
	if dropped == nil {
		dropped = []string{}
	}
	return mode, auto, dropped, nil
}

// SetGrantMode lowers grant id's mode or drops auto entries, at once: the
// agent's next call is judged by the new mode. It never raises one
// (KindInvalid: asking for more is a new consent). A person may lower its
// own; with tokens.manage, any of the organisation's; another's grant is
// KindNotFound to anyone else. Never for an agent. It clears the
// upgrade's mark. Audited as agent.mode_lowered.
func (s *Service) SetGrantMode(ctx context.Context, a Actor, id string, req GrantModeRequest) (GrantView, error) {
	if err := refuseAgent(a, "SetGrantMode"); err != nil {
		return GrantView{}, err
	}
	if err := needMember(a); err != nil {
		return GrantView{}, err
	}
	ctx = a.with(ctx)
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return GrantView{}, err
	}
	appNames, err := appNamesIn(ctx, sc)
	if err != nil {
		return GrantView{}, fmt.Errorf("api: grant mode: %w", err)
	}
	var out GrantView
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		g, err := tx.Grant(ctx, id)
		if err == nil && g.OrgID != a.Org {
			err = store.ErrNotFound
		}
		if errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindNotFound, "no grant %q", id)
		}
		if err != nil {
			return err
		}
		if a.Account == "" || g.AccountID != a.Account {
			manager, err := isManager(ctx, tx, a)
			if err != nil {
				return err
			}
			if !manager {
				return serviceErr(KindNotFound, "no grant %q", id)
			}
		}
		mode, auto, dropped, err := lowered(g, req)
		if err != nil {
			return err
		}
		from := grantModeOf(g.Mode)
		if err := sc.In(tx).SetGrantMode(ctx, g.ID, mode, auto); err != nil {
			return err
		}
		name := g.ClientID
		if c, err := tx.OAuthClient(ctx, g.ClientID); err == nil {
			name = c.Name
		}
		account := g.AccountID
		if acc, err := tx.Account(ctx, g.AccountID); err == nil {
			account = acc.Name
		}
		if _, err := s.log.In(tx).Append(audit.WithAgent(ctx, g.ClientID, name, g.ID, g.Label, mode), audit.Entry{OrgID: a.Org, Actor: a.Name,
			Action: "agent.mode_lowered", Target: g.ID, Data: map[string]any{"from": from, "to": mode, "dropped": dropped}}); err != nil {
			return err
		}
		g.Mode, g.AutoActions, g.SetByUpgrade = mode, auto, false
		out = grantView(g, name, account, appNames)
		return nil
	})
	if err != nil {
		return GrantView{}, memberErr("set grant mode", err)
	}
	return out, nil
}

func (s *Server) handleSetGrantMode(w http.ResponseWriter, r *http.Request, p principal) {
	var req GrantModeRequest
	if !readJSON(w, r, &req) {
		return
	}
	v, err := s.SetGrantMode(r.Context(), p.as(r.Context()), r.PathValue("id"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) handleGrants(w http.ResponseWriter, r *http.Request, p principal) {
	gs, err := s.Grants(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, gs)
}

func (s *Server) handleRevokeGrant(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.RevokeGrant(r.Context(), p.as(r.Context()), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
