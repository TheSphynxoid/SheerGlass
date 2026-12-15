package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
		out = append(out, GrantView{ID: g.ID, ClientID: g.ClientID, Client: cn, Account: an, Scopes: g.Scopes, Apps: appNames(g.Apps),
			Created: g.CreatedAt, LastUsed: g.LastUsed, Expires: g.ExpiresAt})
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
