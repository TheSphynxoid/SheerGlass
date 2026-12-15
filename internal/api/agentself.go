package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// AgentSelfView is an agent's own access, as GET /v1/agent shows it: its
// label, client, organisation (its slug), scopes, apps (null: every app
// the person reaches), mode, auto entries and when it ends. Never a token.
// AutoBudgetLeft is the auto actions it may still run this hour (auto
// mode only; from Release 3).
type AgentSelfView struct {
	GrantID        string    `json:"grant_id"`
	Label          string    `json:"label"`
	Client         string    `json:"client"`
	Org            string    `json:"org"`
	Scopes         []string  `json:"scopes"`
	Apps           []string  `json:"apps"`
	Mode           string    `json:"mode"`
	AutoActions    []string  `json:"auto_actions"`
	ExpiresAt      time.Time `json:"expires_at"`
	AutoBudgetLeft *int      `json:"auto_budget_left,omitempty"`
}

var errNotAgent = serviceErr(KindForbidden, "forbidden: only an agent has agent access; this credential is a person's or an integration's")

// AgentSelf is the calling agent's own access. A person's or an
// integration's credential has none (KindForbidden).
func (s *Service) AgentSelf(ctx context.Context, a Actor) (AgentSelfView, error) {
	if !a.IsAgent() {
		return AgentSelfView{}, errNotAgent
	}
	if err := needMember(a); err != nil {
		return AgentSelfView{}, err
	}
	g, err := s.st.Grant(ctx, a.GrantID)
	if err == nil && g.OrgID != a.Org {
		err = store.ErrNotFound
	}
	if errors.Is(err, store.ErrNotFound) {
		return AgentSelfView{}, errNotAgent // ended under the call: as if none
	}
	if err != nil {
		return AgentSelfView{}, fmt.Errorf("api: agent: %w", err)
	}
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return AgentSelfView{}, err
	}
	names, err := appNamesIn(ctx, sc)
	if err != nil {
		return AgentSelfView{}, fmt.Errorf("api: agent: %w", err)
	}
	client := g.ClientID
	if c, err := s.st.OAuthClient(ctx, g.ClientID); err == nil {
		client = c.Name
	}
	label := g.Label
	if label == "" {
		label = client // a grant stored before labels: named by its client
	}
	orgName := g.OrgID
	if o, err := s.st.Org(ctx, g.OrgID); err == nil {
		orgName = o.Slug
	}
	auto := slices.Clone(g.AutoActions)
	if auto == nil {
		auto = []string{}
	}
	return AgentSelfView{GrantID: g.ID, Label: label, Client: client, Org: orgName, Scopes: g.Scopes, Apps: names(g.Apps),
		Mode: grantModeOf(g.Mode), AutoActions: auto, ExpiresAt: g.ExpiresAt}, nil
}

func (s *Server) handleAgentSelf(w http.ResponseWriter, r *http.Request, p principal) {
	v, err := s.AgentSelf(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, v)
}
