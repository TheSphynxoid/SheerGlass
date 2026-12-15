package api

import (
	"context"
	"net/http"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// pastedTokenClient is the first-party client of pasted agent tokens,
// inserted by the agent access migration.
const pastedTokenClient = "sheerglass-token"

// AgentTokenRequest is a person's consent to an agent that cannot sign in
// itself: a label, the scopes and apps (none: every app the person
// reaches), how long it lasts ("8h", "24h", "168h" or the organisation's
// maximum in hours) and the mode (careful when empty).
type AgentTokenRequest struct {
	Label    string   `json:"label"`
	Scopes   []Scope  `json:"scopes"`
	Apps     []string `json:"apps,omitempty"`
	Lifetime string   `json:"lifetime"`
	Mode     string   `json:"mode,omitempty"`
}

// AgentTokenCreated is a pasted agent token, shown once: its token, the
// access it belongs to and when both end. It has no refresh token.
type AgentTokenCreated struct {
	Token     string    `json:"token"`
	GrantID   string    `json:"grant_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

var errPastedNeedsPerson = serviceErr(KindForbidden, "forbidden: an agent token is made by a person with their own sign-in")

// errPastedOutlives refuses an agent token that would outlive the token
// that asks for it.
var errPastedOutlives = &ServiceError{Kind: KindInvalid,
	Message: "An agent token cannot outlive the token that makes it: choose a shorter lifetime, or make it from a sign-in."}

// ConsentToken makes an agent access and its one token for an agent that
// is given a token (Q-A): the same consent and record as every door. The
// person asks for themselves, and their access still bounds it
// (checkConsent). A live access of the same label is replaced (Call 16).
// Never for an agent or an integration token; it needs the person's own
// credential (a UI session, or a personal or sign-in token). Audited as
// oauth.grant.issue with kind token; the token is in the answer only.
func (s *Service) ConsentToken(ctx context.Context, a Actor, req AgentTokenRequest) (AgentTokenCreated, error) {
	if err := refuseAgent(a, "ConsentToken"); err != nil {
		return AgentTokenCreated{}, err
	}
	if a.Account == "" || (a.SessionHash == "" && a.TokenHash == "") {
		return AgentTokenCreated{}, errPastedNeedsPerson
	}
	if err := needMember(a); err != nil {
		return AgentTokenCreated{}, err
	}
	ctx = a.with(ctx)
	// A lifetime that is not a duration is one no list offers: refused by
	// checkConsent with its own text.
	lifetime, err := time.ParseDuration(req.Lifetime)
	if err != nil {
		lifetime = 0
	}
	asked := make([]string, len(req.Scopes))
	for i, sc := range req.Scopes {
		asked[i] = string(sc)
	}
	got, err := s.checkConsent(ctx, a, asked, req.Apps, Consent{Org: a.Org, Scopes: req.Scopes, OnApps: req.Apps, Lifetime: lifetime,
		Label: req.Label, Mode: req.Mode, Approve: true})
	if err != nil {
		return AgentTokenCreated{}, err
	}
	id, err := newOAuthID()
	if err != nil {
		return AgentTokenCreated{}, err
	}
	tok, err := newToken()
	if err != nil {
		return AgentTokenCreated{}, err
	}
	tok = agentTokenPrefix + tok
	now := s.now()
	g := store.AgentGrant{ID: id, OrgID: a.Org, AccountID: a.Account, ClientID: pastedTokenClient, Scopes: got.scopes, Apps: got.appIDs,
		CreatedAt: now.UTC(), ExpiresAt: now.Add(time.Duration(got.lifetimeS) * time.Second).UTC(),
		Label: got.label, Mode: grantModeOf(got.mode), AutoActions: []string{}}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// The calling credential bounds the new access, read in this
		// transaction: its scopes and apps (a personal token's limits; a
		// session has none), and its expiry. checkConsent bounded it by
		// the person's bindings alone.
		p, err := freshAccess(ctx, tx, a)
		if err != nil {
			return err
		}
		for _, sc := range g.Scopes {
			if !holdsAllOn(ctx, p, a.Org, scopeNeeds(Scope(sc)), g.Apps) {
				return serviceErr(KindForbidden, "forbidden: scope %q asks for more than your access or this token allows", sc)
			}
		}
		if a.TokenHash != "" {
			own, err := tx.APIToken(ctx, a.TokenHash)
			if err != nil {
				return err
			}
			if !own.ExpiresAt.IsZero() && g.ExpiresAt.After(own.ExpiresAt) {
				return errPastedOutlives
			}
		}
		if err := s.replaceAndPutGrant(ctx, tx, ctx, a.Name, g, now); err != nil {
			return err
		}
		if _, err := s.systemScope(a.Org).In(tx).PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: a.Org, AccountID: a.Account,
			Kind: kindAgent, Name: "agent:" + pastedTokenClient, Scopes: g.Scopes, GrantID: g.ID, ExpiresAt: g.ExpiresAt,
			CreatedBy: a.Account, CreatedAt: now.UTC()}); err != nil {
			return err
		}
		data := map[string]any{"kind": "token", "client_id": pastedTokenClient, "scopes": g.Scopes, "label": g.Label, "mode": g.Mode,
			"expires_at": g.ExpiresAt.Format(time.RFC3339)}
		if g.Apps != nil {
			data["apps"], data["app_ids"] = got.appNames, g.Apps
		}
		_, err = s.log.In(tx).Append(audit.WithAgent(ctx, pastedTokenClient, "Pasted agent token", g.ID, g.Label, g.Mode),
			audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "oauth.grant.issue", Target: g.ID, Data: data})
		return err
	})
	if err != nil {
		return AgentTokenCreated{}, memberErr("agent token", err)
	}
	return AgentTokenCreated{Token: tok, GrantID: g.ID, ExpiresAt: g.ExpiresAt}, nil
}

func (s *Server) handleConsentToken(w http.ResponseWriter, r *http.Request, p principal) {
	var req AgentTokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	v, err := s.ConsentToken(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}
