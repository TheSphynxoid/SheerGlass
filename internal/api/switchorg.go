package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// signInPrefix begins the name of every sign-in token, and of no token
// CreateToken makes.
const signInPrefix = "signin "

// SwitchOrgBody is POST /v1/account/org's body: the slug of the organisation
// to move the sign-in to.
type SwitchOrgBody struct {
	Org string `json:"org"`
}

// errNotOwnSignIn refuses a switch with anything but a person's own sign-in.
var errNotOwnSignIn = serviceErr(KindForbidden,
	"forbidden: only your own sign-in (sheerglass login) can switch organisation; sign in to the other one instead")

// SwitchOrg moves a's sign-in to the organisation slug, another of the
// account's, as the web UI's switcher moves its session: it trades a's own
// sign-in token for one of that organisation, which ends when the old one
// would have, never later. The old token is revoked in the same transaction.
// Audited as session.switch_org in both organisations, the token in neither.
// An organisation the account is not a member of answers as one that does
// not exist. Never an agent's, nor any token but a sign-in's.
func (s *Service) SwitchOrg(ctx context.Context, a Actor, slug string) (SignInResponse, error) {
	if err := refuseAgent(a, "SwitchOrg"); err != nil {
		return SignInResponse{}, err
	}
	ctx = a.with(ctx)
	old, err := s.ownSignIn(ctx, a, false)
	if err != nil {
		return SignInResponse{}, err
	}
	orgs, err := s.accountOrgs(ctx, a.Account)
	if err != nil {
		return SignInResponse{}, fmt.Errorf("api: switch organisation: %w", err)
	}
	i := slices.IndexFunc(orgs, func(o OrgView) bool { return o.Slug == slug })
	if slug == "" || i < 0 {
		return SignInResponse{}, serviceErr(KindNotFound, "you are not a member of an organisation %q", typedName(slug))
	}
	to := orgs[i]
	if to.ID == old.OrgID {
		return SignInResponse{}, serviceErr(KindConflict, "this sign-in is in %s already", to.Slug)
	}
	from, err := s.st.Org(ctx, old.OrgID)
	if err != nil {
		return SignInResponse{}, fmt.Errorf("api: switch organisation: %w", err)
	}
	acc, err := s.st.Account(ctx, a.Account)
	if err != nil {
		return SignInResponse{}, fmt.Errorf("api: switch organisation: %w", err)
	}
	tok, err := newToken()
	if err != nil {
		return SignInResponse{}, err
	}
	now := s.now()
	out := SignInResponse{Token: tok, Account: acc.Name, Org: to, Orgs: orgs, ExpiresAt: old.ExpiresAt.UTC()}
	name := signInPrefix + now.UTC().Format("2006-01-02T15:04:05Z07:00")
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// Spent by a switch at the same moment: this one is refused.
		if _, err := tx.APIToken(ctx, old.Hash); errors.Is(err, store.ErrNotFound) {
			return errNotOwnSignIn
		} else if err != nil {
			return err
		}
		own := s.systemScope(to.ID).In(tx)
		scopes, err := signInScopes(ctx, own, acc)
		if err != nil {
			return err
		}
		if len(scopes) == 0 {
			return serviceErr(KindForbidden, "forbidden: your role in %q allows no token", to.Slug)
		}
		put, err := own.PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: to.ID, AccountID: acc.ID, Kind: kindPersonal,
			Name: name, Scopes: scopes, CreatedBy: acc.ID, ExpiresAt: out.ExpiresAt, CreatedAt: now.UTC()})
		if err != nil {
			return err
		}
		if err := s.systemScope(old.OrgID).In(tx).DeleteAPIToken(ctx, old.ID); err != nil {
			return err
		}
		log := s.log.In(tx)
		for _, e := range []audit.Entry{
			{OrgID: old.OrgID, Actor: acc.Name, Action: "session.switch_org", Target: to.Slug, Data: map[string]any{"to": to.Slug, "revoked": old.ID}},
			{OrgID: to.ID, Actor: acc.Name, Action: "token.create", Target: name,
				Data: map[string]any{"id": put.ID, "kind": kindPersonal, "scopes": strings.Join(scopes, ","), "signin": true}},
			{OrgID: to.ID, Actor: acc.Name, Action: "session.switch_org", Target: to.Slug, Data: map[string]any{"from": from.Slug, "token": put.ID}},
		} {
			if _, err := log.Append(ctx, e); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return SignInResponse{}, memberErr("switch organisation", err)
	}
	return out, nil
}

// ownSignIn is the token a acts with, if it is the person's own sign-in: a
// personal token of a's account, for every app, whose making the audit log
// of its organisation records as a sign-in's. With platform, an operator's
// platform sign-in token (of no organisation, recorded in the platform
// log) is one too. Anything else is refused.
func (s *Service) ownSignIn(ctx context.Context, a Actor, platform bool) (store.APIToken, error) {
	if a.Account == "" || a.TokenHash == "" {
		return store.APIToken{}, errNotOwnSignIn
	}
	t, err := s.st.APIToken(ctx, a.TokenHash)
	if errors.Is(err, store.ErrNotFound) {
		return store.APIToken{}, errNotOwnSignIn
	}
	if err != nil {
		return store.APIToken{}, fmt.Errorf("api: switch organisation: %w", err)
	}
	if t.Kind != kindPersonal || t.AccountID != a.Account || t.CreatedBy != a.Account || t.Apps != nil ||
		(t.OrgID == "" && !platform) || !strings.HasPrefix(t.Name, signInPrefix) || t.ExpiresAt.IsZero() {
		return store.APIToken{}, errNotOwnSignIn
	}
	ids, err := s.signInTokenIDs(ctx, t.OrgID)
	if err != nil {
		return store.APIToken{}, err
	}
	if !ids[t.ID] {
		return store.APIToken{}, errNotOwnSignIn
	}
	return t, nil
}

// signInTokenIDs are the ids of the tokens that the audit log of org (""
// for the platform log) records as made by a sign-in: a token whose name
// begins with signInPrefix and is not among them was made by hand, before
// CreateToken refused that prefix.
func (s *Service) signInTokenIDs(ctx context.Context, org string) (map[string]bool, error) {
	if org == "" {
		org = platformOrg
	}
	es, err := s.log.List(ctx, s.systemScope(org), audit.Filter{Action: "token.create"})
	if err != nil {
		return nil, fmt.Errorf("api: the sign-in tokens' records: %w", err)
	}
	ids := map[string]bool{}
	for _, e := range es {
		id, _ := e.Data["id"].(string)
		if signin, _ := e.Data["signin"].(bool); signin && id != "" {
			ids[id] = true
		}
	}
	return ids, nil
}

// ownCredential refuses, with refusal, anything a acts with but the
// person's own sign-in: a UI session, or a sign-in token (ownSignIn, an
// operator's platform one included). A token made with tokens create is
// none, whatever its scopes.
func (s *Service) ownCredential(ctx context.Context, a Actor, refusal error) error {
	if a.Account == "" {
		return refusal
	}
	if a.TokenHash == "" && a.SessionHash != "" {
		return nil
	}
	_, err := s.ownSignIn(ctx, a, true)
	if errors.Is(err, errNotOwnSignIn) {
		return refusal
	}
	return err
}

// signInScopes are the scopes of a sign-in token of acc in own's
// organisation: every scope its roles there allow, and admin for an
// operator, whose powers ride on it (tokenPrincipal).
func signInScopes(ctx context.Context, own *store.Scoped, acc store.Account) ([]string, error) {
	// A member's row is needed (as for every access load); the scopes
	// come from its bindings, never members.role.
	if _, err := own.Member(ctx, acc.ID); err != nil {
		return nil, err
	}
	bs, err := own.Bindings(ctx, acc.ID)
	if err != nil {
		return nil, err
	}
	scopes := boundScopes(bs)
	if acc.Operator && !slices.Contains(scopes, string(ScopeAdmin)) {
		scopes = append(scopes, string(ScopeAdmin))
	}
	return scopes, nil
}

// handleSwitchOrg answers POST /v1/account/org (Service.SwitchOrg).
func (s *Server) handleSwitchOrg(w http.ResponseWriter, r *http.Request, p principal) {
	var body SwitchOrgBody
	if !readJSON(w, r, &body) {
		return
	}
	res, err := s.SwitchOrg(r.Context(), p.as(r.Context()), body.Org)
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, res)
}
