package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/identity"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// InviteTTL is how long an unused invite stays valid.
const InviteTTL = 72 * time.Hour

// platformOrg is the audit log of platform (operator) actions.
const platformOrg = "_platform"

// maxNameLen bounds token and organisation names, in characters.
const maxNameLen = 64

// OrgView is an organisation as the API shows it.
type OrgView struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// MemberView is a member of an organisation: the account's name and role.
type MemberView struct {
	Account string `json:"account"`
	Role    Role   `json:"role"`
}

// TokenRequest asks for a new API token. Expires is how long it lives (0:
// no expiry). Integration makes a token linked to no account.
type TokenRequest struct {
	Name        string        `json:"name"`
	Scopes      []Scope       `json:"scopes"`
	Integration bool          `json:"integration,omitempty"`
	Expires     time.Duration `json:"expires,omitempty"`
}

// TokenView is a token as listings show it: its id, never the token or its
// hash.
type TokenView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Account   string    `json:"account,omitempty"`
	Scopes    []string  `json:"scopes"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at,omitzero"`
	LastUsed  time.Time `json:"last_used,omitzero"`
}

// Wire bodies of the organisation routes.
type (
	CreateOrgRequest struct {
		Slug string `json:"slug"`
		Name string `json:"name,omitempty"`
	}
	RenameOrgRequest struct {
		Slug string `json:"slug,omitempty"`
		Name string `json:"name,omitempty"`
	}
	SetMemberRequest struct {
		Role Role `json:"role"`
	}
	InviteRequest struct {
		Role Role `json:"role"`
	}
	// InviteResponse carries an invite code; it is shown once.
	InviteResponse struct {
		Code      string    `json:"code"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	// TokenResponse carries a new token; it is shown once.
	TokenResponse struct {
		Token string `json:"token"`
	}
)

// needPerm refuses an actor without need. The routes already need it; the
// service checks again for its other callers.
func needPerm(a Actor, need Perm) error {
	if !a.Perms.Has(need) {
		return serviceErr(KindForbidden, "forbidden: this needs the %s permission", need)
	}
	return nil
}

// callerRole is a's role in its org: its account's membership, or owner
// for the account-less legacy owner token. An integration token has no
// role.
func (s *Service) callerRole(ctx context.Context, a Actor) (Role, error) {
	if a.Account == "" {
		if a.Name == ActorOwner && a.Perms.Has(ownerPerms) {
			return RoleOwner, nil
		}
		return "", serviceErr(KindForbidden, "forbidden: this needs a member's token, not an integration token")
	}
	m, err := s.st.Member(ctx, a.Org, a.Account)
	if errors.Is(err, store.ErrNotFound) {
		return "", serviceErr(KindForbidden, "forbidden: you are not a member of this organisation")
	}
	if err != nil {
		return "", err
	}
	return Role(m.Role), nil
}

// validRole refuses a role that is not one of the four.
func validRole(r Role) error {
	if r.Perms() == 0 {
		return serviceErr(KindInvalid, "unknown role %q: use owner, admin, deployer or viewer", r)
	}
	return nil
}

// checkName validates a token or organisation name: non-empty, at most
// maxNameLen characters, printable, and (for a token) no commas.
func checkName(what, name string, commas bool) error {
	switch {
	case strings.TrimSpace(name) == "":
		return serviceErr(KindInvalid, "%s name required", what)
	case !utf8.ValidString(name) || utf8.RuneCountInString(name) > maxNameLen:
		return serviceErr(KindInvalid, "%s name must be at most %d characters", what, maxNameLen)
	case !commas && strings.Contains(name, ","):
		return serviceErr(KindInvalid, "%s name may not contain a comma", what)
	}
	for _, r := range name {
		if !unicode.IsPrint(r) {
			return serviceErr(KindInvalid, "%s name must be printable", what)
		}
	}
	return nil
}

func orgView(o store.Org) OrgView { return OrgView{ID: o.ID, Slug: o.Slug, Name: o.Name} }

// CreateOrg creates an organisation with slug and name (the slug when
// empty); the calling account becomes its owner. The account-less legacy
// owner token cannot: it has no account to make owner. Audited as
// org.create in the new org's log.
func (s *Service) CreateOrg(ctx context.Context, a Actor, slug, name string) (OrgView, error) {
	ctx = a.with(ctx)
	if a.Account == "" {
		return OrgView{}, serviceErr(KindForbidden,
			"forbidden: creating an organisation needs an account; run `sheerglassd claim-owner` on the server first")
	}
	if !identity.ValidSlug(slug) {
		return OrgView{}, serviceErr(KindInvalid, "invalid organisation slug %q: lowercase letters, digits and dashes", slug)
	}
	if name == "" {
		name = slug
	}
	if err := checkName("organisation", name, true); err != nil {
		return OrgView{}, err
	}
	var o store.Org
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		var err error
		if o, err = tx.CreateOrg(ctx, slug, name); err != nil {
			return err
		}
		if err := tx.SetMember(ctx, o.ID, a.Account, string(RoleOwner)); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: o.ID, Actor: a.Name, Action: "org.create", Target: slug,
			Data: map[string]any{"name": name}})
		return err
	})
	if errors.Is(err, store.ErrExists) {
		return OrgView{}, serviceErr(KindConflict, "organisation %q already exists", slug)
	}
	if err != nil {
		return OrgView{}, fmt.Errorf("api: create org: %w", err)
	}
	return orgView(o), nil
}

// RenameOrg changes a's org's slug and name; an empty one stays. It needs
// PermWrite (owners and admins). Audited as org.rename.
func (s *Service) RenameOrg(ctx context.Context, a Actor, slug, name string) error {
	ctx = a.with(ctx)
	if err := needPerm(a, PermWrite); err != nil {
		return err
	}
	if slug != "" && !identity.ValidSlug(slug) {
		return serviceErr(KindInvalid, "invalid organisation slug %q: lowercase letters, digits and dashes", slug)
	}
	if name != "" {
		if err := checkName("organisation", name, true); err != nil {
			return err
		}
	}
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		o, err := tx.Org(ctx, a.Org)
		if err != nil {
			return err
		}
		ns, nn := o.Slug, o.Name
		if slug != "" {
			ns = slug
		}
		if name != "" {
			nn = name
		}
		if err := tx.RenameOrg(ctx, a.Org, ns, nn); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "org.rename", Target: ns,
			Data: map[string]any{"from_slug": o.Slug, "from_name": o.Name, "name": nn}})
		return err
	})
	switch {
	case errors.Is(err, store.ErrExists):
		return serviceErr(KindConflict, "organisation %q already exists", slug)
	case errors.Is(err, store.ErrNotFound):
		return serviceErr(KindNotFound, "no such organisation")
	case err != nil:
		return fmt.Errorf("api: rename org: %w", err)
	}
	return nil
}

// DeleteOrg deletes a's org with its members, invites, tokens and
// sessions. It needs PermDeleteOrg and is refused while the org has apps.
// Audited as org.delete in the org's log, which stays.
func (s *Service) DeleteOrg(ctx context.Context, a Actor) error {
	ctx = a.with(ctx)
	if err := needPerm(a, PermDeleteOrg); err != nil {
		return err
	}
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		n, err := tx.AppCount(ctx, a.Org)
		if err != nil {
			return err
		}
		if n > 0 {
			noun := "apps"
			if n == 1 {
				noun = "app"
			}
			return serviceErr(KindConflict, "the organisation still has %d %s; delete them first", n, noun)
		}
		if err := tx.DeleteOrg(ctx, a.Org); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "org.delete", Target: a.Org})
		return err
	})
	var se *ServiceError
	switch {
	case errors.As(err, &se):
		return err
	case errors.Is(err, store.ErrNotFound):
		return serviceErr(KindNotFound, "no such organisation")
	case err != nil:
		return fmt.Errorf("api: delete org: %w", err)
	}
	return nil
}

// Members lists a's org's members by account name, with their roles.
func (s *Service) Members(ctx context.Context, a Actor) ([]MemberView, error) {
	if err := needPerm(a, PermRead); err != nil {
		return nil, err
	}
	ms, err := s.st.Members(ctx, a.Org)
	if err != nil {
		return nil, fmt.Errorf("api: members: %w", err)
	}
	out := make([]MemberView, 0, len(ms))
	for _, m := range ms {
		acc, err := s.st.Account(ctx, m.AccountID)
		if err != nil {
			return nil, fmt.Errorf("api: members: %w", err)
		}
		out = append(out, MemberView{Account: acc.Name, Role: Role(m.Role)})
	}
	return out, nil
}

// target is the member named account in a's org; KindNotFound if there is
// no such account or it is not a member.
func (s *Service) target(ctx context.Context, tx *store.Store, org, account string) (store.Account, Role, error) {
	acc, err := tx.AccountByName(ctx, account)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, "", serviceErr(KindNotFound, "%q is not a member of this organisation", account)
	}
	if err != nil {
		return store.Account{}, "", err
	}
	m, err := tx.Member(ctx, org, acc.ID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, "", serviceErr(KindNotFound, "%q is not a member of this organisation", account)
	}
	if err != nil {
		return store.Account{}, "", err
	}
	return acc, Role(m.Role), nil
}

// lastOwner refuses taking the owner role from the org's only owner.
func lastOwner(ctx context.Context, tx *store.Store, org string) error {
	ms, err := tx.Members(ctx, org)
	if err != nil {
		return err
	}
	owners := 0
	for _, m := range ms {
		if Role(m.Role) == RoleOwner {
			owners++
		}
	}
	if owners <= 1 {
		return serviceErr(KindConflict, "the organisation's last owner cannot be demoted or removed; make another member owner first")
	}
	return nil
}

// revokeMember revokes account's API tokens and UI sessions in org.
func revokeMember(ctx context.Context, tx *store.Store, org, account string) (tokens, sessions int, err error) {
	if tokens, err = tx.RevokeTokens(ctx, org, account); err != nil {
		return 0, 0, err
	}
	if sessions, err = tx.RevokeSessions(ctx, org, account); err != nil {
		return 0, 0, err
	}
	return tokens, sessions, nil
}

// SetMemberRole changes member account's role. It needs PermMembers
// (owners); no one is given a role above the caller's, and the last owner
// is not demoted. The member's tokens and sessions in the org are revoked
// in the same transaction. Audited as member.role.
func (s *Service) SetMemberRole(ctx context.Context, a Actor, account string, r Role) error {
	ctx = a.with(ctx)
	if err := needPerm(a, PermMembers); err != nil {
		return err
	}
	if err := validRole(r); err != nil {
		return err
	}
	cr, err := s.callerRole(ctx, a)
	if err != nil {
		return err
	}
	if !cr.Perms().Has(r.Perms()) {
		return serviceErr(KindForbidden, "forbidden: you cannot give the role %s, which is above your own (%s)", r, cr)
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		acc, old, err := s.target(ctx, tx, a.Org, account)
		if err != nil {
			return err
		}
		if old == r {
			return nil
		}
		if old == RoleOwner {
			if err := lastOwner(ctx, tx, a.Org); err != nil {
				return err
			}
		}
		if err := tx.SetMember(ctx, a.Org, acc.ID, string(r)); err != nil {
			return err
		}
		toks, sess, err := revokeMember(ctx, tx, a.Org, acc.ID)
		if err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "member.role", Target: account,
			Data: map[string]any{"role": string(r), "from": string(old), "tokens_revoked": toks, "sessions_revoked": sess}})
		return err
	})
	return memberErr("set member role", err)
}

// RemoveMember removes member account from a's org. It needs PermMembers;
// the last owner is not removed. The member's tokens and sessions in the
// org are revoked in the same transaction. Audited as member.remove.
func (s *Service) RemoveMember(ctx context.Context, a Actor, account string) error {
	ctx = a.with(ctx)
	if err := needPerm(a, PermMembers); err != nil {
		return err
	}
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		acc, old, err := s.target(ctx, tx, a.Org, account)
		if err != nil {
			return err
		}
		if old == RoleOwner {
			if err := lastOwner(ctx, tx, a.Org); err != nil {
				return err
			}
		}
		if err := tx.RemoveMember(ctx, a.Org, acc.ID); err != nil {
			return err
		}
		toks, sess, err := revokeMember(ctx, tx, a.Org, acc.ID)
		if err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "member.remove", Target: account,
			Data: map[string]any{"role": string(old), "tokens_revoked": toks, "sessions_revoked": sess}})
		return err
	})
	return memberErr("remove member", err)
}

// memberErr passes a ServiceError on and wraps any other.
func memberErr(what string, err error) error {
	var se *ServiceError
	if err == nil || errors.As(err, &se) {
		return err
	}
	return fmt.Errorf("api: %s: %w", what, err)
}

// putInvite stores a new invite and audits it in auditOrg; the code is
// returned only here, and neither it nor its hash is audited.
func (s *Service) putInvite(ctx context.Context, a Actor, inv store.Invite, auditOrg, action string, data map[string]any) (string, error) {
	code, err := newToken()
	if err != nil {
		return "", err
	}
	inv.Hash, inv.ExpiresAt = hashToken(code), time.Now().Add(InviteTTL).UTC()
	inv.CreatedBy = a.Account
	if inv.CreatedBy == "" {
		inv.CreatedBy = a.Name
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if err := tx.PutInvite(ctx, inv); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: auditOrg, Actor: a.Name, Action: action, Target: auditOrg, Data: data})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create invite: %w", err)
	}
	return code, nil
}

// CreateInvite issues a single-use invite to a's org with role r, valid
// for InviteTTL. Owners and admins may invite, at most to their own role.
// The code is returned only here (the CLI and UI turn it into a link);
// only its hash is stored. Audited as invite.create with the role and the
// inviter.
func (s *Service) CreateInvite(ctx context.Context, a Actor, r Role) (string, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, PermWrite); err != nil {
		return "", err
	}
	if err := validRole(r); err != nil {
		return "", err
	}
	cr, err := s.callerRole(ctx, a)
	if err != nil {
		return "", err
	}
	if cr != RoleOwner && cr != RoleAdmin {
		return "", serviceErr(KindForbidden, "forbidden: only owners and admins may invite")
	}
	if !cr.Perms().Has(r.Perms()) {
		return "", serviceErr(KindForbidden, "forbidden: you cannot invite as %s, which is above your own role (%s)", r, cr)
	}
	return s.putInvite(ctx, a, store.Invite{OrgID: a.Org, Role: string(r)}, a.Org, "invite.create",
		map[string]any{"role": string(r), "inviter": a.Name})
}

// CreatePlatformInvite issues a single-use invite that makes an operator
// account, valid for InviteTTL. It needs PermOperator. Audited as
// invite.platform.create in the platform log.
func (s *Service) CreatePlatformInvite(ctx context.Context, a Actor) (string, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, PermOperator); err != nil {
		return "", err
	}
	return s.putInvite(ctx, a, store.Invite{OrgID: "", Operator: true}, platformOrg, "invite.platform.create",
		map[string]any{"inviter": a.Name, "org": a.Org})
}

// scopeNeeds is the least a holder of scope sc must be allowed: its
// perms, except that admin asks for an admin's (an owner's admin token
// then carries the owner's perms, as Clamp gives it).
func scopeNeeds(sc Scope) Perm {
	if sc == ScopeAdmin {
		return adminPerms
	}
	return ScopePerms([]Scope{sc})
}

// CreateToken issues an API token in a's org. A personal token acts as the
// calling account; an integration token belongs to no account and needs an
// owner or admin. Either is refused, naming the scope, when a scope asks
// for more than the caller's role or the calling token allows. The token
// is returned only here; audited as token.create with its id, name, kind
// and scopes.
func (s *Service) CreateToken(ctx context.Context, a Actor, req TokenRequest) (string, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, PermRead); err != nil {
		return "", err
	}
	if err := checkName("token", req.Name, false); err != nil {
		return "", err
	}
	if len(req.Scopes) == 0 {
		return "", serviceErr(KindInvalid, "a token needs at least one scope")
	}
	names := make([]string, len(req.Scopes))
	for i, sc := range req.Scopes {
		names[i] = string(sc)
	}
	if _, err := ParseScopes(names); err != nil {
		return "", serviceErr(KindInvalid, "%v", err)
	}
	if req.Expires < 0 {
		return "", serviceErr(KindInvalid, "a token's expiry must not be negative")
	}
	kind := kindPersonal
	if req.Integration {
		kind = kindIntegration
	}
	cr, err := s.callerRole(ctx, a)
	if err != nil {
		return "", err
	}
	if req.Integration && cr != RoleOwner && cr != RoleAdmin {
		return "", serviceErr(KindForbidden, "forbidden: only owners and admins may create integration tokens")
	}
	if !req.Integration && a.Account == "" {
		return "", serviceErr(KindForbidden,
			"forbidden: a personal token needs an account; run `sheerglassd claim-owner` on the server first, or create an integration token")
	}
	limit := cr.Perms() & a.Perms
	for _, sc := range req.Scopes {
		if need := scopeNeeds(sc); !limit.Has(need) {
			return "", serviceErr(KindForbidden, "forbidden: scope %q asks for more than your role (%s) or this token allows", sc, cr)
		}
	}
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	t := store.APIToken{Hash: hashToken(tok), OrgID: a.Org, Kind: kind, Name: req.Name, Scopes: names, CreatedBy: a.Account}
	if !req.Integration {
		t.AccountID = a.Account
	}
	if t.CreatedBy == "" {
		t.CreatedBy = a.Name
	}
	if req.Expires > 0 {
		t.ExpiresAt = time.Now().Add(req.Expires).UTC()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		put, err := tx.PutAPIToken(ctx, t)
		if err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "token.create", Target: req.Name,
			Data: map[string]any{"id": put.ID, "kind": kind, "scopes": strings.Join(names, ",")}})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create token: %w", err)
	}
	return tok, nil
}

// Tokens lists the caller's own tokens in its org and, for owners and
// admins, the org's integration tokens. Never a token or its hash.
func (s *Service) Tokens(ctx context.Context, a Actor) ([]TokenView, error) {
	if err := needPerm(a, PermRead); err != nil {
		return nil, err
	}
	manager := false
	if cr, err := s.callerRole(ctx, a); err == nil {
		manager = cr == RoleOwner || cr == RoleAdmin
	}
	ts, err := s.st.APITokens(ctx, a.Org)
	if err != nil {
		return nil, fmt.Errorf("api: tokens: %w", err)
	}
	out := []TokenView{}
	names := map[string]string{}
	for _, t := range ts {
		own := a.Account != "" && t.AccountID == a.Account
		if !own && !(manager && t.Kind == kindIntegration) {
			continue
		}
		v := TokenView{ID: t.ID, Name: t.Name, Kind: t.Kind, Scopes: t.Scopes, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsed: t.LastUsed}
		if t.AccountID != "" {
			n, ok := names[t.AccountID]
			if !ok {
				if acc, err := s.st.Account(ctx, t.AccountID); err == nil {
					n = acc.Name
				}
				names[t.AccountID] = n
			}
			v.Account = n
		}
		out = append(out, v)
	}
	return out, nil
}

// RevokeToken deletes the token with id in a's org. A member may revoke
// its own tokens; owners and admins any of the org's. Another's token is
// KindNotFound to anyone else. Audited as token.revoke.
func (s *Service) RevokeToken(ctx context.Context, a Actor, id string) error {
	ctx = a.with(ctx)
	if err := needPerm(a, PermRead); err != nil {
		return err
	}
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		t, err := tx.APITokenByID(ctx, a.Org, id)
		if errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindNotFound, "no token %q", id)
		}
		if err != nil {
			return err
		}
		if a.Account == "" || t.AccountID != a.Account {
			cr, err := s.callerRole(ctx, a)
			if err != nil || (cr != RoleOwner && cr != RoleAdmin) {
				return serviceErr(KindNotFound, "no token %q", id)
			}
		}
		if err := tx.DeleteAPIToken(ctx, a.Org, id); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "token.revoke", Target: t.Name,
			Data: map[string]any{"id": id, "kind": t.Kind}})
		return err
	})
	return memberErr("revoke token", err)
}

// The HTTP handlers of the organisation routes.

func (s *Server) handleCreateOrg(w http.ResponseWriter, r *http.Request, p principal) {
	var req CreateOrgRequest
	if !readJSON(w, r, &req) {
		return
	}
	o, err := s.CreateOrg(r.Context(), p.as(r.Context()), req.Slug, req.Name)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, o)
}

func (s *Server) handleRenameOrg(w http.ResponseWriter, r *http.Request, p principal) {
	var req RenameOrgRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.RenameOrg(r.Context(), p.as(r.Context()), req.Slug, req.Name); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteOrg(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeleteOrg(r.Context(), p.as(r.Context())); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleMembers(w http.ResponseWriter, r *http.Request, p principal) {
	ms, err := s.Members(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ms)
}

func (s *Server) handleSetMember(w http.ResponseWriter, r *http.Request, p principal) {
	var req SetMemberRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.SetMemberRole(r.Context(), p.as(r.Context()), r.PathValue("account"), req.Role); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.RemoveMember(r.Context(), p.as(r.Context()), r.PathValue("account")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// handleInvite answers POST /v1/org/invites. The answer carries the code,
// so it is never cached.
func (s *Server) handleInvite(w http.ResponseWriter, r *http.Request, p principal) {
	var req InviteRequest
	if !readJSON(w, r, &req) {
		return
	}
	code, err := s.CreateInvite(r.Context(), p.as(r.Context()), req.Role)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, InviteResponse{Code: code, ExpiresAt: time.Now().Add(InviteTTL).UTC()})
}

// handlePlatformInvite answers POST /v1/platform/invites, uncached.
func (s *Server) handlePlatformInvite(w http.ResponseWriter, r *http.Request, p principal) {
	code, err := s.CreatePlatformInvite(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, InviteResponse{Code: code, ExpiresAt: time.Now().Add(InviteTTL).UTC()})
}

func (s *Server) handleTokens(w http.ResponseWriter, r *http.Request, p principal) {
	ts, err := s.Tokens(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ts)
}

// handleCreateToken answers POST /v1/tokens, uncached.
func (s *Server) handleCreateToken(w http.ResponseWriter, r *http.Request, p principal) {
	var req TokenRequest
	if !readJSON(w, r, &req) {
		return
	}
	tok, err := s.CreateToken(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, TokenResponse{Token: tok})
}

func (s *Server) handleRevokeToken(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.RevokeToken(r.Context(), p.as(r.Context()), r.PathValue("id")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// writeOnce answers 200 with v, a body carrying a credential shown once:
// never cached.
func writeOnce(w http.ResponseWriter, v any) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, v)
}
