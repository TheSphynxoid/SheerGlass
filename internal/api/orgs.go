package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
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
// no expiry); on the wire it is whole seconds, expires_seconds.
// Integration makes a token linked to no account.
type TokenRequest struct {
	Name        string
	Scopes      []Scope
	Integration bool
	Expires     time.Duration
}

// tokenRequestWire is TokenRequest as JSON.
type tokenRequestWire struct {
	Name           string  `json:"name"`
	Scopes         []Scope `json:"scopes"`
	Integration    bool    `json:"integration,omitempty"`
	ExpiresSeconds int64   `json:"expires_seconds,omitempty"`
}

// MarshalJSON writes Expires as whole seconds (rounded down).
func (r TokenRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(tokenRequestWire{Name: r.Name, Scopes: r.Scopes, Integration: r.Integration,
		ExpiresSeconds: int64(r.Expires / time.Second)})
}

// UnmarshalJSON reads expires_seconds; an unknown field is an error.
func (r *TokenRequest) UnmarshalJSON(b []byte) error {
	var w tokenRequestWire
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&w); err != nil {
		return err
	}
	if w.ExpiresSeconds > int64(math.MaxInt64/time.Second) || w.ExpiresSeconds < -int64(math.MaxInt64/time.Second) {
		return errors.New("expires_seconds out of range")
	}
	*r = TokenRequest{Name: w.Name, Scopes: w.Scopes, Integration: w.Integration, Expires: time.Duration(w.ExpiresSeconds) * time.Second}
	return nil
}

// TokenView is a token as listings show it: its id, never the token or its
// hash.
type TokenView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Account   string    `json:"account,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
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

// isManager reports whether a may manage others' tokens and agent grants
// (tokens.manage at organisation scope), by its access read from st now.
// An integration token never may.
func isManager(ctx context.Context, st *store.Store, a Actor) (bool, error) {
	p, err := freshAccess(ctx, st, a)
	if notAMember(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return allows(p, a.Org, authz.TokensManage), nil
}

// validRole refuses a role that is not one of the four.
func validRole(r Role) error {
	if _, ok := authz.BuiltinRole(r); !ok {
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
// empty); the calling account becomes its owner. It needs PermWrite in the
// caller's org. The account-less legacy
// owner token cannot: it has no account to make owner. Audited as
// org.create in the new org's log.
func (s *Service) CreateOrg(ctx context.Context, a Actor, slug, name string) (OrgView, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.OrgWrite); err != nil {
		return OrgView{}, err
	}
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
		if err := s.systemScope(o.ID).In(tx).SetMember(ctx, a.Account, string(RoleOwner), a.Account); err != nil {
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
	if err := needPerm(a, authz.OrgWrite); err != nil {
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

// plural is n with noun, plural for n other than 1 ("1 app", "2 apps").
func plural(n int, noun string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// DeleteOrg deletes a's org with its settings, vault secrets and data key,
// members, invites, tokens and sessions, in one transaction. It needs
// PermDeleteOrg and is refused for the server's default org and while the
// org has apps or nodes. Audited as org.delete in the org's log (which
// stays) and in the platform log.
func (s *Service) DeleteOrg(ctx context.Context, a Actor) error {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.OrgDelete); err != nil {
		return err
	}
	if a.Org == s.settings.DefaultOrg() {
		return serviceErr(KindConflict, "the server's default organisation cannot be deleted")
	}
	sc, err := s.scope(ctx, a, authz.OrgDelete)
	if err != nil {
		return err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		o, err := tx.Org(ctx, a.Org)
		if err != nil {
			return err
		}
		n, err := sc.In(tx).AppCount(ctx)
		if err != nil {
			return err
		}
		if n > 0 {
			return serviceErr(KindConflict, "the organisation still has %s; delete them first", plural(n, "app"))
		}
		if n, err = tx.NodeCount(ctx, a.Org); err != nil {
			return err
		}
		if n > 0 {
			return serviceErr(KindConflict, "the organisation still has %s; their agents would lose their control plane", plural(n, "node"))
		}
		if err := tx.DeleteOrg(ctx, a.Org); err != nil {
			return err
		}
		log := s.log.In(tx)
		data := map[string]any{"slug": o.Slug, "name": o.Name}
		if _, err := log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "org.delete", Target: o.Slug, Data: data}); err != nil {
			return err
		}
		_, err = log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "org.delete", Target: a.Org, Data: data})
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
	if err := needPerm(a, authz.OrgRead); err != nil {
		return nil, err
	}
	sc, err := s.scope(ctx, a, authz.OrgRead)
	if err != nil {
		return nil, err
	}
	ms, err := sc.Members(ctx)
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

// target is the member named account in sc's org; KindNotFound if there
// is no such account or it is not a member.
func (s *Service) target(ctx context.Context, tx *store.Store, sc *store.Scoped, account string) (store.Account, Role, error) {
	acc, err := tx.AccountByName(ctx, account)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, "", serviceErr(KindNotFound, "%q is not a member of this organisation", account)
	}
	if err != nil {
		return store.Account{}, "", err
	}
	m, err := sc.Member(ctx, acc.ID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, "", serviceErr(KindNotFound, "%q is not a member of this organisation", account)
	}
	if err != nil {
		return store.Account{}, "", err
	}
	return acc, Role(m.Role), nil
}

// lastOwner refuses taking the owner role from the org's only owner.
func lastOwner(ctx context.Context, sc *store.Scoped) error {
	ms, err := sc.Members(ctx)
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

// revokeMember revokes account's API tokens and UI sessions in sc's org
// and, with integrations, the integration tokens it created there. sc is
// bound to tx.
func revokeMember(ctx context.Context, tx *store.Store, sc *store.Scoped, account string, integrations bool) (tokens, sessions int, err error) {
	org := sc.Org()
	if tokens, err = sc.RevokeTokens(ctx, account); err != nil {
		return 0, 0, err
	}
	if integrations {
		n, err := sc.RevokeIntegrationTokens(ctx, account)
		if err != nil {
			return 0, 0, err
		}
		tokens += n
	}
	if sessions, err = tx.RevokeSessions(ctx, org, account); err != nil {
		return 0, 0, err
	}
	return tokens, sessions, nil
}

// MemberChange is what changing or removing a member revoked in the org.
type MemberChange struct {
	TokensRevoked   int `json:"tokens_revoked"`
	SessionsRevoked int `json:"sessions_revoked"`
}

// SetMemberRole changes member account's role. It needs PermMembers
// (owners); no one is given a role above the caller's role or the calling
// token's perms, and the last owner is not demoted. The member's tokens and
// sessions in the org are revoked in the same transaction, and so are the
// integration tokens it created when the new role is deployer or viewer.
// Audited as member.role.
func (s *Service) SetMemberRole(ctx context.Context, a Actor, account string, r Role) (MemberChange, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.MembersManage); err != nil {
		return MemberChange{}, err
	}
	if err := validRole(r); err != nil {
		return MemberChange{}, err
	}
	scope, err := s.scope(ctx, a, authz.MembersManage)
	if err != nil {
		return MemberChange{}, err
	}
	var ch MemberChange
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		sc := scope.In(tx)
		p, err := freshAccess(ctx, tx, a)
		if err != nil {
			return err
		}
		if !allows(p, a.Org, authz.MembersManage) {
			return serviceErr(KindForbidden, "forbidden: this needs the %s permission", authz.MembersManage)
		}
		if !holdsAll(p, a.Org, roleSet(r)) {
			return serviceErr(KindForbidden, "forbidden: you cannot give the role %s, which is above your own access or this token's", r)
		}
		acc, old, err := s.target(ctx, tx, sc, account)
		if err != nil {
			return err
		}
		if old == r {
			return nil
		}
		if old == RoleOwner {
			if err := lastOwner(ctx, sc); err != nil {
				return err
			}
		}
		if err := sc.SetMember(ctx, acc.ID, string(r), a.Account); err != nil {
			return err
		}
		// A deployer or viewer may not hold integration tokens.
		if ch.TokensRevoked, ch.SessionsRevoked, err = revokeMember(ctx, tx, sc, acc.ID, r != RoleOwner && r != RoleAdmin); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "member.role", Target: account,
			Data: map[string]any{"role": string(r), "from": string(old), "tokens_revoked": ch.TokensRevoked, "sessions_revoked": ch.SessionsRevoked}})
		return err
	})
	return ch, memberErr("set member role", err)
}

// removeMember removes acc from a's org unless it is the last owner,
// revoking its tokens, sessions and the integration tokens it created, and
// audits action. sc is a's handle, bound to tx.
func (s *Service) removeMember(ctx context.Context, tx *store.Store, sc *store.Scoped, a Actor, account, action string) (MemberChange, error) {
	acc, old, err := s.target(ctx, tx, sc, account)
	if err != nil {
		return MemberChange{}, err
	}
	if old == RoleOwner {
		if err := lastOwner(ctx, sc); err != nil {
			return MemberChange{}, err
		}
	}
	if err := sc.RemoveMember(ctx, acc.ID); err != nil {
		return MemberChange{}, err
	}
	var ch MemberChange
	if ch.TokensRevoked, ch.SessionsRevoked, err = revokeMember(ctx, tx, sc, acc.ID, true); err != nil {
		return MemberChange{}, err
	}
	_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: action, Target: account,
		Data: map[string]any{"role": string(old), "tokens_revoked": ch.TokensRevoked, "sessions_revoked": ch.SessionsRevoked}})
	return ch, err
}

// RemoveMember removes member account from a's org. It needs PermMembers;
// the last owner is not removed. The member's tokens, sessions and the
// integration tokens it created in the org are revoked in the same
// transaction. Audited as member.remove.
func (s *Service) RemoveMember(ctx context.Context, a Actor, account string) (MemberChange, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.MembersManage); err != nil {
		return MemberChange{}, err
	}
	sc, err := s.scope(ctx, a, authz.MembersManage)
	if err != nil {
		return MemberChange{}, err
	}
	var ch MemberChange
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		var err error
		ch, err = s.removeMember(ctx, tx, sc.In(tx), a, account, "member.remove")
		return err
	})
	return ch, memberErr("remove member", err)
}

// LeaveOrg removes the calling account from its org, as RemoveMember does
// but needing only PermRead: anyone may leave, except the last owner.
// Audited as member.leave.
func (s *Service) LeaveOrg(ctx context.Context, a Actor) (MemberChange, error) {
	ctx = a.with(ctx)
	if err := needMember(a); err != nil {
		return MemberChange{}, err
	}
	if a.Account == "" {
		return MemberChange{}, serviceErr(KindForbidden, "forbidden: only an account can leave an organisation")
	}
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return MemberChange{}, err
	}
	var ch MemberChange
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		acc, err := tx.Account(ctx, a.Account)
		if err != nil {
			return err
		}
		ch, err = s.removeMember(ctx, tx, sc.In(tx), a, acc.Name, "member.leave")
		return err
	})
	return ch, memberErr("leave organisation", err)
}

// memberErr passes a ServiceError on and wraps any other.
func memberErr(what string, err error) error {
	var se *ServiceError
	if err == nil || errors.As(err, &se) {
		return err
	}
	return fmt.Errorf("api: %s: %w", what, err)
}

// putInvite stores a new invite through sc (nil for an operator invite,
// which belongs to no organisation) and audits it in auditOrg; the code is
// returned only here, and neither it nor its hash is audited. check (nil
// for none) runs first in the same transaction and may refuse.
func (s *Service) putInvite(ctx context.Context, a Actor, sc *store.Scoped, inv store.Invite, auditOrg, action string, data map[string]any,
	check func(tx *store.Store) error) (string, error) {
	code, err := newToken()
	if err != nil {
		return "", err
	}
	inv.Hash, inv.ExpiresAt = hashToken(code), time.Now().Add(InviteTTL).UTC()
	inv.CreatedBy = a.Account
	if inv.CreatedBy == "" {
		inv.CreatedBy = a.Name
	}
	if h := s.beforeGrantTx.Load(); h != nil {
		(*h)()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		if check != nil {
			if err := check(tx); err != nil {
				return err
			}
		}
		put := func() error { return tx.PutPlatformInvite(ctx, inv) }
		if sc != nil {
			put = func() error { return sc.In(tx).PutInvite(ctx, inv) }
		}
		if err := put(); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: auditOrg, Actor: a.Name, Action: action, Target: auditOrg, Data: data})
		return err
	})
	if err != nil {
		return "", memberErr("create invite", err)
	}
	return code, nil
}

// CreateInvite issues a single-use invite to a's org with role r, valid
// for InviteTTL. Owners and admins may invite, at most to their own role
// and the calling token's perms.
// The code is returned only here (the CLI and UI turn it into a link);
// only its hash is stored. Audited as invite.create with the role and the
// inviter.
func (s *Service) CreateInvite(ctx context.Context, a Actor, r Role) (string, error) {
	if err := refuseAgent(a, "CreateInvite"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	if err := needPerm(a, authz.MembersInvite); err != nil {
		return "", err
	}
	if err := validRole(r); err != nil {
		return "", err
	}
	// The caller's role is read in the invite's own transaction, so a
	// demotion cannot land between the check and the insert.
	check := func(tx *store.Store) error {
		p, err := freshAccess(ctx, tx, a)
		if err != nil {
			return err
		}
		if !allows(p, a.Org, authz.MembersInvite) {
			return serviceErr(KindForbidden, "forbidden: this needs the %s permission", authz.MembersInvite)
		}
		if !holdsAll(p, a.Org, roleSet(r)) {
			return serviceErr(KindForbidden, "forbidden: you cannot invite as %s, which is above your own access or this token's", r)
		}
		return nil
	}
	sc, err := s.scope(ctx, a, authz.MembersInvite)
	if err != nil {
		return "", err
	}
	return s.putInvite(ctx, a, sc, store.Invite{OrgID: a.Org, Role: string(r)}, a.Org, "invite.create",
		map[string]any{"role": string(r), "inviter": a.Name}, check)
}

// CreatePlatformInvite issues a single-use invite that makes an operator
// account, valid for InviteTTL. It needs PermOperator and a reason, checked
// like an account action's and recorded. Audited as invite.platform.create
// in the platform log.
func (s *Service) CreatePlatformInvite(ctx context.Context, a Actor, reason string) (string, error) {
	if err := refuseAgent(a, "CreatePlatformInvite"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return "", err
	}
	if err := checkReason(reason); err != nil {
		return "", err
	}
	data := map[string]any{"inviter": a.Name, "org": a.Org, "reason": reason}
	return s.putInvite(ctx, a, nil, store.Invite{OrgID: "", Operator: true}, platformOrg, "invite.platform.create", data, nil)
}

// CreateToken issues an API token in a's org. A personal token acts as the
// calling account; an integration token belongs to no account and needs
// tokens.manage (an owner's or admin's token with write or admin, or their
// web session). Either is refused, naming the scope, when a scope asks
// for more than the caller's access or the calling token allows. The token
// is returned only here; audited as token.create with its id, name, kind
// and scopes.
func (s *Service) CreateToken(ctx context.Context, a Actor, req TokenRequest) (string, error) {
	if err := refuseAgent(a, "CreateToken"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	if err := needMember(a); err != nil {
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
	if !req.Integration && a.Account == "" {
		return "", serviceErr(KindForbidden,
			"forbidden: a personal token needs an account; run `sheerglassd claim-owner` on the server first, or create an integration token")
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
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return "", err
	}
	if h := s.beforeGrantTx.Load(); h != nil {
		(*h)()
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		// The caller's access is read in the token's own transaction, so a
		// demotion cannot land between the check and the insert.
		p, err := freshAccess(ctx, tx, a)
		if err != nil {
			return err
		}
		if req.Integration && !allows(p, a.Org, authz.TokensManage) {
			return serviceErr(KindForbidden, "forbidden: creating an integration token needs the %s permission", authz.TokensManage)
		}
		for _, sc := range req.Scopes {
			if !holdsAll(p, a.Org, scopeNeeds(sc)) {
				return serviceErr(KindForbidden, "forbidden: scope %q asks for more than your access or this token allows", sc)
			}
		}
		put, err := sc.In(tx).PutAPIToken(ctx, t)
		if err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "token.create", Target: req.Name,
			Data: map[string]any{"id": put.ID, "kind": kind, "scopes": strings.Join(names, ",")}})
		return err
	})
	if err != nil {
		return "", memberErr("create token", err)
	}
	return tok, nil
}

// Tokens lists the caller's own tokens in its org, or, with tokens.manage,
// every token of the org, with the account each acts as and who
// created it. Never a token or its hash.
func (s *Service) Tokens(ctx context.Context, a Actor) ([]TokenView, error) {
	if err := needMember(a); err != nil {
		return nil, err
	}
	manager, err := isManager(ctx, s.st, a)
	if err != nil {
		return nil, fmt.Errorf("api: tokens: %w", err)
	}
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return nil, err
	}
	ts, err := sc.APITokens(ctx)
	if err != nil {
		return nil, fmt.Errorf("api: tokens: %w", err)
	}
	out := []TokenView{}
	names := map[string]string{}
	// name is an account id's account name; created_by may also hold an
	// actor name (owner), shown as it is.
	name := func(id string) string {
		if id == "" {
			return ""
		}
		n, ok := names[id]
		if !ok {
			n = id
			if acc, err := s.st.Account(ctx, id); err == nil {
				n = acc.Name
			}
			names[id] = n
		}
		return n
	}
	for _, t := range ts {
		if t.Kind == kindBox {
			continue // the box's own: sheerglassd box-token replaces it
		}
		if t.Kind == kindAgent {
			continue // an agent's hourly access token: Grants lists the grant
		}
		own := a.Account != "" && t.AccountID == a.Account
		if !own && !manager {
			continue
		}
		out = append(out, TokenView{ID: t.ID, Name: t.Name, Kind: t.Kind, Account: name(t.AccountID),
			CreatedBy: name(t.CreatedBy), Scopes: t.Scopes, CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt, LastUsed: t.LastUsed})
	}
	return out, nil
}

// RevokeToken deletes the token with id in a's org. A member may revoke
// its own tokens; with tokens.manage, any of the org's. Another's token is
// KindNotFound to anyone else. Audited as token.revoke.
func (s *Service) RevokeToken(ctx context.Context, a Actor, id string) error {
	ctx = a.with(ctx)
	scope, err := s.memberScope(ctx, a)
	if err != nil {
		return err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		sc := scope.In(tx)
		t, err := sc.APITokenByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && t.Kind == kindBox) {
			return serviceErr(KindNotFound, "no token %q", id)
		}
		if err != nil {
			return err
		}
		if a.Account == "" || t.AccountID != a.Account {
			manager, err := isManager(ctx, tx, a)
			if err != nil {
				return err
			}
			if !manager {
				return serviceErr(KindNotFound, "no token %q", id)
			}
		}
		if err := sc.DeleteAPIToken(ctx, id); err != nil {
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
	ch, err := s.SetMemberRole(r.Context(), p.as(r.Context()), r.PathValue("account"), req.Role)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) handleRemoveMember(w http.ResponseWriter, r *http.Request, p principal) {
	ch, err := s.RemoveMember(r.Context(), p.as(r.Context()), r.PathValue("account"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) handleLeave(w http.ResponseWriter, r *http.Request, p principal) {
	ch, err := s.LeaveOrg(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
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
	var req AccountReasonRequest
	if !readJSON(w, r, &req) {
		return
	}
	code, err := s.CreatePlatformInvite(r.Context(), p.as(r.Context()), req.Reason)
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
