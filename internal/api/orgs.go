package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/http"
	"slices"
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

// MemberView is a member of an organisation: the account's name and its
// bindings as one line shows them ("owner", "deployer on shop, viewer on
// web"; see accessLine).
type MemberView struct {
	Account string `json:"account"`
	Role    string `json:"role"`
}

// AccessRequest asks for a member's access: a built-in role on the
// organisation (no apps), or on each of the named apps.
type AccessRequest struct {
	Role authz.RoleID `json:"role"`
	Apps []string     `json:"apps,omitzero"` // absent: organisation scope; [] is sent and refused
}

// BindingView is one of a member's bindings: a role on the organisation
// (App "") or on the app named App.
type BindingView struct {
	Account string       `json:"account"`
	Role    authz.RoleID `json:"role"`
	App     string       `json:"app,omitempty"` // "": the organisation
}

// RoleAt is the binding's role as one line shows it: the role, and "on
// <app>" for an app binding.
func (b BindingView) RoleAt() string {
	if b.App == "" {
		return string(b.Role)
	}
	return string(b.Role) + " on " + b.App
}

// RoleView is a built-in role and its permissions.
type RoleView struct {
	ID          authz.RoleID `json:"id"`
	Permissions []string     `json:"permissions"`
}

// TokenRequest asks for a new API token. Expires is how long it lives (0:
// no expiry); on the wire it is whole seconds, expires_seconds.
// Integration makes a token linked to no account. Apps limits it to the
// named apps (nil: every app the token's access reaches); on the wire,
// apps.
type TokenRequest struct {
	Name        string
	Scopes      []Scope
	Integration bool
	Expires     time.Duration
	Apps        []string
}

// tokenRequestWire is TokenRequest as JSON.
type tokenRequestWire struct {
	Name           string   `json:"name"`
	Scopes         []Scope  `json:"scopes"`
	Integration    bool     `json:"integration,omitempty"`
	ExpiresSeconds int64    `json:"expires_seconds,omitempty"`
	Apps           []string `json:"apps,omitzero"` // absent: every app (nil is not sent, so an older box accepts it); [] is sent and refused
}

// MarshalJSON writes Expires as whole seconds (rounded down).
func (r TokenRequest) MarshalJSON() ([]byte, error) {
	return json.Marshal(tokenRequestWire{Name: r.Name, Scopes: r.Scopes, Integration: r.Integration,
		ExpiresSeconds: int64(r.Expires / time.Second), Apps: r.Apps})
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
	*r = TokenRequest{Name: w.Name, Scopes: w.Scopes, Integration: w.Integration, Expires: time.Duration(w.ExpiresSeconds) * time.Second,
		Apps: w.Apps}
	return nil
}

// TokenView is a token as listings show it: its id, never the token or its
// hash. Apps names the apps it is limited to: null for every app; an app
// the caller does not reach is not named.
type TokenView struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Kind      string    `json:"kind"`
	Account   string    `json:"account,omitempty"`
	CreatedBy string    `json:"created_by,omitempty"`
	Scopes    []string  `json:"scopes"`
	Apps      []string  `json:"apps"`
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
	// InviteRequest asks for an invite with a role on the organisation (no
	// apps), or on each of the named apps.
	InviteRequest struct {
		Role authz.RoleID `json:"role"`
		Apps []string     `json:"apps,omitzero"` // absent: organisation scope; [] is sent and refused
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

// checkNewOrg refuses a new organisation for its slug, or its name ("" for
// the slug).
func checkNewOrg(slug, name string) error {
	if !identity.ValidSlug(slug) {
		return serviceErr(KindInvalid, "invalid organisation slug %q: lowercase letters, digits and dashes", slug)
	}
	if name == "" {
		return nil
	}
	return checkName("organisation", name, true)
}

var errDefaultOrgStays = serviceErr(KindConflict, "the server's default organisation cannot be deleted")

// CreateOrg creates an organisation with slug and name (the slug when
// empty); the calling account becomes its owner (one org-scope owner
// binding). It needs org.write in the caller's org; an agent's call is
// held for the person's approval (RiskRules). The account-less legacy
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
	if err := checkNewOrg(slug, name); err != nil {
		return OrgView{}, err
	}
	if name == "" {
		name = slug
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

// refuseWithApps refuses to delete sc's organisation while it has an app,
// deployed or not, and names them: their secrets would go with it.
func refuseWithApps(ctx context.Context, sc *store.Scoped) error {
	deployed, err := specApps(ctx, sc)
	if err != nil {
		return err
	}
	never, err := undeployedApps(ctx, sc, deployed)
	if err != nil {
		return err
	}
	if len(deployed)+len(never) == 0 {
		return nil
	}
	msg := "the organisation still has " + plural(len(deployed)+len(never), "app")
	if len(deployed) > 0 {
		msg += "; deployed: " + strings.Join(deployed, ", ") + " (an operator can move one to another organisation: sheerglass apps move)"
	}
	if len(never) > 0 {
		msg += "; never deployed: " + strings.Join(never, ", ") + " (remove each on its page, under Actions, or with sheerglass apps remove <app>)"
	}
	return serviceErr(KindConflict, "%s", msg)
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
		return errDefaultOrgStays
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
		if err := refuseWithApps(ctx, sc.In(tx)); err != nil {
			return err
		}
		// A node held alone would lose its control plane; a node shared
		// with other organisations (never named here) is taken away by an
		// operator's revoke.
		nodes, err := tx.Nodes(ctx, a.Org)
		if err != nil {
			return err
		}
		// Every grant counts (NodeCount), a grant whose node row is gone
		// too: what is not shared is held alone.
		total, err := tx.NodeCount(ctx, a.Org)
		if err != nil {
			return err
		}
		var shared []string
		for _, nd := range nodes {
			gs, err := tx.NodeGrants(ctx, nd.ID)
			if err != nil {
				return err
			}
			if len(gs) > 1 {
				shared = append(shared, nd.Name)
			}
		}
		alone := total - len(shared)
		var why []string
		if alone > 0 {
			why = append(why, fmt.Sprintf("the organisation still has %s; their agents would lose their control plane", plural(alone, "node")))
		}
		for _, name := range shared {
			why = append(why, fmt.Sprintf("the organisation still uses node %s, which it shares with other organisations; an operator takes it away with sheerglass platform nodes revoke %s %s", name, name, o.Slug))
		}
		if len(why) > 0 {
			return serviceErr(KindConflict, "%s", strings.Join(why, "; "))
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

// Members lists the bindings of a's org's members, one per binding, by
// account name: every member's to a principal holding org.read at
// organisation scope, and otherwise only the caller's own (an app-scoped
// member sees neither the member list nor apps outside its scope).
func (s *Service) Members(ctx context.Context, a Actor) ([]BindingView, error) {
	if err := needMember(a); err != nil {
		return nil, err
	}
	if a.Holds(authz.OrgRead) {
		sc, err := s.scope(ctx, a, authz.OrgRead)
		if err != nil {
			return nil, err
		}
		names, err := appNames(ctx, sc)
		if err != nil {
			return nil, fmt.Errorf("api: members: %w", err)
		}
		ms, err := sc.Members(ctx)
		if err != nil {
			return nil, fmt.Errorf("api: members: %w", err)
		}
		out := []BindingView{}
		for _, m := range ms {
			acc, err := s.st.Account(ctx, m.AccountID)
			if err != nil {
				return nil, fmt.Errorf("api: members: %w", err)
			}
			bs, err := sc.Bindings(ctx, m.AccountID)
			if err != nil {
				return nil, fmt.Errorf("api: members: %w", err)
			}
			out = append(out, bindingViews(acc.Name, bs, names, func(string) bool { return true })...)
		}
		sortBindingViews(out)
		return out, nil
	}
	out := []BindingView{}
	if a.Account == "" {
		return out, nil // an integration token is no member
	}
	sc, err := s.scope(ctx, a, authz.AppRead)
	if err != nil {
		return nil, err
	}
	names, err := appNames(ctx, sc)
	if err != nil {
		return nil, fmt.Errorf("api: members: %w", err)
	}
	bs, err := sc.Bindings(ctx, a.Account)
	if err != nil {
		return nil, fmt.Errorf("api: members: %w", err)
	}
	// Only the apps the caller reaches now: never the name of one outside
	// its scope, even one of its own bindings a token keeps it from.
	reached := func(id string) bool { return reaches(a.Access, a.Org, id) }
	out = bindingViews(a.Name, bs, names, reached)
	sortBindingViews(out)
	return out, nil
}

// appNames maps the ids of sc's apps to their names.
func appNames(ctx context.Context, sc *store.Scoped) (map[string]string, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	names := make(map[string]string, len(apps))
	for _, ap := range apps {
		names[ap.ID] = ap.Name
	}
	return names, nil
}

// bindingViews are account's bindings as the API shows them. An app
// binding shows only when show allows its app and names has the app (an
// app of the handle); an organisation binding always.
func bindingViews(account string, bs []store.RoleBinding, names map[string]string, show func(id string) bool) []BindingView {
	var out []BindingView
	for _, b := range bs {
		switch b.ScopeKind {
		case store.ScopeKindOrg:
			out = append(out, BindingView{Account: account, Role: authz.RoleID(b.RoleID)})
		case store.ScopeKindApp:
			if name, ok := names[b.ScopeID]; ok && show(b.ScopeID) {
				out = append(out, BindingView{Account: account, Role: authz.RoleID(b.RoleID), App: name})
			}
		}
	}
	return out
}

// accessLine is a member's bindings as one line shows them: the
// organisation's role first, then each app's as "<role> on <app>", joined
// by ", " ("owner", "deployer on shop"). An app binding whose app names
// lacks is left out.
func accessLine(bs []store.RoleBinding, names map[string]string) string {
	vs := bindingViews("", bs, names, func(string) bool { return true })
	sortBindingViews(vs)
	parts := make([]string, len(vs))
	for i, v := range vs {
		parts[i] = v.RoleAt()
	}
	return strings.Join(parts, ", ")
}

// sortBindingViews orders views by account, the organisation first, then
// by app name.
func sortBindingViews(vs []BindingView) {
	slices.SortStableFunc(vs, func(x, y BindingView) int {
		if c := strings.Compare(x.Account, y.Account); c != 0 {
			return c
		}
		return strings.Compare(x.App, y.App)
	})
}

// Roles lists the built-in roles, most powerful first, with their
// permissions. Any member may read them.
func (s *Service) Roles(ctx context.Context, a Actor) ([]RoleView, error) {
	if err := needMember(a); err != nil {
		return nil, err
	}
	out := []RoleView{}
	for _, r := range []Role{RoleOwner, RoleAdmin, RoleDeployer, RoleViewer} {
		out = append(out, RoleView{ID: r, Permissions: roleSet(r).Names()})
	}
	return out, nil
}

// target is the member named account in sc's org with its membership and
// bindings; KindNotFound if there is no such account or it is not a
// member.
func (s *Service) target(ctx context.Context, tx *store.Store, sc *store.Scoped, account string) (store.Account, store.Member, []store.RoleBinding, error) {
	notMember := serviceErr(KindNotFound, "%q is not a member of this organisation", account)
	acc, err := tx.AccountByName(ctx, account)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, store.Member{}, nil, notMember
	}
	if err != nil {
		return store.Account{}, store.Member{}, nil, err
	}
	m, err := sc.Member(ctx, acc.ID)
	if errors.Is(err, store.ErrNotFound) {
		return store.Account{}, store.Member{}, nil, notMember
	}
	if err != nil {
		return store.Account{}, store.Member{}, nil, err
	}
	bs, err := sc.Bindings(ctx, acc.ID)
	if err != nil {
		return store.Account{}, store.Member{}, nil, err
	}
	return acc, m, bs, nil
}

// ownsOrg reports whether bs hold the built-in owner role at organisation
// scope.
func ownsOrg(bs []store.RoleBinding) bool {
	return slices.ContainsFunc(bs, func(b store.RoleBinding) bool {
		return b.ScopeKind == store.ScopeKindOrg && b.RoleID == string(RoleOwner)
	})
}

// managesTokens reports whether bs hold tokens.manage at organisation
// scope: who may keep the integration tokens they created.
func managesTokens(bs []store.RoleBinding) bool {
	return slices.ContainsFunc(bs, func(b store.RoleBinding) bool {
		return b.ScopeKind == store.ScopeKindOrg && roleSet(Role(b.RoleID)).Has(authz.TokensManage)
	})
}

// lastOwner refuses taking the owner role at organisation scope from the
// org's only member holding it.
func lastOwner(ctx context.Context, sc *store.Scoped) error {
	ms, err := sc.Members(ctx)
	if err != nil {
		return err
	}
	owners := 0
	for _, m := range ms {
		bs, err := sc.Bindings(ctx, m.AccountID)
		if err != nil {
			return err
		}
		if ownsOrg(bs) {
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
	// InvitesRevoked are the open invites the member made that its access
	// no longer lets it make.
	InvitesRevoked int `json:"invites_revoked"`
}

// actorBy is who a binding or an invite is made by: the acting account,
// or the actor's name when it has none (the legacy owner token).
func actorBy(a Actor) string {
	if a.Account != "" {
		return a.Account
	}
	return a.Name
}

// errNoApps refuses a role, or an invite, limited to an empty list of
// apps: no app at all, never the organisation.
var errNoApps = &ServiceError{Kind: KindInvalid, Message: "a role limited to apps needs at least one app"}

// resolveApps returns the ids of the apps called names, without repeats,
// for a granting access on them. An unknown app, and one a does not reach,
// is KindNotFound `app "<name>" not found`, so a refusal never tells one
// from the other. A principal that is no member of the organisation is
// refused perm first: it reaches no app and has nothing to be hidden from.
// The row a refused first deploy left under a former name is no app to give
// access on (oldName); only taking access away (RemoveMemberAccess, which
// asks appsByName itself) still reaches it.
func (s *Service) resolveApps(ctx context.Context, st *store.Store, a Actor, perm authz.Permission, names []string) (ids, kept []string, err error) {
	if ids, kept, err = appsByName(ctx, st, a, perm, names); err != nil {
		return nil, nil, err
	}
	for _, n := range kept {
		if err := s.oldName(ctx, st, a, n); err != nil {
			return nil, nil, err
		}
	}
	return ids, kept, nil
}

// appsByName is resolveApps for any row, a left-over one too.
func appsByName(ctx context.Context, st *store.Store, a Actor, perm authz.Permission, names []string) (ids, kept []string, err error) {
	if len(names) == 0 {
		return nil, nil, nil
	}
	if !a.Access.Member() || a.Access.Org != a.Org {
		if err := needPerm(a, perm); err != nil {
			return nil, nil, err
		}
	}
	for _, n := range names {
		if strings.TrimSpace(n) == "" {
			return nil, nil, serviceErr(KindInvalid, "an app name is empty")
		}
		if slices.Contains(kept, n) {
			continue
		}
		id, err := st.AppIDByName(ctx, a.Org, n)
		if errors.Is(err, store.ErrNotFound) || (err == nil && !reaches(a.Access, a.Org, id)) {
			return nil, nil, appNotFound(n)
		}
		if err != nil {
			return nil, nil, fmt.Errorf("api: look up an app: %w", err)
		}
		ids, kept = append(ids, id), append(kept, n)
	}
	return ids, kept, nil
}

// grantable refuses p giving role r at each scope: the organisation when
// ids is empty, else each app of ids (names are their names, for the
// refusal). A granter needs every permission of r at the scope it gives r
// at; at an app, r's organisation-only permissions do not apply (an app
// binding never satisfies them), so they are not asked. what is the verb
// of the refusal ("give the role", "invite as").
func grantable(ctx context.Context, p authz.Principal, org string, r Role, ids, names []string, what string) error {
	missing := func(app string) []string {
		var miss []string
		for _, perm := range authz.All() {
			if !roleSet(r).Has(perm) || app != "" && perm.OrgOnly() {
				continue
			}
			if !authorizer.Can(ctx, authz.Request{Principal: p, Permission: perm, Org: org, App: app}).Allow {
				miss = append(miss, string(perm))
			}
		}
		return miss
	}
	refuse := func(where string, miss []string) error {
		noun := "permission"
		if len(miss) > 1 {
			noun = "permissions"
		}
		return serviceErr(KindForbidden, "forbidden: you cannot %s %s%s: it needs the %s %s, which your access or this token lacks",
			what, r, where, strings.Join(miss, ", "), noun)
	}
	if len(ids) == 0 {
		if miss := missing(""); len(miss) > 0 {
			return refuse("", miss)
		}
		return nil
	}
	for i, id := range ids {
		if miss := missing(id); len(miss) > 0 {
			return refuse(fmt.Sprintf(" on %s", names[i]), miss)
		}
	}
	return nil
}

// withAccess is bs with role r given at the organisation (ids empty:
// replacing the organisation binding) or on each app of ids (replacing the
// binding on that app); every other binding is kept as it is.
func withAccess(bs []store.RoleBinding, r Role, ids []string, by string) []store.RoleBinding {
	var out []store.RoleBinding
	for _, b := range bs {
		switch {
		case len(ids) == 0 && b.ScopeKind == store.ScopeKindOrg:
		case len(ids) > 0 && b.ScopeKind == store.ScopeKindApp && slices.Contains(ids, b.ScopeID):
		default:
			out = append(out, b)
		}
	}
	if len(ids) == 0 {
		return append(out, store.RoleBinding{RoleID: string(r), ScopeKind: store.ScopeKindOrg, CreatedBy: by})
	}
	for _, id := range ids {
		out = append(out, store.RoleBinding{RoleID: string(r), ScopeKind: store.ScopeKindApp, ScopeID: id, CreatedBy: by})
	}
	return out
}

// sameBindings reports whether x and y bind the same roles at the same
// scopes.
func sameBindings(x, y []store.RoleBinding) bool {
	key := func(bs []store.RoleBinding) []string {
		out := make([]string, len(bs))
		for i, b := range bs {
			out[i] = b.RoleID + "\x00" + b.ScopeKind + "\x00" + b.ScopeID
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(key(x), key(y))
}

// changeAccess writes acc's new bindings bs in sc's org (sc bound to tx),
// unless they are the old ones: the last organisation owner is never
// removed or narrowed; the member's tokens and sessions in the org are
// revoked, and the integration tokens it created when bs leave it without
// tokens.manage. It reports whether anything changed.
func changeAccess(ctx context.Context, tx *store.Store, sc *store.Scoped, acc store.Account, old, bs []store.RoleBinding) (MemberChange, bool, error) {
	if sameBindings(old, bs) {
		return MemberChange{}, false, nil
	}
	if ownsOrg(old) && !ownsOrg(bs) {
		if err := lastOwner(ctx, sc); err != nil {
			return MemberChange{}, false, err
		}
	}
	if err := sc.SetBindings(ctx, acc.ID, bs); err != nil {
		return MemberChange{}, false, err
	}
	var ch MemberChange
	var err error
	if ch.TokensRevoked, ch.SessionsRevoked, err = revokeMember(ctx, tx, sc, acc.ID, !managesTokens(bs)); err != nil {
		return MemberChange{}, false, err
	}
	p := principalOf(sc.Org(), acc.ID, bs)
	ch.InvitesRevoked, err = voidInvites(ctx, sc, acc.ID, &p, time.Now())
	return ch, true, err
}

// SetMemberAccess gives member account role req.Role: on the organisation
// when req.Apps is empty (replacing its organisation binding), else on
// each named app (replacing its binding there); its other bindings stay.
// It needs members.manage at organisation scope. An app the caller does
// not reach answers as an unknown one. No one is given a role at a scope
// where the caller (and the calling token) lacks one of its permissions,
// and the last organisation owner is not narrowed. The member's tokens and
// sessions in the org are revoked in the same transaction, and so are the
// integration tokens it created when it is left without tokens.manage.
// Audited as member.access with the role and the apps (by name).
func (s *Service) SetMemberAccess(ctx context.Context, a Actor, account string, req AccessRequest) (MemberChange, error) {
	ctx = a.with(ctx)
	if err := validRole(req.Role); err != nil {
		return MemberChange{}, err
	}
	if req.Apps != nil && len(req.Apps) == 0 {
		// An empty list is no app at all, never the organisation.
		return MemberChange{}, errNoApps
	}
	ids, names, err := s.resolveApps(ctx, s.st, a, authz.MembersManage, req.Apps)
	if err != nil {
		return MemberChange{}, s.orOldNames(ctx, a, req.Apps, err)
	}
	if err := needPerm(a, authz.MembersManage); err != nil {
		return MemberChange{}, err
	}
	if readsSecrets(roleSet(req.Role)) {
		// The member would read the values (needProof).
		if err := s.needProof(ctx, a); err != nil {
			return MemberChange{}, err
		}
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
		if err := grantable(ctx, p, a.Org, req.Role, ids, names, "give the role"); err != nil {
			return err
		}
		acc, _, old, err := s.target(ctx, tx, sc, account)
		if err != nil {
			return err
		}
		all, err := appNames(ctx, sc)
		if err != nil {
			return err
		}
		from := accessLine(old, all)
		var changed bool
		if ch, changed, err = changeAccess(ctx, tx, sc, acc, old, withAccess(old, req.Role, ids, actorBy(a))); err != nil || !changed {
			return err
		}
		apps := names
		if apps == nil {
			apps = []string{}
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "member.access", Target: account,
			Data: map[string]any{"role": string(req.Role), "apps": apps, "from": from,
				"tokens_revoked": ch.TokensRevoked, "sessions_revoked": ch.SessionsRevoked}})
		return err
	})
	return ch, memberErr("set member access", err)
}

// RemoveMemberAccess removes member account's binding on the app called
// app, or its organisation binding when app is "". It needs
// members.manage at organisation scope; an app the caller does not reach
// answers as an unknown one. The member's last binding is not removed
// (members remove does that), nor the last organisation owner's. The
// member's tokens and sessions in the org are revoked as SetMemberAccess
// revokes them. Audited as member.unset with the role and the app.
func (s *Service) RemoveMemberAccess(ctx context.Context, a Actor, account, app string) (MemberChange, error) {
	ctx = a.with(ctx)
	var appNames []string
	if app != "" {
		appNames = []string{app}
	}
	ids, _, err := appsByName(ctx, s.st, a, authz.MembersManage, appNames)
	if err != nil {
		return MemberChange{}, s.orOldNames(ctx, a, appNames, err)
	}
	if err := needPerm(a, authz.MembersManage); err != nil {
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
		acc, _, old, err := s.target(ctx, tx, sc, account)
		if err != nil {
			return err
		}
		var kept []store.RoleBinding
		var removed []string
		for _, b := range old {
			if (len(ids) == 0 && b.ScopeKind == store.ScopeKindOrg) || (len(ids) > 0 && b.ScopeKind == store.ScopeKindApp && b.ScopeID == ids[0]) {
				removed = append(removed, b.RoleID)
				continue
			}
			kept = append(kept, b)
		}
		where := "the organisation"
		if app != "" {
			where = "app " + app
		}
		switch {
		case len(removed) == 0:
			return serviceErr(KindNotFound, "%q has no access to %s", account, where)
		case len(kept) == 0:
			return serviceErr(KindConflict, "this is %q's last access to the organisation; use members remove", account)
		}
		if ch, _, err = changeAccess(ctx, tx, sc, acc, old, kept); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "member.unset", Target: account,
			Data: map[string]any{"role": strings.Join(removed, ","), "app": app,
				"tokens_revoked": ch.TokensRevoked, "sessions_revoked": ch.SessionsRevoked}})
		return err
	})
	return ch, memberErr("remove member access", err)
}

// removeMember removes acc from a's org unless it is the last owner,
// revoking its tokens, sessions and the integration tokens it created, and
// audits action, with extra (nil for none: a move's) added to the entry's
// data. sc is a's handle, bound to tx.
func (s *Service) removeMember(ctx context.Context, tx *store.Store, sc *store.Scoped, a Actor, account, action string, extra map[string]any) (MemberChange, error) {
	acc, _, bs, err := s.target(ctx, tx, sc, account)
	if err != nil {
		return MemberChange{}, err
	}
	names, err := appNames(ctx, sc)
	if err != nil {
		return MemberChange{}, err
	}
	if ownsOrg(bs) {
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
	if ch.InvitesRevoked, err = voidInvites(ctx, sc, acc.ID, nil, time.Now()); err != nil {
		return MemberChange{}, err
	}
	_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: action, Target: account,
		Data: withData(map[string]any{"role": accessLine(bs, names), "tokens_revoked": ch.TokensRevoked, "sessions_revoked": ch.SessionsRevoked}, extra)})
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
		ch, err = s.removeMember(ctx, tx, sc.In(tx), a, account, "member.remove", nil)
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
		ch, err = s.removeMember(ctx, tx, sc.In(tx), a, acc.Name, "member.leave", nil)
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
		if err := credentialLive(ctx, tx, a); err != nil {
			return err
		}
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

// credentialLive refuses, in tx, a caller whose session or token ended
// since its request was let in: an account's recovery (a password changed,
// an authenticator reset, every session ended) revokes its invites once, and
// an invite under way must not be stored after that.
func credentialLive(ctx context.Context, tx *store.Store, a Actor) error {
	if a.SessionHash != "" {
		if _, err := tx.SessionByHash(ctx, a.SessionHash); errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindForbidden, "forbidden: this session has ended")
		} else if err != nil {
			return err
		}
	}
	if a.TokenHash != "" {
		if _, err := tx.APIToken(ctx, a.TokenHash); errors.Is(err, store.ErrNotFound) {
			return serviceErr(KindForbidden, "forbidden: this token has ended")
		} else if err != nil {
			return err
		}
	}
	return nil
}

// CreateInvite issues a single-use invite to a's org with role req.Role,
// on the organisation (no apps) or on each named app, valid for InviteTTL.
// It needs members.invite at organisation scope; an app the caller does
// not reach answers as an unknown one, and no one is invited to a role at
// a scope where the caller (and the calling token) lacks one of its
// permissions. The code is returned only here (the CLI and UI turn it into
// a link); only its hash is stored. Audited as invite.create with the
// role, the apps (by name) and the inviter.
func (s *Service) CreateInvite(ctx context.Context, a Actor, req InviteRequest) (string, error) {
	if err := refuseAgent(a, "CreateInvite"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	r := req.Role
	if req.Apps != nil && len(req.Apps) == 0 {
		// An empty list is no app at all, never the organisation.
		return "", errNoApps
	}
	ids, names, err := s.resolveApps(ctx, s.st, a, authz.MembersInvite, req.Apps)
	if err != nil {
		return "", s.orOldNames(ctx, a, req.Apps, err)
	}
	if err := needPerm(a, authz.MembersInvite); err != nil {
		return "", err
	}
	if err := validRole(r); err != nil {
		return "", err
	}
	if readsSecrets(roleSet(r)) {
		// Whoever accepts it reads the values (needProof).
		if err := s.needProof(ctx, a); err != nil {
			return "", err
		}
	}
	// The caller's access is read in the invite's own transaction, so a
	// demotion cannot land between the check and the insert.
	check := func(tx *store.Store) error {
		p, err := freshAccess(ctx, tx, a)
		if err != nil {
			return err
		}
		if !allows(p, a.Org, authz.MembersInvite) {
			return serviceErr(KindForbidden, "forbidden: this needs the %s permission", authz.MembersInvite)
		}
		return grantable(ctx, p, a.Org, r, ids, names, "invite as")
	}
	sc, err := s.scope(ctx, a, authz.MembersInvite)
	if err != nil {
		return "", err
	}
	data := map[string]any{"role": string(r), "inviter": a.Name}
	if len(names) > 0 {
		data["apps"] = names
	}
	// No apps is the organisation: a nil limit, never an empty one.
	return s.putInvite(ctx, a, sc, store.Invite{OrgID: a.Org, Role: string(r), Apps: ids}, a.Org, "invite.create", data, check)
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
	// An operator reaches the platform secrets (needProof).
	if err := s.needProof(ctx, a); err != nil {
		return "", err
	}
	data := map[string]any{"inviter": a.Name, "org": a.Org, "reason": reason}
	return s.putInvite(ctx, a, nil, store.Invite{OrgID: "", Operator: true}, platformOrg, "invite.platform.create", data,
		func(tx *store.Store) error { return freshOperator(ctx, tx, a) })
}

// outlivesNoParent refuses a token that would expire after (or never, when
// expires is zero) the token a calls with: a token never makes one that
// outlives it. A sign-in's own token (sheerglass login) and a web session
// are the person, signed in: what they make may last as long as they ask.
func outlivesNoParent(ctx context.Context, tx *store.Store, a Actor, expires time.Time) error {
	if a.TokenHash == "" {
		return nil
	}
	parent, err := tx.APIToken(ctx, a.TokenHash)
	if err != nil {
		return err
	}
	if parent.ExpiresAt.IsZero() || strings.HasPrefix(parent.Name, signInPrefix) && parent.Kind == kindPersonal {
		return nil
	}
	if expires.IsZero() || expires.After(parent.ExpiresAt) {
		return serviceErr(KindForbidden, "forbidden: this token expires %s, and a token it makes can't outlive it: ask for an expiry before then, or make it signed in (sheerglass login, or the Tokens page)",
			parent.ExpiresAt.UTC().Format(time.RFC3339))
	}
	return nil
}

// CreateToken issues an API token in a's org. A personal token acts as the
// calling account; an integration token belongs to no account and needs
// tokens.manage (an owner's or admin's token with write or admin, or their
// web session). Apps limits it to those apps (stored by id): an app the
// caller does not reach now is refused as an unknown one, naming it. A
// scope that asks for more than the caller's access, or the calling token,
// allows (on each of the apps, when it is limited to apps) is refused,
// naming the scope. The token is returned only here; audited as
// token.create with its id, name, kind, scopes and apps.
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
	if strings.HasPrefix(req.Name, signInPrefix) {
		// Only a sign-in's token is named so: it may switch organisation.
		return "", serviceErr(KindInvalid, "a token's name may not begin with %q: that is a sign-in's", signInPrefix)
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
	if req.Apps != nil && len(req.Apps) == 0 {
		// An empty list is no app at all, never every app.
		return "", serviceErr(KindInvalid, "a token limited to apps needs at least one app")
	}
	kind := kindPersonal
	if req.Integration {
		kind = kindIntegration
	}
	if !req.Integration && a.Account == "" {
		return "", serviceErr(KindForbidden,
			"forbidden: a personal token needs an account; run `sheerglassd claim-owner` on the server first, or create an integration token")
	}
	if tokenNeedsProof(req.Scopes) {
		// The token would read the values, or a webhook's signing secret,
		// on its own (needProof).
		if err := s.needProof(ctx, a); err != nil {
			return "", err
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
		if err := outlivesNoParent(ctx, tx, a, t.ExpiresAt); err != nil {
			return err
		}
		// The session or token that asks is still there: an account's
		// recovery, which ends both and the account's tokens once, may have
		// committed since the checks above, and a token stored after it
		// would outlive it (as an invite would: CreateInvite).
		if err := credentialLive(ctx, tx, a); err != nil {
			return err
		}
		// The apps, by the caller's access now: one it does not reach
		// answers as an unknown one.
		now := a
		now.Access = p
		ids, apps, err := s.resolveApps(ctx, tx, now, authz.AppRead, req.Apps)
		if err != nil {
			return err
		}
		for _, sc := range req.Scopes {
			if !holdsAllOn(ctx, p, a.Org, scopeNeeds(sc), ids) {
				return serviceErr(KindForbidden, "forbidden: scope %q asks for more than your access or this token allows", sc)
			}
		}
		t.Apps = ids
		put, err := sc.In(tx).PutAPIToken(ctx, t)
		if err != nil {
			return err
		}
		data := map[string]any{"id": put.ID, "kind": kind, "scopes": strings.Join(names, ",")}
		if ids != nil {
			data["apps"] = strings.Join(apps, ",")
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "token.create", Target: req.Name, Data: data})
		return err
	})
	if err != nil {
		return "", memberErr("create token", s.orOldNames(ctx, a, req.Apps, err))
	}
	return tok, nil
}

// TokenChoices is what a new-token form offers its caller: the scopes it
// may put on a token and, for a caller holding none of them at
// organisation scope (a member whose roles are on apps), the apps it
// reaches, to which its token is limited, as `tokens create --app` names
// them. Apps is nil when the token may cover every app.
type TokenChoices struct {
	Scopes []Scope
	Apps   []string
}

// tokenFormScopes are the scopes a new-token form may offer, in order.
var tokenFormScopes = []Scope{ScopeRead, ScopeDeploy, ScopeWrite, ScopeSecrets, ScopeDBRead, ScopeAdmin}

// TokenChoices answers what a's new-token form offers (TokenChoices).
// The scopes held at organisation scope come first: a caller holding any
// is offered those, for every app. Otherwise the apps are those a reaches
// and the scopes those it holds on every one of them (their organisation
// permissions aside, which a token limited to apps never uses), so
// CreateToken with those apps accepts each. The service checks the token
// again when it is made.
func (s *Service) TokenChoices(ctx context.Context, a Actor) (TokenChoices, error) {
	if err := needMember(a); err != nil {
		return TokenChoices{}, err
	}
	var out TokenChoices
	for _, sc := range tokenFormScopes {
		if a.HoldsAll(scopeNeeds(sc)) {
			out.Scopes = append(out.Scopes, sc)
		}
	}
	if len(out.Scopes) > 0 {
		return out, nil
	}
	sc, err := s.memberScope(ctx, a)
	if err != nil {
		return TokenChoices{}, err
	}
	apps, err := sc.Apps(ctx)
	if err != nil {
		return TokenChoices{}, fmt.Errorf("api: token choices: %w", err)
	}
	var ids []string
	out.Apps = []string{}
	for _, ap := range apps {
		if strings.HasPrefix(ap.Name, "_") || !reaches(a.Access, a.Org, ap.ID) {
			continue
		}
		ids, out.Apps = append(ids, ap.ID), append(out.Apps, ap.Name)
	}
	if len(ids) == 0 {
		return TokenChoices{Apps: []string{}}, nil
	}
	for _, scope := range tokenFormScopes {
		if holdsAllOn(ctx, a.Access, a.Org, scopeNeeds(scope), ids) {
			out.Scopes = append(out.Scopes, scope)
		}
	}
	return out, nil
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
	appNames, err := appNamesIn(ctx, sc)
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
			CreatedBy: name(t.CreatedBy), Scopes: t.Scopes, Apps: appNames(t.Apps), CreatedAt: t.CreatedAt, ExpiresAt: t.ExpiresAt,
			LastUsed: t.LastUsed})
	}
	return out, nil
}

// appNamesIn returns a function that names a limit's app ids by the apps
// sc reaches: nil (every app) stays nil, and an id outside sc is left out,
// so a listing never names an app outside the caller's scope; what is
// left of a limit is never nil, so it never reads as every app.
func appNamesIn(ctx context.Context, sc *store.Scoped) (func(ids []string) []string, error) {
	as, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]string, len(as))
	for _, a := range as {
		byID[a.ID] = a.Name
	}
	return func(ids []string) []string {
		if ids == nil {
			return nil
		}
		out := []string{}
		for _, id := range ids {
			if n, ok := byID[id]; ok {
				out = append(out, n)
			}
		}
		slices.Sort(out)
		return out
	}, nil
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
	var req AccessRequest
	if !readJSON(w, r, &req) {
		return
	}
	ch, err := s.SetMemberAccess(r.Context(), p.as(r.Context()), r.PathValue("account"), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

// handleRemoveAccess answers DELETE /v1/org/members/{account}/access: the
// binding on ?app=, or the organisation binding without it.
func (s *Server) handleRemoveAccess(w http.ResponseWriter, r *http.Request, p principal) {
	ch, err := s.RemoveMemberAccess(r.Context(), p.as(r.Context()), r.PathValue("account"), r.URL.Query().Get("app"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) handleRoles(w http.ResponseWriter, r *http.Request, p principal) {
	rs, err := s.Roles(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rs)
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
	code, err := s.CreateInvite(r.Context(), p.as(r.Context()), req)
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
