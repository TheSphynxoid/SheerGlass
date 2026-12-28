package api

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Who may do what: a principal's access (authz.Principal) is loaded once
// per request, from its account's role bindings and what narrows it (a
// token's or agent grant's scopes and apps), and every check, route or
// service method, asks authz through can.

// Role is a member's role in an organisation: a built-in role's id.
type Role = authz.RoleID

// The built-in roles.
const (
	RoleOwner    = authz.Owner
	RoleAdmin    = authz.Admin
	RoleDeployer = authz.Deployer
	RoleViewer   = authz.Viewer
)

// Scope limits what an API token or agent grant may do.
type Scope string

const (
	ScopeRead    Scope = "read"
	ScopeDeploy  Scope = "deploy"
	ScopeWrite   Scope = "write"
	ScopeSecrets Scope = "secrets"
	// ScopeDBRead carries read and db.read: read-only queries of an app's
	// database, as a role that can only read (v0.20.6).
	ScopeDBRead Scope = "db.read"
	ScopeBuilds Scope = "builds" // carries no permission until milestone C
	ScopeAdmin  Scope = "admin"
)

// ParseScopes validates scope names. The error names the unknown scope;
// scopes are not secrets.
func ParseScopes(s []string) ([]Scope, error) {
	out := make([]Scope, 0, len(s))
	for _, v := range s {
		sc := Scope(v)
		switch sc {
		case ScopeRead, ScopeDeploy, ScopeWrite, ScopeSecrets, ScopeDBRead, ScopeBuilds, ScopeAdmin:
			out = append(out, sc)
		default:
			return nil, fmt.Errorf("unknown scope %q", v)
		}
	}
	return out, nil
}

// scopeNames are sc's names.
func scopeNames(sc []Scope) []string {
	out := make([]string, len(sc))
	for i, s := range sc {
		out[i] = string(s)
	}
	return out
}

// scopeLimit is the narrowing of a token or agent grant with scopes and
// apps (nil: every app).
func scopeLimit(scopes []Scope, integration bool, apps []string) authz.Limit {
	return authz.Limit{Perms: authz.ScopeSet(scopeNames(scopes), integration), Apps: apps}
}

// scopeNeeds is the least a holder of scope sc must hold to give it to a
// token or a grant: its permissions, except that admin asks for an
// admin's (an owner's admin token then carries the owner's).
func scopeNeeds(sc Scope) authz.Set {
	switch sc {
	case ScopeAdmin:
		s, _ := authz.BuiltinRole(RoleAdmin)
		return s
	case ScopeRead:
		// A viewer's sign-in carries read, which it holds without logs.
		return roleSet(RoleViewer)
	}
	return authz.ScopeSet([]string{string(sc)}, false)
}

// roleSet is the permissions of built-in role r; none for any other id.
func roleSet(r Role) authz.Set {
	s, _ := authz.BuiltinRole(r)
	return s
}

// authorizer answers every check.
var authorizer = authz.Builtin()

// errNotMember is loadAccess's refusal of an account with no membership
// row in the organisation: it holds nothing there, whatever bindings
// remain.
var errNotMember = errors.New("api: not a member of the organisation")

// loadAccess is account's access in org: its role bindings there, narrowed
// by limits. Without a membership row it is errNotMember: a binding with no
// membership grants nothing (fail closed). Loaded per request, never
// cached across requests.
func (s *Service) loadAccess(ctx context.Context, org, account string, limits ...authz.Limit) (authz.Principal, error) {
	return loadAccessIn(ctx, s.st, org, account, limits...)
}

// loadAccessIn is loadAccess over st (a transaction's, so a check and the
// write it guards see the same bindings).
func loadAccessIn(ctx context.Context, st *store.Store, org, account string, limits ...authz.Limit) (authz.Principal, error) {
	if org == "" || account == "" {
		return authz.Principal{}, errNotMember
	}
	// The principal's own records, before it has a scope: a handle on no
	// app reaches them (members and role_bindings are the organisation's).
	own := st.For(store.NewScope(org, store.AppSet{}))
	if _, err := own.Member(ctx, account); errors.Is(err, store.ErrNotFound) {
		return authz.Principal{}, errNotMember
	} else if err != nil {
		return authz.Principal{}, err
	}
	bs, err := own.Bindings(ctx, account)
	if err != nil {
		return authz.Principal{}, fmt.Errorf("api: bindings: %w", err)
	}
	p := authz.Principal{Org: org, Account: account, Limits: limits}
	for _, b := range bs {
		if b.PrincipalKind != store.PrincipalAccount || b.PrincipalID != account || b.OrgID != org {
			continue
		}
		p.Bindings = append(p.Bindings, authz.Binding{Role: authz.RoleID(b.RoleID),
			Scope: authz.BindingScope{Kind: authz.ScopeKind(b.ScopeKind), App: b.ScopeID}})
	}
	return p, nil
}

// orgOwnerAccess is the access of the organisation's account-less owner
// (the unlinked legacy owner token, OwnerActor): the built-in owner at
// organisation scope, narrowed by limits.
func orgOwnerAccess(org string, limits ...authz.Limit) authz.Principal {
	return authz.Principal{Org: org, Bindings: []authz.Binding{{Role: RoleOwner, Scope: authz.BindingScope{Kind: authz.ScopeOrg}}},
		Limits: limits}
}

// freshAccess is a's access re-read from st (inside the transaction of the
// write it guards, so a change of bindings cannot land between the check
// and the write), with a's limits. Of the actors of no account, the
// legacy owner keeps its access (it has no bindings to re-read); an
// integration token or the box is refused (errNotAMembersToken).
func freshAccess(ctx context.Context, st *store.Store, a Actor) (authz.Principal, error) {
	if a.Account == "" {
		if a.Name != ActorOwner {
			// An integration token, the box: no member's token (v0.14.0's
			// callerRole refused them the same way).
			return authz.Principal{}, errNotAMembersToken
		}
		return a.Access, nil
	}
	p, err := loadAccessIn(ctx, st, a.Org, a.Account, a.Access.Limits...)
	if errors.Is(err, errNotMember) {
		return authz.Principal{}, errNotAMember
	}
	if err != nil {
		return authz.Principal{}, err
	}
	p.Agent, p.Integration = a.Access.Agent, a.Access.Integration
	return p, nil
}

// freshAccess's refusals: an account that is not a member of the
// organisation now, and an actor with no account that is not the legacy
// owner (an integration token, the box). Only these read as "not a
// manager" or "not an owner" (isManager, isOrgOwner).
var (
	errNotAMember       = &ServiceError{Kind: KindForbidden, Message: "forbidden: you are not a member of this organisation"}
	errNotAMembersToken = &ServiceError{Kind: KindForbidden, Message: "forbidden: this needs a member's token, not an integration token"}
)

// notAMember reports whether err is one of freshAccess's refusals.
func notAMember(err error) bool { return err == errNotAMember || err == errNotAMembersToken }

// allows reports whether p may do perm in org at organisation scope.
func allows(p authz.Principal, org string, perm authz.Permission) bool {
	return authorizer.Can(context.Background(), authz.Request{Principal: p, Permission: perm, Org: org}).Allow
}

// holdsAll reports whether p holds every permission of set in org at
// organisation scope: what granting set to someone else needs.
func holdsAll(p authz.Principal, org string, set authz.Set) bool {
	for _, perm := range authz.All() {
		if set.Has(perm) && !allows(p, org, perm) {
			return false
		}
	}
	return true
}

// holdsAllOn reports whether p holds every permission of set that a token
// or agent grant limited to apps (their ids; nil: every app) can use: at
// organisation scope when apps is nil, else on each of apps. A limit to
// apps never acts at organisation scope, so under one set's org-only
// permissions are not asked (they are never used).
func holdsAllOn(ctx context.Context, p authz.Principal, org string, set authz.Set, apps []string) bool {
	if apps == nil {
		return holdsAll(p, org, set)
	}
	for _, perm := range authz.All() {
		if !set.Has(perm) || perm.OrgOnly() {
			continue
		}
		for _, id := range apps {
			if !authorizer.Can(ctx, authz.Request{Principal: p, Permission: perm, Org: org, App: id}).Allow {
				return false
			}
		}
	}
	return true
}

// Holds reports whether a may do perm in its organisation at organisation
// scope. The UI asks it to decide what to offer; the check that admits a
// request is the route's and the service's.
func (a Actor) Holds(perm authz.Permission) bool {
	return a.Org != "" && allows(a.Access, a.Org, perm)
}

// reaches reports whether p reaches the app with id appID in org at all:
// a binding covers it (an organisation binding covers every app; an
// unknown app, appID "", only an organisation binding reaches) and no
// limit keeps it out. An app p does not reach answers as an unknown one.
func reaches(p authz.Principal, org, appID string) bool {
	if org == "" || p.Org != org {
		return false
	}
	covered := false
	for _, b := range p.Bindings {
		if b.Scope.Kind == authz.ScopeOrg || appID != "" && b.Scope == (authz.BindingScope{Kind: authz.ScopeApp, App: appID}) {
			covered = true
			break
		}
	}
	if !covered {
		return false
	}
	for _, l := range p.Limits {
		if l.Apps != nil && (appID == "" || !slices.Contains(l.Apps, appID)) {
			return false
		}
	}
	return true
}

// can refuses a, unless it may do perm in its organisation on the app
// called app ("" asks at organisation scope). An app a does not reach, and
// an unknown app for a principal that reaches only some apps, is
// KindNotFound `app "<name>" not found`, so a refusal never tells an app
// outside scope from one that does not exist. An unknown app is otherwise
// checked at organisation scope (an organisation's deployer may deploy a
// new app). Any other refusal is KindForbidden with authz's reason, which
// names the permission and never a credential.
func (s *Service) can(ctx context.Context, a Actor, perm authz.Permission, app string) error {
	return canIn(ctx, s.st, a, perm, app)
}

// canIn is can, reading the app's id from st (a transaction's, so the
// check sees the apps the write it guards sees).
func canIn(ctx context.Context, st *store.Store, a Actor, perm authz.Permission, app string) error {
	if a.Org == "" {
		return errNoOrg
	}
	appID := ""
	if app != "" && !perm.OrgOnly() {
		id, err := st.AppIDByName(ctx, a.Org, app)
		switch {
		case err == nil:
			appID = id
		case errors.Is(err, store.ErrNotFound):
		default:
			return fmt.Errorf("api: look up an app: %w", err)
		}
		// A principal with no binding in the organisation reaches no app
		// and is refused every one alike (403 below): nothing to hide.
		if a.Access.Member() && a.Access.Org == a.Org && !reaches(a.Access, a.Org, appID) {
			return appNotFound(app)
		}
	}
	req := authz.Request{Principal: a.Access, Permission: perm, Org: a.Org, App: appID}
	if d := authorizer.Can(ctx, req); !d.Allow {
		return serviceErr(KindForbidden, "forbidden: %s", d.Reason)
	}
	return nil
}

// appNotFound is the answer for an app that does not exist, and for one
// outside the caller's scope: the same text and kind for both.
func appNotFound(app string) error { return serviceErr(KindNotFound, "app %q not found", app) }

// outOfScope answers err, a read or write of app through a handle, as an
// unknown app when the handle refused app (store.ErrOutOfScope); any other
// err is returned as it is.
func outOfScope(err error, app string) error {
	if errors.Is(err, store.ErrOutOfScope) {
		return appNotFound(app)
	}
	return err
}

// canAny refuses a unless it may do perm somewhere in its organisation: at
// organisation scope or on at least one app. Lists and id routes admit
// with it; the method then returns, or loads, only what can allows.
func (s *Service) canAny(ctx context.Context, a Actor, perm authz.Permission) error {
	if a.Org == "" {
		return errNoOrg
	}
	if authorizer.Can(ctx, authz.Request{Principal: a.Access, Permission: perm, Org: a.Org}).Allow {
		return nil
	}
	if set := authorizer.Apps(ctx, a.Access, perm, a.Org); set.All || len(set.IDs) > 0 {
		return nil
	}
	return serviceErr(KindForbidden, "forbidden: this needs the %s permission", perm)
}

// needPerm refuses a unless it may do perm in its organisation at
// organisation scope (an actor of no organisation never may: errNoOrg).
// The routes already check it; the service checks again for its other
// callers.
func needPerm(a Actor, perm authz.Permission) error {
	if a.Org == "" {
		return errNoOrg
	}
	if d := authorizer.Can(context.Background(), authz.Request{Principal: a.Access, Permission: perm, Org: a.Org}); !d.Allow {
		return serviceErr(KindForbidden, "forbidden: %s", d.Reason)
	}
	return nil
}

// needMember refuses a unless it acts as a member of its organisation: it
// holds a binding there, and what narrows it leaves it something to read,
// at organisation scope or on an app (a token scoped builds alone holds
// nothing, as it held no read before). What a person does to their own
// credentials and agents needs no more.
func needMember(a Actor) error {
	if a.Org == "" {
		return errNoOrg
	}
	if a.Access.Member() && a.Access.Org == a.Org {
		if allows(a.Access, a.Org, authz.OrgRead) {
			return nil
		}
		if set := authorizer.Apps(context.Background(), a.Access, authz.AppRead, a.Org); set.All || len(set.IDs) > 0 {
			return nil
		}
	}
	return serviceErr(KindForbidden, "forbidden: this needs a member's access to the organisation (the org.read or app.read permission)")
}

// isOrgOwner reports whether a holds the built-in owner role at
// organisation scope, by its bindings read from st now (the account-less
// legacy owner by its own access).
func isOrgOwner(ctx context.Context, st *store.Store, a Actor) (bool, error) {
	p, err := freshAccess(ctx, st, a)
	if notAMember(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	for _, b := range p.Bindings {
		if b.Role == RoleOwner && b.Scope.Kind == authz.ScopeOrg {
			return true, nil
		}
	}
	return false, nil
}

// needOperator refuses an actor without the operator flag.
func needOperator(a Actor) error {
	if !a.Operator {
		return serviceErr(KindForbidden, "forbidden: this needs an operator")
	}
	return nil
}

// freshOperator refuses a unless it is an operator now, as read in tx (the
// transaction of the write it guards): an account whose flag was taken
// away, or that is gone, since its request was let in is refused.
func freshOperator(ctx context.Context, tx *store.Store, a Actor) error {
	if err := needOperator(a); err != nil {
		return err
	}
	if a.Account == "" {
		return nil // the box: it has no flag to lose
	}
	acc, err := tx.Account(ctx, a.Account)
	if errors.Is(err, store.ErrNotFound) || err == nil && !acc.Operator {
		return serviceErr(KindForbidden, "forbidden: this needs an operator")
	}
	return err
}

// Admit refuses a unless it passes the check c on the app called app (""
// for none): what a UI route needs of its session's actor. CheckOrg asks
// at organisation scope, CheckApp on app, CheckFilter and CheckRecord
// anywhere in the organisation, CheckMember membership and CheckOperator
// membership and the operator flag. CheckNone admits anyone. CheckApp also
// refuses an app's former name (oldName).
func (s *Service) Admit(ctx context.Context, a Actor, c Check, app string) error {
	switch c.Kind {
	case CheckNone:
		return nil
	case CheckMember:
		return needMember(a)
	case CheckOperator:
		if err := needMember(a); err != nil {
			return err
		}
		return needOperator(a)
	case CheckOrg:
		return s.can(ctx, a, c.Perm, "")
	case CheckApp:
		if err := s.can(ctx, a, c.Perm, app); err != nil {
			return s.orOldName(ctx, a, app, err)
		}
		return s.oldName(ctx, s.st, a, app)
	case CheckFilter, CheckRecord:
		return s.canAny(ctx, a, c.Perm)
	}
	return serviceErr(KindForbidden, "forbidden: this route has no check")
}

// readPerms are the permissions today's read gave: a refusal of a route
// needing only these is a refused read, not audited.
var readPerms = authz.SetOf(authz.AppRead, authz.EnvRead, authz.LogsRead, authz.AuditRead, authz.NotifyRead, authz.OrgRead, authz.SettingsRead)

// IsWrite reports whether c asks for more than reading: a refused write is
// audited as auth.refuse, a refused read is not.
func (c Check) IsWrite() bool { return isWrite(c.Kind, authz.SetOf(c.Perm)) }

// isWrite is the one write classifier: a check of kind for perms asks for
// more than reading (the operator flag, or a permission beyond viewer's
// reads).
func isWrite(kind CheckKind, perms authz.Set) bool {
	switch kind {
	case CheckOperator:
		return true
	case CheckNone, CheckMember:
		return false
	}
	return !readPerms.Covers(perms)
}

// HoldsAll reports whether a holds every permission of set in its
// organisation at organisation scope: what granting set needs.
func (a Actor) HoldsAll(set authz.Set) bool {
	return a.Org != "" && holdsAll(a.Access, a.Org, set)
}
