// Package authz holds SheerGlass's permissions, the built-in roles and the
// one check every route and list goes through: may this principal do this
// in this organisation, on this app or at organisation scope.
//
// It does no I/O. A principal's bindings and narrowing are loaded by the
// caller and passed in.
package authz

import (
	"context"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Permission names one thing a principal may do.
type Permission string

// Set is a set of permissions: bit i is All()[i].
type Set uint32

// SetOf returns the set holding ps. Unknown permissions are left out.
func SetOf(ps ...Permission) Set {
	var s Set
	for _, p := range ps {
		if i, ok := index[p]; ok {
			s |= 1 << i
		}
	}
	return s
}

// Has reports whether s holds p. No set holds an unknown permission.
func (s Set) Has(p Permission) bool {
	i, ok := index[p]
	return ok && s&(1<<i) != 0
}

// Covers reports whether s holds every permission of t.
func (s Set) Covers(t Set) bool { return s&t == t }

// Names returns the names of s's permissions, in All() order.
func (s Set) Names() []string {
	names := []string{}
	for i, p := range all {
		if s&(1<<i) != 0 {
			names = append(names, string(p))
		}
	}
	return names
}

// RoleID names a role. The built-in ones are Owner, Admin, Deployer and
// Viewer; an unknown id holds nothing.
type RoleID string

// ScopeKind is where a binding applies.
type ScopeKind string

const (
	ScopeOrg ScopeKind = "org"
	ScopeApp ScopeKind = "app"
)

// BindingScope is a binding's scope: the organisation, or one app named by
// its id.
type BindingScope struct {
	Kind ScopeKind
	App  string // an app id, for ScopeApp
}

// Binding gives a principal a role at a scope.
type Binding struct {
	Role  RoleID
	Scope BindingScope
}

// Limit narrows a principal, as a token's or agent grant's scopes and apps
// do. A request must be covered by every limit as well as by a binding.
//
// Apps == nil means every app; a non-nil empty slice means no app at all.
// A loader must never turn zero rows into nil: a limit whose apps were all
// removed is []string{}, or it would widen to every app. A limit with
// non-nil Apps never acts at organisation scope, so it never passes an
// org-only permission.
type Limit struct {
	Perms Set
	Apps  []string // nil: every app; empty: none
}

// Principal is who asks: an account in an organisation, its bindings
// there and whatever narrows it.
type Principal struct {
	Org, Account string
	Bindings     []Binding
	Limits       []Limit
	Agent        bool
	Operator     bool // an account flag, never a permission: Can ignores it
	Integration  bool
}

// Member reports whether p holds at least one binding in its organisation.
func (p Principal) Member() bool { return len(p.Bindings) > 0 }

// Request asks whether Principal may do Permission in Org, on App, or at
// organisation scope when App is "".
type Request struct {
	Principal  Principal
	Permission Permission
	Org, App   string
}

// Decision is the answer. Reason, on a denial, names the permission and
// never a credential.
type Decision struct {
	Allow  bool
	Reason string
}

// Authorizer answers the check.
type Authorizer interface {
	Can(ctx context.Context, r Request) Decision
	// Apps answers "where may p do perm in org": all apps (All), or the
	// listed app ids, sorted. No app at all is an empty, non-nil IDs,
	// never All.
	Apps(ctx context.Context, p Principal, perm Permission, org string) store.AppSet
}

// Builtin returns the built-in evaluator.
func Builtin() Authorizer { return builtin{} }

type builtin struct{}

func (builtin) Can(_ context.Context, r Request) Decision {
	p, perm := r.Principal, r.Permission
	if _, known := index[perm]; !known {
		return Decision{Reason: unknownPermission}
	}
	// orgScope: the request acts on the organisation, not on one app. An
	// org-only permission does so whatever App names.
	orgScope := r.App == "" || perm.OrgOnly()
	needs := Decision{Reason: "this needs the " + string(perm) + " permission"}
	if r.Org == "" || r.Org != p.Org {
		return needs
	}
	// The integration refusal and a limit that lacks the permission are the
	// real causes whatever the scope: they get the plain reason.
	if p.Integration && integrationDenied.Has(perm) {
		return needs
	}
	for _, l := range p.Limits {
		if !l.Perms.Has(perm) {
			return needs
		}
	}
	if orgScope && appScoped(p, perm) {
		return Decision{Reason: needs.Reason + " at organisation scope"}
	}
	covered := false
	for _, b := range p.Bindings {
		if roleSet(b.Role).Has(perm) && scopeCovers(b.Scope, perm, r.App) {
			covered = true
			break
		}
	}
	if !covered {
		return needs
	}
	for _, l := range p.Limits {
		if l.Apps != nil && (orgScope || !slices.Contains(l.Apps, r.App)) {
			return needs
		}
	}
	return Decision{Allow: true}
}

// unknownPermission is the fixed reason for a permission this package does
// not know: the asked-for string is never echoed.
const unknownPermission = "this needs a permission"

func (b builtin) Apps(ctx context.Context, p Principal, perm Permission, org string) store.AppSet {
	all, ids := b.apps(ctx, p, perm, org)
	return store.AppSet{All: all, IDs: ids}
}

func (builtin) apps(_ context.Context, p Principal, perm Permission, org string) (bool, []string) {
	if _, known := index[perm]; !known || org == "" || org != p.Org {
		return false, []string{}
	}
	if p.Integration && integrationDenied.Has(perm) {
		return false, []string{}
	}
	everyApp := false
	var ids []string
	for _, b := range p.Bindings {
		if !roleSet(b.Role).Has(perm) {
			continue
		}
		switch b.Scope.Kind {
		case ScopeOrg:
			everyApp = true
		case ScopeApp:
			if b.Scope.App != "" && !perm.OrgOnly() {
				ids = append(ids, b.Scope.App)
			}
		}
	}
	for _, l := range p.Limits {
		if !l.Perms.Has(perm) {
			return false, []string{}
		}
		if l.Apps == nil {
			continue
		}
		if perm.OrgOnly() {
			// An app-restricted limit never acts at organisation scope.
			return false, []string{}
		}
		if everyApp {
			everyApp = false
			ids = append([]string(nil), l.Apps...)
			continue
		}
		ids = slices.DeleteFunc(ids, func(id string) bool { return !slices.Contains(l.Apps, id) })
	}
	if everyApp {
		return true, nil
	}
	ids = slices.DeleteFunc(ids, func(id string) bool { return id == "" })
	slices.Sort(ids)
	ids = slices.Compact(ids)
	if ids == nil {
		ids = []string{}
	}
	return false, ids
}

func roleSet(id RoleID) Set {
	s, _ := BuiltinRole(id)
	return s
}

// scopeCovers reports whether a binding at scope covers perm on app ("" at
// organisation scope). Organisation scope covers everything; app:X covers
// only X, never organisation scope and never an org-only permission.
func scopeCovers(scope BindingScope, perm Permission, app string) bool {
	switch scope.Kind {
	case ScopeOrg:
		return true
	case ScopeApp:
		return scope.App != "" && app == scope.App && !perm.OrgOnly()
	}
	return false
}

// appScoped reports whether p reaches the organisation only through apps
// for perm: it has an app binding or an app-restricting limit, and no
// org-scope binding whose role holds perm. It looks only at the principal,
// never at whether an app exists.
func appScoped(p Principal, perm Permission) bool {
	narrowed := false
	for _, b := range p.Bindings {
		switch b.Scope.Kind {
		case ScopeApp:
			narrowed = true
		case ScopeOrg:
			if roleSet(b.Role).Has(perm) && !limitedToApps(p) {
				return false
			}
		}
	}
	return narrowed || limitedToApps(p)
}

// limitedToApps reports whether one of p's limits restricts it to apps.
func limitedToApps(p Principal) bool {
	for _, l := range p.Limits {
		if l.Apps != nil {
			return true
		}
	}
	return false
}
