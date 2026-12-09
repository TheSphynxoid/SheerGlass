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
type Limit struct {
	Perms Set
	Apps  []string // nil: every app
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
	// Apps answers "where may p do perm in org": all apps (all true), or
	// the listed app ids, sorted. No app at all is (false, empty), never
	// all.
	Apps(ctx context.Context, p Principal, perm Permission, org string) (all bool, ids []string)
}

// Builtin returns the built-in evaluator.
func Builtin() Authorizer { return builtin{} }

type builtin struct{}

func (builtin) Can(_ context.Context, r Request) Decision {
	p, perm := r.Principal, r.Permission
	orgScope := r.App == "" || perm.OrgOnly()
	deny := func() Decision {
		reason := "this needs the " + string(perm) + " permission"
		if orgScope && heldAtAppScope(p, perm) {
			reason += " at organisation scope"
		}
		if r.App == "" {
			for _, l := range p.Limits {
				if l.Apps != nil {
					reason = "this needs the " + string(perm) + " permission at organisation scope"
					break
				}
			}
		}
		return Decision{Reason: reason}
	}
	if _, known := index[perm]; !known || r.Org == "" || r.Org != p.Org {
		return deny()
	}
	if p.Integration && integrationDenied.Has(perm) {
		return deny()
	}
	covered := false
	for _, b := range p.Bindings {
		if roleSet(b.Role).Has(perm) && scopeCovers(b.Scope, perm, r.App) {
			covered = true
			break
		}
	}
	if !covered {
		return deny()
	}
	for _, l := range p.Limits {
		if !l.Perms.Has(perm) {
			return deny()
		}
		if l.Apps != nil && (r.App == "" || !slices.Contains(l.Apps, r.App)) {
			return deny()
		}
	}
	return Decision{Allow: true}
}

func (builtin) Apps(_ context.Context, p Principal, perm Permission, org string) (bool, []string) {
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

// heldAtAppScope reports whether one of p's app bindings has a role holding
// perm: the principal would have it, but not at organisation scope.
func heldAtAppScope(p Principal, perm Permission) bool {
	for _, b := range p.Bindings {
		if b.Scope.Kind == ScopeApp && roleSet(b.Role).Has(perm) {
			return true
		}
	}
	return false
}
