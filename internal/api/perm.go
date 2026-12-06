package api

import (
	"fmt"
	"strings"
)

// Perm is a set of permission bits.
type Perm uint32

const (
	PermRead Perm = 1 << iota
	PermDeploy
	PermWrite
	PermSecrets
	PermMembers
	PermDeleteOrg
	// PermOperator is never granted by a role or a scope; it comes only
	// from an account flag.
	PermOperator
)

// AllPerms is every perm: the legacy owner's, which is also the operator.
const AllPerms = ownerPerms | PermOperator

// Has reports whether p includes every bit of q.
func (p Perm) Has(q Perm) bool { return p&q == q }

// permNames name the perm bits, in bit order.
var permNames = []string{"read", "deploy", "write", "secrets", "members", "deleteorg", "operator"}

// String names p's bits joined by "+" ("none" for zero), e.g. read+deploy.
func (p Perm) String() string {
	var out []string
	for i, n := range permNames {
		if p&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	if rest := p &^ (1<<len(permNames) - 1); rest != 0 {
		out = append(out, fmt.Sprintf("%#x", uint32(rest)))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, "+")
}

// Role is a member's role in an organisation.
type Role string

const (
	RoleOwner    Role = "owner"
	RoleAdmin    Role = "admin"
	RoleDeployer Role = "deployer"
	RoleViewer   Role = "viewer"
)

const (
	ownerPerms = PermRead | PermDeploy | PermWrite | PermSecrets | PermMembers | PermDeleteOrg
	adminPerms = ownerPerms &^ (PermMembers | PermDeleteOrg)
)

// Perms returns the permissions of the role; an unknown role has none.
func (r Role) Perms() Perm {
	switch r {
	case RoleOwner:
		return ownerPerms
	case RoleAdmin:
		return adminPerms
	case RoleDeployer:
		return PermRead | PermDeploy
	case RoleViewer:
		return PermRead
	}
	return 0
}

// Scope limits what an API token may do.
type Scope string

const (
	ScopeRead    Scope = "read"
	ScopeDeploy  Scope = "deploy"
	ScopeWrite   Scope = "write"
	ScopeSecrets Scope = "secrets"
	ScopeBuilds  Scope = "builds" // carries no permission until milestone C
	ScopeAdmin   Scope = "admin"
)

// ParseScopes validates scope names. The error names the unknown scope;
// scopes are not secrets.
func ParseScopes(s []string) ([]Scope, error) {
	out := make([]Scope, 0, len(s))
	for _, v := range s {
		sc := Scope(v)
		switch sc {
		case ScopeRead, ScopeDeploy, ScopeWrite, ScopeSecrets, ScopeBuilds, ScopeAdmin:
			out = append(out, sc)
		default:
			return nil, fmt.Errorf("unknown scope %q", v)
		}
	}
	return out, nil
}

// ScopePerms is the union of the permissions the scopes name.
func ScopePerms(sc []Scope) Perm {
	var p Perm
	for _, s := range sc {
		switch s {
		// deploy, write and secrets each imply read: every route reads
		// the org it acts in.
		case ScopeRead:
			p |= PermRead
		case ScopeDeploy:
			p |= PermRead | PermDeploy
		case ScopeWrite:
			p |= PermRead | PermWrite
		case ScopeSecrets:
			p |= PermRead | PermSecrets
		case ScopeAdmin:
			// An owner's perms; the creator's role clamps them (Clamp),
			// so an admin's admin-scoped token still lacks members.
			p |= ownerPerms
		}
	}
	return p
}

// Clamp is what a token with scopes sc may do when its creator holds role r:
// never more than the creator's role.
func Clamp(r Role, sc []Scope) Perm { return ScopePerms(sc) & r.Perms() }
