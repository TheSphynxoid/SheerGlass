package api

import "github.com/TheSphynxoid/sheerglass/internal/api/authz"

// CheckKind is where a method's check applies.
type CheckKind int

const (
	// CheckNone needs nothing of a principal: the method checks its own
	// credential, or establishes the principal (Authenticate).
	CheckNone CheckKind = iota + 1
	// CheckMember needs membership of the organisation: what a person does
	// to their own credentials and agents. Others' tokens and grants need
	// tokens.manage, which the method checks itself.
	CheckMember
	// CheckOrg needs the permission at organisation scope.
	CheckOrg
	// CheckApp needs the permission on the app the call names.
	CheckApp
	// CheckFilter admits the permission at any scope; the method returns
	// only what the principal may see per app.
	CheckFilter
	// CheckRecord admits the permission at any scope; the method loads a
	// record by id and checks the record's app, answering not-found.
	CheckRecord
	// CheckOperator needs the operator flag (an account flag, never a
	// permission).
	CheckOperator
)

// Valid reports whether k is one of the kinds.
func (k CheckKind) Valid() bool { return k >= CheckNone && k <= CheckOperator }

// String names k.
func (k CheckKind) String() string {
	switch k {
	case CheckNone:
		return "none"
	case CheckMember:
		return "member"
	case CheckOrg:
		return "org"
	case CheckApp:
		return "app"
	case CheckFilter:
		return "filter"
	case CheckRecord:
		return "record"
	case CheckOperator:
		return "operator"
	}
	return "invalid"
}

// Check is what a method (or a UI route) needs: a permission and where it
// applies. Perm is "" for CheckNone, CheckMember and CheckOperator.
type Check struct {
	Perm authz.Permission
	Kind CheckKind
}

func noCheck() Check                       { return Check{Kind: CheckNone} }
func memberCheck() Check                   { return Check{Kind: CheckMember} }
func operatorCheck() Check                 { return Check{Kind: CheckOperator} }
func orgCheck(p authz.Permission) Check    { return Check{Perm: p, Kind: CheckOrg} }
func appCheck(p authz.Permission) Check    { return Check{Perm: p, Kind: CheckApp} }
func filterCheck(p authz.Permission) Check { return Check{Perm: p, Kind: CheckFilter} }
func recordCheck(p authz.Permission) Check { return Check{Perm: p, Kind: CheckRecord} }

// secretValuesWhat is what an agent is refused by RevealSecret and
// CopyOut; their refusal points to a secret pipe.
const secretValuesWhat = "read secret values or copy files out"

// refuseAgent is the KindForbidden refusal when a is an agent calling
// method, one of neverForAgents; nil for anyone else.
func refuseAgent(a Actor, method string) error {
	if !a.IsAgent() {
		return nil
	}
	if neverForAgentsWhat[method] == secretValuesWhat {
		return serviceErr(KindForbidden, "forbidden: agents cannot %s; ask the person, or pipe the secret", secretValuesWhat)
	}
	return serviceErr(KindForbidden, "forbidden: agents cannot %s; ask the person to do it", neverForAgentsWhat[method])
}
