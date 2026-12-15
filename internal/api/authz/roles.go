package authz

// The permissions, in the order of the design's table: the app-scope ones
// first, then the ones an app binding never satisfies.
const (
	AppRead      Permission = "app.read"
	EnvRead      Permission = "env.read"
	LogsRead     Permission = "logs.read"
	AuditRead    Permission = "audit.read"
	Deploy       Permission = "deploy"
	EnvWrite     Permission = "env.write"
	DomainWrite  Permission = "domain.write"
	SecretsRead  Permission = "secrets.read"
	SecretsWrite Permission = "secrets.write"
	DataImport   Permission = "data.import"
	AppManage    Permission = "app.manage"
	AppMove      Permission = "app.move"

	OrgRead       Permission = "org.read"
	SettingsRead  Permission = "settings.read"
	SettingsWrite Permission = "settings.write"
	DNSWrite      Permission = "dns.write"
	OrgWrite      Permission = "org.write"
	MembersInvite Permission = "members.invite"
	MembersManage Permission = "members.manage"
	TokensManage  Permission = "tokens.manage"
	OrgDelete     Permission = "org.delete"
	// CIManage creates, changes and deletes the trust rules CI deploys
	// prove themselves against (Ruling 8). Reading them needs org.read.
	CIManage Permission = "ci.manage"
)

var all = []Permission{
	AppRead, EnvRead, LogsRead, AuditRead, Deploy, EnvWrite, DomainWrite,
	SecretsRead, SecretsWrite, DataImport, AppManage, AppMove,
	OrgRead, SettingsRead, SettingsWrite, DNSWrite, OrgWrite,
	MembersInvite, MembersManage, TokensManage, OrgDelete, CIManage,
}

// firstOrgOnly is the index in all of the first permission an app binding
// never satisfies.
const firstOrgOnly = 12

var index = func() map[Permission]int {
	m := make(map[Permission]int, len(all))
	for i, p := range all {
		m[p] = i
	}
	return m
}()

// All returns every permission, in the table's order.
func All() []Permission {
	return append([]Permission(nil), all...)
}

// OrgOnly reports whether p is held only at organisation scope: an app
// binding never satisfies it. An unknown permission is not org-only.
func (p Permission) OrgOnly() bool {
	i, ok := index[p]
	return ok && i >= firstOrgOnly
}

// The built-in roles. They have no rows: their sets are fixed here.
const (
	Owner    RoleID = "owner"
	Admin    RoleID = "admin"
	Deployer RoleID = "deployer"
	Viewer   RoleID = "viewer"
)

var (
	viewerSet   = SetOf(AppRead, EnvRead, LogsRead, AuditRead, OrgRead, SettingsRead)
	deployerSet = viewerSet | SetOf(Deploy, EnvWrite, DomainWrite)
	adminSet    = deployerSet | SetOf(SecretsRead, SecretsWrite, DataImport, AppManage,
		SettingsWrite, DNSWrite, OrgWrite, MembersInvite, TokensManage, CIManage)
	ownerSet = adminSet | SetOf(MembersManage, OrgDelete, AppMove)

	builtinRoles = map[RoleID]Set{
		Owner: ownerSet, Admin: adminSet, Deployer: deployerSet, Viewer: viewerSet,
	}

	// integrationDenied is what an integration token never holds.
	integrationDenied = SetOf(TokensManage, MembersManage, OrgDelete, AppMove, CIManage)
)

// BuiltinRole returns the permission set of a built-in role, and false
// (with an empty set) for any other id.
func BuiltinRole(id RoleID) (Set, bool) {
	s, ok := builtinRoles[id]
	return s, ok
}

// ScopeSet maps a token's or agent grant's scope names to the permissions
// they carry. Unknown names, and builds, add nothing. tokens.manage comes
// only with write or admin; settings.write only with admin, or write and
// secrets together; ci.manage only with admin. An integration token never
// holds tokens.manage, members.manage, org.delete, app.move or ci.manage.
func ScopeSet(scopes []string, integration bool) Set {
	var s Set
	var write, secrets bool
	for _, name := range scopes {
		switch name {
		case "read":
			s |= viewerSet
		case "deploy":
			s |= viewerSet | SetOf(Deploy, EnvWrite, DomainWrite)
		case "write":
			write = true
			s |= viewerSet | SetOf(DataImport, AppManage, DNSWrite, OrgWrite, MembersInvite, TokensManage)
		case "secrets":
			secrets = true
			s |= viewerSet | SetOf(SecretsRead, SecretsWrite)
		case "admin":
			s |= ownerSet
		}
	}
	if write && secrets {
		s |= SetOf(SettingsWrite)
	}
	if integration {
		s &^= integrationDenied
	}
	return s
}
