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
	DBRead       Permission = "db.read"
	SecretsRead  Permission = "secrets.read"
	SecretsWrite Permission = "secrets.write"
	DataImport   Permission = "data.import"
	AppManage    Permission = "app.manage"
	AppMove      Permission = "app.move"
	NotifyRead   Permission = "notify.read"
	NotifyManage Permission = "notify.manage"

	OrgRead       Permission = "org.read"
	SettingsRead  Permission = "settings.read"
	SettingsWrite Permission = "settings.write"
	DNSWrite      Permission = "dns.write"
	OrgWrite      Permission = "org.write"
	MembersInvite Permission = "members.invite"
	MembersManage Permission = "members.manage"
	TokensManage  Permission = "tokens.manage"
	OrgDelete     Permission = "org.delete"
)

var all = []Permission{
	AppRead, EnvRead, LogsRead, AuditRead, Deploy, EnvWrite, DomainWrite, DBRead,
	SecretsRead, SecretsWrite, DataImport, AppManage, AppMove, NotifyRead, NotifyManage,
	OrgRead, SettingsRead, SettingsWrite, DNSWrite, OrgWrite,
	MembersInvite, MembersManage, TokensManage, OrgDelete,
}

// firstOrgOnly is the index in all of the first permission an app binding
// never satisfies.
const firstOrgOnly = 15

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
	// viewerSet holds no logs.read: an app's output can carry its secrets,
	// and SheerGlass has no redactor for it yet (v0.19.0).
	viewerSet = SetOf(AppRead, EnvRead, AuditRead, NotifyRead, OrgRead, SettingsRead)
	// db.read (v0.20.6) reads an app's database as a role that can only
	// read, never its secrets: the deployer holds it, the viewer does not.
	deployerSet = viewerSet | SetOf(LogsRead, Deploy, EnvWrite, DomainWrite, DBRead)
	// readSet is what the read scope, and every scope with it, carries: a
	// viewer's token is held to the role at use, so it reads no logs.
	readSet  = viewerSet | SetOf(LogsRead)
	adminSet = deployerSet | SetOf(SecretsRead, SecretsWrite, DataImport, AppManage, NotifyManage,
		SettingsWrite, DNSWrite, OrgWrite, MembersInvite, TokensManage)
	ownerSet = adminSet | SetOf(MembersManage, OrgDelete, AppMove)

	builtinRoles = map[RoleID]Set{
		Owner: ownerSet, Admin: adminSet, Deployer: deployerSet, Viewer: viewerSet,
	}

	// integrationDenied is what an integration token never holds.
	integrationDenied = SetOf(TokensManage, MembersManage, OrgDelete, AppMove)
)

// BuiltinRole returns the permission set of a built-in role, and false
// (with an empty set) for any other id.
func BuiltinRole(id RoleID) (Set, bool) {
	s, ok := builtinRoles[id]
	return s, ok
}

// ScopeSet maps a token's or agent grant's scope names to the permissions
// they carry. Unknown names, and builds, add nothing. db.read carries
// db.read and app.read (to find the app) alone: no logs.read, as an app's
// output can carry its secrets. db.read comes with secrets only beside
// deploy, as a query needed both before v0.20.6. tokens.manage comes
// only with write or admin; settings.write only with admin, or write and
// secrets together. An integration token never holds tokens.manage,
// members.manage, org.delete or app.move.
func ScopeSet(scopes []string, integration bool) Set {
	var s Set
	var write, secrets, deploy bool
	for _, name := range scopes {
		switch name {
		case "read":
			s |= readSet
		case "deploy":
			deploy = true
			s |= readSet | SetOf(Deploy, EnvWrite, DomainWrite)
		case "write":
			write = true
			s |= readSet | SetOf(DataImport, AppManage, NotifyManage, DNSWrite, OrgWrite, MembersInvite, TokensManage)
		case "db.read":
			s |= SetOf(AppRead, DBRead)
		case "secrets":
			secrets = true
			s |= readSet | SetOf(SecretsRead, SecretsWrite)
		case "admin":
			s |= ownerSet
		}
	}
	if write && secrets {
		s |= SetOf(SettingsWrite)
	}
	if deploy && secrets {
		s |= SetOf(DBRead)
	}
	if integration {
		s &^= integrationDenied
	}
	return s
}
