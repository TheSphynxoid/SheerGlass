package store

// Owned says how a table belongs to an organisation and, through an app
// column, to an app. Every owned table but one carries org_id.
type Owned struct {
	// AppCol is the column naming the row's app: an app's name ("app"), or
	// its id when ByID. "" when the table is owned by the organisation only.
	AppCol string
	// ByID: AppCol holds an app id, matched against @sg_app_ids, not a name
	// matched against @sg_apps.
	ByID bool
	// Through names the owned table that carries this one's org_id (a
	// statement naming this table must name that one too). "" for a table
	// with its own org_id.
	Through string
}

// OwnedTables are the organisation- and app-owned tables. A statement
// through a scoped handle that names one must use the markers (see
// Scoped.Q); outside the store, such a statement goes through a handle.
// TestOwnedTablesListed keeps every table with an org_id column here or in
// ExceptionTables.
var OwnedTables = map[string]Owned{
	// App-owned, by the app's name.
	"specs":             {AppCol: "app"},
	"overrides":         {AppCol: "app"},
	"deployments":       {AppCol: "app"},
	"secrets":           {AppCol: "app"},
	"app_fragments":     {AppCol: "app"},
	"backup_runs":       {AppCol: "app"},
	"backup_requests":   {AppCol: "app"},
	"imports":           {AppCol: "app"},
	"runs":              {AppCol: "app"},
	"job_state":         {AppCol: "app"},
	"approved_commands": {AppCol: "app"},

	// App-owned, by the app's id.
	"apps":    {AppCol: "id", ByID: true},
	"audit":   {AppCol: "app_id", ByID: true},
	"objects": {AppCol: "app_id", ByID: true},
	// An event's app, '' for the organisation's own (or the box's) event:
	// only an all-apps handle reaches those.
	"notify_events": {AppCol: "app_id", ByID: true},
	"notify_inbox":  {AppCol: "app_id", ByID: true},

	// Owned by the organisation only.
	"data_keys":         {}, // '' for the box's own keys, which no handle reaches
	"audit_heads":       {},
	"volume_usage":      {},
	"settings":          {},
	"members":           {},
	"invites":           {},
	"role_bindings":     {},
	"roles":             {},
	"api_tokens":        {},
	"agent_grants":      {},
	"approval_holds":    {},
	"host_assignments":  {},
	"notify_channels":   {},
	"notify_rules":      {},
	"notify_deliveries": {},
	"notify_mutes":      {},
	"notify_state":      {},
	"role_permissions":  {Through: "roles"},
}

// ExceptionTables are the tables with org_id (or kept beside them) that are
// not reached through a scoped handle, each with the reason.
var ExceptionTables = map[string]string{
	"orgs":                "box: the organisations themselves",
	"accounts":            "box: accounts belong to no organisation",
	"login_attempts":      "box: sign-in throttling, before a principal",
	"oauth_clients":       "box: OAuth clients are box-wide",
	"refresh_tokens":      "box: looked up by hash, tied to a grant",
	"schema_migrations":   "box: the migrations' own record",
	"nodes":               "box: nodes are the box's",
	"assignments":         "box: nodes are the box's",
	"node_tokens":         "box: nodes are the box's",
	"join_tokens":         "box: nodes are the box's",
	"node_reports":        "box: nodes are the box's",
	"node_grants":         "box: which organisations may use a node",
	"sessions":            "looked up by hash before a principal exists",
	"oauth_codes":         "looked up by hash before a principal exists",
	"email_verifications": "box: an account's own address check; accounts belong to no organisation",
	"cleanup_requests":    "box: nodes are the box's",
	"cleanup_runs":        "box: nodes are the box's",
	"at_rest":             "box: how far the database's encryption is",
	"audit_epochs":        "box: the audit log's signing keys",
}
