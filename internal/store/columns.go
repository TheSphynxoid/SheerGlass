package store

import "strings"

// Every column of the schema, and how it is protected: the one place that
// says which columns hold secrets. TestEveryColumnListed keeps it equal to the
// schema, both ways: a new column fails until it is classified here. A secret,
// or text from outside (a program's output, an error that may quote one), is
// never public: it gets an *_enc column, in SealedColumns.

// How a column is protected (Column.Kind).
const (
	// KindEncrypted: sealed with a data key (SealedColumns), or a data key
	// wrapped by the master key (data_keys.wrapped).
	KindEncrypted = "encrypted"
	// KindKeyedHash: a keyed hash, "h1.<key id>.<hex>" (atrest.Key.Hash):
	// without the hash key nobody can test a guess.
	KindKeyedHash = "keyed-hash"
	// KindRandomHash: the SHA-256 (64 hex characters) of a random token that
	// SheerGlass made: too long to guess, so a plain hash gives nothing.
	KindRandomHash = "random-hash"
	// KindPublic: in the clear. Why says why that is right.
	KindPublic = "public"
)

// Column is how one column is protected, and for a public one why.
type Column struct {
	Kind string
	Why  string
}

// TokenHashColumns are the columns that hold the hash of a token SheerGlass
// made at random (api's newToken, stored by hashToken): the random-hash
// kind, exactly.
var TokenHashColumns = []string{"api_tokens.hash", "invites.hash", "join_tokens.hash", "node_tokens.hash", "oauth_codes.hash",
	"refresh_tokens.hash", "sessions.id_hash"}

// Columns is every column, by table and column.
var Columns = columnsOf(columnGroups)

// columnGroup is columns of one kind and one reason, as "table.column ...".
type columnGroup struct {
	kind, why, columns string
}

func columnsOf(groups []columnGroup) map[string]map[string]Column {
	out := map[string]map[string]Column{}
	for _, g := range groups {
		for _, tc := range strings.Fields(g.columns) {
			t, c, _ := strings.Cut(tc, ".")
			if out[t] == nil {
				out[t] = map[string]Column{}
			}
			out[t][c] = Column{Kind: g.kind, Why: g.why}
		}
	}
	return out
}

// columnGroups is the list itself.
var columnGroups = []columnGroup{
	{KindEncrypted, "a secret, or text that may hold one: sealed with the organisation's or the box's data key", `
		secrets.value_enc app_fragments.fragment_enc specs.raw_enc overrides.value_enc settings.value_enc
		runs.pending_env_enc runs.command_enc runs.output_enc runs.error_enc approval_holds.summary_enc
		approval_holds.masked_request_enc deployments.error_enc deployments.warnings_enc backup_runs.error_enc
		imports.spec_enc imports.error_enc imports.result_enc audit.data_enc audit.old_hashes_enc
		notify_events.title_enc notify_events.body_enc notify_deliveries.last_error_enc notify_channels.disabled_reason_enc
		notify_state.data_enc assignments.body_enc assignments.applied_enc node_reports.body_enc cleanup_runs.error_enc`},
	{KindEncrypted, "a data key, wrapped by the master key", `data_keys.wrapped`},
	{KindKeyedHash, "a hash of a short code or of a request, keyed so that nobody with the file can test a guess", `
		approval_holds.request_hash approved_commands.argv_hash email_verifications.token_hash email_verifications.code_hash
		oauth_codes.user_code_hash account_places.place runs.query_fp`},
	{KindRandomHash, "a token SheerGlass made at random, of 32 bytes or more: it is looked up by this hash", strings.Join(TokenHashColumns, " ")},

	{KindPublic, "an id SheerGlass made at random or by counting, which says nothing of what it names", `
		accounts.id account_places.account_id agent_grants.id agent_grants.org_id agent_grants.account_id agent_grants.client_id api_tokens.id api_tokens.org_id
		api_tokens.account_id api_tokens.grant_id app_fragments.org_id app_fragments.node_id app_fragments.deployment approval_holds.id
		approval_holds.org_id approval_holds.grant_id approval_holds.account_id approval_holds.app_id approved_commands.org_id
		approved_commands.account_id apps.id apps.org_id apps.data_org assignments.node_id audit.org_id audit.app_id audit.seq
		audit_heads.org_id audit_heads.epoch audit_heads.seq audit_epochs.epoch backup_requests.org_id backup_requests.id
		backup_requests.node_id backup_runs.org_id backup_runs.seq backup_runs.node_id backup_runs.repo_org cleanup_requests.id
		cleanup_requests.node_id cleanup_runs.id cleanup_runs.node_id cleanup_runs.request_id data_keys.id data_keys.org_id
		deployments.org_id deployments.id email_verifications.account_id host_assignments.org_id imports.org_id imports.id
		imports.node_id invites.org_id job_state.org_id join_tokens.grant_org join_tokens.node_id join_tokens.replace_node
		members.org_id members.account_id node_grants.node_id node_grants.org_id node_grants.key_hold node_reports.node_id node_tokens.node_id
		nodes.id nodes.key_id nodes.key_org notify_channels.org_id notify_channels.id notify_deliveries.org_id notify_deliveries.id notify_deliveries.event_id
		notify_deliveries.channel_id notify_deliveries.account_id notify_events.org_id notify_events.id notify_events.app_id
		notify_events.node_id notify_inbox.org_id notify_inbox.account_id notify_inbox.event_id notify_inbox.app_id notify_mutes.org_id
		notify_mutes.id notify_mutes.account_id notify_mutes.app_id notify_rules.org_id notify_rules.id notify_state.org_id
		oauth_clients.id oauth_codes.client_id oauth_codes.org_id oauth_codes.account_id oauth_codes.grant_id objects.org_id
		objects.app_id orgs.id overrides.org_id refresh_tokens.grant_id role_bindings.org_id role_bindings.principal_id
		role_bindings.role_id role_bindings.scope_id role_permissions.role_id roles.id roles.org_id runs.org_id runs.id runs.node_id
		secrets.org_id sessions.org_id sessions.account_id settings.org_id specs.org_id volume_usage.org_id volume_usage.node_id
		at_rest.id schema_migrations.version`},
	{KindPublic, "a list of ids, of apps or channels, that a grant, token, invite or rule is limited to", `
		agent_grants.apps api_tokens.apps invites.apps oauth_codes.apps notify_rules.apps notify_rules.channels`},
	{KindPublic, "a name people chose, which every page shows and queries find rows by; a name is no place for a secret, and the docs say so", `
		accounts.name api_tokens.name app_fragments.app approved_commands.app apps.name apps.names apps.data_name backup_requests.app
		backup_requests.resource backup_runs.app backup_runs.resource backup_runs.target deployments.app imports.app imports.resource
		job_state.app job_state.job nodes.name notify_channels.name notify_events.app notify_rules.name oauth_clients.name
		orgs.slug orgs.name orgs.prefix overrides.app roles.name runs.app runs.service runs.job secrets.app secrets.name settings.key
		specs.app objects.ref objects.name objects.next_name`},
	{KindPublic, "who did it: an account's name, an id or SheerGlass itself", `
		api_tokens.created_by audit.actor backup_requests.actor cleanup_requests.requested_by deployments.actor host_assignments.created_by
		imports.actor invites.created_by node_grants.created_by notify_channels.created_by notify_rules.created_by overrides.actor
		role_bindings.created_by roles.created_by runs.actor secrets.set_by settings.updated_by`},
	{KindPublic, "one of a fixed set of words that SheerGlass's code chooses, never text from a person or a program", `
		agent_grants.scopes api_tokens.kind api_tokens.scopes approval_holds.method approval_holds.state apps.state
		at_rest.scrub audit.action audit.source audit_epochs.kind backup_requests.kind backup_runs.kind data_keys.purpose
		deployments.state invites.role members.role nodes.arch nodes.availability notify_channels.kind notify_channels.service
		notify_deliveries.medium notify_deliveries.state notify_events.kind notify_events.severity notify_events.clears notify_events.state
		notify_mutes.kind notify_rules.kinds notify_rules.severities notify_rules.roles notify_state.severity oauth_codes.kind
		oauth_codes.scopes oauth_codes.state objects.kind objects.origin role_bindings.principal_kind role_bindings.scope_kind
		role_permissions.permission runs.trigger runs.state secrets.source schema_migrations.name`},
	{KindPublic, "a time, in nanoseconds or seconds since 1970", `
		accounts.locked_until accounts.created_at accounts.email_verified_at agent_grants.created_at agent_grants.expires_at
		agent_grants.last_used api_tokens.expires_at api_tokens.created_at api_tokens.last_used approval_holds.created_at
		approval_holds.expires_at approval_holds.decided_at approval_holds.ticket_until apps.created_at apps.state_at
		at_rest.scrubbed_at at_rest.scrub_tried_at at_rest.old_text_before audit.at audit_epochs.started_at backup_requests.created_at backup_requests.done_at
		backup_runs.at cleanup_requests.at cleanup_requests.finished_at cleanup_runs.started_at cleanup_runs.finished_at
		data_keys.created_at deployments.started_at deployments.finished_at email_verifications.expires_at host_assignments.created_at
		imports.created_at imports.done_at invites.expires_at invites.used_at job_state.last_fire join_tokens.created_at
		join_tokens.used_at account_places.seen_at login_attempts.window_start node_grants.created_at node_reports.at node_tokens.created_at nodes.last_seen
		nodes.key_at nodes.plain_http_at notify_channels.created_at notify_deliveries.next_at notify_deliveries.created_at notify_deliveries.sent_at
		notify_events.at notify_inbox.read_at notify_inbox.at notify_mutes.until notify_mutes.created_at notify_rules.updated_at
		notify_state.pending_since notify_state.last_sent_at oauth_clients.created_at oauth_codes.expires_at oauth_codes.last_poll
		objects.created_at orgs.created_at overrides.at refresh_tokens.created_at refresh_tokens.used_at role_bindings.created_at
		roles.created_at runs.created_at runs.fetched_at runs.started_at runs.finished_at schema_migrations.applied_at secrets.set_at
		sessions.created_at sessions.last_seen sessions.proved_at sessions.reauth_at settings.updated_at specs.created_at volume_usage.at`},
	{KindPublic, "a count, a size, a number of a version or a step, or a time span", `
		accounts.totp_last_step accounts.failures accounts.sessions_ended app_fragments.generation approval_holds.target_gen apps.rename_gen
		assignments.generation at_rest.scrub_attempts audit.digest_version backup_runs.size_bytes cleanup_runs.freed_bytes
		deployments.spec_version email_verifications.attempts login_attempts.failures nodes.cpus nodes.memory_mb
		notify_channels.config_failures notify_deliveries.attempts oauth_codes.lifetime_s runs.timeout_ns runs.exit_code
		runs.output_len specs.version volume_usage.used_bytes volume_usage.cap_bytes`},
	{KindPublic, "a yes or no, or a state's number", `
		accounts.totp accounts.operator accounts.email_prompt_dismissed app_fragments.settled app_fragments.verify_closed backup_runs.ok cleanup_runs.ok
		data_keys.active host_assignments.subtree imports.ok invites.operator node_grants.grant_hold nodes.rolling nodes.renames nodes.stats
		notify_channels.box notify_channels.enabled notify_events.box notify_inbox.box notify_rules.email notify_rules.enabled
		notify_state.open oauth_clients.first_party oauth_codes.used runs.stop_requested`},
	{KindPublic, "a capability flag the agent announces on its poll", `nodes.verify nodes.tailnet`},
	{KindPublic, "a time (unix ns) the ingress node's tailnet device joined with a key set then, or began to need a login", `nodes.tailnet_joined_at nodes.tailnet_lost_at`},
	{KindPublic, "what decides the ingress node's tailnet join: a control server's hash, a generation and a key's time, state volume names, a flag", `
		nodes.tailnet_server nodes.tailnet_key_gen nodes.tailnet_key_gen_at nodes.tailnet_states nodes.tailnet_removal_due`},
	{KindPublic, "a count of changes to a node that committed and are not composed into its assignment yet", `nodes.recompose_due`},
	{KindPublic, "an address a person signs in with or was sent a code at; queries find the account by it, and it is shown to operators", `
		accounts.email email_verifications.email`},
	{KindPublic, "a password's slow hash (argon2id, with its own salt): a guess costs as much as a sign-in, and sign-in is the place that limits guesses", `
		accounts.password`},
	{KindPublic, "a PKCE challenge, the hash of a verifier the client made at random and sends in the clear itself", `oauth_codes.challenge`},
	{KindPublic, "a route's pattern from SheerGlass's own table, never a request's path", `approval_holds.pattern`},
	{KindPublic, "what an entry is about: an id, a name or a host; any value goes in data_enc", `audit.target`},
	{KindPublic, "an entry's hash from digest version 4 on, over the entry and a salt that is a keyed hash of its place (internal/audit/digest4.go): nobody with the file can test a guess of an entry; empty for an entry from before, whose hashes are in old_hashes_enc", `
		audit.hash audit.prev_hash`},
	{KindPublic, "the hash of an organisation's newest entry, signed: its entries' hashes are themselves sealed or salted, so it lets nobody test a guess", `
		audit_heads.hash`},
	{KindPublic, "a signing key's public half, a hash of public rows, or a signature: made to be checked by anyone", `
		nodes.public_key audit_epochs.public_key audit_epochs.prev_hash audit_epochs.logs_hash audit_epochs.signature audit_heads.signature`},
	{KindPublic, "an image's reference and digest, which a node pulls from its registry by name; a reference with a user name or password is refused always (newImagesRefusal, checkRunImage), and the scrub takes one stored before v0.18.0 out", `
		deployments.images deployments.digests runs.image`},
	{KindPublic, "the images a node's cleanup removed, by reference; the intake takes only image references (dockerName, TestPlainNodeStringsAreChecked)", `cleanup_runs.removed`},
	{KindPublic, "a commit's hash, which says which code ran", `deployments.commit_sha`},
	{KindPublic, "a public host name, which DNS shows anyway", `host_assignments.host`},
	{KindPublic, "a job's schedule and time zone, from its spec", `job_state.schedule`},
	{KindPublic, "what failed sign-ins and code checks are counted by: a client's address, an account's or an organisation's id (alone, or with a client's address or a credential's hash), a session's hash (as sessions.id_hash holds it), or a hash of a name no account has, keyed with a key held only in memory; never a name or code that was typed", `login_attempts.key`},
	{KindPublic, "the address a client registered from, kept to limit registrations", `oauth_clients.created_addr`},
	{KindPublic, "what a node reports of itself: its location and its volumes' names; the intake keeps free text out (takeNodeInfo's labelForm, dockerName, TestPlainNodeStringsAreChecked)", `
		nodes.location volume_usage.name`},
	{KindPublic, "a machine's hardware, as its agent reported it; the intake keeps free text out (takeNodeInfo's labelForm and pathForm, TestPlainNodeStringsAreChecked)", `nodes.disks nodes.gpus`},
	{KindPublic, "a channel's service and its host, with no path, user or password: the URL is in the vault", `notify_channels.display`},
	{KindPublic, "names of what an event is about, and a page of SheerGlass, chosen by its code; the event's text is in title_enc and body_enc", `
		notify_events.subject notify_events.link notify_events.dedup_key notify_state.key`},
	{KindPublic, "where an OAuth client is sent back to, which it registered itself, and the API it asked for", `
		oauth_clients.redirect_uris oauth_codes.redirect_uri oauth_codes.resource`},
	{KindPublic, "a key in a spec, such as services.web.domain; its value is in value_enc", `overrides.path`},
	{KindPublic, "the names of a run's env variables and secrets; their values are sealed", `runs.env_names runs.secret_names`},
}
