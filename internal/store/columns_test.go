package store

import (
	"slices"
	"strings"
	"testing"
)

// plainColumns is every column with text or bytes that is not encrypted, with
// why that is right. A secret, or text from outside (a program's output, an
// error that may quote one), is never put here: it gets an *_enc column and
// an entry in SealedColumns.
var plainColumns = []struct{ why, columns string }{
	{"an id SheerGlass made, which says nothing", `
		accounts.id agent_grants.id agent_grants.org_id agent_grants.account_id agent_grants.client_id api_tokens.id api_tokens.org_id
		api_tokens.account_id api_tokens.grant_id app_fragments.org_id app_fragments.node_id app_fragments.deployment approval_holds.id
		approval_holds.org_id approval_holds.grant_id approval_holds.account_id approval_holds.app_id approved_commands.org_id
		approved_commands.account_id apps.id apps.org_id apps.data_org assignments.node_id audit.org_id audit.app_id audit_heads.org_id
		backup_requests.org_id backup_requests.id backup_requests.node_id backup_runs.org_id backup_runs.node_id backup_runs.repo_org
		cleanup_requests.id cleanup_requests.node_id cleanup_runs.id cleanup_runs.node_id cleanup_runs.request_id data_keys.id data_keys.org_id
		deployments.org_id deployments.id email_verifications.account_id host_assignments.org_id imports.org_id imports.id imports.node_id
		invites.org_id job_state.org_id join_tokens.grant_org join_tokens.node_id join_tokens.replace_node members.org_id members.account_id
		node_grants.node_id node_grants.org_id node_reports.node_id node_tokens.node_id nodes.id nodes.key_id notify_channels.org_id
		notify_channels.id notify_deliveries.org_id notify_deliveries.id notify_deliveries.event_id notify_deliveries.channel_id
		notify_deliveries.account_id notify_events.org_id notify_events.id notify_events.app_id notify_events.node_id notify_inbox.org_id
		notify_inbox.account_id notify_inbox.event_id notify_inbox.app_id notify_mutes.org_id notify_mutes.id notify_mutes.account_id
		notify_mutes.app_id notify_rules.org_id notify_rules.id notify_state.org_id oauth_clients.id oauth_codes.client_id oauth_codes.org_id
		oauth_codes.account_id oauth_codes.grant_id objects.org_id objects.app_id orgs.id overrides.org_id refresh_tokens.grant_id
		role_bindings.org_id role_bindings.principal_id role_bindings.role_id role_bindings.scope_id role_permissions.role_id roles.id
		roles.org_id runs.org_id runs.id runs.node_id secrets.org_id sessions.org_id sessions.account_id settings.org_id specs.org_id
		volume_usage.org_id volume_usage.node_id`},
	{"a list of ids (apps, channels)", `agent_grants.apps api_tokens.apps invites.apps oauth_codes.apps notify_rules.apps notify_rules.channels`},
	{"a name people chose, shown on every page and used in queries", `
		accounts.name api_tokens.name app_fragments.app approved_commands.app apps.name apps.data_name backup_requests.app
		backup_requests.resource backup_runs.app backup_runs.resource backup_runs.target deployments.app imports.app imports.resource
		job_state.app job_state.job nodes.name nodes.location notify_channels.name notify_events.app notify_rules.name oauth_clients.name
		orgs.slug orgs.name orgs.prefix overrides.app roles.name runs.app runs.service runs.job secrets.app secrets.name settings.key
		specs.app volume_usage.name objects.ref objects.name objects.next_name`},
	{"who did it: a name or an id", `
		api_tokens.created_by audit.actor backup_requests.actor cleanup_requests.requested_by deployments.actor host_assignments.created_by
		imports.actor invites.created_by node_grants.created_by notify_channels.created_by notify_rules.created_by overrides.actor
		role_bindings.created_by roles.created_by runs.actor secrets.set_by settings.updated_by`},
	{"one of a fixed set of words", `
		agent_grants.scopes api_tokens.kind api_tokens.scopes approval_holds.method approval_holds.state apps.names apps.state
		at_rest.scrub audit.action audit.source audit_epochs.kind backup_requests.kind backup_runs.kind data_keys.purpose
		deployments.state invites.role members.role nodes.arch nodes.availability notify_channels.kind notify_channels.service
		notify_deliveries.medium notify_deliveries.state notify_events.kind notify_events.severity notify_events.clears notify_events.state
		notify_mutes.kind notify_rules.kinds notify_rules.severities notify_rules.roles notify_state.severity oauth_codes.kind
		oauth_codes.scopes oauth_codes.state objects.kind objects.origin role_bindings.principal_kind role_bindings.scope_kind
		role_permissions.permission runs.trigger runs.state secrets.source schema_migrations.name`},
	{"a hash of a random token, or a password's slow hash: neither gives it back", `
		accounts.password api_tokens.hash invites.hash join_tokens.hash node_tokens.hash oauth_codes.hash refresh_tokens.hash
		sessions.id_hash oauth_codes.challenge`},
	{"a keyed hash (keyedHashes): without the hash key nobody can test a guess", `
		approval_holds.request_hash approved_commands.argv_hash email_verifications.token_hash email_verifications.code_hash
		oauth_codes.user_code_hash`},
	{"a hash with a salt that needs the hash key (audit.DigestV4); '' for an entry whose hash has none", `audit.hash audit.prev_hash audit_heads.hash`},
	{"a public key, or a signature", `nodes.public_key audit_epochs.public_key audit_epochs.prev_hash audit_epochs.logs_hash
		audit_epochs.signature audit_heads.signature`},
	{"a data key, encrypted with the master key", `data_keys.wrapped`},
	{"an address a person signs in with or was sent a code at; queries find it", `accounts.email email_verifications.email`},
	{"a route's pattern, never a request's own path", `approval_holds.pattern`},
	{"what an entry is about: an id, a name or a host; a value goes in data", `audit.target`},
	{"an image's reference and its digest", `deployments.images runs.image cleanup_runs.removed`},
	{"a commit's hash", `deployments.commit_sha`},
	{"a public host", `host_assignments.host`},
	{"a job's schedule and time zone", `job_state.schedule`},
	{"a client's address, for the rate limit", `login_attempts.key oauth_clients.created_addr`},
	{"a machine's hardware", `nodes.disks nodes.gpus`},
	{"a channel's service and redacted host: its URL is in the vault", `notify_channels.display`},
	{"names of what an event is about, or a page of SheerGlass, chosen by its code; its text is in title and body", `
		notify_events.subject notify_events.link notify_events.dedup_key notify_state.key`},
	{"where a client is sent back to, which it registered", `oauth_clients.redirect_uris oauth_codes.redirect_uri oauth_codes.resource`},
	{"a key in a spec (services.web.domain); its value is encrypted", `overrides.path`},
	{"names of env variables and secrets; their values are encrypted", `runs.env_names runs.secret_names`},
}

// TestEveryTextColumnDecided: a column that can hold text is encrypted, or is
// in plainColumns with its reason.
func TestEveryTextColumnDecided(t *testing.T) {
	s := openTest(t)
	rows, err := s.db.Query(`SELECT m.name || '.' || p.name FROM sqlite_master m, pragma_table_info(m.name) p
		WHERE m.type='table' AND upper(p.type)<>'INTEGER' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	have, err := scanColumn[string](rows)
	if err != nil {
		t.Fatal(err)
	}
	decided := map[string]int{}
	for _, g := range plainColumns {
		for _, c := range strings.Fields(g.columns) {
			decided[c]++
		}
	}
	for _, c := range SealedColumns {
		if !strings.HasSuffix(c.New, "_enc") {
			t.Errorf("%s.%s: an encrypted column's name ends in _enc", c.Table, c.New)
		}
		decided[c.Table+"."+c.New]++
	}
	for _, c := range have {
		if decided[c] == 0 {
			t.Errorf("%s can hold text: encrypt it (SealedColumns) if a secret or text from outside can land in it, or say in plainColumns why not", c)
		}
		if strings.HasSuffix(c, "_enc") && !slices.ContainsFunc(SealedColumns, func(s SealedColumn) bool { return s.Table+"."+s.New == c }) {
			t.Errorf("%s is named as an encrypted column and is not in SealedColumns", c)
		}
	}
	for c, n := range decided {
		if !slices.Contains(have, c) {
			t.Errorf("%s is listed and not in the schema", c)
		}
		if n > 1 {
			t.Errorf("%s is listed %d times", c, n)
		}
	}
}
