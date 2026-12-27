package sweep

import "encoding/base64"

func b64std(b []byte) string { return base64.StdEncoding.EncodeToString(b) }
func b64url(b []byte) string { return base64.URLEncoding.EncodeToString(b) }

// notSwept are the writes TestSecretSweep doesn't send the marker through,
// grouped, each group with the code that keeps a secret out of what it
// writes.
var notSwept = []struct{ why, entries string }{
	{"an operator's reason for accepting a break in the audit log, typed by a person and kept in the platform's log as it is said (AcceptAuditBreak in internal/api/auditcheck.go); the check of the logs takes no input at all (CheckAudit)", `
		method AcceptAuditBreak
		method CheckAudit
		route POST /v1/platform/audit/accept
	`},
	{"names a box secret and the digest of a plan: the value is never read, only deleted (DeletePlatformSecret, deletePlanned in internal/api/secretdelete.go); an operator's, as the delete of an app's secret that the sweep sends", `
		method DeletePlatformSecret
		route DELETE /v1/platform/secrets/{name}
	`},
	{"names variables and the SHA-256 of the value a person saw, compared with the value now and dropped; the entry env.confirm names the variables (ConfirmEnv in internal/api/envseen.go)", `
		method ConfirmEnv
		route POST /v1/apps/{app}/env/confirm
	`},
	{"names an open invite by its id, a hex reference to a row, and deletes it (RevokeInvite, RevokePlatformInvite in internal/api/invites.go): no text a secret could be in, and the entry invite.revoke names only the role and the scope", `
		method RevokeInvite
		method RevokePlatformInvite
		route DELETE /v1/org/invites/{id}
		route DELETE /v1/platform/invites/{id}
	`},
	{"names a node and the key id an owner approves; a key id that isn't the node's held one is refused, and what is stored is the empty hold (ApproveNodeKey in internal/api/nodekeyhold.go): no text a secret could be in", `
		method ApproveNodeKey
		route POST /v1/org/nodes/{node}/approve-key
	`},
	{"takes an organisation's slug and answers a new session (SwitchOrg in internal/api/switchorg.go): no text a secret could be in", `
		method SwitchOrg
		route POST /v1/account/org
	`},
	{"takes ids, names checked by their forms, and flags only: no text a secret could be in (the handlers decode path ids and fixed fields; appNameRe, settings.Lookup, the store's ids)", `
		method DeleteChannel
		method DeleteMute
		method DeleteRule
		method DeleteOrg
		method DeleteBoxChannel
		method DeleteDNS
		method LeaveOrg
		method RemoveMember
		method RemoveMemberAccess
		method RevokeGrant
		method RevokeNodeGrant
		method RevokeToken
		method RevokeOAuthToken
		method ResetEnv
		method ResetDomain
		method UnassignHost
		method StopRun
		method MarkRead
		method DismissEmailPrompt
		method ConfirmRecoveryKey
		method RequestCleanup
		method RunBackup
		method CheckBackup
		method SetOperator
		method UnlockAccount
		route DELETE /v1/apps/{app}/domains/{service}
		route DELETE /v1/apps/{app}/env/{name}
		route DELETE /v1/dns/{zone}/{id}
		route DELETE /v1/grants/{id}
		route DELETE /v1/notify/channels/{name}
		route DELETE /v1/notify/mutes/{id}
		route DELETE /v1/notify/rules/{name}
		route DELETE /v1/org
		route DELETE /v1/org/members/{account}
		route DELETE /v1/org/members/{account}/access
		route DELETE /v1/platform/hosts/{host}
		route DELETE /v1/platform/nodes/{node}/grants/{org}
		route DELETE /v1/platform/notify/channels/{name}
		route DELETE /v1/tokens/{id}
		route POST /v1/runs/{id}/stop
		route POST /v1/notifications/read
		route POST /v1/backups/run
		route POST /v1/backups/check
		route POST /v1/platform/cleanup/{node}
		route POST /v1/recovery-key/confirm
		route POST /v1/org/leave
		route PUT /v1/platform/accounts/{account}/operator
		route POST /v1/platform/accounts/{account}/unlock`},
	{"names a node by its name, looked up in the box's nodes: it makes a random verifier key, kept sealed in the default organisation's vault, and keyed hashes of the gate tokens of the node's apps, never the tokens (ReplaceVerifierKey in internal/api/verifierkey.go; TestTokenNeverInTheClear in internal/api searches for the tokens it hashes)", `
		method ReplaceVerifierKey
		route POST /v1/platform/nodes/{node}/verifier-key`},
	{"asks the box to update to a version, which must be a plain vMAJOR.MINOR.PATCH (release.ValidVersion, upgrade.WriteRequest)", `
		method RequestUpdate
		method RequestUpdateCheck
		method RecordUpgrade
		route POST /v1/update
		route POST /v1/update/check
		route POST /v1/upgrades`},
	{"a token, code or secret that SheerGlass makes at random and shows once to its maker: stored only as its hash or sealed (store.Columns random-hash and keyed-hash, TestSecretSweep/ColumnValuesMatchTheirKind; a webhook secret in the vault)", `
		method CreateToken
		method CreateInvite
		method CreatePlatformInvite
		method MintJoinToken
		method RotateWebhookSecret
		method RotateBoxWebhookSecret
		method StartDevice
		method ConsentCode
		method ConsentDevice
		method ExchangeCode
		method RefreshGrant
		method PollDevice
		method PendingCode
		route POST /v1/tokens
		route POST /v1/org/invites
		route POST /v1/platform/invites
		route POST /v1/join-tokens
		route POST /v1/notify/channels/{name}/secret
		route POST /v1/platform/notify/channels/{name}/secret`},
	{"a password or an authenticator code: hashed with argon2id (accounts.password) or checked and dropped; TestSignInNeverLogsSecrets and TestOAuthPathsNeverLogSecrets (internal/api) keep them out of logs, errors and audit entries", `
		method SignIn
		method ConfirmSignIn
		method Reauthenticate
		method RotateTOTP
		method ConfirmRotateTOTP
		method ChangePassword
		method ResetTOTP
		method AcceptInvite
		method JoinOrg
		method SetAccountEmail
		method VerifyAccountEmail
		route POST /v1/signin
		route POST /v1/account/email/verify
		route POST /v1/account/join
		route POST /v1/account/totp
		route POST /v1/account/totp/rotate
		route POST /v1/account/totp/rotate/confirm
		route POST /v1/account/password
		route PUT /v1/account/email
		route POST /v1/invites/accept
		route POST /v1/platform/accounts/{account}/reset-totp
`},
	{"the same store write as a swept one: a value goes into the vault through secrets.Vault.Set, sealed as SetSecret's (secrets.value_enc, SealedColumns)", `
		method SetBackupSecret
		method SetPlatformSecret
		route PUT /v1/backups/secrets/{name}
		route PUT /v1/platform/secrets/{name}`},
	{"an OAuth client's name and redirect URIs, which whoever registers it chooses: plain text by design, no secret goes there; the name and the URIs are checked by their form, and a stranger's registrations are limited (oauth.go checkRegistration, registrationsPerHour, maxUngrantedClients)", `
		method RegisterClient`},
	{"the same code as a swept channel write: the URL goes into the vault, only its service and host are shown (notifychannels.go, notify_channels.display; TestChannelSecretNeverShown); a test's answer is redacted (TestOutcomeDetailStaysWhereItIsShown)", `
		method UpdateChannel
		method TestChannel
		method CreateBoxChannel
		method UpdateBoxChannel
		method TestBoxChannel
		route PATCH /v1/notify/channels/{name}
		route POST /v1/notify/channels/{name}/test
		route POST /v1/platform/notify/channels
		route PATCH /v1/platform/notify/channels/{name}
		route POST /v1/platform/notify/channels/{name}/test`},
	{"who may reach a service: address ranges, a secret's name and a header's, each checked by its form as a file's list is (spec.ParseAllowJSON, spec.CheckAllow) and stored sealed (overrides.value_enc); a token is named, never its value, which stays in the vault and the verifier's hashes; then the swept deploy's own code redeploys (SetAccess, ClearAccess in internal/api/serviceaccess.go)", `
		method SetAccess
		method ClearAccess
		route PUT /v1/apps/{app}/access/{service}
		route DELETE /v1/apps/{app}/access/{service}`},
	{"the same code as the swept deploy: a redeploy reads the sealed stored spec and deploys it through deploy() (service_redeploy.go), and its plan only reads", `
		method Redeploy
		method PlanRedeploy
		route POST /v1/apps/{app}/redeploy`},
	{"a name, a host or a role, each checked by its form and stored as a name (orgs' slug check, hostname.Canonical, authz's role names, the notify rule's fixed kinds; store.Columns public names)", `
		method CreateOrg
		method RenameOrg
		method AssignHost
		method GrantNode
		method SetMemberAccess
		method SetMute
		method SaveRule
		method SetDomain
		route POST /v1/orgs
		route PATCH /v1/org
		route PUT /v1/org/members/{account}
		route PUT /v1/platform/hosts/{host}
		route PUT /v1/platform/nodes/{node}/grants/{org}
		route POST /v1/notify/mutes
		route PUT /v1/notify/rules/{name}
		route PUT /v1/apps/{app}/domains/{service}`},
	{"the server's own loops, which no route reaches (methodTable: operatorCheck): they write what swept writes stored, sealed again (SealedColumns), and fixed words", `
		method AutoUpdate
		method JobTick
		method NotifyDeliver
		method NotifyWatch
		method RecomposeStale
		method RecordSelfBackup
		method RenamePrefixes
		method ResealAll
		method SettleApps
		method SweepOAuth
		method AuditRefusal`},
	{"what a node sends: node bodies hold no free text (nodetext.go's intake, plainNodeStrings; TestNodeBodiesHoldNoFreeText, TestPlainNodeStringsAreChecked), and an error is replaced by SheerGlass's own words", `
		route POST /v1/nodes/{id}/backups
		route POST /v1/nodes/{id}/audit-witness
		route POST /v1/nodes/{id}/cleanup
		route POST /v1/nodes/{id}/logs/{req}`},
}
