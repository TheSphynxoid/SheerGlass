# AGENTS.md

Instructions for coding agents working in this repository. To **operate**
SheerGlass (deploy, import, back up, upgrade a box), read
[docs/agents.md](docs/agents.md) instead; it needs no code reading.

## What this is

SheerGlass is a self-hosted platform written in Go. It has three binaries:

- `cmd/sheerglassd`: the control plane (API, web UI, SQLite, vault, audit log).
- `cmd/sheerglass-agent`: runs on each machine and drives Docker.
- `cmd/sheerglass`: the owner's CLI.

See [README.md](README.md) for the layout.

## Build and test

```sh
sh build.sh                      # all binaries into bin/<os>-<arch>/ (templ and Tailwind generation included)
go vet ./... && GOOS=linux go vet ./cmd/... ./internal/upgrade/
go test ./...
```

`internal/api` has many tests, and go test runs them one after the other.
`sh scripts/test-shards.sh -race ./internal/api 6` runs them in six parts at
once, `2/6` in place of `6` only the second part, and
`sh scripts/test-shards.sh -race others ./internal/api` every other package. CI
does the same; a new test needs nothing.

No test depends on real time passing within a window. A wait for
something to happen uses `testwait.For`; code with a deadline, timeout or
interval takes a `clock.Clock`, and its tests use `clock.NewFake`
(`testing/synctest` is fine for code that blocks only on channels and
timers, not on the network). CI runs
a nightly stress pass (`.github/workflows/stress.yml`): the race detector,
each test several times, on one CPU and on two.

Tests that drive a real Docker daemon (`internal/runtime/docker`,
`internal/ingress`) carry the build tag `docker`: CI and the release run
them with `go test -tags docker ./internal/runtime/docker/ ./internal/ingress/`.
Run them too after changing the Docker driver or the ingress, on a machine
with Docker (they touch only what they labelled).

Run all three before saying a change is done. Some tests guard more than
code:

- `internal/settings` regenerates the settings reference in `docs/install.md`.
  After changing a setting, run
  `go test ./internal/settings/ -run TestInstallDoc -update` and commit the
  doc.
- `internal/spec` generates the JSON Schema of `sheerglass.yaml`,
  `docs/sheerglass.schema.json`, from the spec types, `FieldDocs` and
  `schemaExtras`. After changing a spec type or a rule `Validate` enforces
  on a key's form, run `go test ./internal/spec/ -run TestSchemaDoc -update`
  and commit the file. A release that adds a key raises `spec.Version`
  (an older server refuses every key it does not know; with the version
  it names that instead).
- A route is declared once, in `routeTable` (`internal/api/routes.go`):
  its pattern, who may call it, its listeners, its service method (for a
  perm route) and its handler and doc. `internal/api` generates the API
  reference, `docs/openapi.json`, from those docs and the wire types. A new
  route needs a doc with a summary (`TestEveryRouteDocumented`), and
  `TestRouteDocsMatchHandlers` checks each doc against its handler's
  source (the request type, query parameters, answer types and statuses).
  After changing a route or a wire type, run
  `go test ./internal/api/ -run TestOpenAPIDoc -update` and commit the file.
- An exported `*api.Service` method is declared once, in `methodTable`
  (`internal/api/methods.go`): its check, its risk rule, whether it only
  reads, whether it needs membership, and whether agents are refused it.
  `internal/ui`'s `TestGetHandlersOnlyRead` keeps a GET handler to the
  methods declared as reads. A method that returns a credential should not
  be exported to the UI at all.
- `internal/ui`'s `TestRoutePermCoversReachedMethods` checks the kind fit
  too: a route admitted at app scope (or on any app) reaches no
  organisation read. A page an app-scoped member may open reads the
  organisation's state (or one app named in its query) only through a gate
  in `internal/ui/gates.go`, whose reach `TestGatedReadsStayInTheirGate`
  checks against what its constructor admits; `TestGatesOnlyFromTheirConstructors`
  keeps a gate from being made, kept or changed outside its constructor, and
  `TestServiceOnlyInUISvc` keeps `*api.Service` in `UI.svc` alone, which the
  route checks rely on. `TestUINoUnsafe` keeps `unsafe` out of
  `internal/ui`: with it a gate could be written through a pointer.
- `internal/ui` keeps the UI and the API level. `TestParity` keeps every
  UI change one the API and the CLI can make; `TestEveryWriteHasAUIRoute`
  keeps every service write reached by a UI route, or in `uiExempt` as
  machinery, a credential or an agent-only flow. A new write fails it
  until the UI does it.
- `internal/cli` and `cmd/sheerglassd` check that every command is named in
  `docs/agents.md`. Document a new command there.
- The docs ship inside the binaries (`docs.go` at the root embeds them;
  `internal/docs` serves them at `/llms.txt` and prints them for
  `sheerglass docs`). `internal/docs` checks that every relative link in
  them names a shipped file. A new doc that `llms.txt` or a shipped doc
  links to must be added to the `//go:embed` list in `docs.go`.
  `TestCitedSectionsExist` keeps every section the code cites by title
  (`see "<title>" in docs/install.md`) a heading or a bold paragraph
  title of that doc: renaming one fails it.
- `internal/api` guards who may do what. `TestRoutePermCoversReachedMethods`
  (in `internal/api`, and its counterpart in `internal/ui`) keeps every
  route's permission at least what the service methods it reaches need
  (each method's `check` in `methodTable`). A check holds a
  permission and the kind of check: at organisation scope, on the app the
  call names, a filter over the apps the actor reaches, a record checked
  against its own app, membership, or the operator flag; a route's kind
  must fit the methods it reaches as well as their permissions.
  `TestEveryMethodHasAPermission` keeps every exported method listed, and
  an organisation-only permission out of every kind but the organisation's.
  `TestScopesNeverExceedRole` keeps a token from holding more than its
  creator's role allows. `TestOperatorNonMemberCannotReadContent` keeps an
  operator who is not a member of an organisation away from its env,
  logs, secrets, settings and audit log. `TestSignInNeverLogsSecrets` keeps
  passwords, authenticator codes and tokens out of logs, errors and audit
  entries on the sign-in path.
- `internal/api` guards scoped access (a role is held on the organisation
  or on one app). `TestBuiltinRoles` (in `internal/api/authz`) keeps the
  four built-in roles' permission sets frozen.
  `TestIntegrationTokenNeverManages` keeps an integration token from
  managing tokens, members or invites. `TestRollbackFailsClosed` keeps
  `members.role` (what a release before v0.15.0 reads) empty for every set
  of bindings: a member's access is its bindings alone, and nothing reads
  that column. `TestAppScopedMemberSeesOnlyItsApp`,
  and its UI twins `TestAppScopedMemberUIRoutesHideOtherApps` and
  `TestAppScopedMemberSeesOnlyItsAppUI`, answer an app outside a member's
  scope exactly as an app that does not exist, on every route; a new route
  fails them until it has a case. `TestRecordsOutsideScopeNotFound` and
  `TestPerAppMapsCarryOnlyScopedApps` do the same for records and per-app
  maps, and `TestAppScopedAuditSeesOnlyItsApp` for the audit log.
  `TestGrantNeverExceedsGranter` refuses a role or an invite at a scope
  where the granter lacks one of its permissions.
  `TestConsentAppOutsideScopeSameAsUnknown` keeps an agent's consent from
  telling which apps exist. `TestSecretPipeNeedsSourceApp` keeps a secret
  pipe reading its source with the caller's own rights (`secrets.read` on
  the source app). `TestAgentCreateOrgHeld` holds an agent's new
  organisation for the person's approval. `TestSystemScopeCallersListed`
  keeps every caller of `systemScope` (a handle on every app of an
  organisation) listed with its reason.
- `internal/api` guards agent access. A new exported `*Service` method needs
  a risk rule in its `methodTable` entry (`TestEveryMethodHasARiskRule`),
  and a new perm route names its method in its `routeTable` entry
  (`TestAgentRoutesAllRuled`). `TestNeverForAgents`
  keeps minting tokens, invites, authenticator rotation, consent and
  approving holds out of an agent's hands whatever it asks.
  `TestTicketRefusesChangedRequest` and `TestTicketRechecksRoleAndGrant`
  keep an approval single-use, bound to the exact request (a secret's value
  included), and void once the person's role or the grant changes.
  `TestAgentNeverReachesPlatform` keeps an agent token off every platform
  and operator route. `TestOAuthPathsNeverLogSecrets` keeps tokens, codes,
  refresh tokens, verifiers and secret values (held, piped or typed) out of
  the log and the audit entries.
  A setting an agent saves is held unless `safeSettings` lists it with its
  reason (`TestSettingsRisk`), and a hold that masks a destination shows its
  host (`TestHoldShowsMaskedDestination`). A stored secret does not follow a
  changed destination: `TestMailPasswordStaysWithItsServer`,
  `TestPullTokenStaysWithItsRegistry`, and
  `TestEverySecretSettingHasItsDestinationChecked` for a new secret setting.
  An agent's deploy is held when it would land on another node
  (`TestDeployToAnotherNodeIsHeld`) or takes something away or changes what
  keeps the data (`TestDeployThatTakesAwayIsHeld`), and for any mount of a
  new service (`TestRemovedVolumeMountedAgainIsHeld`).
- `internal/api` guards the rings (what only an operator may change).
  `TestSystemSettingsNeedOperator` and `TestSelfTargetEntryNeedsOperator`
  keep the system settings (every server setting, the default
  organisation's backup schedule and control plane target, its Cloudflare
  settings, and the control plane target's entry in its backup targets)
  behind an operator. `TestBoxSecretNeedsOperator` does the same for the
  box's own platform secrets (the tunnel token, the off-box control plane
  target's password). `TestSettingsVaultNamesOnlyThroughSettings` keeps
  the vault names a setting owns (the Cloudflare and DNS challenge tokens,
  the registry pull token) off the secrets routes, so they are set only
  through settings and its system-setting rule. A service method that needs
  an operator checks it itself, even when a non-operator route reaches it
  (as `SetSecret` reaches `SetPlatformSecret`): the route's permission does
  not cover it. `TestPlatformRoutesNeedOperator` keeps every
  `/v1/platform/` route operator-only and private, and every other
  operator route on a fixed list; a new one fails it.
  `TestNodeRoutesActOnlyOnOwnWork` keeps a node, of the same organisation
  or another, away from the runs, copies, log reads, imports and backup
  results of another node; a new `nodeOnly` route that takes an id besides
  the node's own must be added to its table.
- `internal/api` guards what a value that can't be opened may stop.
  `TestDamagedValueStopsOnlyItsOwn` damages a value of every encrypted column
  in turn, in a running server and after a start, and wants every other app
  and organisation to deploy, the node's calls answered and nothing gone from
  its assignment. A new encrypted column needs an entry in `columnCases`
  (`TestEveryEncryptedColumnHasADamageCase`): what it may stop, with the
  reason when that is more than its own app, and how it is repaired.
- `internal/store` guards the migrations: `TestMigrationNumbering` (names
  `NNNN_name.sql`, contiguous from 0001), `TestMigrationsAreNotEdited`
  (every file's hash is in `internal/store/migrations.sum`) and
  `TestMigrationsApplyOverTheirPredecessor` (each migration applies over the
  one before it). Never edit a released migration; add a new one, then run
  `go test ./internal/store/ -run TestMigrationsAreNotEdited -update` to
  append it to `migrations.sum`, and commit both.
- `internal/store` keeps organisations and apps apart. Raw SQL lives only
  in `internal/store`: everything else reaches an organisation's rows
  through a handle (`store.For`, `ForNode`), and `TestStoreScopedOnly`
  fails on a new raw query, a new maker of handles outside its allowlist,
  or a store method on an owned table that is not the handle's (a box-wide
  one goes in `storeExceptions` with its reason). `TestScopedHandleNeverLeaks`
  calls every handle method against two organisations of two apps and two
  nodes each; a new handle method needs a fixture there, aimed at the
  other organisation, app and node. A new table with an `org_id`, `app` or
  `app_id` column is classified in `internal/store/owned.go` (owned, with
  its app column, or an exception with its reason): `TestOwnedTablesListed`
  fails until it is. SQL on an owned table goes through a handle's `Q()`
  with its markers (`@sg_org`, and the app predicate on `@sg_apps` or, on
  `apps` and `audit`, `@sg_app_ids`); the handle refuses a statement
  without them. A node handle (`ForNode`) uses `@sg_node` and the
  organisation predicate `org_id IN (SELECT value FROM
  json_each(@sg_node_orgs))` (the organisations the node is granted to) in
  place of `org_id=@sg_org`; a caller's argument named `sg_*` is refused.
  `TestNodeHandleSeesOnlyGrantedOrgs` keeps a node handle on its own node
  and its granted organisations. A new `sc.Q()` statement outside the
  store (the vault, settings, the audit log) needs its own test with two
  organisations of two apps each, aimed at the other organisation and the
  other app.
- `internal/store` keeps secrets encrypted at rest. `SealedColumns`
  (`internal/store/sealed.go`) is the one list of encrypted columns; they end
  in `_enc`, and the schema refuses plain text in them. A secret, or text from
  outside (a program's output, an error that may quote it), goes only in such
  a column. `TestEveryTextColumnDecided` fails on a new column that can hold
  text until it is in `SealedColumns`, or in `plainColumns`
  (`columns_test.go`) with the reason it stays readable. A value is sealed and
  opened with a handle's `Seal` and `Unseal` (a node's row: `SealBox`,
  `UnsealBox`), in the transaction that stores it, and its row's key comes
  from `store.RowKey` (`TestRowKeysSpelledOnce`). A value that doesn't open is
  an error, never an empty text or a default. A test that plants or reads such
  a row with SQL uses `storetest.Exec` and `storetest.Plain`.
  `TestMigrationOpensEveryValue`, `TestMigrationFailsWhole` and
  `TestMigrationKilled` take databases of v0.15.3, v0.17.4 and v0.18.0 through
  migration 0024 and stop it at each stage.
  `TestRehomeResealsEveryColumn` wants a value in every encrypted column that
  follows an app. A hash of something that can be guessed goes only in a column
  of `keyedHashes` (`internal/store/keyedhash.go`), where the store's own
  methods key it (`TestNoUnkeyedHashStored`). A program opens a database with
  `dbOptions` (`TestEveryOpenRewritesOldTexts`): the migration then also
  rewrites the errors from before v0.18.0 (`api.OldText`).
- `internal/names`, `internal/api` and `internal/runtime/docker` guard
  names and shared nodes. A Docker object's name is read from its record
  (`objects`) and built only by `internal/names`
  (`TestNoNameBuiltByHand` refuses code elsewhere that concatenates onto
  `sg-`); a service is reached by its alias, never its container's name
  (`TestPostgresOutputsUseTheAlias`: a postgres resource's `host` and
  `url` carry the resource's name). `TestExistingNamesKept` keeps every
  recorded name of an app deployed before v0.16.0 through a redeploy.
  `TestUpgradeRecreatesNothing` runs migration 0021 over a v0.15.3
  database and the first composition after it: every node gets the
  assignment it had, and an unchanged redeploy recreates nothing.
  The live prefix rename: `TestRenameNeverRecreates` and
  `TestRenameFailureKeepsOldName` (the Docker driver) rename a running
  container and nothing else, and a failed one keeps its old name
  running; `TestRenameChangesOnlyNames` keeps every composed container
  as it runs; `TestRenameWaitsForCompletionRecord` waits for the
  upgrade's `upgrade.completed` of this version;
  `TestRenameWaitsForEnvWithoutOldName` waits while any env value of the
  app names the container, and audits names only;
  `TestRenameWaitsForCaddyBothNames` sends no rename until Caddy dials
  both names; `TestRenamePartialRecordsOnlyConfirmed` records only the
  renames a node reports. Shared nodes: `TestComposeTwoOrgsOneNode` and
  `TestSameAppNameTwoOrgsOneNode` keep two organisations' apps (one name
  in both) apart on one node, and a deploy of one never drops the
  other's; `TestRevokeGrantRefusedWhileUsed` refuses a revoke while the
  organisation still uses the node; `TestDeployRechecksGrantInTx` refuses
  a deploy whose grant went away mid-way;
  `TestOverlappingSubnetAcrossOrgsRefused` refuses a pinned subnet over
  another organisation's network or `sg-edge`, naming neither;
  `TestPSJSONHasOnlyTableFields` keeps `ps --json` to the table's fields.
- `internal/api` guards the config hashes, which decide whether a container is
  made again. They are keyed, but a container keeps the text it was made with
  until its config changes. `TestKeyedHashRecreatesNothing`,
  `TestChangedBackBeforeApplied` and `TestChangeWaitingAtTheUpgrade` run the
  databases of three releases against a node that decides by the labels alone,
  and fail on a container made again for nothing as on one kept though it
  changed. `TestOldHashHasOneCaller` keeps the comparison with an unkeyed
  stored hash in `sameConfig`. `TestLostAssignmentRecreatesNothing` and
  `TestLostAssignmentIsLeftWhenUnsure` do the same for a stored assignment that
  can't be opened and is made again. A prior hash is never computed again: a
  rename or a move changes it.
- `internal/api`, `internal/store` and `internal/runtime/docker` guard
  renaming and moving an app. `TestAppRenameRecreatesNothing`,
  `TestMoveStopsNoContainer` and `TestRelabelledAssignmentKeepsContainers`
  keep a rename or a move to records: no container, volume or network is
  created, stopped, removed, recreated or renamed, and the stored
  fragments change only in their `sheerglass.org` and `sheerglass.app`
  labels. `TestRenameThenDeployKeepsData` and `TestMoveThenDeployKeepsData`
  keep the next deploy on the app's data: its volume paths, postgres role
  and database, and backup tags come from its data identity
  (`data_org`, `data_name`), never its name. `TestNewAppOnFreedNameStartsClean`
  gives a new app on a freed name its own data identity and none of the
  old app's logs, metrics, audit or backups. `TestSettleAfterCrash`
  settles an app whose server died between the commit and its recompose,
  recreating nothing. `TestMoveNeedsOwnerOfBoth` needs the owner role in
  both organisations and the operator flag. `TestMoveNeverInNeitherOrBoth`
  fails a move at every step and finds every row of both organisations as
  it was. `TestMoveNeverWidensALimit` revokes a token, agent grant or
  invite limited to the moved app, never leaving it an empty list (every
  app); `TestMoveDropsSourceAppBindings` drops the source's roles on the
  app. `TestMoveNeverLogsSecrets` and `TestRenameNeverLogsSecrets` keep
  secret values, ciphertexts, passwords and tokens out of answers, plans,
  logs and audit entries. `TestMoveEndToEndFromV0153` takes the v0.15.3
  fixture through the upgrade, a move, a deploy and a rename.
- `internal/api` guards what SheerGlass may touch in Cloudflare.
  `TestDeployRefusesAHostInNoManagedZone` and
  `TestOverrideHostOutsideManagedZonesIsRefused` keep zones opt-in: a host in
  no managed zone is refused before anything is stored.
  `TestDeleteDNSFailsClosedWhenAnAppCannotBeEvaluated` keeps the DNS delete
  fail-closed: a record is not deleted when an app's use of it cannot be
  told. `TestSetDomainRefusesATargetWithAnUntaggedRecord` and
  `TestSetDomainRefusesWhenTheTargetCannotBeChecked` refuse a domain move
  onto a host with a record SheerGlass does not manage, or whose records
  cannot be checked. Cloudflare is the default organisation's:
  `TestCloudflareOnOnlyInDefaultOrg` refuses `cloudflare.enabled` to any
  other organisation and ignores it where already stored;
  `TestZoneManagedByOneOrgOnly` keeps every managed zone the default
  organisation's; `TestUnassignedHostRefusedAlike` refuses another
  organisation a host no operator assigned to it, with one text whoever
  holds it. Assigned hosts: `TestAssignHostOperatorOnly` keeps assigning
  an operator's (never an agent's); `TestUnassignRefusedWhileUsed`
  refuses an unassign while an app serves the host;
  `TestAssignedHostReadOnlyForDefaultOrg` keeps the default organisation
  from changing an assigned host's record, and keeps the host in the
  tunnel's routes; `TestAssignedOrgNeverSeesBoxCredentials` keeps the
  box's token, account id and zone ids from the assigned organisation.
- `internal/audit` guards the audit log. `TestChangedSchemaIsSeen`,
  `TestChangedRowsAreSeen`, `TestCutInTheSamePeriod`, `TestCutAroundARestart`,
  `TestOldReasonsStayHidden` and `TestHighestNumberStopsNothing` attack it with SQL alone; a new way goes
  there first. `internal/store` opens every database with its own driver, which
  has triggers and views switched off (`TestSwitchedOff`), and compares the whole
  schema with what the migrations make: make no trigger and no view. The tables'
  text comes partly from SQLite itself (`ALTER TABLE`), so **an update of
  `modernc.org/sqlite` can word it differently, and then no server signs its log
  any more.** `TestUpgradedSchemaIsTheMadeOne` opens a database that each release
  made. If it fails after an update of the driver, don't release that: go back to
  the driver before, or make the comparison (`readSchema`) blind to exactly that
  difference. After a release, add its database to
  `internal/store/testdata/releases` (a new one, opened once by that release's
  `store.Open`, with gzip). A test that wants a trigger to fail a write calls
  `store.TriggersForTest`. `TestMissingKeyIsNoBreak` keeps a key that is missing
  for a while from counting as damage. An entry and its signature are one
  write (`TestAppendAndHeadAreOneWrite`), and nothing about the log or its key
  stops an entry (`TestAppendWithoutAKey`, `TestDamagedRowsStopNothing`, and in
  `internal/api` `TestDamagedSignaturesStopNothing`, where a new column of
  `audit_epochs` or `audit_heads` needs a case). `TestRewrittenChainIsSeen`,
  `TestTakeoverCannotRewriteThePast`, `TestCutAndContinueIsSeen`,
  `TestEveryHeadFieldIsSigned` and `TestEveryPeriodFieldIsChecked` each make a
  fake and want it found; `TestOlderDatabasePutBack` also holds what the server
  can't find, so that the docs claim no more. `TestHashGivesNoGuess` keeps every
  stored hash useless for testing a guess, and
  `TestNoHashWithoutASaltInTheAnswers` (`internal/api`) the old ones out of the
  answers. `TestMoveKilledAnywhere`, `TestMoveIsDurable` and `TestOldKeyIsGone`
  keep one key that fits the database, and no older one.
  `TestAcceptKeepsTheBreakVisible` keeps the trace of an accepted break, and
  `TestAcceptKeepsTheEvidence` what it removed. A name from the schema, or an
  organisation's id from a row, is shown with `store.Printed` alone. The newest
  heads are also in `audit.heads`, beside the key (`internal/audit/keep.go`):
  `TestHeadsFileOlderThanTheDatabase` and `TestHeadsFileIsWholeOrOld` keep a crash
  and a full disk from looking like a break, `TestHeadsFileGone` a lost file from
  looking intact. `TestServerThatRestartsMovesItsKey` keeps the key moving.
  `TestAttackIsNoFaultOfAnUpdate` keeps a changed table from being laid to an
  update unless its text is word for word what was last found right.
  `TestEvidenceIsWholeOrNothingGoes` keeps what an accepted break removes whole,
  or removes nothing without a person's word; `TestEvidenceSpeaksToNoTerminal`
  escapes it so that it can be turned back exactly, and
  `TestAcceptTakesOnlyWhatWasShown` compares the schema again in the transaction.
  `TestWithoutTextKeepsWhatActs` and `TestDecoysDontPushOutTheTrigger` keep the
  beginning and end of every trigger and view, and short ones whole, when the
  text can't all be kept, and `TestLeftoverNextHidesNothing` keeps a leftover
  `audit.heads.next` from hiding a damaged or missing `audit.heads`.
  `TestHeadsFileGoneInTheFirstPeriod`, `TestKeepWithoutAKey` and
  `TestClockJumps` keep a lost file, a lost key and a wrong clock from being told
  as something else.
  `cmd/sheerglassd` makes its logs with `newLog` alone, which signs
  (`TestEveryCommandSignsItsEntries`). Only the running server moves the key.
- `internal/api` and `internal/audit` guard the check that runs by itself.
  `TestBrokenLogAlertsByItself` raises a break with the organisation whose log
  it is in, `TestOneAlertForAllLogs` what concerns every log once, with the
  operators. `TestCouldNotCheckIsNotIntact` keeps a check that could not finish,
  or a missing key, from counting as intact or as an attack, and makes it
  critical after a day. `TestABreakKeepsItsName` and
  `TestChangingBreakIsNoFlood` keep one break to one message, however many
  entries are written after it. `TestAuditAlertHoldsNoContent` keeps entries out
  of the messages, and names chosen by whoever changed the database out of the
  operators' (`TestOneAlertForAllLogs`). `TestGoneByItselfIsSaidSo` says whether
  an operator accepted a break or it went away by itself, and
  `TestAgentMarkReadKeepsCritical` keeps every audit alert unread for the
  person. `TestServerKeepsWorkingWithABrokenLog` keeps a break from
  stopping any work. `TestDailyCheckStaysQuick` and `TestCheckHoldsUpNoWrite`
  keep the check short and out of the way. Only a person accepts a break, with a
  reason, and only what they were shown: `TestAcceptRefused`. A proof goes to a
  member who reads the whole log (`TestProofNeedsWholeLog`) and gives nothing to
  guess old entries with (`TestProofGivesNothingToGuessWith`).
  `TestUpgradeJudgesTheAuditLog` (`cmd/sheerglassd`) stops an upgrade only for a
  log that was intact before it.
- `internal/cli` guards what the CLI remembers of the audit log
  (`auditmemory.go`). `TestCLIFindsEachAttack` has a server with every key show a
  log that doesn't continue the remembered head, in each way, and
  `TestCLIChecksEntriesItself` and `TestLyingServerCannotReplayTheOldHash` keep
  the CLI from taking the server's word. `TestServerWithoutProof` reports a
  server that stopped giving proofs, `TestMemoryKeepsConflicts` keeps a conflict
  from being accepted without `--accept-restart` and the memory from being lost,
  `TestHeadFilesCompare` compares heads kept elsewhere, and
  `TestQuietWithoutRights` keeps `status` quiet for a token that can't read the
  log. `TestAnotherOrgIsNoFirstLook` keeps the memory on the organisation of
  the sign-in, `TestBadAnswerNeverWritten` keeps malformed heads out of it,
  `TestSeenServerThatStopsAnswering` keeps a seen server from going quiet,
  `TestTerminalGetsNoControlCodes` escapes what reaches the terminal,
  `TestAcceptRestartChecksTheOldHead` takes a new log id unasked only over the old
  head, and `TestMemoryLockHolds` and `TestStatusRefusesLinksBeyondTheNewest`
  hold the lock and the check of the newest entry. `TestNoAlarmForPeopleWhoDidNothingWrong`
  keeps a sign-in that never saw the log quiet, `TestSignInToAnotherOrgIsAConflict`
  keeps a sign-in from moving the memory to another organisation unseen,
  `TestServerTextCantForgeLines` keeps a server's line breaks escaped, and
  `TestReasonStillChecksEntries` checks a log taken with `--reason` entry by entry. `TestSwitchingOrganisations` keeps switching between one's own
  organisations quiet and still compared, `TestAuditForget` gives up a head only
  when asked, and `TestServerTextIsEscaped` keeps a server's text in the main
  commands from acting on the terminal or printing a line of its own.
- `internal/notify` and `internal/api` guard notifications. A notifier never
  fails its job: `TestRaiseNeverFailsTheJob`. Every outgoing connection goes
  through `notify.Egress`, which refuses private addresses
  (`TestEgressRebindRefusedAtDial`, `TestEgressNoRedirect`,
  `TestDeliveryDialsOnlyCheckedAddress`) and the box's own
  (`TestEgressRefusesOwnAddresses`; the special ranges are one table,
  `TestBlockedCoversSpecialRanges`); a test with a host name uses a fake
  resolver. What is read of any answer is bounded, for every service offered:
  `TestEveryAnswerIsBounded` and `TestMailAnswerIsBounded` (a new service
  needs a URL in `serviceURLs`); no send outlives its delivery
  (`TestNoServiceOutlivesItsDelivery`), and no service acts on a mention or
  link in a tool's text (`TestNoServiceActsOnToolText`).
  `TestSendTestIsRateLimited` and `TestChannelsAreCapped` bound what an
  organisation can send. What a mail or chat server answered is shown by
  Send test and kept in the delivery's row and the log, nowhere else
  (`TestOutcomeDetailStaysWhereItIsShown`), and a send's outcome never undoes
  a change made meanwhile (`TestSendKeepsWhatWasSavedMeanwhile`). An alert
  and its recovery reach the same people, and only those who read its subject
  now: `TestRecoveryReachesWhoGotTheAlert`,
  `TestAppScopedMemberGetsOnlyItsAppEvents`, `TestInboxHidesAppsOutOfReach`.
  The box's events and channels are the operators' alone
  (`TestBoxEventsOnlyOperators`, `TestBoxChannelsHiddenFromDefaultOrg`,
  `TestBoxChannelLeavesNoTraceInDefaultOrg`), and `TestAuditToCallersListed`
  (`internal/secrets`) keeps every caller that sends the vault's entries to
  another log listed with its reason. `TestDeliveryNeverLogsSecrets`,
  `TestChannelSecretNeverShown` and `TestBodyRedactedBeforeCut` keep channel
  URLs, secrets and addresses out of output. `TestOnPurposeRaisesNothing`
  keeps a deploy, rename or move from alerting, and `TestOnPurposeIsBounded`
  ends that after 15 minutes. `TestEveryKindOncePerWindow` raises each kind
  twice through its producer and wants one message (a new kind needs a case;
  key it on its app, job or node, never on one attempt).
  `TestLongApplyRaisesNoNodeDown`, `TestRestartRaisesNoNodeDown` and, in
  `internal/agent`, `TestApplyShowsTheNodeAlive` keep a busy node, or a
  stopped server, from raising `node.down`.
  `TestSecondFailedDeployTellsTheAppIsDown` keeps an app that a failed
  deploy took down from going unreported, and
  `TestServiceDownNamesTheFailedDeployOnlyWhenKnown` its message true.
  `TestReportFrozenByAnApplyRaisesNothing` keeps a report from before an
  apply from alerting; `TestFrequentAppliesDelayNoAlertForGood`,
  `TestNodeThatAppliesForEverHidesNothing` and
  `TestAnotherOrgsDeploysHideNoOutage` keep a busy node from hiding an
  outage. `TestApplyingNodeKeepsItsTurnToUpgrade` keeps the
  polls of a busy node from using up its offer to upgrade.
  `TestNotifyEndToEndTwoOrgs` runs it all for two organisations on one node.
- `internal/api` guards text from outside. A message of Docker's is never
  carried: `internal/api/nodetext.go`, the intake, replaces it with one of
  SheerGlass's own sentences (`dockerReasons` in `nodereasons.go`,
  `eventForms`), and redacts the text of other tools before it is cut. A
  field a node sends that may hold such text is an `outsideText`, in the
  body type its handler decodes; the type is opaque, so it cannot be
  converted, printed, encoded or stored (`TestOutsideTextIsOpaque`,
  `TestOutsideTextNeverPrints`, `TestOutsideTextNotStored`).
  `TestOutsideTextReadOnlyAtIntake` keeps the intake the only file that
  reads one, or the header a refusal comes in.
  `TestNodeBodiesHoldNoFreeText` follows the node handlers to what they
  decode and fails on any other text a node sends until it is listed with
  the check that keeps free text out (`plainNodeStrings`), on any header or
  query parameter that is not listed, and wherever the request goes that it
  cannot follow. `TestPlainNodeStringsAreChecked` sends a hostile value as
  each listed string and looks for it in the database and the log;
  `TestNodeBodiesMatchTheWire` keeps the decoded types equal to the wire's.
  A wrong reason is worse than the general sentence: `TestEveryDockerReason`
  and `TestEveryRuntimeEvent` need a sample message for each reason and
  event and refuse one that fits two, `TestNamesAreNoReason` keeps an
  image's name from being read as a reason (`TestImageCalledByAWord`: nor
  from hiding one), and `TestPortsNamed` names a
  port only from the container's own record. `TestWhoseErrorItIs` and
  `TestSharedNodeAssignmentErrors` word an error of the node's whole
  assignment alike for every organisation on it.
  `TestUnrecognisedMessageAppearsNowhere`, `TestOldAgentReportClassified`,
  `TestRunAndCleanupErrorsClassified` and `TestSharedNodeGuessTellsNothing`
  keep the message out of the database, the log, the answers and the
  notifications; `TestWorkErrorsRedactedAtTheSource`,
  `TestToolTextQuotingDocker` and `TestRefusalRedacted` cover the other
  tools.
- `internal/agent` and `internal/runtime/docker` guard image cleanup, which
  deletes images as root: when unsure, it keeps. `TestCleanupRetention` has
  a case for each rule of what is kept and removed;
  `TestCleanupYieldsToWork`, `TestCleanupFetchesBeforeTheLock`,
  `TestCleanupHoldIsBoundedAndReleased` and `TestWorkLockNeverLocks` keep
  work's wait for it bounded, to the engine call under way;
  `TestCleanupKeepsARollbacksImage` keeps the image of an assignment that
  arrives during it; `TestCleanupCoverageOverARestart`,
  `TestCleanupLostUseEndsTheCoverage` and `TestCleanupClockBehindAtStart`
  keep every image until the record covers the whole window, which a gap
  in it starts again;
  `TestUntagImageKeeps` and `TestCleanupNeverForces` keep a removal to one
  exact ref, checked again right before, never forced, never pruning.

## Rules

- **Secrets never reach output.** Errors, logs, audit entries and reports
  must not carry secret values or the contents of credential files. Tests
  assert this; keep them.
- **A Docker message is never carried.** The server stores, audits, sends and
  shows its own wording, never the engine's text, redacted or not.
- **SheerGlass touches only its own Docker objects**, the ones labelled
  `sheerglass.managed=true`. A Docker object's name is read from
  `objects`, built only by `internal/names`; a service is reached by its
  alias, never its container's name. An image has no label: cleanup
  removes only one the agent recorded as pulled, or that a deployment in
  the node's history names.
- **A rename or a move changes records only.** It touches no Docker
  object, and computes no hash.
- **An app's data is found by its recorded identity, never its current
  name.** Volume paths, the postgres role and database, backup tags and
  dump names read `data_org` and `data_name`; logs, metrics and audit
  follow the app's id and its recorded container names.
- **Don't run the CLI or the server against a real box or the owner's
  config from tests or scripts.** Use a temporary server and `--server`.
- **Releases are signed; keep the guards.** The request path
  (`cmd/sheerglassd/update.go`) accepts only a plain `vMAJOR.MINOR.PATCH`
  from a small regular file, refuses downgrades and the running version, and
  installs nothing unsigned (root key, signing key, `SHA256SUMS`, every
  file's hash, `release.json` version). The release token
  (`/etc/sheerglass/release.token`) never reaches output (errors, logs,
  status files, audit) and is sent only to the API host. A patch release
  carries no migration (`tools/releasesign patch-rule`). Tests in
  `internal/release` and `cmd/sheerglassd` assert these; keep them.
- **Code that runs as root on a box** (`internal/upgrade`, `internal/agent`,
  `internal/runtime/docker`, `internal/backup` (its scheduler runs inside
  the agent), `cmd/sheerglassd/update.go`,
  `cmd/sheerglassd/autoupdate.go`, `cmd/sheerglassd/claim.go` (`box-token`,
  `revoke-legacy-tokens`), `cmd/sheerglass-agent/selfupgrade.go`, and the
  agent's follow code in `internal/agent/follow.go`) gets a review before
  it merges.
- **Commits:** stage files by explicit path. No AI attribution trailers.
  Don't push, merge or tag without the owner's approval. Commit as the
  person you work for, with their `Signed-off-by` (`git commit -s`, see
  `CONTRIBUTING.md`), never under a tool's own name: in a fresh
  environment, check `git config user.name` and `user.email` before the
  first commit.
- **Docs:** user-facing behaviour changes update `docs/install.md` or
  `docs/agents.md`, and known gaps go in `docs/follow-ups.md`.
