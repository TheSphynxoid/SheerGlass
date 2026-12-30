// Package api is the control plane HTTP JSON API served by sheerglassd on a
// private address its owner chooses (such as a Tailscale IP), and the Client
// used by the CLI (owner) and agents (nodes).
// Field names are snake_case on the wire; errors are
// {"error": "...", "code": "..."} (ErrorBody, docs/api.md).
package api

import (
	"encoding/json"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// EnvVar is one variable of the env view; secret values are masked.
type EnvVar = resolve.EnvVar

// MetricsSummary answers GET /v1/apps/{app}/metrics: per service (or
// managed resource) CPU %, memory bytes and restarts over the last hour.
type MetricsSummary = telemetry.Summary

// ServiceMetrics is one entry of a MetricsSummary.
type ServiceMetrics = telemetry.ServiceMetrics

// Series answers GET /v1/apps/{app}/metrics?range=: CPU and memory over
// time on one shared time axis, gaps null.
type Series = telemetry.Series

// ErrorBody is every error response. Error is for people and may be
// reworded between releases; Code is the stable part a caller branches on
// (one of the Code* constants, docs/api.md). A server before error codes
// sends no code: a caller then has only the status and the text.
type ErrorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	// ErrorID names, on a 500, the server's log line of the error.
	ErrorID string `json:"error_id,omitempty"`
	// RenamedTo is there when the name asked for is an app's former one
	// (not_found): the app's name now, or "" when the app meant can't be
	// told, or is in another organisation (Error says which).
	RenamedTo *string `json:"renamed_to,omitempty"`
}

// DeployRequest is the body of POST /v1/apps/{app}/deploy.
type DeployRequest struct {
	Spec   string            `json:"spec"`
	Images map[string]string `json:"images"` // service -> image by digest
	// Commit is the git commit the deployment came from: 40 or 64 lowercase hex,
	// optionally followed by "-dirty". Empty when unknown.
	Commit string `json:"commit,omitempty"`
	// NewApp makes the app, also under a name that another app had before,
	// and is refused if there is an app of that name.
	NewApp bool `json:"new_app,omitempty"`
}

// DeployResponse answers a deploy. Warnings report what the deploy could
// not do outside the machines (tunnel routes, DNS records); they never undo
// it. NewApp says that the deploy made the app.
type DeployResponse struct {
	DeploymentID string   `json:"deployment_id"`
	Warnings     []string `json:"warnings,omitempty"`
	NewApp       bool     `json:"new_app,omitempty"`
}

// DomainPlan is what changing an exposed service's domain does: the host
// moves From one To another (To is the spec file's domain on a reset), in
// the managed zones named ("" when none holds the host). OldRecordKept:
// Cloudflare is on and a managed zone holds From, so its DNS record is left
// in place unless the change asks to delete it. OldRecordManaged: From has
// a record SheerGlass manages, which the change can delete (delete_old).
// Gap says what the change costs while it runs.
type DomainPlan struct {
	From             string `json:"from"`
	To               string `json:"to"`
	ZoneFrom         string `json:"zone_from"`
	ZoneTo           string `json:"zone_to"`
	OldRecordKept    bool   `json:"old_record_kept"`
	OldRecordManaged bool   `json:"old_record_managed"`
	Gap              string `json:"gap"`
}

// DomainChangeResponse answers a domain change: the redeploy, and whether
// the old host's DNS record was deleted (when asked). A delete that did not
// happen is one of the warnings; the change stands.
type DomainChangeResponse struct {
	DeployResponse
	OldRecordDeleted bool `json:"old_record_deleted,omitempty"`
}

// AccessEntry is one entry of who may reach a service: a request passes it
// when every condition it holds holds. IPs are address ranges as
// SheerGlass writes them (203.0.113.0/24); Token names a secret of the app,
// never its value, sent as a Bearer token or in the header Header names.
// Tailnet (true, or left out) asks for a device of the box's own tailnet,
// whose tailnet address IPs then match; TailnetTags are the tags whose
// tagged devices it lets in, in place of the untagged ones (people's). Only the default organisation's apps may
// have a tailnet entry.
type AccessEntry struct {
	IPs         []string `json:"ips,omitempty"`
	Token       string   `json:"token,omitempty"`
	Header      string   `json:"header,omitempty"`
	Tailnet     bool     `json:"tailnet,omitempty"`
	TailnetTags []string `json:"tailnet_tags,omitempty"`
}

// ServiceAccessRequest is the body of PUT /v1/apps/{app}/access/{service}: the
// list that replaces the file's (Allow), or Everybody, which lets anyone
// reach the service whatever the file says. One of the two, never both.
// Each entry is checked as a file's is; an empty condition (null, "", [])
// or entry is refused, never read as none. From, when given, is the
// Digest of who may reach the service in the plan the caller was shown
// (AccessPlan.From.Digest, or ServiceAccess.Digest): the change is refused,
// plan_changed, if who may reach it is no longer that.
type ServiceAccessRequest struct {
	Allow     []AccessEntry `json:"allow"`
	Everybody bool          `json:"everybody"`
	From      string        `json:"from,omitempty"`
}

// ServiceAccess is who may reach an exposed service: Everybody, or the
// entries of Allow (any one admits a request). FileEverybody and FileAllow
// are the spec file's; Overridden says a person's override replaces them.
// Unreadable: the override can't be read, so who may reach the service
// is not known here; the route keeps the list it was served with, and the
// app's deploys are refused until it is set again or cleared. Digest
// names who may reach the service now and what a clear goes back to (the
// stored override, if any, and the file's list), opaque: send it as from to change the list
// only from what was shown. It is empty on a plan's To. Gate, when set, is
// why the gate of the tokens its served list names refuses them, a fixed
// word, never free text: the ingress node's (agent-too-old, no-node-key,
// verifier-key-missing, verifier-key-unreadable, verify-port-clash,
// gateway-unknown, gateway-refused), with which the whole host answers the
// fixed 403; its verifier-not-listening, with which requests that carry a
// token, and tailnet entries, get 403 while ips entries still admit; or
// the app's own, with which only its tokens are refused and
// its entries without one still admit: closed-until-deploy (every token of
// it) or token-not-admitted (one of its tokens). AppAccess and the app's
// page fill it; a plan does not.
type ServiceAccess struct {
	Service       string        `json:"service"`
	Domain        string        `json:"domain"`
	Everybody     bool          `json:"everybody"`
	Allow         []AccessEntry `json:"allow"`
	FileEverybody bool          `json:"file_everybody"`
	FileAllow     []AccessEntry `json:"file_allow"`
	Overridden    bool          `json:"overridden"`
	Unreadable    bool          `json:"unreadable,omitempty"`
	Digest        string        `json:"digest,omitempty"`
	Gate          string        `json:"gate,omitempty"`
}

// AccessPlan is what changing who may reach a service does: From and To,
// and what the change opens and closes, a sentence each, names as code.
type AccessPlan struct {
	Service string        `json:"service"`
	From    ServiceAccess `json:"from"`
	To      ServiceAccess `json:"to"`
	Opens   []string      `json:"opens"`
	Closes  []string      `json:"closes"`
}

// AccessChangeResponse answers a change of who may reach a service: the
// redeploy that serves it, and the plan it carried out.
type AccessChangeResponse struct {
	DeployResponse
	Plan AccessPlan `json:"plan"`
}

// RedeployRequest is the body of POST /v1/apps/{app}/redeploy.
type RedeployRequest struct {
	DeploymentID string `json:"deployment_id,omitempty"` // "" = the latest
}

// RenameRequest is the body of POST /v1/apps/{app}/rename: the app's new
// name in its organisation.
type RenameRequest struct {
	Name string `json:"name"`
}

// RenameResult answers a rename: the names from and to, how many secrets
// followed the app, and its state: "" once its nodes are composed again,
// else "renaming" (the settling pass finishes it). Next says what is left to
// do in the project; Warning, that the new name was another app's before, whose
// project may still deploy under it.
type RenameResult struct {
	From    string `json:"from"`
	To      string `json:"to"`
	Secrets int    `json:"secrets"`
	State   string `json:"state,omitempty"`
	Next    string `json:"next,omitempty"`
	Warning string `json:"warning,omitempty"`
}

// MoveRequest asks to move an app into the organisation To (a slug), as
// Name ("" keeps its name). Plan is the digest of the plan the move must
// still match (MovePlan.Digest); PlanMove ignores it.
type MoveRequest struct {
	To   string `json:"to"`
	Name string `json:"name,omitempty"`
	Plan string `json:"plan,omitempty"`
}

// HostChange is what a move does to the assignment of one of the app's
// hosts: "assign" (to the target), "reassign" (from the source to the
// target) or "unassign" (back to the default organisation).
type HostChange struct {
	Host   string `json:"host"`
	Action string `json:"action"`
}

// The actions of a HostChange.
const (
	HostAssign   = "assign"
	HostReassign = "reassign"
	HostUnassign = "unassign"
)

// MovePlan is what moving App into To as Name does, as PlanMove computes
// it in the move's own transaction (rolled back): the nodes granted to To,
// the host assignments changed, the access in the source dropped (sorted
// lines: a binding, a member removed, a token, an agent grant and its
// tokens, an invite, the approvals expired), the names of the secrets
// that follow the app (never a value), how many of its backups taken
// before the move stay in the source's repositories, and warnings.
// Digest is "sha256:" over the canonical JSON of every other field;
// MoveApp refuses a move whose own plan has another digest.
type MovePlan struct {
	App              string       `json:"app"`
	To               string       `json:"to"`
	Name             string       `json:"name"`
	GrantNodes       []string     `json:"grant_nodes"`
	Hosts            []HostChange `json:"hosts"`
	Dropped          []string     `json:"dropped"`
	Secrets          []string     `json:"secrets"`
	PreMoveSnapshots int          `json:"pre_move_snapshots"`
	Warnings         []string     `json:"warnings"`
	Digest           string       `json:"digest"`
}

// MoveResult answers a move: the app's name before (App), the target's
// slug (To) and the app's name there (Name), the plan the move carried out
// (its digest the one confirmed), how many secrets followed the app, and
// its state: "" once its nodes are composed again, else "moving" (the
// settling pass finishes it). Next says what is left to do in the project,
// "" when the app kept its name.
type MoveResult struct {
	App     string   `json:"app"`
	To      string   `json:"to"`
	Name    string   `json:"name"`
	Plan    MovePlan `json:"plan"`
	Secrets int      `json:"secrets"`
	State   string   `json:"state,omitempty"`
	Next    string   `json:"next,omitempty"`
}

// ImageChange is one service's image moving from one reference to another.
type ImageChange struct {
	Service string `json:"service"`
	From    string `json:"from"`
	To      string `json:"to"`
}

// RedeployPlan is what a redeploy changes: From is the deployment whose
// images are reused, Changes the services whose image differs from the
// latest deployment's, Ignored the services of From the current spec no
// longer has. Services that use `image:` (no build) are not in Changes: they
// follow the current spec.
type RedeployPlan struct {
	From    string        `json:"from"`
	Changes []ImageChange `json:"changes"`
	Ignored []string      `json:"ignored"`
}

// RedeployResponse answers a redeploy. A dry run has an empty deployment id.
type RedeployResponse struct {
	DeployResponse
	Plan RedeployPlan `json:"plan"`
}

// Info answers GET /v1/info: the registry the CLI pushes builds to, the
// platform's domain and the server's version.
type Info struct {
	Registry string `json:"registry"`
	Domain   string `json:"domain"`
	Version  string `json:"version"`
	// API is the API's major version (APIVersion); 0 from a server
	// older than it, which also sends no capabilities or routes.
	API int `json:"api"`
	// Capabilities names what this server supports beyond its routes
	// (Capabilities), sorted.
	Capabilities []string `json:"capabilities"`
	// Routes is every route the listener that answered serves, as
	// "METHOD /pattern": a client checks it before using a route newer
	// than the server.
	Routes []string `json:"routes"`
}

// DeploymentStatus answers GET /v1/deployments/{id}. State is "running",
// "done" or "failed"; Error says why it failed.
type DeploymentStatus struct {
	ID       string   `json:"id"`
	App      string   `json:"app"`
	State    string   `json:"state"`
	Error    string   `json:"error,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// EnvResponse is the env view of an app.
type EnvResponse struct {
	Services map[string][]EnvVar `json:"services"`
}

// EnvConfirmRequest is the body of POST /v1/apps/{app}/env/confirm: the
// variables ("<service>.<NAME>") a person has seen, each with its value's
// hash.
type EnvConfirmRequest struct {
	Vars []EnvConfirmVar `json:"vars"`
}

// EnvConfirmVar is one variable a person confirms: its name and the hex
// SHA-256 of the value they saw (EnvVar.UnseenSHA256).
type EnvConfirmVar struct {
	Name        string `json:"name"`
	ValueSHA256 string `json:"value_sha256"`
}

// ValueRequest is the body of PUT env and secret endpoints.
type ValueRequest struct {
	Value string `json:"value"`
}

// RevealResponse carries a revealed secret value.
type RevealResponse struct {
	Value string `json:"value"`
}

// ExportResponse answers POST /v1/apps/{app}/secrets/export: every secret
// of the app as a .env file (Env), and their names.
type ExportResponse struct {
	App   string   `json:"app"`
	Names []string `json:"names"`
	Env   string   `json:"env"`
}

// Deployment is one rollout of an app.
type Deployment struct {
	ID          string            `json:"id"`
	App         string            `json:"app"`
	SpecVersion int               `json:"spec_version"`
	Images      map[string]string `json:"images"`
	State       string            `json:"state"` // "running" | "done" | "failed"
	Error       string            `json:"error,omitempty"`
	Actor       string            `json:"actor"`
	Commit      string            `json:"commit,omitempty"`
	StartedAt   time.Time         `json:"started_at"`
	FinishedAt  time.Time         `json:"finished_at"`
	// Digests are what each service's (or resource's) image was when a
	// node had it for this deployment: name -> "<reference>@<digest>", the
	// registry's digest as the node reported it (the reference alone when
	// it reported none).
	Digests map[string]string `json:"digests,omitempty"`
	// Warnings are what the deploy says beside its outcome: what it could
	// not do outside the machines, and what a node found of its images.
	Warnings []string `json:"warnings,omitempty"`
}

// AppStatus is one app in /v1/status.
type AppStatus struct {
	Name             string         `json:"name"`
	SpecVersion      int            `json:"spec_version"`
	LatestDeployment *Deployment    `json:"latest_deployment"`
	Volumes          []VolumeStatus `json:"volumes"`
}

// VolumeStatus is an app volume's latest reported use. Level is "ok",
// "warn" (90% of the cap) or "full" (the cap; new deploys are refused).
type VolumeStatus struct {
	Name      string `json:"name"`
	UsedBytes int64  `json:"used_bytes"`
	CapBytes  int64  `json:"cap_bytes"` // 0 = grows
	Level     string `json:"level"`
}

// Disk describes one filesystem on a node.
type Disk struct {
	Mount     string `json:"mount"`
	SizeBytes int64  `json:"size_bytes"`
	FreeBytes int64  `json:"free_bytes"`
}

// GPU describes one GPU on a node.
type GPU struct {
	Model    string `json:"model"`
	MemoryMB int    `json:"memory_mb"`
}

// NodeInfo is what an agent tells the server about its machine.
type NodeInfo struct {
	Name         string `json:"name"`
	Arch         string `json:"arch"`
	Location     string `json:"location"`
	Availability string `json:"availability"`
	CPUs         int    `json:"cpus"`
	MemoryMB     int    `json:"memory_mb"`
	Disks        []Disk `json:"disks"`
	GPUs         []GPU  `json:"gpus"`
}

// NodeStatus is one node in /v1/status.
type NodeStatus struct {
	ID string `json:"id"`
	NodeInfo
	LastSeen time.Time `json:"last_seen"`
	// RegistryLogin says whether the node's Docker is logged in to the
	// configured registry's host, from the node's latest report and the live
	// registry setting. Nil: unknown (no registry set, or an agent that does
	// not report registry hosts).
	RegistryLogin *bool `json:"registry_login,omitempty"`
	// Sealing says the node has a public key, so secrets bound for it are
	// sealed to it; false means they would travel in plaintext.
	Sealing bool `json:"sealing"`
	// KeyApproval is the id of the node's key when it awaits this
	// organisation's approval ("none" for no key): the node re-registered
	// with it, or was granted to the organisation with it. None of the
	// organisation's apps is placed on the node, and nothing of its is
	// sealed or sent to it, until an owner approves it
	// (POST /v1/org/nodes/{node}/approve-key). Empty when none is awaited.
	KeyApproval string `json:"key_approval,omitempty"`
	// PlainHTTP says the node polls over plain HTTP from another machine,
	// without a pinned key (WarnNodePlainHTTP says what to do).
	PlainHTTP bool `json:"plain_http,omitempty"`
	// Gate is, on the box's ingress node when the reader's apps have a
	// list with a token there, why those lists answer the fixed 403: one of
	// agent-too-old, no-node-key, verifier-key-missing,
	// verifier-key-unreadable, verify-port-clash, gateway-unknown,
	// gateway-refused; verifier-not-listening, with which only requests
	// that carry a token, and tailnet entries, get it (ips entries still
	// admit); or, when
	// the node checks tokens and one of the reader's apps' gates refuses
	// one, closed-until-deploy or token-not-admitted. Empty otherwise
	// (WarnGateClosed says what to do).
	Gate string `json:"gate,omitempty"`
	// GatePending says, to a reader whose apps have a list with a token on
	// the node, that the node's gate table is waiting for an update: a
	// change to what its verifier admits committed and is not composed into
	// its assignment yet. Its next poll tries again (WarnGatePending).
	GatePending bool `json:"gate_pending,omitempty"`
	// Tailnet is, on the box's ingress node when the reader's apps have a
	// list with a tailnet entry there, why those routes are served on no
	// edge: tailnet-agent-too-old, tailnet-no-node-key,
	// tailnet-no-auth-key, tailnet-auth-key-unreadable or
	// tailnet-state-unreadable; tailnet-other-server while its device runs
	// on another control server (WarnTailnetOtherServer); or, while the pair
	// runs, the gate's word (Gate's words) when the verifier can't decide
	// them, so that they answer 403 on the tailnet. Empty otherwise
	// (WarnTailnetOff says what to do).
	Tailnet string `json:"tailnet,omitempty"`
}

// BackupStatus is one resource's backup state; Resource is "<app>/<resource>".
type BackupStatus = backup.Status

// BackupResult is the body of POST /v1/nodes/{id}/backups: one run's
// outcome. Error is restic's or the database tools' exit text only.
type BackupResult = backup.Result

// BackupRequest is an on-demand run a node fetches from
// GET /v1/nodes/{id}/backup-requests.
type BackupRequest = backup.Request

// BackupRequestsResponse answers GET /v1/nodes/{id}/backup-requests.
type BackupRequestsResponse struct {
	Requests []BackupRequest `json:"requests"`
}

// BackupRunRequest is the body of POST /v1/backups/run and
// POST /v1/backups/check; Full applies to checks only.
type BackupRunRequest struct {
	App      string `json:"app"`
	Resource string `json:"resource"`
	Full     bool   `json:"full,omitempty"`
}

// BackupRunResponse answers an on-demand run: the request the node picks up.
type BackupRunResponse struct {
	RequestID string `json:"request_id"`
}

// ImportRequest is the body of POST /v1/apps/{app}/resources/{resource}/import.
type ImportRequest = backup.ImportSpec

// ImportResponse answers an import request: the request the node picks up.
type ImportResponse struct {
	RequestID string `json:"request_id"`
}

// ImportResult is the body of POST /v1/nodes/{id}/imports: one import's
// outcome. Error is the tools' exit text and the verification's findings.
type ImportResult = backup.ImportResult

// Import states.
const (
	ImportPending = "pending"
	ImportDone    = "done"
	ImportFailed  = "failed"
)

// ImportStatus answers GET /v1/imports/{id}. State is pending, done or
// failed (also when no node picked the request up in time); Result is the
// node's report, once there is one.
type ImportStatus struct {
	ID         string        `json:"id"`
	App        string        `json:"app"`
	Resource   string        `json:"resource"`
	Kind       string        `json:"kind"`
	Node       string        `json:"node"`
	State      string        `json:"state"`
	Error      string        `json:"error,omitempty"`
	Result     *ImportResult `json:"result,omitempty"`
	CreatedAt  time.Time     `json:"created_at"`
	FinishedAt time.Time     `json:"finished_at"`
}

// Status is the answer of GET /v1/status. SelfBackup is the state of the
// control plane's own off-box backup, shown first.
type Status struct {
	SelfBackup string `json:"self_backup"`
	// SelfBackupState is the control plane's own backup state (backup.SelfProtected,
	// SelfNone, SelfFailed, SelfStale, SelfNever); SelfBackupTarget names its
	// off-box target ("" when none).
	SelfBackupState  string         `json:"self_backup_state"`
	SelfBackupTarget string         `json:"self_backup_target,omitempty"`
	Apps             []AppStatus    `json:"apps"`
	Nodes            []NodeStatus   `json:"nodes"`
	Backups          []BackupStatus `json:"backups"`
	// Warnings are what needs the owner's attention (WarnSelfBackup,
	// WarnBackupFailed, WarnBackupKeys, WarnSettingApply, WarnRecoveryKey, WarnUpdateAvailable,
	// WarnSecurityProblem, WarnSecurityCheck, WarnSecurityAgent,
	// WarnAutoPatchPaused, WarnJobFailed).
	Warnings []Warning `json:"warnings"`
}

// Warning kinds.
const (
	// WarnSelfBackup: the control plane's state is not backed up off-box
	// (no self target, or its last run failed). Message is the self-backup
	// line.
	WarnSelfBackup = "self-backup"
	// WarnBackupFailed: a backup job's latest run failed.
	WarnBackupFailed = "backup-failed"
	// WarnBackupKeys: a backup job's target needs access keys that the
	// environment restic runs in lacks, and no backup there has succeeded
	// yet. Message names the variables and the drop-in, never a value.
	WarnBackupKeys = "backup-keys"
	// WarnSettingApply: a group's settings are saved but their apply
	// failed; Key is the group's first key.
	WarnSettingApply = "setting-apply"
	// WarnRecoveryKey: the owner has not confirmed the recovery key is
	// stored off the box (ConfirmRecoveryKey). Key is the setting it sets.
	WarnRecoveryKey = "recovery-key"
	// WarnUpdateAvailable: the box saw a SheerGlass release newer than the
	// running one. A second one names the newest patch of the running minor
	// when the newest release is of a newer minor.
	WarnUpdateAvailable = "update-available"
	// WarnSecurityProblem: the running version has a known security problem.
	// Key is the problem's id. Message names it and the release that fixes
	// it.
	WarnSecurityProblem = "security-problem"
	// WarnSecurityCheck: the check for security problems can't be relied on,
	// so it is not known whether the running version has one (or has more).
	// Message says why, and what to run on the box.
	WarnSecurityCheck = "security-check"
	// WarnSecurityAgent: a node's agent has a known security problem that
	// the server does not have, or it is not known whether it has one. Key
	// is the node, "" for one that the reader's organisation is not granted.
	WarnSecurityAgent = "security-agent"
	// WarnAutoPatchPaused: automatic patch updates are on and install
	// nothing, because the list of versions to skip can't be read.
	WarnAutoPatchPaused = "auto-patch-paused"
	// WarnOldBackups: older upgrade backups on the box hold the state
	// database as plain text and a copy of the master key, until the recovery
	// key is checked (sudo sheerglassd check-recovery-key).
	WarnOldBackups = "old-backups"
	// WarnScrubPending: the state database still holds plain text from
	// before encryption, which the server's start could not remove.
	// Operators only; Message names the command (sheerglassd scrub).
	WarnScrubPending = "scrub-pending"
	// WarnRotationUnfinished: a rotation of the data keys or of the master
	// key began over a day ago and isn't finished. Operators only; Message
	// names the command that finishes it.
	WarnRotationUnfinished = "rotation-unfinished"
	// WarnMasterKeyChanged: the master key the server started with is not
	// the one whose recovery key root last saw shown on the box: the
	// recovery key the owner holds may not open the database.
	WarnMasterKeyChanged = "master-key-changed"
	// WarnJobFailed: a job's latest finished run failed or timed out.
	// Message names the job, when, the exit code and the run to read.
	WarnJobFailed = "job-failed"
	// WarnPlaintextSecrets: a node has no public key (an older agent), so
	// the secrets bound for it are not sealed. Message names the nodes.
	WarnPlaintextSecrets = "plaintext-secrets"
	// WarnLegacySealedWhole: an app deployed before sealing (0.11) had
	// containers whose secret env names could not all be told from what is
	// stored, so every env value of those containers is sealed (more than
	// needed, nothing in the clear) until it is redeployed. Message names
	// the app.
	WarnLegacySealedWhole = "legacy-app-sealed-whole"
	// WarnLegacyUnchecked: an app deployed before sealing could not be
	// checked for its secret env names at all (its stored fragment could not
	// be read or written), so its secret values may still travel and be
	// stored unsealed until it is redeployed. Message names the app.
	WarnLegacyUnchecked = "legacy-app-unchecked"
	// WarnPublicListenNotGateway: the public entry is on but public_listen
	// is not sg-edge's gateway as the ingress node reported it, so it is not
	// routed. Message names the reported gateway.
	WarnPublicListenNotGateway = "public-listen-not-gateway"
	// WarnEdgeGatewayUnknown: the public entry is on but the ingress node
	// has not reported sg-edge's gateway since the server started, so the
	// route is kept as stored. Message names the node.
	WarnEdgeGatewayUnknown = "edge-gateway-unknown"
	// WarnPublicEntryNoRequest: the public entry is on and routed, but no
	// request has reached the public listener from the ingress proxies for
	// 10 minutes since it was routed: nobody visited, or a host firewall
	// drops the proxies' traffic to public_listen. Message says which to
	// check.
	WarnPublicEntryNoRequest = "public-entry-no-request"
	// WarnNodeKeyChanged: a node's key was rotated within the last 7 days.
	// Message names the node, never the key.
	WarnNodeKeyChanged = "node-key-changed"
	// WarnNodeKeyHeld: a node of the organisation re-registered with a new
	// key that awaits an organisation's approval, and is sent nothing until
	// then. Key is the node. Message says what to run when the approval
	// awaited is this organisation's; it names no other organisation.
	WarnNodeKeyHeld = "node-key-held"
	// WarnNodePlainHTTP: a node of the organisation polls over plain HTTP
	// from another machine, without a pinned key. Key is the node; Message
	// says how to re-join it.
	WarnNodePlainHTTP = "node-plain-http"
	// WarnOlderBuild: a rolling node reports a container of the app (Key)
	// composed by an older SheerGlass build (ContainerState.BuildVersion
	// below resolve.BuildVersion); the newer build applies at the app's next
	// deploy.
	WarnOlderBuild = "older-build"
	// WarnSharedName: two or more of the organisation's apps use one
	// Docker container, volume or network name on a node (a legacy name
	// clash the node already ran; a new one is refused). It is composed as
	// before. Message names the apps, the object and the node; never
	// another organisation's.
	WarnSharedName = "shared-name"
	// WarnGateClosed: an app's services whose expose.allow has a token
	// refuse what it admits: with one of the ingress node's words they
	// answer 403 to every request, as it can't check tokens; with
	// verifier-not-listening their token and tailnet entries are refused
	// and their ips entries still admit; with one of the app's own words
	// only its tokens are refused. Key is the app; Message names the gate
	// word (NodeStatus.Gate) in parentheses and what to do.
	WarnGateClosed = "gate-closed"
	// WarnGatePending: the gate table of a node where the organisation's
	// apps have a list with a token is waiting for an update (a change to
	// what its verifier admits is not composed into its assignment yet), and
	// its next poll tries again (NodeStatus.GatePending). Key is the node;
	// Message names the word (gate-pending) in parentheses, and nothing of
	// whose change it was.
	WarnGatePending = "gate-pending"
	// WarnDirectRoute: in direct mode an app domain is not served by the
	// box itself as it should be, or is served there and not by the
	// tunnel. Key is the app; Message names the word (DirectWaitingForRecord
	// and the others in directroutes.go) in parentheses and what to do.
	WarnDirectRoute = "direct-route"
	// WarnRouteClosed: a route of an app to a port of the ingress host
	// answers 403 to every request. Key is the app; Message names the word
	// (RouteGatewayUnknown and the others in hostroutes.go) in parentheses
	// and what to do.
	WarnRouteClosed = "route-closed"
	// WarnAccessUnreadable: the access override of a service of an app
	// (Key) can't be read, so who may reach it is not known. Its route
	// keeps the list it was served with, and the app is not deployed
	// until a person sets the list again or clears it. Message names the
	// service, the word (access-unreadable) in parentheses and what to do.
	WarnAccessUnreadable = "access-unreadable"
	// WarnTailnetOff: the routes of the reader's apps with a tailnet entry
	// are served on no edge, as the ingress node (Key) can't run the
	// tailnet pair. Message names the word (NodeStatus.Tailnet) in
	// parentheses and what to do.
	WarnTailnetOff = "tailnet-off"
	// WarnTailnetNeedsLogin: the box's tailnet device on the ingress node
	// (Key) has said it needs a login (needs-login, needs-machine-auth) for
	// five minutes or more: its routes on the tailnet answer nobody.
	// Message names tailnet.auth_key.
	WarnTailnetNeedsLogin = "tailnet-needs-login"
	// WarnTailnetUnknown: whether the tailnet pair on the ingress node
	// (Key) serves its routes can't be told now (its state could not be
	// read); the server log says why.
	WarnTailnetUnknown = "tailnet-unknown"
	// WarnTailnetOtherServer: the box's tailnet device on the ingress node
	// (Key) has run for five minutes or more, not joined, on another
	// control server than tailnet.control_url names, or without saying
	// which: its join never counts. NodeStatus.Tailnet says it too.
	WarnTailnetOtherServer = "tailnet-other-server"
	// WarnTailnetNotAnswering: the box's tailnet device on the ingress node
	// (Key) did not answer its agent's read in time (its last report says
	// not-answering): the routes on the tailnet answer 403 while it does
	// not.
	WarnTailnetNotAnswering = "tailnet-not-answering"
)

// Warning is one thing in Status that needs attention. Its message never
// carries a secret value.
type Warning struct {
	Kind    string `json:"kind"`
	Message string `json:"message"`
	Key     string `json:"key,omitempty"`
}

// RegisterRequest is the body of POST /v1/nodes/register; the join token goes
// in the Authorization header.
type RegisterRequest struct {
	Node NodeInfo `json:"node"`
	// PublicKey is the node's sealing key (base64 of 32 bytes); absent from
	// an older agent.
	PublicKey string `json:"public_key,omitempty"`
}

// RegisterResponse answers a registration. NodeToken is shown only here.
type RegisterResponse struct {
	NodeID    string `json:"node_id"`
	NodeToken string `json:"node_token"`
}

// Container states an agent reports.
const (
	StateRunning = "running"
	HealthOK     = "healthy"
)

// ContainerState is the observed state of one managed container.
type ContainerState struct {
	Name   string `json:"name"`
	State  string `json:"state"`            // docker state: "running", "exited", ...
	Health string `json:"health,omitempty"` // "" (no check), "starting", "healthy", "unhealthy"
	Error  string `json:"error,omitempty"`  // why it could not be applied or started
	// BuildVersion is the build of SheerGlass that composed the container:
	// its resolve.LabelBuildVersion, 1 when it has none (built before U1,
	// as build 1 builds it), 0 when the label does not parse. A pre-U1
	// server (a box rolled back from U1) refuses the field; the agent then
	// drops it and stops sending it (dropUnknownBuild). A pre-U1 agent
	// (one not yet upgraded, with a U1 server) never sends it, so the
	// server reads 0; olderContainers reads only rolling nodes' reports,
	// and such a node does not roll, so that is no false older-build
	// warning.
	BuildVersion int `json:"build_version,omitempty"`
	// StartedAt is when the running container last started (the engine's
	// State.StartedAt); zero, and left out, for one not running or whose
	// start could not be read. A server older than the field refuses it;
	// the agent then drops it and stops sending it (dropUnknownStarted).
	StartedAt time.Time `json:"started_at,omitzero"`
	// RestartCount is how often the engine restarted the container under
	// its restart policy; ExitCode and FinishedAt are its last exit (zero,
	// and left out, when it never exited or the agent could not read
	// them). An agent older than the fields never sends them. A server
	// older than them refuses them; the agent then drops all three and
	// stops sending them (dropUnknownExit).
	RestartCount int `json:"restart_count,omitempty"`
	// ExitCode is the container's last exit code (the engine's
	// State.ExitCode); zero, and left out, when it never exited non-zero or
	// could not be read.
	ExitCode int `json:"exit_code,omitempty"`
	// FinishedAt is when the container last exited (the engine's
	// State.FinishedAt); zero, and left out, when it never exited or the
	// time could not be read.
	FinishedAt time.Time `json:"finished_at,omitzero"`
}

// NotAppliedPrefix begins the error an agent reports for a container that
// runs without its assignment's config because the apply failed elsewhere
// (another container's error, or the assignment's): the apply's error
// follows it. The control plane keeps the deployment open, saying it is
// not applied yet, rather than calling it done.
const NotAppliedPrefix = "not applied: "

// Event is something the agent wants the owner to know, e.g. a rejected
// assignment.
type Event struct {
	At      time.Time `json:"at"`
	Kind    string    `json:"kind"`
	Message string    `json:"message"`
}

// Report is the body of POST /v1/nodes/{id}/report.
type Report struct {
	Generation int64 `json:"generation"` // the assignment generation applied
	// PublicKey is the node's sealing key (base64 of 32 bytes). The control
	// plane takes it from here and does not keep it in the stored report.
	PublicKey string `json:"public_key,omitempty"`
	// KeyProof answers the challenge of a poll (KeyChallengeHeader): the
	// opened nonce, sent with a PublicKey that replaces the stored one. The
	// control plane takes it from here and does not keep it.
	KeyProof string `json:"key_proof,omitempty"`
	// Seen is the highest generation the agent received, applied or
	// rejected (>= Generation). A control plane whose counter is below it
	// raises the counter, so its next assignment is one the agent fetches.
	Seen       int64            `json:"seen,omitempty"`
	Containers []ContainerState `json:"containers"`
	// ContainersUnknown says the agent could not list its containers;
	// Containers is then empty and means "no information", not "nothing
	// running".
	ContainersUnknown bool    `json:"containers_unknown,omitempty"`
	Events            []Event `json:"events"`
	// Volumes is the latest measured use of each volume of the applied
	// assignment; it replaces what the node reported before.
	Volumes []VolumeUsage `json:"volumes,omitempty"`
	// RegistryHosts are the registry hostnames the node's Docker config has
	// an auths entry for (never credentials). Unlike the other lists it has
	// no omitempty: an empty list says "logged in nowhere", an absent field
	// (an older agent, or an unreadable config) says "unknown".
	RegistryHosts []string `json:"registry_hosts"`
	// Upgrade is the outcome of the node's last self-upgrade (an agent
	// following its server), sent once: completed, rolled_back or failed.
	// It is audited as upgrade.<event> with the node as target.
	Upgrade *UpgradeRecord `json:"upgrade,omitempty"`
	// EdgeGateway is sg-edge's IPv4 gateway as Docker has it on the node
	// ("" when the network does not exist or the agent cannot tell; absent
	// from an older agent). The public entry is routed only to it.
	EdgeGateway string `json:"edge_gateway,omitempty"`
	// VerifierNotListening says the node's verifier has a table but has not
	// listened at its port for a while (the port taken, sg-edge's bridge
	// not found): Caddy's checks of tokens fail, so a list's token and
	// tailnet entries are refused with 403, while its ips entries still
	// admit (Caddy matches them first). The server shows the gate word
	// verifier-not-listening. Absent from an older agent, and while it
	// listens. A server older than the field refuses it; the agent then
	// stops sending it.
	VerifierNotListening bool `json:"verifier_not_listening,omitempty"`
	// Disks is the latest measured use of the node's Docker root ("docker")
	// and data root ("data") filesystems; every report carries the last
	// figures measured, as each report replaces the stored one. Absent from
	// an older agent and from a node that cannot measure them. A server
	// older than the field refuses it; the agent then stops sending it.
	Disks []DiskUsage `json:"disks,omitempty"`
	// BackupKeysMissing is the backends ("s3", "b2", "azure", "gs",
	// "swift") of the node's backup targets whose access keys the agent's
	// environment lacks; absent when none does, or from an older agent. The
	// control plane words what to do (backup.NoKeysReason). A server older
	// than the field refuses it; the agent then stops sending it.
	BackupKeysMissing []string `json:"backup_keys_missing,omitempty"`
	// Images is what the node had of each container's image at its last
	// apply, sent with the report after it (and again until one is
	// delivered); absent otherwise, and from an older agent. A server older
	// than the field refuses it; the agent then stops sending it.
	Images []ImageReport `json:"images,omitempty"`
	// NetworkConflicts are the networks of the node's assignment whose
	// pinned range overlaps what the node uses, as its last apply read it
	// (sent with every report; absent: none, or an older agent). The node
	// keeps such a network as it is; the app's next deploy that pins the
	// same range there is refused, and operators get node.network_conflict.
	// A server older than the field refuses it; the agent then stops
	// sending it.
	NetworkConflicts []NetworkConflict `json:"network_conflicts,omitempty"`
	// Tailnet is what the box's tailnet device (sg-tailnet) tells of
	// itself, on a node that runs it; absent elsewhere, and from an older
	// agent. A server older than the field refuses it; the agent then stops
	// sending it.
	Tailnet *TailnetFacts `json:"tailnet,omitempty"`
}

// TailnetFacts are the box's tailnet device's addresses and state, as its
// tailscaled tells them: an address in the tailnet's IPv4 range
// (100.64.0.0/10) and one in its IPv6 range (fd7a:115c:a1e0::/48), each
// "" when it has none, and one of running, needs-login,
// needs-machine-auth, stopped, starting and unknown (also when its
// tailscaled can't be asked).
type TailnetFacts struct {
	IPv4  string `json:"ipv4,omitempty"`
	IPv6  string `json:"ipv6,omitempty"`
	State string `json:"state,omitempty"`
	// Server is the hash of the control server the device is on
	// (ingress.TailnetServer: 16 lowercase hex), "" when unknown.
	Server string `json:"server,omitempty"`
}

// NetworkConflict is a network of a node's assignment, by its name on the
// node, whose pinned range overlaps what the node uses: one of its
// addresses or routes, another network, or the control plane's address.
type NetworkConflict struct {
	Network string `json:"network"`
	Range   string `json:"range"`
}

// ImageReport is one container's image as the node had it at an apply.
// Digest is the registry's digest of it ("sha256:" and 64 hex), "" when the
// node knows none (an image built on it); Labelled says the image carries
// sheerglass.* labels, which SheerGlass never lets its containers take.
type ImageReport struct {
	Container string `json:"container"`
	Digest    string `json:"digest,omitempty"`
	Labelled  bool   `json:"labelled,omitempty"`
}

// DiskUsage is one filesystem's measured use, in bytes.
type DiskUsage struct {
	Name       string `json:"name"` // "docker" or "data"
	UsedBytes  int64  `json:"used_bytes"`
	TotalBytes int64  `json:"total_bytes"`
}

// VolumeUsage is one volume's measured use.
type VolumeUsage struct {
	Name      string `json:"name"`
	UsedBytes int64  `json:"used_bytes"`
	CapBytes  int64  `json:"cap_bytes"` // 0 = grows
}

// AuditEntry is one audit record. In one from before v0.18.0, a reason that
// may quote Docker or another tool is replaced (OldReasonHidden). A hash from
// before v0.20.0 has no salt, and a guess of such a reason could be tested with
// it: so PrevHash and Hash are empty for those entries, as is the PrevHash of
// the first one after them. Both are empty for a reader limited to some apps:
// the chain is the whole organisation's.
type AuditEntry struct {
	Seq      int64          `json:"seq"`
	Actor    string         `json:"actor"`
	Action   string         `json:"action"`
	Target   string         `json:"target"`
	Source   string         `json:"source"`
	Data     map[string]any `json:"data"`
	At       time.Time      `json:"at"`
	PrevHash string         `json:"prev_hash"`
	Hash     string         `json:"hash"`
	// Unreadable: the entry's data and hashes are damaged, and are left out.
	Unreadable bool `json:"unreadable,omitempty"`
}

// AuditResponse answers GET /v1/audit. Verified, State and Breaks are set
// only with ?verify=1, as GET /v1/audit/verify sets them; FirstBad is the seq
// of the first broken entry (0 = intact).
type AuditResponse struct {
	Entries []AuditEntry `json:"entries"`
	// More: the page is full (MaxAuditPage, or the limit asked): ask again
	// with before (newest first) or after (oldest first) its last seq.
	More     bool  `json:"more,omitempty"`
	Verified *bool `json:"verified,omitempty"`
	FirstBad int64 `json:"first_bad,omitempty"`
	// State is "intact", "broken" or "unknown" (AuditVerifyResponse.State).
	State string `json:"state,omitempty"`
	// Breaks are the breaks that an operator accepted, beside the verdict:
	// a log intact since one is never said intact alone.
	Breaks []AuditBreak `json:"breaks,omitempty"`
}

// AuditVerifyResponse answers GET /v1/audit/verify: Verified is true when every
// hash and every signature checks out, else FirstBad is the seq of the first
// entry that nothing vouches for (which may be gone, or not written yet) and
// Reason says why, in one of a few fixed sentences.
//
// OldEntries is how many entries, the first ones, were there when the log was
// first signed, or when a break was accepted. Of them the check proves only that
// they have not changed since.
type AuditVerifyResponse struct {
	Verified   bool   `json:"verified"`
	FirstBad   int64  `json:"first_bad,omitempty"`
	Reason     string `json:"reason,omitempty"`
	OldEntries int64  `json:"old_entries,omitempty"`
	// State is "intact", "broken" or "unknown": something can't be read, or
	// only what all logs of the server share is wrong. Verified is true only for
	// intact.
	State string `json:"state"`
	// LogID names the log: the fingerprint of its first signing key, "" before
	// the first signature. A machine that remembers it sees when the server
	// begins another log.
	LogID     string    `json:"log_id,omitempty"`
	SignedTo  int64     `json:"signed_to,omitempty"` // the newest signed entry
	CheckedAt time.Time `json:"checked_at,omitzero"`
	// Breaks are the breaks that an operator accepted. They stay here for good,
	// also while Verified is true.
	Breaks []AuditBreak `json:"breaks,omitempty"`
}

// AuditBreak is a break in the audit logs or their signatures that an operator
// accepted at At. FirstBad is the first bad entry of this log then; without it,
// this log was intact, and the break was another one's or the signing key's.
type AuditBreak struct {
	At       time.Time `json:"at"`
	FirstBad int64     `json:"first_bad,omitempty"`
}

// AuditWentBack is a rollback or a restore of the server's database (Cause) at
// At: the entries of the log it took away, or Carried, when the log was carried
// over and lost nothing.
type AuditWentBack struct {
	At      time.Time    `json:"at"`
	Cause   string       `json:"cause"`
	Carried bool         `json:"carried,omitempty"`
	Lost    []AuditRange `json:"lost"`
	// Confirmed: root's copy of the record says the same; Differs: it says
	// something else, and this is root's. Neither: the record is only the
	// word of the server's own user.
	Confirmed bool `json:"confirmed,omitempty"`
	Differs   bool `json:"differs,omitempty"`
}

// AuditRange is entries From to To.
type AuditRange struct {
	From int64 `json:"from"`
	To   int64 `json:"to"`
}

// AuditProof answers GET /v1/audit/proof: what each entry after After adds to
// the log's hash. Whoever remembers the hash of an entry computes the hash of
// the newest one from it, and so sees that the log only grew. After is the
// number asked for, or the first one that a proof can begin after. Start is that
// entry's hash, "" when the log doesn't have the entry.
type AuditProof struct {
	LogID string      `json:"log_id"`
	Org   string      `json:"org"`
	After int64       `json:"after"`
	Start string      `json:"start"`
	Links []AuditLink `json:"links"`
	Seq   int64       `json:"seq"`  // the newest entry
	Hash  string      `json:"hash"` // its hash
	// HeadLine is the newest entry as the one line that a machine outside the
	// server keeps (`sheerglass audit head`); "" before the log is signed.
	HeadLine string `json:"head_line,omitempty"`
	// SignsAt is, while LogID is "" (the log isn't signed yet), about when the
	// server makes its first signing key: a quarter of an hour after a start
	// that found none. Zero when it doesn't know.
	SignsAt time.Time `json:"signs_at,omitzero"`
	// WentBack is the server's record of its last rollback or restore, as far
	// as it concerns this log: what it took away. An explanation for a person,
	// never a proof.
	WentBack *AuditWentBack `json:"went_back,omitempty"`
}

// AuditLink is one entry of a proof. Content is "" for an entry that can't be
// opened.
type AuditLink struct {
	Seq     int64  `json:"seq"`
	Content string `json:"content"`
	Salt    string `json:"salt,omitempty"`  // with entries=1
	Entry   string `json:"entry,omitempty"` // with entries=1: the exact text that was hashed
	// Withheld, with entries=1, says that the entry's text and salt are not
	// sent: it holds what the reader may not see (the digest of a spec of an
	// app that is not in the organisation now). Content still links the chain.
	Withheld bool `json:"withheld,omitempty"`
}

// PlatformAuditVerify answers GET /v1/platform/audit/verify: the state of every
// log and of the signing keys. ProblemsID names exactly these problems, for
// accepting them.
type PlatformAuditVerify struct {
	State     string    `json:"state"`
	LogID     string    `json:"log_id,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
	// LastIntact is when the server's own check last found nothing; zero if it
	// never did.
	LastIntact time.Time              `json:"last_intact,omitzero"`
	Problems   []PlatformAuditProblem `json:"problems"`
	ProblemsID string                 `json:"problems_id,omitempty"`
	// Locked is true when an organisation's key is missing from the database, so
	// that accepting needs leave_out_locked.
	Locked bool `json:"locked,omitempty"`
	// Hint is a sentence or two to show beside the problems.
	Hint string `json:"hint,omitempty"`
	// FromUpdate is true when the problem is probably a fault of an update of
	// SheerGlass, which accepting does not put right.
	FromUpdate bool                 `json:"from_update,omitempty"`
	Foreign    []string             `json:"foreign,omitempty"` // what is in the database that SheerGlass didn't make
	Breaks     []PlatformAuditBreak `json:"breaks"`
	// RemovedFile is, after accepting, the file of the server's state folder
	// that has the text of what was removed from the database.
	RemovedFile string `json:"removed_file,omitempty"`
	// Witnesses are the nodes that keep the heads of the logs they may see, and
	// how far, as they said when they last asked since the server started.
	Witnesses []PlatformAuditWitness `json:"witnesses,omitempty"`
}

// PlatformAuditWitness is how far a node holds one log: Org is its slug, or
// "_platform".
type PlatformAuditWitness struct {
	Node string    `json:"node"`
	Org  string    `json:"org"`
	Seq  int64     `json:"seq"`
	At   time.Time `json:"at,omitzero"`
	// Conflicts are the entries the node saw that the log doesn't have now as
	// it saw them, as it said since the server started.
	Conflicts []int64 `json:"conflicts,omitempty"`
	// Stale: the node hasn't asked for an hour.
	Stale bool `json:"stale,omitempty"`
}

// AuditWitnessRequest is what a node knows of the audit logs it keeps: the
// newest entry it saw of each, by number only, so that the answer can't be
// shaped to its hash; and the heads that a later log didn't continue.
type AuditWitnessRequest struct {
	Known     []AuditWitnessKnown    `json:"known"`
	Conflicts []AuditWitnessConflict `json:"conflicts"`
}

// AuditWitnessKnown is the newest entry of Org's log that the node saw.
type AuditWitnessKnown struct {
	Org string `json:"org"`
	Seq int64  `json:"seq"`
}

// AuditWitnessConflict is a head of Org's log that the node saw, and that the
// log the server showed later doesn't continue.
type AuditWitnessConflict struct {
	Org  string `json:"org"`
	Seq  int64  `json:"seq"`
	Hash string `json:"hash"`
}

// AuditWitnessResponse is, for each log the node may see, the links since what
// it knows (one page) and the newest head.
type AuditWitnessResponse struct {
	LogID string       `json:"log_id"`
	Logs  []AuditProof `json:"logs"`
}

// PlatformAuditProblem is entries From to To of an organisation's log that the
// check can't vouch for. Org is its slug, the platform's log "_platform", and ""
// for what concerns the keys or every log.
type PlatformAuditProblem struct {
	Org    string `json:"org,omitempty"`
	From   int64  `json:"from,omitempty"`
	To     int64  `json:"to,omitempty"`
	Reason string `json:"reason"`
}

// PlatformAuditBreak is a break that was accepted. By and Reason are empty when
// the entry that says so can't be read.
type PlatformAuditBreak struct {
	At     time.Time `json:"at"`
	By     string    `json:"by"`
	Reason string    `json:"reason"`
}

// PlatformAuditAcceptRequest is POST /v1/platform/audit/accept's body: the log
// id and the problems as they were shown, and why they are right.
type PlatformAuditAcceptRequest struct {
	LogID      string `json:"log_id"`
	ProblemsID string `json:"problems_id"`
	Reason     string `json:"reason"`
	// LeaveOutLocked accepts although an organisation's key is missing from the
	// database, because it is lost for good.
	LeaveOutLocked bool `json:"leave_out_locked,omitempty"`
	// WithoutText accepts although the text of what is removed from the database
	// can't be kept whole.
	WithoutText bool `json:"without_text,omitempty"`
}

// SettingView is one platform setting as the CLI and the UI show it: what
// it is, its default, its value and who set it. Value is null for a secret
// (Set tells whether one is stored). An unset key, including a Required
// one, reports source "default" with Value equal to Default; clients flag
// unset required keys with Required && Source == "default".
type SettingView struct {
	Key       string          `json:"key"`
	Title     string          `json:"title"`
	Group     string          `json:"group"`
	Scope     string          `json:"scope"`
	Type      string          `json:"type"`
	Apply     string          `json:"apply"`
	Explain   string          `json:"explain"`
	Example   string          `json:"example"`
	Required  bool            `json:"required"`
	Secret    bool            `json:"secret"`
	ReadOnly  bool            `json:"read_only"`
	Default   json.RawMessage `json:"default"`
	Value     json.RawMessage `json:"value"`
	Set       bool            `json:"set"`
	Source    string          `json:"source"` // "default" or "set"
	UpdatedBy string          `json:"updated_by,omitempty"`
	UpdatedAt time.Time       `json:"updated_at,omitzero"`
	Warning   string          `json:"warning,omitempty"`
	// Masked: the value is shown to operators only (a setting such as
	// notify.allowed_private_hosts); Value is null and Set says whether
	// it is set.
	Masked bool `json:"masked,omitempty"`
}

// SettingsResponse answers GET /v1/settings: every setting in group order,
// and the sheerglassd.yaml keys the server now ignores.
type SettingsResponse struct {
	Settings []SettingView `json:"settings"`
	Ignored  []string      `json:"ignored,omitempty"`
}

// App status values of AppSummary.Status.
const (
	StatusRunning   = "running"   // latest deployment done, every container running (and healthy where checked)
	StatusDeploying = "deploying" // latest deployment still rolling out
	StatusFailed    = "failed"    // latest deployment failed
	StatusDegraded  = "degraded"  // latest done, a container not running, restarting or unhealthy
	StatusNone      = "none"      // never deployed: an app may hold secrets before its first deploy
	// StatusUnknown: latest done, but a node holding part of the app is
	// offline or could not list its containers, so nothing can be said.
	StatusUnknown = "unknown"
)

// AppSummary is one app of GET /v1/apps. Node is the name of the node
// that runs it (several, comma-separated, when it spans nodes).
type AppSummary struct {
	Name             string      `json:"name"`
	Status           string      `json:"status"`
	Node             string      `json:"node"`
	Domains          []string    `json:"domains"`
	LatestDeployment *Deployment `json:"latest_deployment"`
}

// SpecField is one value of an app's spec with a plain explanation of the
// field. Path is the yaml path ("services.api.size").
type SpecField struct {
	Path    string `json:"path"`
	Value   string `json:"value"`
	Explain string `json:"explain"`
}

// AppContainer is a container of an app as its node last reported it.
type AppContainer struct {
	Node string `json:"node"`
	ContainerState
}

// ExposedDomain is an exposed service's domain: Domain is the one it
// answers on, FileDomain the spec file's; Overridden says the dashboard's
// override (Domain) replaces the file's. Access is who may reach it.
type ExposedDomain struct {
	Service    string        `json:"service"`
	Domain     string        `json:"domain"`
	FileDomain string        `json:"file_domain"`
	Overridden bool          `json:"overridden"`
	Access     ServiceAccess `json:"access"`
}

// RouteAccess is one of an app's routes to the ingress node's host
// (routes in sheerglass.yaml): its domain, the host's port and who may
// reach it, Everybody or the entries of Allow. Its list changes by its file
// alone. Gate, when set, is why the tokens its list names are refused, a
// word of ServiceAccess.Gate's.
type RouteAccess struct {
	Route     string        `json:"route"`
	Domain    string        `json:"domain"`
	Port      int           `json:"port"`
	Everybody bool          `json:"everybody"`
	Allow     []AccessEntry `json:"allow"`
	Gate      string        `json:"gate,omitempty"`
}

// AppDetail answers GET /v1/apps/{app}: the latest spec version with each
// value explained (the file's values), the exposed services' domains, the
// containers the nodes report and the last deployments, newest first.
type AppDetail struct {
	AppSummary
	SpecVersion int             `json:"spec_version"`
	Spec        []SpecField     `json:"spec"`
	Exposed     []ExposedDomain `json:"exposed"`
	// Routes are the spec's routes to the ingress node's host, by name;
	// absent when it has none.
	Routes      []RouteAccess  `json:"routes,omitempty"`
	Containers  []AppContainer `json:"containers"`
	Deployments []Deployment   `json:"deployments"`
	Resources   []string       `json:"resources"`
	// LogResources are the resources that run containers (a database, not
	// a volume), whose logs can be read on their own, by name.
	LogResources []string `json:"log_resources,omitempty"`
	// Jobs are the spec's scheduled jobs, by name.
	Jobs []JobInfo `json:"jobs,omitempty"`
	// Warnings are the app's own Status warnings (WarnOlderBuild).
	Warnings []Warning `json:"warnings,omitempty"`
	// State is what is being done to the app as a whole: "renaming" or
	// "moving" until its nodes are composed again, then "" (left out).
	// StateSince is when it was set; nil when State is "".
	State      string     `json:"state,omitempty"`
	StateSince *time.Time `json:"state_since,omitempty"`
	// RenamedFrom is the name the app had until RenamedAt, while its project
	// may still have it: for 30 days, or until a spec is deployed under the
	// name now.
	RenamedFrom string     `json:"renamed_from,omitempty"`
	RenamedAt   *time.Time `json:"renamed_at,omitempty"`
	// RenameWarning is RenameResult's Warning, for 30 days after the rename.
	RenameWarning string `json:"rename_warning,omitempty"`
}

// JobInfo is one scheduled job of the app's latest spec. Next is the next
// time the schedule fires (shown as UTC); nil when the schedule cannot be
// read.
type JobInfo struct {
	Name        string     `json:"name"`
	Service     string     `json:"service"`
	Command     []string   `json:"command"`
	Schedule    string     `json:"schedule"`
	Timezone    string     `json:"timezone"`
	Concurrency string     `json:"concurrency"`
	Next        *time.Time `json:"next,omitempty"`
}

// SecretInfo is a secret's name and when it was last set; never its value.
type SecretInfo struct {
	Name      string    `json:"name"`
	UpdatedAt time.Time `json:"updated_at"`
	// ManagedBy is the Settings group that owns a platform secret ("" for any
	// other); replace it there, not here.
	ManagedBy string `json:"managed_by,omitempty"`
	// Box is true for a platform secret that is the box's own (the tunnel
	// token, the self-backup target's password): setting it needs an operator.
	Box bool `json:"box,omitempty"`
}

// JoinTokenRequest is the body of POST /v1/join-tokens. Replace, a
// registered node's name, makes the token re-register that node.
type JoinTokenRequest struct {
	Replace string `json:"replace,omitempty"`
}

// JoinTokenResponse answers POST /v1/join-tokens: the token, shown only here.
type JoinTokenResponse struct {
	Token string `json:"token"`
}

// RunRequest is the body of POST /v1/apps/{app}/runs: run Command in a
// throwaway container of Service. Image empty means the service's live
// image (its image in the app's latest finished deployment). Env values
// are kept only until the node fetches the run; Secrets are vault names
// of the app added to the service's own. Timeout is a Go duration, 1h when
// empty, at most 24h.
type RunRequest struct {
	Service string            `json:"service"`
	Image   string            `json:"image,omitempty"`
	Command []string          `json:"command"`
	Env     map[string]string `json:"env,omitempty"`
	Secrets []string          `json:"secrets,omitempty"`
	Timeout string            `json:"timeout,omitempty"`
}

// RunInfo is one run as the owner sees it: env and secret names only,
// never their values.
type RunInfo struct {
	ID          string     `json:"id"`
	App         string     `json:"app"`
	Service     string     `json:"service"`
	Job         string     `json:"job,omitempty"`
	Trigger     string     `json:"trigger"`
	Actor       string     `json:"actor"`
	Image       string     `json:"image"`
	Command     []string   `json:"command"`
	EnvNames    []string   `json:"env_names"`
	SecretNames []string   `json:"secret_names"`
	State       string     `json:"state"`
	ExitCode    *int       `json:"exit_code,omitempty"`
	Error       string     `json:"error,omitempty"`
	CreatedAt   *time.Time `json:"created_at,omitempty"`
	StartedAt   *time.Time `json:"started_at,omitempty"`
	FinishedAt  *time.Time `json:"finished_at,omitempty"`
	OutputLen   int64      `json:"output_len"`
	// Query marks a run of `db query`: its output is the database's
	// content. QueryFingerprint is the keyed fingerprint of its SQL (the
	// audit's sql_fp), never the SQL; it, the command and the output's
	// length are shown only to whoever holds QueryNeeds on the app: db.read
	// for a query that ran as the database's read-only role, secrets.read
	// for any other.
	Query            bool   `json:"query,omitempty"`
	QueryFingerprint string `json:"query_fingerprint,omitempty"`
	QueryNeeds       string `json:"query_needs,omitempty"`
}

// RunsResponse answers GET /v1/apps/{app}/runs, newest first.
type RunsResponse struct {
	Runs []RunInfo `json:"runs"`
}

// RunOutput answers GET /v1/runs/{id}/output: the kept output from the
// asked offset (or from the first kept byte, when older bytes were
// dropped). Start is the offset of Data's first byte, Total every byte
// written so far; Done is true once the run has finished.
type RunOutput struct {
	Data  []byte `json:"data"`
	Start int64  `json:"start"`
	Total int64  `json:"total"`
	Done  bool   `json:"done"`
}

// NodeRuns answers GET /v1/nodes/{id}/runs: the runs the node must start
// now, and the ids of its running runs it must stop.
type NodeRuns struct {
	Runs  []NodeRun `json:"runs"`
	Stops []string  `json:"stops"`
	// Copies are the copy-outs the node must answer now, each handed out
	// once (not capped by max).
	Copies []NodeCopy `json:"copies,omitempty"`
	// Logs are the log reads the node must answer now, each handed out
	// once (not capped by max).
	Logs []NodeLogs `json:"logs,omitempty"`
}

// NodeLogs is one log read for the node: the lines of Containers (all
// of App's, named from the node's own assignment) from Since, newest
// kept within Max bytes, as "<RFC3339Nano time> <service> <message>"
// lines merged by time. Answer with POST /v1/nodes/{id}/logs/{ID}.
//
// A follow (Follow set) instead streams the lines of Containers, and of
// any container its selector (Org, App, and Service or Resource, both
// empty for all of App's) admits later, from Since until the answer
// ends. Its first line is LogFollowHello. A follow ignores Max; it carries
// a small one (logsSlack) so an agent older than follows answers it as a
// past read, told apart by its first line.
type NodeLogs struct {
	ID         string              `json:"id"`
	App        string              `json:"app"`
	Containers []NodeLogsContainer `json:"containers"`
	Since      time.Time           `json:"since"`
	Max        int64               `json:"max"`
	// Org is the app's organisation. When set, the node checks its
	// containers' sheerglass.org label against it (an older server leaves
	// it empty); a follow must name it.
	Org string `json:"org,omitempty"`
	// Service or Resource narrows a follow's selector.
	Service  string `json:"service,omitempty"`
	Resource string `json:"resource,omitempty"`
	// Until ends a past read: only lines before it are sent (zero: none).
	Until time.Time `json:"until,omitzero"`
	// Follow asks the node to follow from Since rather than read the past.
	Follow bool `json:"follow,omitempty"`
}

// NodeLogsContainer is one container of a log read: its name and its
// sheerglass.service label ("" for a resource's container).
type NodeLogsContainer struct {
	Name    string `json:"name"`
	Service string `json:"service"`
}

// NodeCopy is one copy-out for the node: read Path (slash-separated,
// relative to the volume, "." for all of it) from its volume Volume, at
// most Max bytes, and answer with POST /v1/nodes/{id}/copies/{ID}.
type NodeCopy struct {
	ID     string           `json:"id"`
	Volume model.VolumeSpec `json:"volume"`
	Path   string           `json:"path"`
	Max    int64            `json:"max"`
}

// NodeRun is one run for the node to start: its container, resolved when
// the node fetched it (Env holds real values, secrets included), the
// networks and volumes it joins, and when it must be stopped.
type NodeRun struct {
	ID        string              `json:"id"`
	Container model.Container     `json:"container"`
	Networks  []model.NetworkSpec `json:"networks"`
	Volumes   []model.VolumeSpec  `json:"volumes"`
	Deadline  time.Time           `json:"deadline"`
}

// RunChunkResult answers POST /v1/nodes/{id}/runs/{run}/output: every byte
// of the run's output accepted so far. A chunk is accepted only at that
// offset; the node sends from Total again after a mismatch.
type RunChunkResult struct {
	Total int64 `json:"total"`
}

// RunFinish is the body of POST /v1/nodes/{id}/runs/{run}/finish. State is
// succeeded, failed, timed_out or stopped.
type RunFinish struct {
	State    string `json:"state"`
	ExitCode *int   `json:"exit_code,omitempty"`
	Error    string `json:"error,omitempty"`
}

// ChannelView is a notification channel as every answer shows it: its
// service and redacted host (Display), never its URL or webhook secret.
// DisabledReason says why SheerGlass turned it off ("" when a person did,
// or it is on).
type ChannelView struct {
	Name           string    `json:"name"`
	Service        string    `json:"service"`
	Display        string    `json:"display"`
	Enabled        bool      `json:"enabled"`
	DisabledReason string    `json:"disabled_reason,omitempty"`
	CreatedBy      string    `json:"created_by"`
	CreatedAt      time.Time `json:"created_at"`
}

// ChannelRequest adds a channel: Service is "webhook" or one of the
// Shoutrrr services offered, URL its address (a secret: kept in the vault,
// never shown again).
type ChannelRequest struct {
	Name    string `json:"name"`
	Service string `json:"service"`
	URL     string `json:"url"`
}

// ChannelCreated answers a new channel. WebhookSecret, for a webhook, is
// the secret its body is signed with: shown here once, never again.
type ChannelCreated struct {
	Channel       ChannelView `json:"channel"`
	WebhookSecret string      `json:"webhook_secret,omitempty"`
}

// ChannelUpdate changes a channel: each field set is changed. URL keeps
// the channel's service; Enabled true also clears its failures.
type ChannelUpdate struct {
	Name    *string `json:"name,omitempty"`
	URL     *string `json:"url,omitempty"`
	Enabled *bool   `json:"enabled,omitempty"`
}

// ChannelTestResult is a test message's outcome: Status is the HTTP
// status (or SMTP code) when there was one, Answer the provider's answer,
// redacted of the channel's URL and secret.
type ChannelTestResult struct {
	OK     bool   `json:"ok"`
	Status int    `json:"status,omitempty"`
	Answer string `json:"answer,omitempty"`
}

// WebhookSecretResponse answers a webhook secret's rotation: the new
// secret, shown once.
type WebhookSecretResponse struct {
	WebhookSecret string `json:"webhook_secret"`
}

// RuleView is a notification rule. Apps are app names and Channels channel
// names; an empty list matches every value (Apps: every app).
type RuleView struct {
	Name       string    `json:"name"`
	Kinds      []string  `json:"kinds"`
	Severities []string  `json:"severities"`
	Apps       []string  `json:"apps"`
	Roles      []string  `json:"roles"`
	Channels   []string  `json:"channels"`
	Email      bool      `json:"email"`
	Enabled    bool      `json:"enabled"`
	UpdatedAt  time.Time `json:"updated_at,omitzero"`
}

// RuleRequest sets a rule whole. Enabled nil keeps a rule's state (a new
// rule is on).
type RuleRequest struct {
	Kinds      []string `json:"kinds,omitempty"`
	Severities []string `json:"severities,omitempty"`
	Apps       []string `json:"apps,omitempty"`
	Roles      []string `json:"roles,omitempty"`
	Channels   []string `json:"channels,omitempty"`
	Email      bool     `json:"email,omitempty"`
	Enabled    *bool    `json:"enabled,omitempty"`
}

// Notification is one row of a person's inbox: an event of one of their
// organisations (Org its slug, OrgName its name) or, for an operator, of
// the box (Box, with no organisation). App is the app's current name ("" for
// an organisation's or the box's own event) and Node the node's id. Link is
// where the event is seen in the UI, when it has one.
type Notification struct {
	ID       string    `json:"id"`
	Org      string    `json:"org,omitempty"`
	OrgName  string    `json:"org_name,omitempty"`
	Box      bool      `json:"box,omitempty"`
	Kind     string    `json:"kind"`
	Severity string    `json:"severity"`
	App      string    `json:"app,omitempty"`
	Node     string    `json:"node,omitempty"`
	Subject  string    `json:"subject,omitempty"`
	Title    string    `json:"title"`
	Body     string    `json:"body,omitempty"`
	Link     string    `json:"link,omitempty"`
	Read     bool      `json:"read"`
	At       time.Time `json:"at"`
}

// InboxQuery narrows an inbox read: only unread rows, one organisation
// (its slug; the box's rows are left out), one kind, one app (by name),
// one severity, rows before a time (a page: with BeforeID, the last row
// of the page before, also the rows at that time whose id sorts below
// it), at most Limit (0: 50; at most 200).
type InboxQuery struct {
	Unread   bool      `json:"unread,omitempty"`
	Org      string    `json:"org,omitempty"`
	Kind     string    `json:"kind,omitempty"`
	App      string    `json:"app,omitempty"`
	Severity string    `json:"severity,omitempty"`
	Before   time.Time `json:"before,omitzero"`
	BeforeID string    `json:"before_id,omitempty"`
	Limit    int       `json:"limit,omitempty"`
}

// UnreadResponse is how many inbox rows the caller has not read.
type UnreadResponse struct {
	Unread int `json:"unread"`
}

// MarkReadRequest marks inbox rows read: those of IDs (event ids), or
// every one the caller reads with All. Exactly one of the two is given.
type MarkReadRequest struct {
	IDs []string `json:"ids,omitempty"`
	All bool     `json:"all,omitempty"`
}

// MuteView is one of a person's mutes in the organisation: a kind, an app
// (by name), or both, until a time (zero: until removed). A mute stops
// email only; the inbox always gets the event.
type MuteView struct {
	ID    string    `json:"id"`
	Kind  string    `json:"kind,omitempty"`
	App   string    `json:"app,omitempty"`
	Until time.Time `json:"until,omitzero"`
}

// MuteRequest mutes a kind, an app (by name), or both. For is how long,
// as a duration ("2h", "30m"); empty is until removed.
type MuteRequest struct {
	Kind string `json:"kind,omitempty"`
	App  string `json:"app,omitempty"`
	For  string `json:"for,omitempty"`
}
