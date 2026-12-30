// Package settings declares every platform setting once (its type,
// default, validation, explanation, group, scope and how a change applies)
// and builds the immutable Snapshot the rest of sheerglassd reads. The API,
// the UI forms, the CLI help and the docs are all generated from this
// registry.
package settings

import (
	"encoding/json"
	"fmt"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// Group is a settings page: the keys saved together, atomically.
type Group string

// The groups, in the order the UI and the docs show them. (The names carry
// a Group prefix because Cloudflare is also the snapshot's struct.)
const (
	GroupGeneral    Group = "general"
	GroupCloudflare Group = "cloudflare"
	GroupIngress    Group = "ingress"
	GroupPublic     Group = "public"
	GroupTailnet    Group = "tailnet"
	GroupBackups    Group = "backups"
	GroupNotify     Group = "notifications"
	GroupCleanup    Group = "cleanup"
	GroupTelemetry  Group = "telemetry"
	GroupSizes      Group = "sizes"
)

var groupTitles = map[Group]string{
	GroupGeneral:    "General",
	GroupCloudflare: "Cloudflare",
	GroupIngress:    "Ingress",
	GroupPublic:     "Public entry",
	GroupTailnet:    "Tailnet",
	GroupBackups:    "Backups",
	GroupNotify:     "Notifications",
	GroupCleanup:    "Cleanup",
	GroupTelemetry:  "Telemetry",
	GroupSizes:      "Sizes",
}

// Title is the group's display name, such as "Backups".
func (g Group) Title() string { return groupTitles[g] }

// Scope says where a setting's value lives.
type Scope string

const (
	// ScopeOrg: each org has its own value.
	ScopeOrg Scope = "org"
	// ScopeServer: one value for the whole server, read from the default
	// org (platform containers run once per box).
	ScopeServer Scope = "server"
)

// Apply says how a saved change takes effect.
type Apply string

const (
	ApplyLive       Apply = "live"        // read per request
	ApplyNextDeploy Apply = "next-deploy" // used by deploys from then on
	ApplyRecompose  Apply = "recompose"   // platform containers recomputed
	ApplyReschedule Apply = "reschedule"  // backup scheduling replanned
	ApplyReconnect  Apply = "reconnect"   // the client is rebuilt
)

// recoveryKeyCommand is the command that confirms the recovery key; the
// setting's Action and its Explain both name it.
const recoveryKeyCommand = "sheerglass recovery-key confirm"

// Entry declares one setting.
type Entry struct {
	Key   string
	Title string // short label shown above the setting, such as "Edge subnet"
	Group Group
	Scope Scope
	Apply Apply
	// Type is one of string, int, bool, list, map, secret.
	Type string
	// Default is the value used while the setting is unset: nil when
	// Required, "" for secrets. Shared with the registry: never modify it.
	Default  any
	Required bool
	// Secret settings live in the vault (app _platform, VaultName), are
	// set-only, and are never stored in the settings table.
	Secret bool
	// ReadOnly settings are changed by their own action, not a save.
	// Action is the command that does it; a save's refusal names it.
	ReadOnly bool
	// System marks an org-scoped setting the installation itself runs on:
	// in the default organisation only an operator saves it (IsSystem).
	System bool
	// OperatorValue settings show their value to operators only; anyone
	// else sees whether it is set (SettingView.Masked).
	OperatorValue bool
	Action        string
	VaultName     string
	Explain       string // plain language, a sentence or two
	Example       string
	// Validate checks one value on its own. It takes the decoded Go value,
	// any value that marshals to the right JSON, or the JSON itself
	// (json.RawMessage). Cross-key rules are in Snapshot.Check.
	Validate func(v any) error

	// parse decodes and validates a value; set stores it in a snapshot.
	parse func(v any) (any, error)
	set   func(s *Snapshot, v any)
	// stored is a stored value as every reader reads it (readRows): as
	// it is, or, when a save would refuse its form, decoded as the
	// release that stored it did and written anew; loose says which.
	stored func(b json.RawMessage) (v json.RawMessage, loose bool)
	// lax, when not nil, parses a stored value that a release before
	// v0.20.0 saved and parse now refuses for what it means (not for its
	// form); stored marks such a value loose, and why says why.
	lax func(v any) (any, error)
	why string
}

// looseForm is why a value is loose whose form a save now refuses.
const looseForm = "a key in another case, or given twice"

// LooseWhy is why a stored value of key is loose (Snapshot.Loose): what a
// save now refuses in it.
func LooseWhy(key string) string {
	if e, ok := Lookup(key); ok && e.why != "" {
		return e.why
	}
	return looseForm
}

// keptIfStored makes e read a stored value that check refuses, but that
// stored (the release before) took, as loose with why: used as it is, and
// named. A save still refuses it.
func keptIfStored[T any](e Entry, desc string, check func(T) error, why string) Entry {
	e.lax = func(v any) (any, error) {
		t, err := decodeAs[T](v, desc)
		if err != nil {
			return nil, err
		}
		return t, check(t)
	}
	e.why = why
	strict := e.stored
	e.stored = func(b json.RawMessage) (json.RawMessage, bool) {
		v, loose := strict(b)
		if loose {
			return v, true
		}
		if _, err := e.parse(v); err == nil {
			return v, false
		}
		_, err := e.lax(v)
		return v, err == nil
	}
	return e
}

// laxOnly reports whether v is a value that parse refuses and lax takes: a
// stored value read leniently.
func (e Entry) laxOnly(v json.RawMessage) bool {
	if e.lax == nil {
		return false
	}
	if _, err := e.parse(v); err == nil {
		return false
	}
	_, err := e.lax(v)
	return err == nil
}

// typeDesc names each Type's expected shape for decode errors.
var typeDesc = map[string]string{
	"string": "a string",
	"int":    "a whole number",
	"bool":   "true or false",
	"secret": "a string",
}

// def completes e for a value of Go type T: check validates a decoded
// value, set stores it.
func def[T any](e Entry, desc string, check func(T) error, set func(*Snapshot, T)) Entry {
	if desc == "" {
		desc = typeDesc[e.Type]
	}
	e.parse = func(v any) (any, error) {
		t, err := decodeAs[T](v, desc)
		if err != nil {
			if e.Secret {
				// Decode errors can quote the value: never for a secret.
				return nil, fmt.Errorf("must be %s", desc)
			}
			return nil, err
		}
		return t, check(t)
	}
	e.Validate = func(v any) error {
		_, err := e.parse(v)
		return err
	}
	e.set = func(s *Snapshot, v any) { set(s, v.(T)) }
	e.stored = storedAs[T]
	return e
}

// Checklist item ids (spec §6.2), in the order the Overview lists them.
const (
	ChecklistDomainRegistry = "domain-registry"
	ChecklistRecoveryKey    = "recovery-key"
	ChecklistCloudflare     = "cloudflare"
	ChecklistOffboxBackup   = "offbox-backup"
	ChecklistTelemetry      = "telemetry"
	ChecklistRegistryLogin  = "registry-login"
	ChecklistFirstApp       = "first-app"
)

// ChecklistIDs are the first-run checklist items. ui.checklist.dismissed
// may list any of them but ChecklistDomainRegistry.
var ChecklistIDs = []string{
	ChecklistDomainRegistry,
	ChecklistRecoveryKey,
	ChecklistCloudflare,
	ChecklistOffboxBackup,
	ChecklistTelemetry,
	ChecklistRegistryLogin,
	ChecklistFirstApp,
}

// ChecklistDismissable reports whether the owner may dismiss item id.
func ChecklistDismissable(id string) bool {
	return id != ChecklistDomainRegistry && slices.Contains(ChecklistIDs, id)
}

var registry = []Entry{
	// General.
	def(Entry{
		Key: "domain", Title: "Domain", Group: GroupGeneral, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "string", Required: true, Example: "example.com",
		Explain: "The default zone: the one preselected for new domains; must be one of cloudflare.zones when Cloudflare is on.",
	}, "", validDomain, func(s *Snapshot, v string) { s.Domain = v }),
	def(Entry{
		Key: "registry", Title: "Image registry", Group: GroupGeneral, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "string", Required: true, Example: "ghcr.io/example",
		Explain: "Where `sheerglass deploy` pushes the images it builds, as host/namespace; " +
			"each service's image is <registry>/<app>-<service>. Deploys are refused until it is set, " +
			"also those of an app whose every service names an `image:` and builds nothing: set it to where you would push.",
	}, "", validRegistry, func(s *Snapshot, v string) { s.Registry = v }),
	def(Entry{
		Key: "registry.username", Title: "Registry user", Group: GroupGeneral, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "string", Default: "", Example: "octocat",
		Explain: "The user nodes log in to the registry as to pull your images, with the pull token below. " +
			"Empty works on ghcr.io only (which takes any user with a token); other registries need it. " +
			"Changing it, or the registry's host, needs the pull token again in the same save.",
	}, "", validRegistryUser, func(s *Snapshot, v string) { s.RegistryUser = v }),
	def(Entry{
		Key: "registry.pull_token", Title: "Registry pull token", Group: GroupGeneral, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "secret", Secret: true, Default: "", VaultName: RegistryPullTokenVault,
		Explain: "A token that may read your images (for ghcr.io, a GitHub token with read:packages). " +
			"Nodes fetch it from the control plane at each pull, so a new token is used at once; a node's own docker " +
			"login is still tried when this one fails. " +
			"It stays with the registry host and user it was given for: changing either needs it again in the same save. " +
			"It is kept in the vault and can be replaced but never shown.",
	}, "", validSecret, func(s *Snapshot, v string) { s.RegistryTokenSet = true }),
	def(Entry{
		Key: "ui.checklist.dismissed", Title: "Dismissed checklist items", Group: GroupGeneral, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "list", Default: []string{}, Example: `["telemetry"]`,
		Explain: "First-run checklist items you chose to skip, so the Overview stops listing them. " +
			"Related status warnings still show; the domain and registry item cannot be dismissed.",
	}, "a list of checklist item ids", validDismissed, func(s *Snapshot, v []string) { s.ChecklistDismissed = v }),

	def(Entry{
		Key: "agents.max_grant_days", Title: "Longest agent access", Group: GroupGeneral, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "int", Default: DefaultMaxGrantDays, Example: "7",
		Explain: "The longest a person may let an AI agent act for them in this organisation, in days (1 to 365). " +
			"The consent page offers 8 hours, 24 hours, 7 days and this maximum, never more. " +
			"Lowering it does not shorten access already given.",
	}, "", validMaxGrantDays, func(s *Snapshot, v int) { s.AgentMaxGrantDays = v }),
	def(Entry{
		Key: "agents.extra_risky", Title: "More actions held for approval", Group: GroupGeneral, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "list", Default: []string{}, Example: `["Deploy", "RunJob"]`,
		Explain: "Actions an AI agent may only do after the person approves them, on top of the built-in ones " +
			"(revealing a secret, deleting, changing domains and members, and so on). " +
			"Each is the name of an API action, such as RunJob; an unknown name is refused. " +
			"The built-in ones cannot be removed.",
	}, "a list of action names", validExtraRisky, func(s *Snapshot, v []string) { s.AgentExtraRisky = v }),

	def(Entry{
		Key: "updates.auto_patch", Title: "Automatic patch updates", Group: GroupGeneral, Scope: ScopeServer, Apply: ApplyLive,
		Type: "bool", Default: false, Example: "true",
		Explain: "Install newer patch releases of the running minor version automatically, also once a newer minor is out. " +
			"A patch only fixes things; a new minor version is never installed this way. " +
			"A server set up with v0.19.0 or later starts with this on. An upgrade or a restored backup never turns it on.",
	}, "", anyBool, func(s *Snapshot, v bool) { s.AutoPatchUpdates = v }),

	def(Entry{
		Key: "listen.plain_http", Title: "Plain HTTP on the private listener", Group: GroupGeneral, Scope: ScopeServer, Apply: ApplyLive,
		Type: "bool", Default: true, Example: "false",
		Explain: "Let clients that do not use TLS connect to the private listener. The listener always also answers TLS, " +
			"with a certificate SheerGlass keeps; clients pin its key. Turn this off once every node and CLI has the pin: " +
			"plain connections are then answered with HTTP 426 and closed. It takes effect at once, without a restart.",
	}, "", anyBool, func(s *Snapshot, v bool) { s.ListenPlainHTTP = v }),

	// Cloudflare.
	def(Entry{
		Key: "cloudflare.enabled", Title: "Use Cloudflare", Group: GroupCloudflare, Scope: ScopeOrg, Apply: ApplyReconnect, System: true,
		Type: "bool", Default: false, Example: "true",
		Explain: "Turns on Cloudflare: deploys then create tunnel routes and DNS records for exposed domains. " +
			"When it is off, exposed domains still deploy, with a warning that routes and DNS were not set. " +
			"Only the default organisation turns it on, until organisations have tunnels of their own: " +
			"another organisation is served hostnames an operator assigns it in the box's zones.",
	}, "", anyBool, func(s *Snapshot, v bool) { s.Cloudflare.Enabled = v }),
	def(Entry{
		Key: "cloudflare.account_id", Title: "Account ID", Group: GroupCloudflare, Scope: ScopeOrg, Apply: ApplyReconnect, System: true,
		Type: "string", Default: "", Example: "0123456789abcdef0123456789abcdef",
		Explain: "The Cloudflare account that owns the tunnel. It is shown on the account's overview page in the Cloudflare dashboard.",
	}, "", validCloudflareID, func(s *Snapshot, v string) { s.Cloudflare.AccountID = v }),
	def(Entry{
		Key: "cloudflare.zones", Title: "Managed zones", Group: GroupCloudflare, Scope: ScopeOrg, Apply: ApplyReconnect, System: true,
		Type: "list", Default: []config.ZoneConf{},
		Example: `[{"id": "0123456789abcdef0123456789abcdef", "name": "example.com"}]`,
		Explain: "The Cloudflare zones (your domains) SheerGlass may write DNS records in, each as its id and name. " +
			"Zones are opt-in: a zone the token can see is left alone until it is listed here. " +
			"Cloudflare needs at least one to be on.",
	}, "a list of zones, each {id, name}", validZones, func(s *Snapshot, v []config.ZoneConf) { s.Cloudflare.Zones = v }),
	def(Entry{
		Key: "cloudflare.api_token", Title: "API token", Group: GroupCloudflare, Scope: ScopeOrg, Apply: ApplyReconnect, System: true,
		Type: "secret", Secret: true, Default: "", VaultName: "CLOUDFLARE_API_TOKEN",
		Explain: "A Cloudflare API token allowed to read the account's zones (Zone:Read), edit DNS in the managed zones " +
			"(DNS:Edit) and edit the account's Cloudflare Tunnel. " +
			"It is kept in the vault and can be replaced but never shown or cleared; turn Cloudflare off instead.",
	}, "", validSecret, func(s *Snapshot, v string) { s.Cloudflare.TokenSet = true }),

	// Ingress.
	def(Entry{
		Key: "ingress.node", Title: "Ingress node", Group: GroupIngress, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: "", Example: "box",
		Explain: "The node that runs public ingress (Caddy and cloudflared). " +
			"Empty means no ingress, and deploying an app that exposes a domain fails.",
	}, "", validNode, func(s *Snapshot, v string) { s.Ingress.Node = v }),
	def(Entry{
		Key: "ingress.edge_subnet", Title: "Edge subnet", Group: GroupIngress, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: config.DefaultEdgeSubnet, Example: config.DefaultEdgeSubnet,
		Explain: "The private IPv4 subnet of the Docker network between cloudflared, Caddy and your apps; /29 or larger. " +
			"It must not overlap any other Docker network on the ingress node.",
	}, "", validEdgeSubnet, func(s *Snapshot, v string) { s.Ingress.EdgeSubnet = v }),
	def(Entry{
		Key: "ingress.local_port", Title: "Local port", Group: GroupIngress, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "int", Default: config.DefaultIngressLocalPort, Example: "18080",
		Explain: "The port Caddy listens on at 127.0.0.1 on the ingress node, for checking routes from the box itself. " +
			"It is never reachable from outside.",
	}, "", validPort, func(s *Snapshot, v int) { s.Ingress.LocalPort = v }),
	def(Entry{
		Key: "ingress.verify_port", Title: "Verifier port", Group: GroupIngress, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "int", Default: config.DefaultVerifyPort, Example: "702",
		Explain: "The port the ingress node's agent checks gate tokens on (an expose.allow entry with a token), at sg-edge's gateway. " +
			"It is below 1024, so that only root can open it, and is never 80, 443 or a port of SheerGlass's own listeners. " +
			"Caddy alone asks it; see \"Host firewall\" in docs/install.md.",
	}, "", validVerifyPort, func(s *Snapshot, v int) { s.Ingress.VerifyPort = v }),
	def(Entry{
		Key: "ingress.caddy_image", Title: "Caddy image", Group: GroupIngress, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: config.DefaultCaddyImage, Example: config.DefaultCaddyImage,
		Explain: "The container image for Caddy, the web server that routes each domain to its app.",
	}, "", validImage, func(s *Snapshot, v string) { s.Ingress.CaddyImage = v }),
	def(Entry{
		Key: "ingress.cloudflared_image", Title: "cloudflared image", Group: GroupIngress, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: config.DefaultCloudflaredImage, Example: config.DefaultCloudflaredImage,
		Explain: "The container image for cloudflared, which connects the ingress node to Cloudflare's tunnel.",
	}, "", validImage, func(s *Snapshot, v string) { s.Ingress.CloudflaredImage = v }),

	// Public entry.
	def(Entry{
		Key: "public.mode", Title: "Public entry mode", Group: GroupPublic, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: PublicOff, Example: PublicTunnel,
		Explain: "Whether the sign-in page, invites and the tenant UI and API are reachable from the internet, and how: " +
			"off (only the private listener), tunnel (a route for public.hostname through your Cloudflare tunnel) " +
			"or direct (the box answers on its own ports 80 and 443 with its own certificate). " +
			"It needs public.hostname and the ingress node, which must be the box sheerglassd runs on, and `public_listen` " +
			"set in sheerglassd.yaml. Turning it on is refused until every owner, admin and operator account has confirmed " +
			"two-factor sign-in. Platform, server settings, upgrades and node registration stay on the private listener; " +
			"an organisation's own settings are on both.",
	}, "", validPublicMode, func(s *Snapshot, v string) { s.Public.Mode = v }),
	def(Entry{
		Key: "public.hostname", Title: "Public hostname", Group: GroupPublic, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: "", Example: "sheerglass.example.net",
		Explain: "The host name people use to reach SheerGlass from the internet. In tunnel mode it must be in one of " +
			"cloudflare.zones (SheerGlass adds its tunnel route and a DNS record it tags, and never changes a record it does not manage); " +
			"it must not be a domain an app exposes.",
	}, "", validPublicHostname, func(s *Snapshot, v string) { s.Public.Hostname = v }),
	def(Entry{
		Key: "public.nodes", Title: "Node routes on the public entry", Group: GroupPublic, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "bool", Default: false, Example: "true",
		Explain: "Whether nodes may reach the control plane through the public hostname. " +
			"Off, node routes exist only on the private listener (a node over Tailscale or a LAN). Registering a node stays private-only. " +
			"Turning this on is refused for now: it waits for bring-your-own-node.",
	}, "", anyBool, func(s *Snapshot, v bool) { s.Public.Nodes = v }),
	def(Entry{
		Key: "public.dns01", Title: "Certificates by DNS challenge", Group: GroupPublic, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "bool", Default: false, Example: "true",
		Explain: "Direct mode only. Off (the default), the box's Caddy gets its certificate with the HTTP challenge, " +
			"which needs port 80 reachable from the internet. On, it proves the host name through your Cloudflare zone " +
			"instead, so the certificate does not depend on port 80. It needs Cloudflare on, public.hostname in cloudflare.zones, " +
			"public.dns01_token, and an ingress.caddy_image that includes the Cloudflare DNS module (the stock caddy image does not). " +
			"Note that ingress.caddy_image runs both Caddy containers.",
	}, "", anyBool, func(s *Snapshot, v bool) { s.Public.DNS01 = v }),
	def(Entry{
		Key: "public.dns01_token", Title: "DNS challenge token", Group: GroupPublic, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "secret", Secret: true, Default: "", VaultName: "PUBLIC_DNS01_TOKEN",
		Explain: "A Cloudflare API token for the certificate's DNS challenge (public.dns01), with one permission only: " +
			"Zone > DNS > Edit, on the zone that holds public.hostname alone. It is the only secret given to the internet-facing " +
			"Caddy container (its environment, never its config file); SheerGlass never uses cloudflare.api_token for this. " +
			"It is kept in the vault and can be replaced but never shown or cleared; saving it recreates that container.",
	}, "", validSecret, func(s *Snapshot, v string) { s.Public.DNS01TokenSet = true }),

	// Tailnet.
	def(Entry{
		Key: "tailnet.auth_key", Title: "Tailnet auth key", Group: GroupTailnet, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "secret", Secret: true, Default: "", VaultName: TailnetAuthKeyVault,
		Explain: "The key the box's tailnet node joins your tailnet with, once: a tagged, pre-approved, single-use auth key " +
			"made in the tailnet's admin (or `headscale preauthkeys create --tags tag:<name>`), whose tag the tailnet's policy " +
			"lets your people reach on port 443 alone. It is given only to the tailnet node's container, and sent only to " +
			"tailnet.control_url's server: changing that server needs a new key in the same save. It is in that " +
			"container's config (and Docker's files on the node) only until the device first joins, when the container is " +
			"made again without it: one stop of the tailnet's routes. A key saved while the device is joined is not sent; " +
			"one saved after the device says it needs a login (tailnet-needs-login) is. " +
			"It is kept in the vault and can be replaced but never shown.",
	}, "", validTailnetAuthKey, func(s *Snapshot, v string) { s.Tailnet.AuthKeySet = true }),
	def(Entry{
		Key: "tailnet.control_url", Title: "Tailnet control server", Group: GroupTailnet, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: "", Example: "https://headscale.example.net", OperatorValue: true,
		Explain: "The tailnet's control server, as an https:// URL with no user, query or fragment: a Headscale server's. " +
			"Empty is Tailscale's own (" + DefaultTailnetControlHost + "). The auth key was made for one server: " +
			"changing this needs tailnet.auth_key again in the same save. A change resets the box's tailnet device: it starts on an " +
			"empty state of the new server's, the tailnet's routes answer 403 until it has joined there, and the old server's " +
			"state is removed then. Only operators see its value.",
	}, "", validTailnetControlURL, func(s *Snapshot, v string) { s.Tailnet.ControlURL = v }),
	def(Entry{
		Key: "tailnet.image", Title: "Tailnet image", Group: GroupTailnet, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: DefaultTailnetImage, Example: DefaultTailnetImage,
		Explain: "The container image of the box's tailnet node (Tailscale's official image), pinned by its digest. " +
			"Changing it restarts that node: a short stop for the tailnet's routes only, during which they refuse (403); " +
			"SheerGlass's public routes and apps aren't affected.",
	}, "", validImage, func(s *Snapshot, v string) { s.Tailnet.Image = v }),
	def(Entry{
		Key: "tailnet.hostname", Title: "Tailnet host name", Group: GroupTailnet, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: "", Example: "sheerglass-box", OperatorValue: true,
		Explain: "The name the box's tailnet node takes in the tailnet, a lowercase DNS label. " +
			"Empty is `sheerglass-<ingress node>`, the ingress node's name after sheerglass-. Only operators see its value.",
	}, "", validTailnetHostname, func(s *Snapshot, v string) { s.Tailnet.Hostname = v }),

	// Backups.
	keptIfStored(def(Entry{
		Key: "backup.schedule", Title: "Control plane backup schedule", Group: GroupBackups, Scope: ScopeOrg, Apply: ApplyReschedule, System: true,
		Type: "string", Default: config.DefaultBackupSchedule, Example: "30 2 * * *",
		Explain: "When the control plane backs up its own state, as a cron schedule in the box's local time. " +
			"It schedules only that backup: apps' volumes and databases follow the schedule in each app's spec.",
	}, "", validSchedule, func(s *Snapshot, v string) { s.Backup.Schedule = v }),
		typeDesc["string"], cronSyntax, "a schedule that never fires, or less than once a year"),
	keptIfStored(def(Entry{
		Key: "backup.targets", Title: "Backup targets", Group: GroupBackups, Scope: ScopeOrg, Apply: ApplyReschedule,
		Type: "list", Default: []config.TargetConf{},
		Example: `[{"name": "offsite", "repo": "sftp:backup@example.com:/srv/restic", "password_secret": "RESTIC_OFFSITE_PASSWORD", "offbox": true}]`,
		Explain: "Restic repositories backups can go to, besides each node's own \"local\" target. " +
			"Each names the _platform secret holding its password (at most 4 KiB; not a secret a setting keeps); mark the ones off the box with offbox. A repo is at most 1024 bytes. " +
			"A password in a repo URL (rest:https://user:password@host/) is kept in the vault, not in the setting, and shown masked. " +
			"The other credentials a repo can carry are shown masked too, in the settings, the audit log and an approval: a URL's query and fragment, a password before an sftp host, and the options of an rclone connection string but host, user, port, provider, region, endpoint and type. " +
			"Adding a target or changing its repo needs an operator, in every organisation: the nodes' backup agent runs against it. " +
			"An s3:, b2:, azure:, gs: or swift: repository also needs its access keys in the environment of the server and the agents (see \"Keys for a cloud repository\" in docs/install.md).",
	}, "a list of targets", validTargets, func(s *Snapshot, v []config.TargetConf) { s.Backup.Targets = v }),
		"a list of targets", validStoredTargets, looseForm+", or a repo URL a save reads as a password holding /, ? or # (a port, then an @ in its path), or as another host than its own (a password, then an @ after the host)"),
	def(Entry{
		Key: "backup.self_target", Title: "Control plane backup target", Group: GroupBackups, Scope: ScopeOrg, Apply: ApplyReschedule, System: true,
		Type: "string", Default: "", Example: "offsite",
		Explain: "The backup target the control plane's own state goes to; it must be one of the targets above. " +
			"While it is empty, the status warns that the state is not backed up off the box. " +
			"A target whose repo is a local folder (a mounted disk) needs a drop-in that lets the server write it: its unit may write only its state folder.",
	}, "", validSelfTarget, func(s *Snapshot, v string) { s.Backup.SelfTarget = v }),
	def(Entry{
		Key: "backup.offbox_default", Title: "Off-box copy of app backups", Group: GroupBackups, Scope: ScopeOrg, Apply: ApplyReschedule,
		Type: "string", Default: "", Example: "offsite",
		Explain: "The off-box target that every app's volumes and databases are also backed up to when the app's spec names no backup.offbox of its own. " +
			"It must be one of the targets above, marked offbox, with its password secret set. " +
			"While it is empty, a resource whose spec names no backup.offbox is backed up on its node only.",
	}, "", validSelfTarget, func(s *Snapshot, v string) { s.Backup.OffboxDefault = v }),
	def(Entry{
		Key: "backup.recovery_key_confirmed", Title: "Recovery key stored", Group: GroupBackups, Scope: ScopeOrg, Apply: ApplyLive,
		Type: "bool", Default: false, ReadOnly: true, Action: recoveryKeyCommand,
		Explain: "Whether you confirmed that the recovery key is stored somewhere off the box. " +
			"Set it with `" + recoveryKeyCommand + "` or the confirm button on the Overview checklist.",
	}, "", anyBool, func(s *Snapshot, v bool) { s.RecoveryKeyConfirmed = v }),

	// Notifications.
	def(Entry{
		Key: "smtp.host", Title: "Mail server", Group: GroupNotify, Scope: ScopeOrg, Apply: ApplyLive, System: true,
		Type: "string", Default: "", Example: "smtp.example.net",
		Explain: "The SMTP server notification mail is sent through, as a host name or address (no scheme or port). " +
			"The default organisation's mail server is the box's: every organisation's mail goes through it, unless " +
			"an organisation sets a mail server of its own, which then carries that organisation's mail. " +
			"A server that is or resolves to a private address is refused, at save and at each connection, " +
			"unless an operator lists it in notify.allowed_private_hosts. Empty, the organisation uses the box's.",
	}, "", validMailHost, func(s *Snapshot, v string) { s.SMTP.Host = v }),
	def(Entry{
		Key: "smtp.port", Title: "Mail server port", Group: GroupNotify, Scope: ScopeOrg, Apply: ApplyLive, System: true,
		Type: "int", Default: DefaultSMTPPort, Example: "465",
		Explain: "The mail server's port: usually 587 with starttls, 465 with tls.",
	}, "", validPort, func(s *Snapshot, v int) { s.SMTP.Port = v }),
	def(Entry{
		Key: "smtp.username", Title: "Mail server user", Group: GroupNotify, Scope: ScopeOrg, Apply: ApplyLive, System: true,
		Type: "string", Default: "", Example: "notifications@example.net",
		Explain: "The user SheerGlass signs in to the mail server as, with smtp.password. " +
			"Empty sends without signing in. It never signs in over a connection without TLS (smtp.tls none).",
	}, "", validMailUser, func(s *Snapshot, v string) { s.SMTP.Username = v }),
	def(Entry{
		Key: "smtp.password", Title: "Mail server password", Group: GroupNotify, Scope: ScopeOrg, Apply: ApplyLive, System: true,
		Type: "secret", Secret: true, Default: "", VaultName: SMTPPasswordVault,
		Explain: "The password of smtp.username on the mail server. " +
			"It is kept in the vault and can be replaced but never shown. " +
			"Changing smtp.host, smtp.port, smtp.username or smtp.tls needs it again in the same save.",
	}, "", validSecret, func(s *Snapshot, v string) { s.SMTP.PasswordSet = true }),
	def(Entry{
		Key: "smtp.from", Title: "Sender address", Group: GroupNotify, Scope: ScopeOrg, Apply: ApplyLive, System: true,
		Type: "string", Default: "", Example: "SheerGlass <notifications@example.net>",
		Explain: "The address notification mail comes from, alone or with a name. It is needed with a mail server.",
	}, "", validMailFrom, func(s *Snapshot, v string) { s.SMTP.From = v }),
	def(Entry{
		Key: "smtp.tls", Title: "Mail server TLS", Group: GroupNotify, Scope: ScopeOrg, Apply: ApplyLive, System: true,
		Type: "string", Default: SMTPStartTLS, Example: SMTPTLS,
		Explain: "How the connection to the mail server is encrypted: starttls (the server upgrades a plain connection, " +
			"usually on port 587; a server that does not offer it is refused), tls (TLS from the start, usually on port 465) " +
			"or none (no encryption, and no sign-in: only for a relay on a trusted network, which must also be allowed " +
			"in notify.allowed_private_hosts if it is private).",
	}, "", validMailTLS, func(s *Snapshot, v string) { s.SMTP.TLS = v }),
	def(Entry{
		Key: "notify.allowed_private_hosts", Title: "Private hosts notifications may reach", Group: GroupNotify, Scope: ScopeServer, Apply: ApplyLive,
		Type: "list", Default: []string{}, Example: `["ntfy.lan.example.net", "10.0.0.25"]`, OperatorValue: true,
		Explain: "Host names (or addresses) that notifications may reach though they are or resolve to a private address. " +
			"Every other notification connection (a chat channel, a webhook, a mail server) is refused when its host is " +
			"loopback, private, link-local, CGNAT (Tailscale included), multicast, a cloud metadata or other special-purpose address, " +
			"or one of the box's own addresses (its public ones too), " +
			"checked when it is saved and again at each connection. The list is the box's: every organisation's channels " +
			"and mail servers may then reach a listed host, so list a host here only if any organisation on the box may use it. " +
			"Only operators see the list; others see whether it is set.",
	}, "a list of host names", validAllowedHosts, func(s *Snapshot, v []string) { s.NotifyAllowedPrivateHosts = v }),

	// Cleanup.
	def(Entry{
		Key: "cleanup.time", Title: "Daily cleanup check", Group: GroupCleanup, Scope: ScopeServer, Apply: ApplyLive,
		Type: "string", Default: "04:00", Example: "03:30",
		Explain: "When each node checks, once a day, whether to remove the images SheerGlass left behind, as HH:MM in the node's own time. " +
			"It removes them only while the node's Docker disk is fuller than the cleanup threshold, and then checks again at most hourly while it stays so. " +
			"Clean up now (on the Cleanup page, or sheerglass platform cleanup run) runs at once whatever the disk.",
	}, "", validCleanupTime, func(s *Snapshot, v string) { s.Cleanup.Time = v }),
	def(Entry{
		Key: "cleanup.threshold", Title: "Cleanup threshold", Group: GroupCleanup, Scope: ScopeServer, Apply: ApplyLive,
		Type: "int", Default: 80, Example: "85",
		Explain: "How full a node's Docker disk must be, in percent (50 to 99), before the daily check removes old images.",
	}, "", validCleanupThreshold, func(s *Snapshot, v int) { s.Cleanup.Threshold = v }),
	def(Entry{
		Key: "cleanup.keep", Title: "Deployments kept", Group: GroupCleanup, Scope: ScopeServer, Apply: ApplyLive,
		Type: "int", Default: 3, Example: "5",
		Explain: "How many of each service's latest deployments keep their images on a node (1 to 20), so a rollback needs no pull. " +
			"A cleanup also keeps every image a container uses, running or stopped, and every image used in the last 7 days.",
	}, "", validCleanupKeep, func(s *Snapshot, v int) { s.Cleanup.Keep = v }),

	// Telemetry.
	def(Entry{
		Key: "telemetry.enabled", Title: "Collect telemetry", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "bool", Default: false, Example: "true",
		Explain: "Turns on logs and metrics: a collector and two stores run on the telemetry node. " +
			"It needs all three images pinned below.",
	}, "", anyBool, func(s *Snapshot, v bool) { s.TelemetryEnabled = v }),
	def(Entry{
		Key: "telemetry.node", Title: "Telemetry node", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: "", Example: "box",
		Explain: "The node that runs the telemetry containers. Empty means the ingress node. " +
			"It must be the node sheerglassd runs on, which reads the stores on 127.0.0.1.",
	}, "", validNode, func(s *Snapshot, v string) { s.Telemetry.Node = v }),
	def(Entry{
		Key: "telemetry.images", Title: "Telemetry images", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "map", Default: map[string]string{},
		Example: `{"otel": "otel/opentelemetry-collector-contrib:<version>", "victoriametrics": "victoriametrics/victoria-metrics:<version>", "victorialogs": "victoriametrics/victoria-logs:<version>"}`,
		Explain: "The pinned container images for otel, victoriametrics and victorialogs. " +
			"SheerGlass never picks versions for you, so all three are needed to turn telemetry on.",
	}, "a map of image names to images", validImages, func(s *Snapshot, v map[string]string) { s.Telemetry.Images = v }),
	def(Entry{
		Key: "telemetry.metrics_retention", Title: "Metrics retention", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: config.DefaultMetricsRetention, Example: "90d",
		Explain: "How long metrics are kept, as a number and a unit: h, d, w or y (30d is thirty days).",
	}, "", validRetention, func(s *Snapshot, v string) { s.Telemetry.MetricsRetention = v }),
	def(Entry{
		Key: "telemetry.logs_retention", Title: "Logs retention", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "string", Default: config.DefaultLogsRetention, Example: "4w",
		Explain: "How long logs are kept, as a number and a unit: h, d, w or y (14d is two weeks).",
	}, "", validRetention, func(s *Snapshot, v string) { s.Telemetry.LogsRetention = v }),
	def(Entry{
		Key: "telemetry.vm_port", Title: "Metrics store port", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "int", Default: config.DefaultVMPort, Example: "18428",
		Explain: "The port VictoriaMetrics, the metrics store, listens on at 127.0.0.1 on the telemetry node. " +
			"Change it only if another program already uses it.",
	}, "", validPort, func(s *Snapshot, v int) { s.Telemetry.VMPort = v }),
	def(Entry{
		Key: "telemetry.collector_docker_socket", Title: "Collector reads Docker", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "bool", Default: false, Example: "true",
		Explain: "Off: from v0.20.0 the agent measures the containers on the telemetry node and sends the figures to the metrics store, " +
			"and sg-otel has no Docker socket, which would let it read every container's environment. " +
			"On: sg-otel keeps the Docker socket and measures them itself, as before v0.20.0. Changing it recreates sg-otel. " +
			"From v0.20.2 the telemetry node's agent binds the socket only into an image its own agent.yaml names under docker_socket_images: " +
			"name sg-otel's image there first, or the node refuses its assignment.",
	}, "", func(bool) error { return nil }, func(s *Snapshot, v bool) { s.Telemetry.CollectorSocket = v }),
	def(Entry{
		Key: "telemetry.vl_port", Title: "Logs store port", Group: GroupTelemetry, Scope: ScopeServer, Apply: ApplyRecompose,
		Type: "int", Default: config.DefaultVLPort, Example: "19428",
		Explain: "The port VictoriaLogs, the logs store, listens on at 127.0.0.1 on the telemetry node. " +
			"It must differ from the metrics store port.",
	}, "", validPort, func(s *Snapshot, v int) { s.Telemetry.VLPort = v }),

	// Sizes.
	def(Entry{
		Key: "sizes", Title: "Service sizes", Group: GroupSizes, Scope: ScopeOrg, Apply: ApplyNextDeploy,
		Type: "map", Default: config.DefaultSizes(),
		Example: `{"small": {"cpus": 0.5, "memory_mb": 512}, "medium": {"cpus": 1, "memory_mb": 1024}}`,
		Explain: "The CPU and memory limits each `size:` in an app spec stands for. Saving replaces the whole list, " +
			"and it must keep small, which managed Postgres uses. Changes apply from each app's next deploy; " +
			"if you remove a size an app uses, its next deploy will fail validation.",
	}, "a map of size names to {cpus, memory_mb}", validSizes, func(s *Snapshot, v map[string]config.Size) { s.Sizes = v }),
}

// index maps each key to its position in registry.
var index = func() map[string]int {
	m := make(map[string]int, len(registry))
	for i, e := range registry {
		m[e.Key] = i
	}
	return m
}()

// All returns every entry, grouped and in display order.
func All() []Entry { return slices.Clone(registry) }

// Lookup returns the entry for key.
func Lookup(key string) (Entry, bool) {
	i, ok := index[key]
	if !ok {
		return Entry{}, false
	}
	return registry[i], true
}

// IsSystem reports whether saving e in org needs an operator: a server-scoped
// setting always, a System one in the default organisation.
func (e Entry) IsSystem(org, defaultOrg string) bool {
	return e.Scope == ScopeServer || (e.System && org == defaultOrg)
}

// GroupKeys returns g's keys in display order.
func GroupKeys(g Group) []string {
	var keys []string
	for _, e := range registry {
		if e.Group == g {
			keys = append(keys, e.Key)
		}
	}
	return keys
}

// Groups returns every group in display order.
func Groups() []Group {
	return []Group{GroupGeneral, GroupCloudflare, GroupIngress, GroupPublic, GroupTailnet, GroupBackups, GroupNotify, GroupCleanup, GroupTelemetry, GroupSizes}
}

// defaultJSON is e's default as JSON, decoded afresh for each snapshot so
// no snapshot shares a map or slice with the registry.
func (e Entry) defaultJSON() json.RawMessage {
	b, err := json.Marshal(e.Default)
	if err != nil {
		panic("settings: default of " + e.Key + ": " + err.Error())
	}
	return b
}
