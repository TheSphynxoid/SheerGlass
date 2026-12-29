// Package model holds the assignment types shared by the resolver, data
// drivers, runtime, agent and ingress, so none of them import each other.
// The JSON form (snake_case) is the wire and storage format.
package model

import (
	"crypto/hmac"
	"crypto/sha256"
	"time"
)

// Assignment is everything one node must run for the deployment.
// Generation is assigned by the store; the resolver leaves it 0.
type Assignment struct {
	Generation int64         `json:"generation"`
	NodeID     string        `json:"node_id"`
	Containers []Container   `json:"containers"` // dependencies before dependents
	Networks   []NetworkSpec `json:"networks"`
	Volumes    []VolumeSpec  `json:"volumes"`
	// DropVolumes are volumes the node removes, with all they hold, once
	// no container binds them: only the tailnet pair's state of a control
	// server the box left (names.IsTailnetState), never one of Volumes.
	DropVolumes      []VolumeSpec `json:"drop_volumes,omitempty"`
	ConfirmRemoveAll bool         `json:"confirm_remove_all"`
	// Backups are the node's backup jobs. Their targets carry restic
	// passwords, so like Env they are never shown, logged or reported.
	Backups []BackupJob `json:"backups,omitempty"`
	// SealedTo is the key id (see package seal) of the node key the secret
	// values in this assignment are sealed to; empty when none are.
	SealedTo string `json:"sealed_to,omitempty"`
	// Stats, on the telemetry node of an agent that announced stats=1, is
	// where the agent sends its containers' figures: VictoriaMetrics on
	// 127.0.0.1. nil elsewhere, and for an older agent.
	Stats *StatsTarget `json:"stats,omitempty"`
	// Reaches is what the control plane on the box reaches beyond it, on
	// a node of the box's: no pin there may take it (the host of its own
	// backup target). A Reach with no Host is one that can't be told, and
	// no pin there is made.
	Reaches []Reach `json:"reaches,omitempty"`
	// Verify, on the ingress node of an agent that announced verify=1 and
	// while some route's allow list has an entry the verifier decides, is
	// the verifier's table. nil elsewhere: no verifier listens.
	Verify *VerifyTable `json:"verify,omitempty"`
	// HostRoutes, in an app's fragment on the ingress node, are the domains
	// of its routes to the ingress host (spec.App.Routes), so that they are
	// kept as stored while its spec can't be read. Never in a node's
	// assignment.
	HostRoutes []string `json:"host_routes,omitempty"`
}

// VerifyTable is what the node's verifier decides by: the routes whose
// lists have entries it decides, and who may ask. Its key is sealed to the
// node (seal.VerifierBinding, seal.VerifierKeyName), never sent in the
// clear; a MAC is HMAC-SHA-256 under it, so the table holds no token.
type VerifyTable struct {
	// Port is the verifier's port on sg-edge's gateway, below 1024.
	Port int `json:"port"`
	// Key is the hex of the 32-byte HMAC key, sealed when KeySealed.
	Key string `json:"key,omitempty"`
	// KeySealed is always set: an agent refuses a table whose key is not
	// sealed, and never keeps it.
	KeySealed bool `json:"key_sealed,omitempty"`
	// Routes are, by route id (Sg-Route: the canonical domain with its
	// app's id, ingress.RouteID; an app's fragment keys them by domain), the
	// entries of its list that need the verifier.
	Routes map[string][]VerifyEntry `json:"routes"`
	// Peers are the containers that may ask (sg-caddy, sg-caddypublic,
	// sg-caddytailnet): their addresses on sg-edge, inspected.
	Peers []string `json:"peers"`
	// Proxies are the addresses on sg-edge of the entry proxies that are
	// no peers (cloudflared's slots): never a client's address.
	Proxies []string `json:"proxies,omitempty"`
	// PublicMarked is set in an app's fragment by v0.21.0 and later: each
	// entry's Public says whether it may be given to the public edge. A
	// fragment's table without it was made before any list could hold a
	// tailnet entry, and every entry of it is public. A node's table has
	// neither.
	PublicMarked bool `json:"public_marked,omitempty"`
	// Orgs are, by route id, the organisation whose app the route is (a
	// node's table): the verifier bounds the tailnet checks of each
	// organisation, so that one never uses up the box's bound for another.
	// A route it does not name counts as an organisation of its own.
	Orgs map[string]string `json:"orgs,omitempty"`
}

// VerifyEntry is one entry of a list as the verifier decides it: each of
// its conditions must hold.
type VerifyEntry struct {
	// Prefixes hold only for a request that came through an entry proxy
	// (Sg-Via: entry) whose client address lies in one of them.
	Prefixes []string `json:"prefixes,omitempty"`
	// Header is the header its token comes in, canonical (one of ingress's
	// Allow.TokenHeaders); Caddy sends the token to the verifier as
	// Sg-Token-<Header>. An entry without one (addresses alone) is
	// Caddy's to decide, not the verifier's.
	Header string `json:"header,omitempty"`
	// Bearer is set when, and only when, Header is Authorization, whose
	// value is "Bearer <token>".
	Bearer bool `json:"bearer,omitempty"`
	// MAC is the hex of VerifyMAC(key, route, Header, token), route being
	// the entry's key in VerifyTable.Routes.
	MAC string `json:"mac,omitempty"`
	// Secret is the name of the token's secret, kept with the app's
	// fragment so that setting or deleting it rewrites the entry at once.
	// The server leaves it out of the table it sends a node.
	Secret string `json:"secret,omitempty"`
	// Public is set on an entry of a list the public edge serves (one
	// without tailnet), in an app's fragment: only such an entry is ever
	// given to the public edge's verifier, whatever its route's list says.
	// The server leaves it out of the table it sends a node.
	Public bool `json:"public,omitempty"`
	// Tailnet holds only for a check from the tailnet edge (the address on
	// sg-edge of sg-tailnet, whose namespace sg-caddytailnet shares) whose
	// device (Sg-Peer), as sg-tailnet's tailscaled tells by WhoIs, is one
	// of the box's own tailnet: without TailnetTags an untagged one (a
	// person's), with them a tagged one that carries one of them. An entry with it is the verifier's to decide with
	// or without a token. It is never Public.
	Tailnet bool `json:"tailnet,omitempty"`
	// TailnetTags are the tags (tag:<name>) of the tagged devices Tailnet
	// lets in, alone: a device with no tag (a person's) is let in only by
	// an entry without them. Only with
	// Tailnet. A device of another tailnet is refused whatever its tags.
	TailnetTags []string `json:"tailnet_tags,omitempty"`
}

// VerifyMAC is the MAC of a token that comes in header for the route
// route, under key: HMAC-SHA-256(key, route || 0x00 || header || 0x00 ||
// token), where route is the route id (Sg-Route, VerifyTable.Routes' key),
// header the canonical header name (VerifyEntry.Header) and token the
// token alone (no "Bearer "). A route id and a header name never hold a
// NUL, so no two (route, header, token) give the same input: one token's
// MAC holds for its route and its header only.
func VerifyMAC(key []byte, route, header, token string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(route))
	m.Write([]byte{0})
	m.Write([]byte(header))
	m.Write([]byte{0})
	m.Write([]byte(token))
	return m.Sum(nil)
}

// Reach is a host the control plane reaches, and what it is.
type Reach struct {
	Host string `json:"host,omitempty"`
	What string `json:"what"`
}

// StatsTarget is VictoriaMetrics' port on the node's loopback address.
type StatsTarget struct {
	Port int `json:"port"`
	// Host is the node's name, the host_name every figure carries, as
	// sg-otel's did.
	Host string `json:"host"`
}

// RegistryAuth is a registry login: Host is the registry host (ghcr.io).
// Agents fetch it for each pull and never store it; like Env it is never
// shown, logged or reported.
type RegistryAuth struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	Password string `json:"password"`
	// Sealed means Password is a sealed value (package seal), bound to the
	// name "registry-password".
	Sealed bool `json:"sealed,omitempty"`
}

// RefusesRemoveAll reports whether an agent must refuse a while it runs any
// container: a runs none and does not confirm removing them all.
func (a *Assignment) RefusesRemoveAll() bool {
	return len(a.Containers) == 0 && !a.ConfirmRemoveAll
}

// Backup job kinds.
const (
	BackupPostgres = "postgres"
	BackupVolume   = "volume"
)

// BackupJob is one resource's backup, run by the agent of the node that
// holds the resource. A postgres job dumps Database as User inside
// Container; a volume job backs up Path (relative like VolumeSpec.Path,
// resolved with volume.Dir). Schedule is a standard cron expression in the
// node's local time. An Off job runs nothing and has no targets.
type BackupJob struct {
	Org       string         `json:"org"`
	App       string         `json:"app"`
	Resource  string         `json:"resource"`
	Kind      string         `json:"kind"`
	Container string         `json:"container,omitempty"`
	Path      string         `json:"path,omitempty"`
	Owner     string         `json:"owner,omitempty"` // a volume's VolumeSpec.Owner
	User      string         `json:"user,omitempty"`
	Database  string         `json:"database,omitempty"`
	Schedule  string         `json:"schedule"`
	Off       bool           `json:"off,omitempty"`
	Targets   []BackupTarget `json:"targets,omitempty"`
}

// BackupTarget is a restic repository. Repo is a restic repository URL or
// path; a relative path lies under the agent's data root. Password reaches
// restic only through its environment (RESTIC_PASSWORD).
type BackupTarget struct {
	Name     string `json:"name"`
	Repo     string `json:"repo"`
	Password string `json:"password"`
	Offbox   bool   `json:"offbox"`
	// PasswordSealed means Password is a sealed value (package seal).
	PasswordSealed bool `json:"password_sealed,omitempty"`
}

// How a new version replaces the running container.
const (
	UpdateStartFirst = "start-first"
	UpdateStopFirst  = "stop-first"
)

// Container is one container to run. Env holds resolved values, including
// secret values; it is never shown to users (see resolve.EnvView).
type Container struct {
	Name       string            `json:"name"`
	Image      string            `json:"image"` // by digest for built images
	Env        map[string]string `json:"env"`
	Mounts     []Mount           `json:"mounts"`
	Networks   []string          `json:"networks"`
	Aliases    []string          `json:"aliases"` // DNS names on every network in Networks, e.g. "api", "db"
	Labels     map[string]string `json:"labels"`
	CPUs       float64           `json:"cpus"`
	MemoryMB   int               `json:"memory_mb"`
	Ports      []PortBinding     `json:"ports"`
	Health     *Health           `json:"health"`
	DependsOn  []string          `json:"depends_on"`  // container names
	ConfigHash string            `json:"config_hash"` // also stored as label sheerglass.config-hash
	// Cmd replaces the image's command when set. Files are written by the
	// runtime and mounted read-only. IPv4 pins the container's address on a
	// network (network -> address); the network must pin an IPv4 subnet and
	// the address must lie outside its dynamic range. All three are omitted
	// from JSON when empty so containers without them keep their config hash.
	Cmd   []string          `json:"cmd,omitempty"`
	Files []File            `json:"files,omitempty"`
	IPv4  map[string]string `json:"ipv4,omitempty"`
	// Log is the container's Docker log driver; nil keeps the daemon's
	// default (json-file). Omitted from JSON when nil, like the above.
	Log *LogConfig `json:"log,omitempty"`
	// SecretEnv names the Env entries that hold secret values, sorted. Sealed
	// names those whose value is currently a sealed value (package seal).
	// Neither is part of the config hash.
	SecretEnv []string `json:"secret_env,omitempty"`
	Sealed    []string `json:"sealed,omitempty"`
	// Update is how a new version replaces this container; StopGrace is how
	// long it may take to stop (0: the runtime default, 30 s). BuildVersion,
	// PriorHash and IPv4Alt serve the start-first roll. Unaddressed says
	// nothing resolves the container's name or aliases, so a roll does not
	// move them to the new container (no leave and rejoin). None is part of
	// the config hash.
	Update       string            `json:"update,omitempty"` // "", start-first, stop-first
	StopGrace    time.Duration     `json:"stop_grace,omitempty"`
	BuildVersion int               `json:"build_version,omitempty"`
	PriorHash    string            `json:"prior_hash,omitempty"`
	IPv4Alt      map[string]string `json:"ipv4_alt,omitempty"` // a second pinned slot per network
	Unaddressed  bool              `json:"unaddressed,omitempty"`
	// PriorName is the name the running container has until the runtime
	// renames it, live, to Name; "" when no rename is pending. It is part
	// of neither config hash: a rename changes no container.
	PriorName string `json:"prior_name,omitempty"`
	// AppID is the id of the app the container is of ("" for the box's
	// own), which a rename or a move keeps: the node knows its containers'
	// apps by it. It is set when the node's assignment is composed, never
	// stored in a fragment, and is part of neither config hash.
	AppID string `json:"app_id,omitempty"`
	// NetworkOf names the container of the same assignment whose network
	// namespace this one shares (Docker's container:<id> network mode): it
	// joins no network, has no address, alias or port of its own, and is
	// made again whenever that container is made or started again, since
	// Docker binds it to that container's id. Platform containers only;
	// part of both config hashes.
	NetworkOf string `json:"network_of,omitempty"`
	// Sysctls are namespaced kernel settings: the few the runtime allows,
	// on platform containers only; part of both config hashes.
	Sysctls map[string]string `json:"sysctls,omitempty"`
	// GatewayNetwork is the network of Networks that holds the default
	// route, whatever else is joined; part of both config hashes.
	GatewayNetwork string `json:"gateway_network,omitempty"`
	// CapDropAll drops every Linux capability Docker gives a container by
	// default (cap_drop: ALL), and the runtime adds none back: the tailnet
	// pair, whose userspace tailscaled and Caddy on a high port need none.
	// Part of both config hashes.
	CapDropAll bool `json:"cap_drop_all,omitempty"`
}

// LogConfig is a Docker log driver and its options. It is part of the
// config hash; options never hold secret values.
type LogConfig struct {
	Driver string            `json:"driver"`
	Opts   map[string]string `json:"opts,omitempty"`
}

// File is a config file the runtime writes under
// <DataRoot>/platform/<container>/ (a rolled container's under
// <container>@<suffix>/, its own) and bind-mounts read-only at the file's
// parent directory. All of a container's files share one parent directory.
// A Reload file's content is left out of the config hash (its path and
// mode, which shape the mount, are not): changing the content rewrites the
// file in place (atomically) without recreating the container, for programs
// that watch their config.
//
// A File must never hold a secret value: its directory is world-readable
// (0755) and the file gets its declared Mode (0644 when unset), so that
// containers running as a non-root user can read it. Secrets go in
// Container.Env.
//
// The deploy hash (resolve.DeployHash) marshals this type as it is: a field
// added to it must be omitempty, or every container's hash moves and the
// next upgrade recreates every container.
type File struct {
	Path    string `json:"path"` // absolute path inside the container
	Content []byte `json:"content"`
	Mode    uint32 `json:"mode"` // permission bits; 0 means 0644
	Reload  bool   `json:"reload"`
}

type NetworkSpec struct {
	Name       string `json:"name"`
	IPv4Subnet string `json:"ipv4_subnet"`
	// IPv4Range, inside IPv4Subnet, is where Docker allocates addresses;
	// the rest of the subnet is left for pinned addresses (Container.IPv4).
	IPv4Range  string            `json:"ipv4_range,omitempty"`
	IPv6Subnet string            `json:"ipv6_subnet"`
	Labels     map[string]string `json:"labels"`
}

type VolumeSpec struct {
	Name     string `json:"name"`
	Path     string `json:"path"`
	Owner    string `json:"owner"`
	CapBytes int64  `json:"cap_bytes"` // 0 = grows
}

// Mount binds a volume of the assignment, or (HostPath, platform
// containers only) an allowlisted host path, at ContainerPath. Exactly one
// of Volume and HostPath is set; the runtime enforces the HostPath rules.
//
// The deploy hash (resolve.DeployHash) marshals this type as it is: a field
// added to it must be omitempty, or every container's hash moves and the
// next upgrade recreates every container.
type Mount struct {
	Volume        string `json:"volume"`
	HostPath      string `json:"host_path,omitempty"`
	ContainerPath string `json:"container_path"`
	ReadOnly      bool   `json:"read_only"`
}

// PortBinding publishes ContainerPort on the host at HostIP:HostPort.
//
// The deploy hash (resolve.DeployHash) marshals this type as it is: a field
// added to it must be omitempty, or every container's hash moves and the
// next upgrade recreates every container.
type PortBinding struct {
	HostIP        string `json:"host_ip"`
	HostPort      int    `json:"host_port"`
	ContainerPort int    `json:"container_port"`
}

// Health is a container health check. Exactly one of Cmd and HTTPPath is set;
// HTTPPath is probed on Port. Durations are nanoseconds on the wire.
//
// The deploy hash (resolve.DeployHash) marshals this type as it is: a field
// added to it must be omitempty, or every container's hash moves and the
// next upgrade recreates every container.
type Health struct {
	Cmd      []string      `json:"cmd"`
	HTTPPath string        `json:"http_path"`
	Port     int           `json:"port"`
	Interval time.Duration `json:"interval"`
	Timeout  time.Duration `json:"timeout"`
	Retries  int           `json:"retries"`
}

// CleanupPolicy is the box's image cleanup settings, as a node reads them
// (cleanup.time, cleanup.threshold, cleanup.keep): the timed run's time,
// HH:MM in the node's local time; the Docker disk use, in percent, above
// which a timed run removes anything; and how many recorded deployments'
// images each (organisation, app, service) keeps.
type CleanupPolicy struct {
	Time      string `json:"time"`
	Threshold int    `json:"threshold"`
	Keep      int    `json:"keep"`
}

// ImageHistory is one service's images on a node, by the image refs its
// recorded deployments named, newest deployment first (one ref per
// deployment, so a ref repeats while it stays the same). Org is the
// organisation's id and App the app's name, as the containers' labels
// carry them; Service is the service's name, or "resource:<name>" for a
// managed resource. A ref is as the deployment named it: a tag, or a
// repo@sha256 digest ref. Running is the refs of the app's deployments
// still running, beside those in Refs (which have finished).
type ImageHistory struct {
	Org     string   `json:"org"`
	App     string   `json:"app"`
	Service string   `json:"service"`
	Refs    []string `json:"refs"`
	Running []string `json:"running,omitempty"`
}

// CleanupOrders is what a node's agent reads before it cleans up: the
// policy and the "clean up now" requests still pending, by id, oldest
// first.
type CleanupOrders struct {
	Policy   CleanupPolicy `json:"policy"`
	Requests []string      `json:"requests"`
}

// CleanupPlanInput is the deployment history of every app with a
// container on the node, in the organisations the node is granted to.
// Incomplete lists the apps whose history misses images, because a
// deployment's spec is gone or cannot be read: the agent removes no image
// any use of such an app names.
type CleanupPlanInput struct {
	History    []ImageHistory `json:"history"`
	Incomplete []AppRef       `json:"incomplete"`
}

// AppRef names an app: its organisation's id and its name, as the
// containers' labels carry them.
type AppRef struct {
	Org string `json:"org"`
	App string `json:"app"`
}

// RemovedImage is one image ref a cleanup removed: the ref untagged, the
// image's ID and its size.
type RemovedImage struct {
	Ref       string `json:"ref"`
	ID        string `json:"id"`
	SizeBytes int64  `json:"size_bytes"`
}

// CleanupResult is one cleanup run on a node, as its agent reports it.
// RequestID names the "clean up now" request it answers ("" for a timed
// run). Error is the agent's, when OK is false. FreedBytes is the size of
// the images deleted, an upper bound: layers they share with other images
// stay. Kept counts the images the run left, by reason.
type CleanupResult struct {
	RunID      string         `json:"run_id"`
	RequestID  string         `json:"request_id,omitempty"`
	OK         bool           `json:"ok"`
	Error      string         `json:"error,omitempty"`
	Removed    []RemovedImage `json:"removed"`
	FreedBytes int64          `json:"freed_bytes"`
	Kept       map[string]int `json:"kept,omitempty"`
	Started    time.Time      `json:"started"`
	Finished   time.Time      `json:"finished"`
}
