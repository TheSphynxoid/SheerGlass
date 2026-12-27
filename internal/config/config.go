// Package config loads the sheerglassd and agent YAML configuration files.
package config

import (
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"gopkg.in/yaml.v3"
)

type Size struct {
	CPUs     float64 `yaml:"cpus" json:"cpus"`
	MemoryMB int     `yaml:"memory_mb" json:"memory_mb"`
}

// CloudflareConf is the cloudflare section of a legacy sheerglassd.yaml.
// Its zone_id is imported as the one zone of cloudflare.zones, named by
// the file's domain.
type CloudflareConf struct {
	AccountID    string `yaml:"account_id"`
	ZoneID       string `yaml:"zone_id"`
	APITokenFile string `yaml:"api_token_file"`
}

// ZoneConf is a Cloudflare zone SheerGlass may manage: its id (32 hex
// digits) and its name (the domain, such as example.com).
type ZoneConf struct {
	ID   string `json:"id" yaml:"id"`
	Name string `json:"name" yaml:"name"`
}

// IngressConf places public ingress (SheerGlass's Caddy and cloudflared).
// Node is the name of the machine that holds it; empty means no platform
// ingress (a laptop or dev setup), and deploying an exposed domain fails.
type IngressConf struct {
	Node             string `yaml:"node"`
	EdgeSubnet       string `yaml:"edge_subnet"` // sg-edge network, trusted by Caddy
	LocalPort        int    `yaml:"local_port"`  // Caddy on 127.0.0.1 for local checks
	CaddyImage       string `yaml:"caddy_image"`
	CloudflaredImage string `yaml:"cloudflared_image"`
	// VerifyPort is the verifier's port on sg-edge's gateway (v0.21.0):
	// below 1024, so that only root (the agent) can bind it.
	VerifyPort int `yaml:"verify_port"`
}

// Ingress defaults.
const (
	DefaultEdgeSubnet       = "10.254.254.0/24"
	DefaultIngressLocalPort = 18080
	DefaultCaddyImage       = "caddy:2"
	DefaultCloudflaredImage = "cloudflare/cloudflared:latest"
	DefaultVerifyPort       = 702
)

type TargetConf struct {
	Name           string `yaml:"name" json:"name"`
	Repo           string `yaml:"repo" json:"repo"`
	PasswordSecret string `yaml:"password_secret" json:"password_secret"`
	Offbox         bool   `yaml:"offbox" json:"offbox"`
	// PricePerGBMonth, when set, estimates the monthly cost of backups
	// stored on the target.
	PricePerGBMonth float64 `yaml:"price_per_gb_month" json:"price_per_gb_month"`
	// RepoPasswordSecret names the vault secret that holds the password of
	// Repo's URL, which the stored setting leaves out. SheerGlass alone sets
	// it, and puts the password back before anything reads Repo; a save that
	// names it is refused.
	RepoPasswordSecret string `yaml:"-" json:"repo_password_secret,omitempty"`
}

type BackupConf struct {
	SelfTarget string       `yaml:"self_target"`
	Targets    []TargetConf `yaml:"targets"`
	Schedule   string       `yaml:"schedule"`
	// OffboxDefault is the off-box target app resources whose spec names
	// no backup.offbox are backed up to as well (a setting only; no
	// legacy config sets it).
	OffboxDefault string `yaml:"-"`
}

// TelemetryConf places the telemetry stores and collector (sg-otel,
// sg-victoriametrics, sg-victorialogs) on one node. Telemetry is on only
// when Images is set (keys TelemetryImageKeys: image versions are pinned
// here, never in code); Node then defaults to the ingress node. Without
// Images, Node stays empty and telemetry is off. The stores publish their
// HTTP ports on 127.0.0.1 only, for sheerglassd on the same node.
type TelemetryConf struct {
	Node             string            `yaml:"node"`
	Images           map[string]string `yaml:"images"`
	MetricsRetention string            `yaml:"metrics_retention"`
	LogsRetention    string            `yaml:"logs_retention"`
	VMPort           int               `yaml:"vm_port"`
	VLPort           int               `yaml:"vl_port"`
	// CollectorSocket gives sg-otel the Docker socket and its docker_stats
	// receiver even where the node's agent measures the containers itself:
	// an operator's choice, off by default (a setting only).
	CollectorSocket bool `yaml:"-"`
}

// Telemetry defaults and image keys.
const (
	DefaultMetricsRetention = "30d"
	DefaultLogsRetention    = "14d"
	DefaultVMPort           = 18428
	DefaultVLPort           = 19428
)

// TelemetryImageKeys are the keys telemetry.images must have.
var TelemetryImageKeys = []string{"otel", "victoriametrics", "victorialogs"}

// Server is the bootstrap config in sheerglassd.yaml: what sheerglassd needs
// before it can open its database. Every other platform setting lives in
// the database (internal/settings).
type Server struct {
	OrgDefault string `yaml:"org_default"`
	Listen     string `yaml:"listen"`
	// PublicListen is where the public listener binds: the edge network's
	// gateway address and a port (the first host address of
	// ingress.edge_subnet on a new box, or the first address of the edge's
	// dynamic range on an sg-edge network created before 0.11.1; port
	// 7701). Empty: no public listener.
	PublicListen string `yaml:"public_listen"`
	StateDir     string `yaml:"state_dir"`
	// ResticPath is the host restic binary for the self backup.
	ResticPath string `yaml:"restic_path"`
}

// Legacy is what a sheerglassd.yaml from before settings moved into the
// database sets besides the bootstrap keys. The first serve imports it once
// (settings.Import); after that the file's values are ignored.
type Legacy struct {
	Domain     string          `yaml:"domain"`
	Registry   string          `yaml:"registry"`
	Cloudflare CloudflareConf  `yaml:"cloudflare"`
	Ingress    IngressConf     `yaml:"ingress"`
	Sizes      map[string]Size `yaml:"sizes"`
	Backup     BackupConf      `yaml:"backup"`
	Telemetry  TelemetryConf   `yaml:"telemetry"`
	// Keys lists the setting keys the file sets, in the settings registry's
	// order; cloudflare.api_token_file counts as cloudflare.api_token.
	Keys []string `yaml:"-"`
	// Path is the file it was read from.
	Path string `yaml:"-"`
}

// legacyKeys maps each legacy yaml path to its setting key, in the settings
// registry's order (internal/settings checks they are settings).
var legacyKeys = []struct{ path, key string }{
	{"domain", "domain"},
	{"registry", "registry"},
	{"cloudflare.account_id", "cloudflare.account_id"},
	{"cloudflare.zone_id", "cloudflare.zones"},
	{"cloudflare.api_token_file", "cloudflare.api_token"},
	{"ingress.node", "ingress.node"},
	{"ingress.edge_subnet", "ingress.edge_subnet"},
	{"ingress.local_port", "ingress.local_port"},
	{"ingress.caddy_image", "ingress.caddy_image"},
	{"ingress.cloudflared_image", "ingress.cloudflared_image"},
	{"backup.schedule", "backup.schedule"},
	{"backup.targets", "backup.targets"},
	{"backup.self_target", "backup.self_target"},
	{"telemetry.node", "telemetry.node"},
	{"telemetry.images", "telemetry.images"},
	{"telemetry.metrics_retention", "telemetry.metrics_retention"},
	{"telemetry.logs_retention", "telemetry.logs_retention"},
	{"telemetry.vm_port", "telemetry.vm_port"},
	{"telemetry.vl_port", "telemetry.vl_port"},
	{"sizes", "sizes"},
}

type Agent struct {
	NodeName string `yaml:"node_name"`
	Server   string `yaml:"server"`
	// ServerPins are the pins ("sha256:...", `sheerglassd tls fingerprint`)
	// of the control plane's private listener key. With an https:// server
	// the agent trusts exactly these (and the one in state_dir/server-pin,
	// from its join token), never the system roots. During a `tls rotate`
	// list the old and the new pin; drop the old one afterwards.
	ServerPins   []string `yaml:"server_pins"`
	TokenFile    string   `yaml:"token_file"`
	StateDir     string   `yaml:"state_dir"`
	DataRoot     string   `yaml:"data_root"`
	Location     string   `yaml:"location"`     // "datacenter" | "home"
	Availability string   `yaml:"availability"` // "always-on" | "best-effort"
	// RegistryAuthFile is a docker config.json whose auths authenticate
	// image pulls (private registries such as GHCR).
	RegistryAuthFile string `yaml:"registry_auth_file"`
	// ResticPath is the host restic binary backups run (installed by the
	// owner; SheerGlass never installs it).
	ResticPath string `yaml:"restic_path"`
	// RsyncPath is the host rsync binary volume imports run (installed by
	// the owner; SheerGlass never installs it).
	RsyncPath string `yaml:"rsync_path"`
	// ImportRoots are the host directories `sheerglass resource import
	// volume` may copy from. Empty: volume imports are refused. A source
	// must resolve (symlinks followed) inside one of them, and never lies in
	// system or SheerGlass state directories, whatever the roots say.
	ImportRoots []string `yaml:"import_roots"`
	// DockerSocketImages are the images (each an exact reference, best by
	// digest) a platform container may have the Docker socket bound into,
	// read-only: sg-otel's, for an operator who set
	// telemetry.collector_docker_socket. Empty, the default: the agent binds
	// it into none, whatever the control plane sends. The socket is root on
	// the host, so this is the node's own choice, not the control plane's.
	DockerSocketImages []string `yaml:"docker_socket_images"`
	// BackupTimeout is how long one backup of a resource, one scheduled
	// check or one prune may run before the agent stops it and reports it
	// failed (a Go duration such as 6h; at least a minute). 0: the default,
	// backup.DefaultJobTimeout.
	BackupTimeout time.Duration `yaml:"backup_timeout"`
	// BackupLongTimeout is how long one import, restore or full check asked
	// for may run before the agent stops it and reports it failed (at least
	// a minute). 0: the default, backup.DefaultLongJobTimeout.
	BackupLongTimeout time.Duration `yaml:"backup_long_timeout"`
	// BackupAllowSymlinkFollow lets backups, imports and restores read and
	// write a volume as before v0.20.3 where the node can't keep them from
	// following links inside it (a kernel older than 5.10, which has no
	// nosymfollow): a container of the app can then lead root's restic or
	// rsync to any file of the host. False, the default: they are refused
	// there, with the reason.
	BackupAllowSymlinkFollow bool `yaml:"backup_allow_symlink_follow"`
	// BackupHosts names the host a backup target's sftp host alias or
	// rclone remote reaches, by the alias or the remote's name, where ssh's
	// or rclone's own config can't tell it (a ProxyCommand, a cloud
	// remote): on a node where a network pins a range, a repository whose
	// host can't be told is never sent to.
	BackupHosts map[string]string `yaml:"backup_hosts"`
}

// LegacyPath returns the yaml path in sheerglassd.yaml of a setting key
// Legacy.Keys lists (cloudflare.api_token is cloudflare.api_token_file), or
// key itself for any other key.
func LegacyPath(key string) string {
	for _, k := range legacyKeys {
		if k.key == key {
			return k.path
		}
	}
	return key
}

// DefaultSizes returns the built-in service sizes (a new map each call).
func DefaultSizes() map[string]Size {
	return map[string]Size{
		"small":  {CPUs: 0.5, MemoryMB: 512},
		"medium": {CPUs: 1, MemoryMB: 1024},
		"large":  {CPUs: 2, MemoryMB: 4096},
	}
}

// sizeOverride lets a config set individual size fields without losing the
// defaults for the others.
type sizeOverride struct {
	CPUs     *float64 `yaml:"cpus"`
	MemoryMB *int     `yaml:"memory_mb"`
}

// LoadServer reads the bootstrap keys of the sheerglassd config. Any other
// key is ignored (LoadLegacy reads them). org_default defaults to default
// and restic_path to restic.
func LoadServer(path string) (*Server, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read server config: %w", err)
	}
	var s Server
	if err := yaml.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("parse server config %s: %w", path, err)
	}
	if s.OrgDefault == "" {
		s.OrgDefault = "default"
	}
	if s.ResticPath == "" {
		s.ResticPath = DefaultResticPath
	}
	return &s, nil
}

// LoadLegacy reads the settings a sheerglassd config from before settings
// moved into the database still sets, without validating them: the import
// validates each through the settings registry. Sizes merge field by field
// onto DefaultSizes.
func LoadLegacy(path string) (*Legacy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read server config: %w", err)
	}
	l := Legacy{Path: path}
	if err := yaml.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("parse server config %s: %w", path, err)
	}
	var raw struct {
		Sizes map[string]sizeOverride `yaml:"sizes"`
	}
	if err := yaml.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("parse server config %s: %w", path, err)
	}
	var tree map[string]any
	if err := yaml.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("parse server config %s: %w", path, err)
	}
	for _, k := range legacyKeys {
		if isSet(tree, k.path) {
			l.Keys = append(l.Keys, k.key)
		}
	}
	sizes := DefaultSizes()
	for name, o := range raw.Sizes {
		sz := sizes[name]
		if o.CPUs != nil {
			sz.CPUs = *o.CPUs
		}
		if o.MemoryMB != nil {
			sz.MemoryMB = *o.MemoryMB
		}
		sizes[name] = sz
	}
	l.Sizes = sizes
	return &l, nil
}

// isSet reports whether the dotted path names a non-null value in tree.
func isSet(tree map[string]any, path string) bool {
	head, rest, nested := strings.Cut(path, ".")
	v, ok := tree[head]
	if !ok || v == nil {
		return false
	}
	if !nested {
		return true
	}
	m, ok := v.(map[string]any)
	return ok && isSet(m, rest)
}

// Agent path defaults used when the config leaves them out.
const (
	DefaultAgentStateDir  = "/var/lib/sheerglass"
	DefaultAgentTokenFile = "/etc/sheerglass/agent.token"
	// DefaultRegistryAuthFile is the file `docker login` writes as root.
	DefaultRegistryAuthFile = "/root/.docker/config.json"
)

// LoadAgent reads the agent config. node_name and server are required;
// location defaults to datacenter and availability to always-on.
func LoadAgent(path string) (*Agent, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read agent config: %w", err)
	}
	var a Agent
	if err := yaml.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("parse agent config %s: %w", path, err)
	}
	if a.NodeName == "" {
		return nil, errors.New("agent config: node_name is required")
	}
	if a.Server == "" {
		return nil, errors.New("agent config: server is required")
	}
	switch a.Location {
	case "":
		a.Location = "datacenter"
	case "datacenter", "home":
	default:
		return nil, fmt.Errorf("agent config: location %q must be datacenter or home", a.Location)
	}
	switch a.Availability {
	case "":
		a.Availability = "always-on"
	case "always-on", "best-effort":
	default:
		return nil, fmt.Errorf("agent config: availability %q must be always-on or best-effort", a.Availability)
	}
	if a.DataRoot == "" {
		return nil, errors.New("agent config: data_root is required (the absolute path of the SheerGlass data volume, such as /srv/sheerglass)")
	}
	if !isAbsPath(a.DataRoot) {
		return nil, fmt.Errorf("agent config: data_root %q must be an absolute path", a.DataRoot)
	}
	for _, r := range a.ImportRoots {
		if !isAbsPath(r) {
			return nil, fmt.Errorf("agent config: import_roots entry %q must be an absolute path", r)
		}
		if isRootPath(r) {
			return nil, errors.New("agent config: import_roots must not contain /; name the directories imports read from")
		}
	}
	for _, img := range a.DockerSocketImages {
		if img == "" || strings.ContainsFunc(img, unicode.IsSpace) {
			return nil, fmt.Errorf("agent config: docker_socket_images entry %q must be an image reference", img)
		}
	}
	for name, host := range a.BackupHosts {
		if name == "" || host == "" || strings.ContainsFunc(name+host, unicode.IsSpace) || strings.ContainsAny(host, "/@") {
			return nil, fmt.Errorf("agent config: backup_hosts entry %q: %q must map a name to a host name or address", name, host)
		}
	}
	if a.BackupTimeout != 0 && a.BackupTimeout < time.Minute {
		return nil, fmt.Errorf("agent config: backup_timeout %s must be at least a minute", a.BackupTimeout)
	}
	if a.BackupLongTimeout != 0 && a.BackupLongTimeout < time.Minute {
		return nil, fmt.Errorf("agent config: backup_long_timeout %s must be at least a minute", a.BackupLongTimeout)
	}
	if a.StateDir == "" {
		a.StateDir = DefaultAgentStateDir
	}
	if a.TokenFile == "" {
		a.TokenFile = DefaultAgentTokenFile
	}
	if a.ResticPath == "" {
		a.ResticPath = DefaultResticPath
	}
	if a.RsyncPath == "" {
		a.RsyncPath = DefaultRsyncPath
	}
	if a.RegistryAuthFile == "" {
		a.RegistryAuthFile = DefaultRegistryAuthFile
	}
	return &a, nil
}

// Backup defaults.
const (
	DefaultBackupSchedule = "0 3 * * *"
	DefaultResticPath     = "restic"
	DefaultRsyncPath      = "rsync"
	// LocalBackupTarget is the implicit on-node target; no configured
	// target may take its name.
	LocalBackupTarget = "local"
)

// isAbsPath reports whether p is an absolute path on the agent's host
// (Linux; filepath.IsAbs also accepts the local form, for tests).
func isAbsPath(p string) bool {
	return path.IsAbs(p) || filepath.IsAbs(p)
}

// isRootPath reports whether p names the filesystem root.
func isRootPath(p string) bool {
	return path.Clean(filepath.ToSlash(p)) == "/"
}
