// Package spec defines the sheerglass.yaml app spec: types, parsing and
// validation. The spec describes intent, never Compose or Kubernetes fields.
package spec

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const (
	SourceFile          = "file"
	SourceDashboardOnly = "dashboard-only"
	KindService         = "service"
	DefaultBackupCron   = "0 3 * * *"
	// MaxStopGrace is the longest stop_grace a service may ask for.
	MaxStopGrace = 10 * time.Minute
	// Version is the newest spec version this SheerGlass reads. A spec
	// without version: is version 1. Raise it when a release adds a key an
	// older server would refuse, so that older server names the version
	// instead of the key.
	Version = 2
)

type App struct {
	Version   int                 `yaml:"version"` // 0 (left out) reads as 1
	Name      string              `yaml:"name"`
	Services  map[string]Service  `yaml:"services"`
	Resources map[string]Resource `yaml:"resources"`
	Networks  map[string]Network  `yaml:"networks"`
	Jobs      map[string]Job      `yaml:"jobs"`
	// Routes send a domain to a port of the ingress node's host, for a
	// program SheerGlass does not run (version 2). The keys of version 2
	// are left out of a spec written back without them, so that it stays
	// a spec of version 1.
	Routes map[string]HostRoute `yaml:"routes,omitempty"`
	Source string               `yaml:"source"` // "file" (default) | "dashboard-only"
}

type Service struct {
	Kind      string            `yaml:"kind"` // default "service"
	Image     string            `yaml:"image"`
	Build     *Build            `yaml:"build"`
	Size      string            `yaml:"size"`
	Limits    *SizeOverride     `yaml:"limits"`
	Env       map[string]string `yaml:"env"`
	Secrets   []string          `yaml:"secrets"`
	Mounts    map[string]string `yaml:"mounts"` // container path -> resource name
	Expose    *Expose           `yaml:"expose"`
	Health    *Health           `yaml:"health"`
	DependsOn []string          `yaml:"depends_on"`
	Placement Placement         `yaml:"placement"`
	Network   string            `yaml:"network"`
	Update    string            `yaml:"update"`     // "", start-first or stop-first
	StopGrace string            `yaml:"stop_grace"` // a duration, 1s to MaxStopGrace
}

// Build builds an image from the app's repo. Exactly one of Dockerfile and
// DockerfileInline is set; the inline form needs no Dockerfile in the repo.
type Build struct {
	Context          string   `yaml:"context"`
	Dockerfile       string   `yaml:"dockerfile"`
	DockerfileInline string   `yaml:"dockerfile_inline"`
	Platforms        []string `yaml:"platforms"`
}

// SizeOverride overrides the limits of a named size for one service.
type SizeOverride struct {
	CPUs     float64 `yaml:"cpus"`
	MemoryMB int     `yaml:"memory_mb"`
}

type Health struct {
	Cmd      []string `yaml:"cmd"`
	Path     string   `yaml:"path"`
	Port     int      `yaml:"port"`
	Interval string   `yaml:"interval"`
	Timeout  string   `yaml:"timeout"`
	Retries  int      `yaml:"retries"`
}

type Resource struct {
	Postgres string        `yaml:"postgres"` // version, e.g. "17"
	Volume   *Volume       `yaml:"volume"`
	Backup   *BackupPolicy `yaml:"backup"`
}

type Volume struct {
	Size  string `yaml:"size"`  // "" = grows
	Owner string `yaml:"owner"` // "uid:gid"
}

type Expose struct {
	Port     int          `yaml:"port"`
	Domain   string       `yaml:"domain"`
	LogPaths bool         `yaml:"log_paths"`
	Allow    []AllowEntry `yaml:"allow,omitempty"` // nil: everybody, as before (version 2)
	// TailnetDNS is how devices on the box's tailnet find the domain: ""
	// (split DNS, which the tailnet's owner sets up) or TailnetDNSPublic, a
	// record of the tailnet address in public DNS, for a list every entry
	// of which holds tailnet (version 2).
	TailnetDNS string `yaml:"tailnet_dns,omitempty"`
}

// TailnetDNSPublic is the one value of expose.tailnet_dns.
const TailnetDNSPublic = "public"

// AllowEntry admits a request when every condition it holds holds; a list
// of them admits a request when any entry does. Each condition is a field
// of its own, so that a later condition adds a field and changes no other.
type AllowEntry struct {
	IPs    []string `yaml:"ips,omitempty" json:"ips,omitempty"`       // canonical CIDR prefixes
	Token  string   `yaml:"token,omitempty" json:"token,omitempty"`   // a secret's name, never its value
	Header string   `yaml:"header,omitempty" json:"header,omitempty"` // "" = Authorization: Bearer
	// Tailnet holds for a request from a device of the box's own tailnet
	// (its ips, then, are matched against the device's tailnet address). A
	// tagged device (a server, not a person's) passes only with one of
	// TailnetTags, and with TailnetTags an untagged one does not. Only the default organisation names it.
	Tailnet     bool     `yaml:"tailnet,omitempty" json:"tailnet,omitempty"`
	TailnetTags []string `yaml:"tailnet_tags,omitempty" json:"tailnet_tags,omitempty"`
}

// HostRoute sends a domain to a port of the ingress node's host, through
// the edge network's gateway: never loopback, a container or another node,
// so it has no key that names a host.
type HostRoute struct {
	Domain string       `yaml:"domain"`
	Port   int          `yaml:"port"` // a port of the ingress node's host
	Allow  []AllowEntry `yaml:"allow,omitempty"`
}

type Placement struct {
	Node     string   `yaml:"node"`
	Arch     string   `yaml:"arch"`
	Needs    []string `yaml:"needs"`
	Location string   `yaml:"location"`
}

type Network struct {
	IPv4Subnet string `yaml:"ipv4_subnet"`
	IPv6Subnet string `yaml:"ipv6_subnet"`
}

type BackupPolicy struct {
	Schedule string `yaml:"schedule"` // cron
	Off      bool   `yaml:"off"`
	Offbox   string `yaml:"offbox"` // target name
}

// Parse decodes a sheerglass.yaml strictly (unknown fields are errors) and
// applies defaults. It does not validate; call Validate.
func Parse(b []byte) (*App, error) {
	if err := checkKeys(b); err != nil {
		return nil, err
	}
	if err := checkVersion(b); err != nil {
		return nil, err
	}
	if err := checkJobDurations(b); err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var a App
	if err := dec.Decode(&a); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, fmt.Errorf("spec: empty file")
		}
		return nil, fmt.Errorf("spec: %w", err)
	}
	if errs := readAllowNodes(b, &a); len(errs) > 0 {
		return nil, errors.New("spec: " + strings.Join(errs, "; "))
	}
	if a.Source == "" {
		a.Source = SourceFile
	}
	for n, s := range a.Services {
		if s.Kind == "" {
			s.Kind = KindService
		}
		if s.Build != nil && s.Build.Dockerfile == "" && s.Build.DockerfileInline == "" {
			s.Build.Dockerfile = "Dockerfile"
		}
		if s.Build != nil && len(s.Build.Platforms) == 0 {
			s.Build.Platforms = []string{"linux/amd64", "linux/arm64"}
		}
		a.Services[n] = s
	}
	for n, j := range a.Jobs {
		j.applyDefaults()
		a.Jobs[n] = j
	}
	for n, r := range a.Resources {
		if r.Backup == nil {
			r.Backup = &BackupPolicy{}
		}
		if r.Backup.Schedule == "" {
			r.Backup.Schedule = DefaultBackupCron
		}
		a.Resources[n] = r
	}
	return &a, nil
}

// checkKeys reads the file once, before any decode into a struct, and
// refuses a spec that yaml.v3's decode would read at a cost that grows
// faster than the file:
//
//   - a key given twice in one mapping, naming the first such key: yaml.v3
//     makes one error for each pair of a mapping's keys that repeats;
//   - a key that is not a plain scalar (a list, a mapping or an alias): the
//     spec's types have none, and yaml.v3 compares such keys by an empty
//     value, so every pair of them repeats;
//   - more keys than a spec of its size reads: yaml.v3 compares every pair of
//     a mapping's keys, each time an alias repeats it. The work, a
//     mapping of n keys counting its n(n-1)/2 pairs and every alias its
//     target's again, is bounded by keyBudget.
//
// Each node is weighed once (an alias reuses its target's weight), so the
// check itself costs as much as the file.
func checkKeys(b []byte) error {
	var root yaml.Node
	if yaml.Unmarshal(b, &root) != nil {
		return nil // the strict decode reports a malformed file
	}
	budget := keyBudget(len(b))
	weights := map[*yaml.Node]int64{}
	var weigh func(n *yaml.Node) (int64, error)
	weigh = func(n *yaml.Node) (int64, error) {
		if n == nil {
			return 0, nil
		}
		if w, ok := weights[n]; ok {
			return w, nil
		}
		weights[n] = 0 // an alias inside its own anchor: the decode refuses it
		if n.Kind == yaml.AliasNode {
			w, err := weigh(n.Alias)
			weights[n] = w
			return w, err
		}
		w := 1 + int64(len(n.Value))
		if n.Kind == yaml.MappingNode {
			k := int64(len(n.Content) / 2)
			w += k * (k - 1) / 2
			lines := make(map[string]int, k)
			for i := 0; i+1 < len(n.Content); i += 2 {
				key := n.Content[i]
				if key.Kind != yaml.ScalarNode {
					return 0, fmt.Errorf("spec: line %d: a key must be a plain name or value, not %s", key.Line, nodeKind(key))
				}
				if first, ok := lines[key.Value]; ok {
					return 0, fmt.Errorf("spec: line %d: %q is given twice in one mapping (first on line %d): give each key once",
						key.Line, cutText(key.Value, maxQuoted), first)
				}
				lines[key.Value] = key.Line
			}
		}
		for _, c := range n.Content {
			cw, err := weigh(c)
			if err != nil {
				return 0, err
			}
			w += cw
			if w > budget {
				break
			}
		}
		if w > budget {
			return 0, fmt.Errorf("spec: line %d: the spec holds more keys than one of its size may: a mapping of n keys counts its n(n-1)/2 pairs, and each alias counts what it repeats again; split the large mappings, or repeat less through aliases", n.Line)
		}
		weights[n] = w
		return w, nil
	}
	_, err := weigh(&root)
	return err
}

// keyBudget is the work checkKeys allows a spec of size bytes: linear in
// its size, and room for a mapping of 8192 keys in any spec.
func keyBudget(size int) int64 { return 16*int64(size) + 1<<25 }

// nodeKind words the kind of a key that is not a scalar.
func nodeKind(n *yaml.Node) string {
	switch n.Kind {
	case yaml.SequenceNode:
		return "a list"
	case yaml.MappingNode:
		return "a mapping"
	case yaml.AliasNode:
		return "an alias"
	}
	return "this"
}

// checkVersion refuses a spec whose version: this SheerGlass does not
// read, before the strict decode would refuse its newer keys one by one.
func checkVersion(b []byte) error {
	var head struct {
		Version yaml.Node `yaml:"version"`
	}
	if err := yaml.Unmarshal(b, &head); err != nil || head.Version.Kind == 0 {
		return nil // the strict decode reports a malformed file
	}
	var v int
	if head.Version.Kind != yaml.ScalarNode || head.Version.ShortTag() != "!!int" || head.Version.Decode(&v) != nil || v < 1 {
		return fmt.Errorf("spec: line %d: version must be a whole number, 1 or more", head.Version.Line)
	}
	if v > Version {
		return fmt.Errorf("spec: this spec is version %d, and this SheerGlass reads up to version %d: upgrade the server, or write the spec for version %d", v, Version, Version)
	}
	return nil
}
