// Package spec defines the sheerglass.yaml app spec: types, parsing and
// validation. The spec describes intent, never Compose or Kubernetes fields.
package spec

import (
	"bytes"
	"errors"
	"fmt"
	"io"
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
	Version = 1
)

type App struct {
	Version   int                 `yaml:"version"` // 0 (left out) reads as 1
	Name      string              `yaml:"name"`
	Services  map[string]Service  `yaml:"services"`
	Resources map[string]Resource `yaml:"resources"`
	Networks  map[string]Network  `yaml:"networks"`
	Jobs      map[string]Job      `yaml:"jobs"`
	Source    string              `yaml:"source"` // "file" (default) | "dashboard-only"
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
	Port     int    `yaml:"port"`
	Domain   string `yaml:"domain"`
	LogPaths bool   `yaml:"log_paths"`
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
	if err := checkRepeatedKeys(b); err != nil {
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

// checkRepeatedKeys refuses a spec with a key given twice in one mapping,
// naming the first such key; it reads the file once, before any decode into
// a struct. yaml.v3's own decode compares every pair of a mapping's keys and
// makes one error for each pair that repeats: an error, and a time, that grow
// with the square of the file.
func checkRepeatedKeys(b []byte) error {
	var root yaml.Node
	if yaml.Unmarshal(b, &root) != nil {
		return nil // the strict decode reports a malformed file
	}
	var walk func(n *yaml.Node) error
	walk = func(n *yaml.Node) error {
		if n == nil || n.Kind == yaml.AliasNode {
			return nil
		}
		if n.Kind == yaml.MappingNode {
			lines := make(map[string]int, len(n.Content)/2)
			for i := 0; i+1 < len(n.Content); i += 2 {
				k := n.Content[i]
				if k.Kind != yaml.ScalarNode {
					continue
				}
				if first, ok := lines[k.Value]; ok {
					return fmt.Errorf("spec: line %d: %q is given twice in one mapping (first on line %d): give each key once",
						k.Line, cutText(k.Value, maxQuoted), first)
				}
				lines[k.Value] = k.Line
			}
		}
		for _, c := range n.Content {
			if err := walk(c); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(&root)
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
