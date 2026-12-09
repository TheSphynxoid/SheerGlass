package resolve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// LabelNextOf is set by the runtime on a -next- container: the name of the
// container it will replace.
const LabelNextOf = "sheerglass.next-of"

// BuildVersion is bumped when SheerGlass changes how containers are built
// (labels, the model.Container shape, log options). A var only so tests can
// bump it.
var BuildVersion = 1

// deployView is the frozen projection DeployHash covers. Fields already here
// never change; any field added later must be omitempty, so an old container
// keeps its hash.
type deployView struct {
	Image     string              `json:"image"`
	Env       map[string]string   `json:"env"`
	Mounts    []model.Mount       `json:"mounts"`
	Aliases   []string            `json:"aliases"`
	CPUs      float64             `json:"cpus"`
	MemoryMB  int                 `json:"memory_mb"`
	Ports     []model.PortBinding `json:"ports"`
	Health    *model.Health       `json:"health"`
	Cmd       []string            `json:"cmd,omitempty"`
	Files     []model.File        `json:"files,omitempty"`
	IPv4      map[string]string   `json:"ipv4,omitempty"`
	IPv4Alt   map[string]string   `json:"ipv4_alt,omitempty"`
	LogDriver string              `json:"log_driver,omitempty"`
	Labels    map[string]string   `json:"labels,omitempty"`
}

// DeployHash hashes what a container runs, and nothing about how it is
// rolled, networked or logged beyond the driver. It is stable across a
// change in how SheerGlass builds containers (see BuildVersion).
func DeployHash(c model.Container) (string, error) {
	if len(c.Sealed) != 0 {
		return "", fmt.Errorf("container %s: deploy hash after sealing", c.Name)
	}
	v := deployView{
		Image: c.Image, Env: c.Env, Mounts: c.Mounts, Aliases: c.Aliases,
		CPUs: c.CPUs, MemoryMB: c.MemoryMB, Ports: c.Ports, Health: c.Health,
		Cmd: c.Cmd, IPv4: c.IPv4, IPv4Alt: c.IPv4Alt,
	}
	if c.Log != nil {
		v.LogDriver = c.Log.Driver
	}
	if len(c.Files) > 0 {
		v.Files = make([]model.File, len(c.Files))
		copy(v.Files, c.Files)
		for i := range v.Files {
			if v.Files[i].Reload {
				v.Files[i].Content = nil
			}
		}
	}
	for k, val := range c.Labels {
		if strings.HasPrefix(k, "sheerglass.") {
			continue
		}
		if v.Labels == nil {
			v.Labels = map[string]string{}
		}
		v.Labels[k] = val
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("container %s: deploy hash: %w", c.Name, err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// StampBuild switches c from the legacy config hash (in c.ConfigHash on
// entry, as SetConfigHash leaves it) to the deploy hash, records the build
// version, and carries the prior hash so a container built before U1 (or by
// an older build) still matches its replacement.
func StampBuild(c *model.Container, old *model.Container) error {
	legacy := c.ConfigHash
	d, err := DeployHash(*c)
	if err != nil {
		return err
	}
	prior := ""
	switch {
	case old == nil:
	case old.BuildVersion == 0 && old.ConfigHash == legacy:
		prior = legacy
	case old.BuildVersion > 0 && old.ConfigHash == d:
		prior = old.PriorHash
	}
	c.PriorHash = prior
	c.ConfigHash = d
	c.BuildVersion = BuildVersion
	if c.Labels == nil {
		c.Labels = map[string]string{}
	}
	c.Labels[LabelConfigHash] = d
	c.Labels[LabelBuildVersion] = strconv.Itoa(BuildVersion)
	return nil
}

// StripU1 removes the fields U1 added, for a container sent where they are
// unknown. ConfigHash is left as is.
func StripU1(c *model.Container) {
	c.Update, c.StopGrace, c.BuildVersion, c.PriorHash, c.IPv4Alt, c.Unaddressed = "", 0, 0, "", nil, false
	delete(c.Labels, LabelBuildVersion)
}
