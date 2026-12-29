package resolve

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"strconv"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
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
	// What a shared namespace and its kernel settings are (v0.21.0):
	// omitted when empty, so no container's hash moves.
	NetworkOf      string            `json:"network_of,omitempty"`
	Sysctls        map[string]string `json:"sysctls,omitempty"`
	GatewayNetwork string            `json:"gateway_network,omitempty"`
	CapDropAll     bool              `json:"cap_drop_all,omitempty"`
}

// DeployHash is the config hash of a container on a rolling node: a change
// in it recreates the container. It covers what the container runs (the
// fields of deployView: image, env, mounts, aliases, limits, ports, health,
// command, files, pinned addresses, log driver, and the labels outside
// sheerglass.*) and nothing about how it is rolled (update, stop_grace),
// which networks it joins (those are joined and left live), its build
// version or prior hash, its log options, or a Reload file's content
// (rewritten in place). It is stable across a change in how SheerGlass
// builds containers (see BuildVersion), and across releases as long as
// deployView and the model types it marshals (Mount, PortBinding, Health,
// File) only gain omitempty fields. A sealed container has no deploy
// hash: it is taken of plaintext.
func DeployHash(c model.Container) (string, error) {
	if len(c.Sealed) != 0 {
		return "", fmt.Errorf("container %s: deploy hash after sealing", c.Name)
	}
	v := deployView{
		Image: c.Image, Env: c.Env, Mounts: c.Mounts, Aliases: c.Aliases,
		CPUs: c.CPUs, MemoryMB: c.MemoryMB, Ports: c.Ports, Health: c.Health,
		Cmd: c.Cmd, IPv4: c.IPv4, IPv4Alt: c.IPv4Alt,
		NetworkOf: c.NetworkOf, Sysctls: c.Sysctls, GatewayNetwork: c.GatewayNetwork,
		CapDropAll: c.CapDropAll,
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
// version (see buildFor), and carries the prior hash so a container built
// before U1 (or by an older build) still matches its replacement. old is the
// stored assignment's container of the same name, or the one last applied,
// nil for none; kept says that c's config is old's. The prior hash is old's
// text, which the running container has for a label. matches says whether a
// hash text of old's is of the config a hash was just computed of.
func StampBuild(c *model.Container, old *model.Container, matches func(stored string, computed atrest.OldHash) bool) (kept bool, err error) {
	legacy := atrest.NewOldHash(c.ConfigHash)
	d, err := DeployHash(*c)
	if err != nil {
		return false, err
	}
	prior, same := "", false
	switch {
	case old == nil:
	case old.BuildVersion == 0 && matches(old.ConfigHash, legacy):
		prior, same = old.ConfigHash, true
	case old.BuildVersion > 0 && matches(old.ConfigHash, atrest.NewOldHash(d)):
		prior, same = old.PriorHash, true
	}
	build := buildFor(c, old, same)
	c.PriorHash = prior
	c.ConfigHash = d
	c.BuildVersion = build
	// A copy: c's labels map may be shared (a fragment's, say).
	c.Labels = maps.Clone(c.Labels)
	if c.Labels == nil {
		c.Labels = map[string]string{}
	}
	c.Labels[LabelConfigHash] = d
	c.Labels[LabelBuildVersion] = strconv.Itoa(build)
	return same, nil
}

// buildFor is the build version c is stamped with. same reports whether
// c's hash is the one stored for it (old's), so that the agent keeps the
// container it has. A container new to the assignment (old nil), one
// whose hash changed (the agent recreates it, so this release builds it),
// and a container of the app being deployed now (its deployment label
// differs from old's) take BuildVersion. Every other container (an
// unchanged one at a recompose, at another app's deploy, the platform's)
// keeps old's, one stored without it (built before U1, or for a node that
// did not roll) counting as build 1. So an upgrade that bumps BuildVersion
// asks no agent to rebuild a container: an agent rebuilds one for its
// build only when the build it is sent is above the container's and its
// deployment label moved, which now happen together only at that app's
// own deploy (or with a hash change, which recreates it anyway).
func buildFor(c, old *model.Container, same bool) int {
	if old == nil || !same {
		return BuildVersion
	}
	if c.Labels[LabelApp] != PlatformApp && c.Labels[LabelDeployment] != old.Labels[LabelDeployment] {
		return BuildVersion
	}
	if old.BuildVersion > 0 {
		return old.BuildVersion
	}
	return 1
}

// StripU1 removes the fields U1 added, for a container sent where they are
// unknown. ConfigHash is left as is.
func StripU1(c *model.Container) {
	c.Update, c.StopGrace, c.BuildVersion, c.PriorHash, c.IPv4Alt, c.Unaddressed = "", 0, 0, "", nil, false
	delete(c.Labels, LabelBuildVersion)
}
