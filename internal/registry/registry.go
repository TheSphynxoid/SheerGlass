// Package registry holds what the agent, the control plane and the Docker
// driver share about container registries: the host of an image repository,
// the host of a Docker config auths key, and which hosts a Docker config
// file holds credentials for. It reports hostnames only, never credentials.
package registry

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/distribution/reference"
)

// Host is the registry host of a repository or image reference
// ("ghcr.io/x" is "ghcr.io"; "x" and "team/x" are "docker.io").
func Host(repo string) (string, error) {
	n, err := reference.ParseNormalizedNamed(repo)
	if err != nil {
		return "", fmt.Errorf("image reference %q: %w", repo, err)
	}
	return normHost(reference.Domain(n)), nil
}

// KeyHost normalises a config.json auths key ("https://ghcr.io",
// "https://index.docker.io/v1/", "ghcr.io") to a registry host.
func KeyHost(authKey string) string {
	h := authKey
	if i := strings.Index(h, "://"); i >= 0 {
		h = h[i+3:]
	}
	if i := strings.IndexByte(h, '/'); i >= 0 {
		h = h[:i]
	}
	return normHost(h)
}

// normHost lowercases a registry host and maps Docker Hub's aliases to
// "docker.io".
func normHost(h string) string {
	h = strings.ToLower(h)
	switch h {
	case "index.docker.io", "registry-1.docker.io":
		return "docker.io"
	}
	return h
}

// AuthHosts returns the sorted registry hosts that have an auths entry with
// usable credentials in the Docker config file, exactly as the Docker driver
// uses them: an auths entry with a non-empty auth or identitytoken (empty
// entries, credHelpers and credsStore do not count). An unset or missing file is no hosts. Errors never
// carry file contents: they may be credentials.
func AuthHosts(file string) ([]string, error) {
	if file == "" {
		return nil, nil
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("registry auth file %s: %w", file, err)
	}
	// Only whether each credential is set is kept, never its value.
	var cfg struct {
		Auths map[string]struct {
			Auth          string `json:"auth"`
			IdentityToken string `json:"identitytoken"`
		} `json:"auths"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return nil, fmt.Errorf("registry auth file %s is not valid JSON", file)
	}
	var hosts []string
	for key, e := range cfg.Auths {
		if e.Auth == "" && e.IdentityToken == "" {
			continue
		}
		if h := KeyHost(key); h != "" {
			hosts = append(hosts, h)
		}
	}
	slices.Sort(hosts)
	return slices.Compact(hosts), nil
}
