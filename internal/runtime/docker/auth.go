package docker

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"

	"github.com/moby/moby/api/types/registry"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	sgregistry "github.com/TheSphynxoid/sheerglass/internal/registry"
)

// DefaultRegistryAuthFile is where `docker login` (as root) keeps credentials.
const DefaultRegistryAuthFile = "/root/.docker/config.json"

// dockerHubServer is the auths key and server address Docker uses for Hub.
const dockerHubServer = "https://index.docker.io/v1/"

// registryHost is the registry host of an image reference ("docker.io" for
// Docker Hub, implicit or not).
func registryHost(ref string) (string, error) { return sgregistry.Host(ref) }

// assignedAuth returns the X-Registry-Auth value for ref from the
// assignment's registry login, or "" when there is none or ref is on another
// registry. Errors never carry the login.
func assignedAuth(pa *model.RegistryAuth, ref string) (string, error) {
	if pa == nil || pa.Password == "" {
		return "", nil
	}
	host, err := registryHost(ref)
	if err != nil {
		return "", err
	}
	if sgregistry.KeyHost(pa.Host) != host {
		return "", nil
	}
	ac := registry.AuthConfig{ServerAddress: host, Username: pa.Username, Password: pa.Password}
	if host == "docker.io" {
		ac.ServerAddress = dockerHubServer
	}
	b, err := json.Marshal(ac)
	if err != nil {
		return "", fmt.Errorf("encode registry auth for %s", host)
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

// registryAuth returns the X-Registry-Auth value (base64url JSON) for ref
// from a docker config.json at file, or "" for an anonymous pull when file
// is unset or missing or has no entry for ref's registry. The file is read
// on every call, so a later `docker login` takes effect. Errors never carry
// file contents: they may be credentials.
func registryAuth(file, ref string) (string, error) {
	if file == "" {
		return "", nil
	}
	host, err := registryHost(ref)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(file)
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", fmt.Errorf("registry auth file %s: %w", file, err)
	}
	var cfg struct {
		Auths map[string]struct {
			Auth          string `json:"auth"`
			IdentityToken string `json:"identitytoken"`
		} `json:"auths"`
	}
	if json.Unmarshal(data, &cfg) != nil {
		return "", fmt.Errorf("registry auth file %s is not valid JSON", file)
	}
	for key, e := range cfg.Auths {
		if sgregistry.KeyHost(key) != host {
			continue
		}
		ac := registry.AuthConfig{ServerAddress: host, IdentityToken: e.IdentityToken}
		if host == "docker.io" {
			ac.ServerAddress = dockerHubServer
		}
		if e.Auth != "" {
			raw, err := base64.StdEncoding.DecodeString(e.Auth)
			if err != nil {
				return "", fmt.Errorf("registry auth file %s: entry for %s is not base64", file, host)
			}
			user, pass, ok := strings.Cut(string(raw), ":")
			if !ok {
				return "", fmt.Errorf("registry auth file %s: entry for %s is not user:password", file, host)
			}
			ac.Username, ac.Password = user, pass
		}
		if ac.Username == "" && ac.IdentityToken == "" {
			continue
		}
		b, err := json.Marshal(ac)
		if err != nil {
			return "", fmt.Errorf("encode registry auth for %s", host)
		}
		return base64.URLEncoding.EncodeToString(b), nil
	}
	return "", nil
}
