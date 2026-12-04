package registry

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestHost(t *testing.T) {
	for repo, want := range map[string]string{
		"ghcr.io/x":                      "ghcr.io",
		"registry.example.com/team":      "registry.example.com",
		"registry.example.com:5000/team": "registry.example.com:5000",
		"registry-1.docker.io/x":         "docker.io",
		"GHCR.io/x":                      "ghcr.io",
		"x":                              "docker.io",
		"team/x":                         "docker.io",
		"docker.io/library/nginx:1.27":   "docker.io",
		"ghcr.io/x/app@sha256:" + strings.Repeat("a", 64): "ghcr.io",
	} {
		got, err := Host(repo)
		if err != nil || got != want {
			t.Errorf("Host(%q) = %q, %v; want %q", repo, got, err, want)
		}
	}
	if _, err := Host("Not A Ref"); err == nil {
		t.Error("Host of an invalid reference: want an error")
	}
}

func TestKeyHost(t *testing.T) {
	for key, want := range map[string]string{
		"https://ghcr.io":                "ghcr.io",
		"GHCR.io":                        "ghcr.io",
		"https://index.docker.io/v1/":    "docker.io",
		"registry-1.docker.io":           "docker.io",
		"registry.example.com:5000/team": "registry.example.com:5000",
	} {
		if got := KeyHost(key); got != want {
			t.Errorf("KeyHost(%q) = %q, want %q", key, got, want)
		}
	}
}

const credConfig = `{"auths":{
 "https://ghcr.io":{"auth":"c2VjcmV0LXVzZXI6c2VjcmV0LXBhc3M="},
 "https://index.docker.io/v1/":{"identitytoken":"idtoken-SENTINEL"},
 "registry.example.com":{"auth":"c2VjcmV0LXVzZXI6c2VjcmV0LXBhc3M=","password":"pw-SENTINEL"},
 "ghcr.io":{}
},"credsStore":"x"}`

func TestAuthHostsNoCredentials(t *testing.T) {
	f := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(f, []byte(credConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := AuthHosts(f)
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"docker.io", "ghcr.io", "registry.example.com"}; !slices.Equal(got, want) {
		t.Fatalf("AuthHosts = %v, want %v", got, want)
	}
	for _, s := range got {
		for _, bad := range []string{"SENTINEL", "c2VjcmV0", "secret"} {
			if strings.Contains(s, bad) {
				t.Errorf("host %q carries credentials", s)
			}
		}
	}

	// Errors carry no file contents either.
	for name, cfg := range map[string]string{
		"empty entry":  `{"auths":{"ghcr.io":{}}}`,
		"credHelpers":  `{"credHelpers":{"ghcr.io":"x"},"credsStore":"y","auths":{"ghcr.io":{}}}`,
		"no auths key": `{}`,
	} {
		if err := os.WriteFile(f, []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
		if hs, err := AuthHosts(f); err != nil || len(hs) != 0 {
			t.Errorf("%s: AuthHosts = %v, %v; want none", name, hs, err)
		}
	}
	if err := os.WriteFile(f, []byte(`{"auths":{"quay.io":{"identitytoken":"tok-SENTINEL"},"ghcr.io":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if hs, err := AuthHosts(f); err != nil || !slices.Equal(hs, []string{"quay.io"}) {
		t.Errorf("identitytoken only: AuthHosts = %v, %v; want [quay.io]", hs, err)
	}

	if err := os.WriteFile(f, []byte(`{"auths":{"ghcr.io":{"auth":"pw-SENTINEL"}`+" broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = AuthHosts(f)
	if err == nil {
		t.Fatal("invalid JSON: want an error")
	}
	if strings.Contains(err.Error(), "SENTINEL") || strings.Contains(err.Error(), "broken") {
		t.Errorf("error carries file contents: %v", err)
	}
	// A directory is a read error, with no hosts.
	if hs, err := AuthHosts(t.TempDir()); err == nil || hs != nil {
		t.Errorf("AuthHosts(dir) = %v, %v; want an error", hs, err)
	}
}

func TestAuthHostsMissingFile(t *testing.T) {
	hs, err := AuthHosts(filepath.Join(t.TempDir(), "nope.json"))
	if err != nil || len(hs) != 0 {
		t.Fatalf("AuthHosts(missing) = %v, %v; want no hosts, no error", hs, err)
	}
	if hs, err := AuthHosts(""); err != nil || len(hs) != 0 {
		t.Fatalf("AuthHosts(\"\") = %v, %v", hs, err)
	}
}
