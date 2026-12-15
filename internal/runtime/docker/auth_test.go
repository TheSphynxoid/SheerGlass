package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/moby/moby/api/types/registry"
	"github.com/moby/moby/client"
)

func TestRegistryHost(t *testing.T) {
	for ref, want := range map[string]string{
		"ghcr.io/owner/galerie@sha256:" + strings.Repeat("a", 64): "ghcr.io",
		"ghcr.io/owner/galerie:v1":                                "ghcr.io",
		"busybox":                                                 "docker.io",
		"library/nginx:alpine":                                    "docker.io",
		"localhost:5000/x":                                        "localhost:5000",
	} {
		got, err := registryHost(ref)
		if err != nil || got != want {
			t.Errorf("registryHost(%q) = %q, %v; want %q", ref, got, err, want)
		}
	}
}

const sentinelPass = "pw-S3NTINEL-9c1"

func writeAuthFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func authFile(t *testing.T) string {
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	return writeAuthFile(t, `{"auths": {
		"https://ghcr.io": {"auth": "`+b64("ghuser:"+sentinelPass)+`"},
		"https://index.docker.io/v1/": {"auth": "`+b64("hubuser:hubpass")+`"},
		"registry.example.com": {"identitytoken": "tok-1"}
	}}`)
}

func decodeAuth(t *testing.T, enc string) map[string]string {
	t.Helper()
	raw, err := base64.URLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("auth is not base64url: %v", err)
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRegistryAuthPicksEntryForImageHost(t *testing.T) {
	f := authFile(t)
	cases := []struct {
		ref, user, pass, token, server string
	}{
		{"ghcr.io/owner/galerie@sha256:" + strings.Repeat("b", 64), "ghuser", sentinelPass, "", "ghcr.io"},
		{"busybox:latest", "hubuser", "hubpass", "", "https://index.docker.io/v1/"},
		{"registry.example.com/a/b:1", "", "", "tok-1", "registry.example.com"},
	}
	for _, c := range cases {
		enc, err := registryAuth(f, c.ref)
		if err != nil || enc == "" {
			t.Fatalf("registryAuth(%s) = %q, %v", c.ref, enc, err)
		}
		m := decodeAuth(t, enc)
		if m["username"] != c.user || m["password"] != c.pass || m["identitytoken"] != c.token || m["serveraddress"] != c.server {
			t.Errorf("%s: auth %v", c.ref, m)
		}
	}
	for _, ref := range []string{"quay.io/x/y:1"} {
		if enc, err := registryAuth(f, ref); err != nil || enc != "" {
			t.Errorf("%s: no entry: got %q, %v; want anonymous", ref, enc, err)
		}
	}
	if enc, err := registryAuth(filepath.Join(t.TempDir(), "missing.json"), "ghcr.io/o/x:1"); err != nil || enc != "" {
		t.Errorf("missing file: got %q, %v; want anonymous", enc, err)
	}
	if enc, err := registryAuth("", "ghcr.io/o/x:1"); err != nil || enc != "" {
		t.Errorf("no file configured: got %q, %v; want anonymous", enc, err)
	}
}

func TestRegistryAuthErrorsNeverIncludeCredentials(t *testing.T) {
	for _, content := range []string{
		`{"auths": {"ghcr.io": {"auth": "` + sentinelPass + `"}}}`,                                            // not base64
		`{"auths": {"ghcr.io": {"auth": "x"` + sentinelPass,                                                   // broken JSON
		`{"auths": {"ghcr.io": {"auth": "` + base64.StdEncoding.EncodeToString([]byte(sentinelPass)) + `"}}}`, // no colon
	} {
		_, err := registryAuth(writeAuthFile(t, content), "ghcr.io/o/x:1")
		if err == nil {
			t.Errorf("no error for %q", content)
			continue
		}
		if strings.Contains(err.Error(), sentinelPass) || strings.Contains(err.Error(), "S3NTINEL") {
			t.Errorf("error leaks credentials: %v", err)
		}
	}
}

// fakeDaemon answers just enough of the Engine API for ensureImage and
// records the X-Registry-Auth header of image pulls.
func fakeDaemon(t *testing.T, pullStatus int) (*client.Client, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var pulled []string
	have := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/images/create"):
			mu.Lock()
			pulled = append(pulled, r.Header.Get("X-Registry-Auth"))
			mu.Unlock()
			if pullStatus != http.StatusOK {
				w.WriteHeader(pullStatus)
				w.Write([]byte(`{"message":"denied"}`))
				return
			}
			have = true
			w.Write([]byte(`{"status":"Downloaded"}` + "\n"))
		case strings.HasSuffix(r.URL.Path, "/json") && strings.Contains(r.URL.Path, "/images/"):
			if !have {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"message":"No such image"}`))
				return
			}
			w.Write([]byte(`{"Id":"sha256:abc"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"unexpected"}`))
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli, &pulled
}

func TestPullSendsRegistryAuth(t *testing.T) {
	cli, pulled := fakeDaemon(t, http.StatusOK)
	d := newDriver(cli, t.TempDir())
	d.AuthFile = authFile(t)
	ref := "ghcr.io/owner/galerie@sha256:" + strings.Repeat("c", 64)
	f, err := d.ensureImage(context.Background(), ref, "")
	if err != nil || f.ID != "sha256:abc" || !f.Pulled {
		t.Fatalf("ensureImage = %+v, %v", f, err)
	}
	if len(*pulled) != 1 || (*pulled)[0] == "" {
		t.Fatalf("pull auth headers %q, want one set", *pulled)
	}
	if m := decodeAuth(t, (*pulled)[0]); m["username"] != "ghuser" || m["password"] != sentinelPass {
		t.Fatalf("pull auth %v", m)
	}
}

func TestPullWithoutEntryIsAnonymousAndFailureHidesCredentials(t *testing.T) {
	cli, pulled := fakeDaemon(t, http.StatusOK)
	d := newDriver(cli, t.TempDir())
	d.AuthFile = authFile(t)
	if _, err := d.ensureImage(context.Background(), "quay.io/x/y:1", ""); err != nil {
		t.Fatal(err)
	}
	if len(*pulled) != 1 || (*pulled)[0] != "" {
		t.Fatalf("pull auth headers %q, want anonymous", *pulled)
	}

	cli, _ = fakeDaemon(t, http.StatusUnauthorized)
	d = newDriver(cli, t.TempDir())
	d.AuthFile = authFile(t)
	_, err := d.ensureImage(context.Background(), "ghcr.io/owner/galerie:v1", "")
	if err == nil {
		t.Fatal("denied pull succeeded")
	}
	if strings.Contains(err.Error(), sentinelPass) {
		t.Fatalf("error leaks credentials: %v", err)
	}
}

func TestAssignedAuthIsUsedForItsHostOnly(t *testing.T) {
	pa := &model.RegistryAuth{Host: "ghcr.io", Username: "bot", Password: "pull-secret"}
	got, err := assignedAuth(pa, "ghcr.io/example/galerie-api@sha256:"+strings.Repeat("a", 64))
	if err != nil || got == "" {
		t.Fatalf("ghcr.io: %q %v", got, err)
	}
	raw, err := base64.URLEncoding.DecodeString(got)
	if err != nil {
		t.Fatal(err)
	}
	var ac registry.AuthConfig
	if err := json.Unmarshal(raw, &ac); err != nil || ac.Username != "bot" || ac.Password != "pull-secret" || ac.ServerAddress != "ghcr.io" {
		t.Fatalf("auth = %+v %v", ac, err)
	}
	for _, ref := range []string{"caddy:2", "docker.io/library/postgres:17", "registry.example/x:1"} {
		if got, err := assignedAuth(pa, ref); err != nil || got != "" {
			t.Errorf("%s: %q %v", ref, got, err)
		}
	}
	if got, _ := assignedAuth(nil, "ghcr.io/example/x:1"); got != "" {
		t.Error("nil login gave auth")
	}
}

// fakeDaemonDenying is fakeDaemon whose registry refuses pulls by user deny.
func fakeDaemonDenying(t *testing.T, deny string) (*client.Client, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var pulled []string
	have := false
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasSuffix(r.URL.Path, "/_ping"):
			w.Write([]byte("OK"))
		case strings.HasSuffix(r.URL.Path, "/images/create"):
			auth := r.Header.Get("X-Registry-Auth")
			mu.Lock()
			pulled = append(pulled, auth)
			mu.Unlock()
			if auth != "" && decodeAuth(t, auth)["username"] == deny {
				w.WriteHeader(http.StatusInternalServerError)
				w.Write([]byte(`{"message":"unauthorized"}`))
				return
			}
			have = true
			w.Write([]byte(`{"status":"Downloaded"}` + "\n"))
		case strings.HasSuffix(r.URL.Path, "/json") && strings.Contains(r.URL.Path, "/images/"):
			if !have {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"message":"No such image"}`))
				return
			}
			w.Write([]byte(`{"Id":"sha256:abc"}`))
		default:
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"unexpected"}`))
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli, &pulled
}

func TestPullUsesTheServedLoginFirst(t *testing.T) {
	cli, pulled := fakeDaemonDenying(t, "nobody")
	d := newDriver(cli, t.TempDir())
	d.AuthFile = authFile(t)
	d.PullLogin = func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
		return &model.RegistryAuth{Host: "ghcr.io", Username: "served", Password: "served-pass"}, true, nil
	}
	ref := "ghcr.io/owner/galerie@sha256:" + strings.Repeat("c", 64)
	if _, err := d.ensureImage(context.Background(), ref, ""); err != nil {
		t.Fatal(err)
	}
	if len(*pulled) != 1 || decodeAuth(t, (*pulled)[0])["username"] != "served" {
		t.Fatalf("pulls %v", *pulled)
	}
}

// A refused served login falls back to the node's own docker login.
func TestPullFallsBackToTheNodesLogin(t *testing.T) {
	cli, pulled := fakeDaemonDenying(t, "served")
	d := newDriver(cli, t.TempDir())
	d.AuthFile = authFile(t)
	d.PullLogin = func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
		return &model.RegistryAuth{Host: "ghcr.io", Username: "served", Password: "stale"}, true, nil
	}
	ref := "ghcr.io/owner/galerie@sha256:" + strings.Repeat("c", 64)
	if _, err := d.ensureImage(context.Background(), ref, ""); err != nil {
		t.Fatal(err)
	}
	if len(*pulled) != 2 || decodeAuth(t, (*pulled)[1])["username"] != "ghuser" {
		t.Fatalf("pulls %v", *pulled)
	}
}

// A control plane that cannot answer leaves pulls to the node's login.
func TestPullWithoutAServedLoginUsesTheFile(t *testing.T) {
	cli, pulled := fakeDaemonDenying(t, "nobody")
	d := newDriver(cli, t.TempDir())
	d.AuthFile = authFile(t)
	d.PullLogin = func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
		return nil, false, errors.New("500")
	}
	ref := "ghcr.io/owner/galerie@sha256:" + strings.Repeat("c", 64)
	if _, err := d.ensureImage(context.Background(), ref, ""); err != nil {
		t.Fatal(err)
	}
	if len(*pulled) != 1 || decodeAuth(t, (*pulled)[0])["username"] != "ghuser" {
		t.Fatalf("pulls %v", *pulled)
	}
}

// A broken auth file does not stop a pull the served login authorises.
func TestBrokenAuthFileDoesNotBlockTheServedLogin(t *testing.T) {
	cli, pulled := fakeDaemonDenying(t, "nobody")
	d := newDriver(cli, t.TempDir())
	d.AuthFile = filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(d.AuthFile, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	d.PullLogin = func(context.Context, string, string) (*model.RegistryAuth, bool, error) {
		return &model.RegistryAuth{Host: "ghcr.io", Username: "served", Password: "p"}, true, nil
	}
	if _, err := d.ensureImage(context.Background(), "ghcr.io/owner/x:1", ""); err != nil {
		t.Fatal(err)
	}
	if len(*pulled) != 1 {
		t.Fatalf("pulls %v", *pulled)
	}
}
