package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

const ownerToken = "owner-t0ken-value"

// harness is a CLI wired to a fake API server through a config file.
type harness struct {
	cli            *CLI
	stdout, stderr *bytes.Buffer
	runner         *fakeRunner
	mux            *http.ServeMux
	url, tokenFile string
	mu             sync.Mutex
	requests       []string // "METHOD path?query"
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}, runner: &fakeRunner{}, mux: http.NewServeMux()}
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+ownerToken {
			http.Error(w, `{"error":"bad token"}`, http.StatusUnauthorized)
			return
		}
		h.mu.Lock()
		h.requests = append(h.requests, r.Method+" "+r.URL.RequestURI())
		h.mu.Unlock()
		h.mux.ServeHTTP(w, r)
	}))
	t.Cleanup(hs.Close)
	dir := t.TempDir()
	tokenFile := filepath.Join(dir, "owner.token")
	if err := os.WriteFile(tokenFile, []byte(ownerToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "cli.yaml")
	if err := os.WriteFile(cfg, []byte("server: "+hs.URL+"\ntoken_file: "+tokenFile+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.url, h.tokenFile = hs.URL, tokenFile
	h.cli = &CLI{Stdin: strings.NewReader(""), Stdout: h.stdout, Stderr: h.stderr, Runner: h.runner,
		ConfigPath: cfg, PollInterval: time.Millisecond}
	return h
}

func (h *harness) run(args ...string) int {
	return h.cli.Run(context.Background(), args)
}

func (h *harness) sent() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.requests)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// fakeRunner answers git and docker: git reports head and porcelain;
// docker writes the digest of each tag to the metadata file.
type fakeRunner struct {
	mu        sync.Mutex
	head      string // "" = not a git repo
	porcelain string
	digests   map[string]string // tag -> digest
	builds    []recordedBuild
}

type recordedBuild struct {
	dir   string
	args  []string
	stdin string
}

func (f *fakeRunner) Run(_ context.Context, c Cmd) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch c.Name {
	case "git":
		if f.head == "" {
			return &exitError{"fatal: not a git repository"}
		}
		switch {
		case slices.Contains(c.Args, "rev-parse"):
			io.WriteString(c.Stdout, f.head+"\n")
		case slices.Contains(c.Args, "status"):
			io.WriteString(c.Stdout, f.porcelain)
		}
		return nil
	case "docker":
		var in string
		if c.Stdin != nil {
			b, _ := io.ReadAll(c.Stdin)
			in = string(b)
		}
		f.builds = append(f.builds, recordedBuild{dir: c.Dir, args: slices.Clone(c.Args), stdin: in})
		tag := c.Args[slices.Index(c.Args, "-t")+1]
		meta := c.Args[slices.Index(c.Args, "--metadata-file")+1]
		b, _ := json.Marshal(map[string]any{"containerimage.digest": f.digests[tag], "image.name": tag})
		io.WriteString(c.Stderr, "#1 building "+tag+"\n")
		return os.WriteFile(meta, b, 0o600)
	}
	return &exitError{"unexpected command " + c.Name}
}

// testSHA is a full HEAD commit whose short form is abc1234.
const testSHA = "abc1234" + "0000000000000000000000000000000000"

type exitError struct{ msg string }

func (e *exitError) Error() string { return e.msg }

const shopSpec = `name: shop
services:
  api:
    build:
      context: .
      dockerfile: api/Dockerfile
  web:
    build:
      context: ./web
      dockerfile_inline: |
        FROM nginx:1.27
        COPY . /usr/share/nginx/html
  cache:
    image: redis:7
`

func writeSpec(t *testing.T, spec string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "sheerglass.yaml"), []byte(spec), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

// serveDeploy answers info, deploy (recording the request) and the
// deployment's states in turn (the last one repeats).
func (h *harness) serveDeploy(t *testing.T, got *api.DeployRequest, warnings []string, states ...api.DeploymentStatus) {
	t.Helper()
	h.mux.HandleFunc("GET /v1/info", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Info{Registry: "registry.test/me", Domain: "example.test", Version: "test"})
	})
	h.mux.HandleFunc("POST /v1/apps/shop/deploy", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(got); err != nil {
			t.Error(err)
		}
		writeJSON(w, api.DeployResponse{DeploymentID: "d-1", Warnings: warnings})
	})
	var n int // guarded by h.mu: a late poll from an earlier run may overlap
	h.mux.HandleFunc("GET /v1/deployments/d-1", func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		s := states[min(n, len(states)-1)]
		n++
		h.mu.Unlock()
		writeJSON(w, s)
	})
}

func TestDeployBuildxArgs(t *testing.T) {
	h := newHarness(t)
	h.runner.head = testSHA
	h.runner.digests = map[string]string{
		"registry.test/me/shop-api:abc1234": "sha256:aaa",
		"registry.test/me/shop-web:abc1234": "sha256:bbb",
	}
	var got api.DeployRequest
	h.serveDeploy(t, &got, nil, api.DeploymentStatus{ID: "d-1", App: "shop", State: "done"})
	dir := writeSpec(t, shopSpec)

	if code := h.run("deploy", "--dir", dir); code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	if len(h.runner.builds) != 2 {
		t.Fatalf("builds = %+v", h.runner.builds)
	}
	apiBuild, webBuild := h.runner.builds[0], h.runner.builds[1]
	wantPrefix := func(service, ctxDir, dockerfile string) []string {
		return []string{"buildx", "build", "--platform", "linux/amd64,linux/arm64", "--push",
			"-t", "registry.test/me/shop-" + service + ":abc1234", ctxDir, "-f", dockerfile, "--metadata-file"}
	}
	if want := wantPrefix("api", dir, filepath.Join(dir, "api", "Dockerfile")); !slices.Equal(apiBuild.args[:len(want)], want) ||
		len(apiBuild.args) != len(want)+1 {
		t.Errorf("api buildx args =\n%q\nwant\n%q + <metadata file>", apiBuild.args, want)
	}
	webDir := filepath.Join(dir, "web")
	if want := wantPrefix("web", webDir, "-"); !slices.Equal(webBuild.args[:len(want)], want) || len(webBuild.args) != len(want)+1 {
		t.Errorf("web buildx args =\n%q\nwant\n%q + <metadata file>", webBuild.args, want)
	}
	if webBuild.stdin != "FROM nginx:1.27\nCOPY . /usr/share/nginx/html\n" {
		t.Errorf("web stdin = %q", webBuild.stdin)
	}
	if apiBuild.stdin != "" {
		t.Errorf("api stdin = %q", apiBuild.stdin)
	}
	if !strings.Contains(h.stderr.String(), "#1 building registry.test/me/shop-api:abc1234") {
		t.Errorf("build output not streamed to stderr:\n%s", h.stderr)
	}
	if got.Spec != shopSpec {
		t.Errorf("posted spec = %q", got.Spec)
	}
	wantImages := map[string]string{
		"api": "registry.test/me/shop-api@sha256:aaa",
		"web": "registry.test/me/shop-web@sha256:bbb",
	}
	if len(got.Images) != len(wantImages) || got.Images["api"] != wantImages["api"] || got.Images["web"] != wantImages["web"] {
		t.Errorf("images = %v, want %v", got.Images, wantImages)
	}
	if out := h.stdout.String(); !strings.Contains(out, "d-1") || !strings.Contains(out, "done") {
		t.Errorf("stdout = %q", out)
	}
}

func TestDeployDirtyTreeAndImageFlag(t *testing.T) {
	h := newHarness(t)
	h.runner.head = testSHA
	h.runner.porcelain = " M api/main.go\n"
	h.runner.digests = map[string]string{"registry.test/me/shop-api:abc1234-dirty": "sha256:aaa"}
	var got api.DeployRequest
	h.serveDeploy(t, &got, nil, api.DeploymentStatus{ID: "d-1", App: "shop", State: "done"})
	dir := writeSpec(t, shopSpec)

	if code := h.run("deploy", "--dir", dir, "--image", "web=registry.test/me/shop-web@sha256:ccc"); code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	if len(h.runner.builds) != 1 || !slices.Contains(h.runner.builds[0].args, "registry.test/me/shop-api:abc1234-dirty") {
		t.Fatalf("builds = %+v", h.runner.builds)
	}
	if got.Images["web"] != "registry.test/me/shop-web@sha256:ccc" || got.Images["api"] != "registry.test/me/shop-api@sha256:aaa" {
		t.Errorf("images = %v", got.Images)
	}
}

func TestDeployOutsideGitNeedsEveryBuildAsImage(t *testing.T) {
	h := newHarness(t) // runner.head "" = not a git repo
	var got api.DeployRequest
	h.serveDeploy(t, &got, nil, api.DeploymentStatus{ID: "d-1", App: "shop", State: "done"})
	dir := writeSpec(t, shopSpec)

	if code := h.run("deploy", "--dir", dir, "--image", "web=r/w@sha256:1"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(h.stderr.String(), "sheerglass: ") || !strings.Contains(h.stderr.String(), "git") {
		t.Errorf("stderr = %q", h.stderr)
	}
	if slices.ContainsFunc(h.sent(), func(s string) bool { return strings.Contains(s, "/deploy") }) {
		t.Error("deployed despite the error")
	}

	h.stderr.Reset()
	if code := h.run("deploy", "--dir", dir, "--image", "web=r/w@sha256:1", "--image", "api=r/a@sha256:2"); code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	if len(h.runner.builds) != 0 || got.Images["api"] != "r/a@sha256:2" {
		t.Errorf("builds = %+v, images = %v", h.runner.builds, got.Images)
	}
}

func TestDeployFollowsUntilFailedExitsNonZero(t *testing.T) {
	h := newHarness(t)
	var got api.DeployRequest
	h.serveDeploy(t, &got, []string{"cloudflare is not configured"},
		api.DeploymentStatus{ID: "d-1", App: "shop", State: "running"},
		api.DeploymentStatus{ID: "d-1", App: "shop", State: "running"},
		api.DeploymentStatus{ID: "d-1", App: "shop", State: "failed", Error: "sg-shop-cache: pull failed"})
	dir := writeSpec(t, "name: shop\nservices:\n  cache:\n    image: redis:7\n")

	if code := h.run("deploy", "--dir", dir); code != 1 {
		t.Fatalf("exit %d, want 1; stderr:\n%s", code, h.stderr)
	}
	var polls int
	for _, r := range h.sent() {
		if r == "GET /v1/deployments/d-1" {
			polls++
		}
	}
	if polls != 3 {
		t.Errorf("polled %d times, want 3", polls)
	}
	if !strings.Contains(h.stderr.String(), "sheerglass: deployment d-1 failed: sg-shop-cache: pull failed") {
		t.Errorf("stderr = %q", h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "d-1") || !strings.Contains(out, "cloudflare is not configured") {
		t.Errorf("stdout = %q", out)
	}
}

func TestDeployTimesOutAndNoWait(t *testing.T) {
	h := newHarness(t)
	var got api.DeployRequest
	h.serveDeploy(t, &got, nil, api.DeploymentStatus{ID: "d-1", App: "shop", State: "running"})
	dir := writeSpec(t, "name: shop\nservices:\n  cache:\n    image: redis:7\n")

	if code := h.run("deploy", "--dir", dir, "--timeout", "20ms"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(h.stderr.String(), "d-1") || !strings.Contains(h.stderr.String(), "timed out") {
		t.Errorf("stderr = %q", h.stderr)
	}

	// --no-wait runs against a server of its own: the timed-out run's last
	// poll can reach the first server after that run has returned.
	nw := newHarness(t)
	nw.serveDeploy(t, &got, nil, api.DeploymentStatus{ID: "d-1", App: "shop", State: "running"})
	if code := nw.run("deploy", "--dir", dir, "--no-wait"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, nw.stderr)
	}
	posts := 0
	for _, r := range nw.sent() {
		if strings.HasPrefix(r, "POST /v1/apps/shop/deploy") {
			posts++
		}
		if strings.HasPrefix(r, "GET /v1/deployments/") {
			t.Errorf("--no-wait polled: %s", r)
		}
	}
	if posts != 1 {
		t.Errorf("deploy posted %d times, want 1: %q", posts, nw.sent())
	}
}

const secretValue = "s3cr3t-v4lue"

func TestSecretSetReadsStdin(t *testing.T) {
	h := newHarness(t)
	var got api.ValueRequest
	h.mux.HandleFunc("PUT /v1/apps/shop/secrets/API_KEY", func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	h.cli.Stdin = strings.NewReader(secretValue + "\n")

	if code := h.run("secret", "set", "shop", "API_KEY"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if got.Value != secretValue {
		t.Errorf("sent value = %q", got.Value)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), secretValue) {
		t.Errorf("output shows the secret:\n%s\n%s", h.stdout, h.stderr)
	}

	// The argv form is rejected outright.
	h.stdout.Reset()
	h.stderr.Reset()
	if code := h.run("secret", "set", "shop", "API_KEY", secretValue); code != 1 {
		t.Fatalf("argv form: exit %d, want 1", code)
	}
}

func TestSecretSetRefusesArgvValue(t *testing.T) {
	for _, args := range [][]string{
		{"secret", "set", "shop", "API_KEY", secretValue},
		{"secret", "set", "shop", "API_KEY=" + secretValue},
		{"secret", "set", "shop", "API_KEY", "--value=" + secretValue},
	} {
		h := newHarness(t)
		h.cli.Stdin = strings.NewReader("from-stdin\n")
		if code := h.run(args...); code != 1 {
			t.Errorf("%q: exit %d, want 1", args, code)
		}
		if len(h.sent()) != 0 {
			t.Errorf("%q: sent %q", args, h.sent())
		}
		out := h.stdout.String() + h.stderr.String()
		if strings.Contains(out, secretValue) {
			t.Errorf("%q: output shows the value: %q", args, out)
		}
		if !strings.HasPrefix(h.stderr.String(), "sheerglass: ") || !strings.Contains(h.stderr.String(), "stdin") {
			t.Errorf("%q: stderr = %q", args, h.stderr)
		}
	}
}

func TestSecretRevealPrintsOnlyTheValue(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("POST /v1/apps/shop/secrets/API_KEY/reveal", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.RevealResponse{Value: secretValue})
	})
	if code := h.run("secret", "reveal", "shop", "API_KEY"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if h.stdout.String() != secretValue+"\n" {
		t.Errorf("stdout = %q", h.stdout)
	}
}

func TestEnvPrintsSources(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/shop/env", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.EnvResponse{Services: map[string][]api.EnvVar{
			"web": {{Name: "API_URL", Value: "http://api:8080", Source: "file"}},
			"api": {
				{Name: "DATABASE_URL", Value: "********", Source: "resource", Secret: true},
				{Name: "LOG_LEVEL", Value: "debug", Source: "dashboard", Overridden: true, Conflict: true},
				{Name: "SESSION_SECRET", Value: "********", Source: "secret", Secret: true},
			},
		}})
	})
	if code := h.run("env", "shop"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	lines := strings.Split(strings.TrimSpace(h.stdout.String()), "\n")
	fields := func(i int) []string {
		if i >= len(lines) {
			return nil
		}
		return strings.Fields(lines[i])
	}
	want := [][]string{
		{"SERVICE", "NAME", "VALUE", "SOURCE"},
		{"api", "DATABASE_URL", "********", "resource"},
		{"api", "LOG_LEVEL", "debug", "dashboard", "(overrides", "file)"},
		{"api", "SESSION_SECRET", "********", "secret"},
		{"web", "API_URL", "http://api:8080", "file"},
	}
	if len(lines) != len(want) {
		t.Fatalf("stdout:\n%s", h.stdout)
	}
	for i, w := range want {
		if !slices.Equal(fields(i), w) {
			t.Errorf("line %d = %q, want %q", i, fields(i), w)
		}
	}

	h.stdout.Reset()
	if code := h.run("env", "shop", "--json"); code != 0 {
		t.Fatalf("--json exit %d", code)
	}
	var back api.EnvResponse
	if err := json.Unmarshal(h.stdout.Bytes(), &back); err != nil || len(back.Services["api"]) != 3 {
		t.Errorf("--json = %s (%v)", h.stdout, err)
	}
}

func TestEnvSet(t *testing.T) {
	h := newHarness(t)
	var got api.ValueRequest
	h.mux.HandleFunc("PUT /v1/apps/shop/env/{name}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("name") != "api.LOG_LEVEL" {
			t.Errorf("name = %q", r.PathValue("name"))
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("env", "set", "shop", "api.LOG_LEVEL=a=b"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if got.Value != "a=b" {
		t.Errorf("value = %q", got.Value)
	}
	for _, bad := range []string{"LOG_LEVEL=x", "api.LOG_LEVEL"} {
		if code := h.run("env", "set", "shop", bad); code != exitUsage {
			t.Errorf("%q: exit %d, want %d", bad, code, exitUsage)
		}
	}
}

func TestStatusShowsSelfBackupWarningFirst(t *testing.T) {
	h := newHarness(t)
	seen := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Status{
			SelfBackup: "SheerGlass state: not backed up off-box",
			Apps: []api.AppStatus{{Name: "shop", SpecVersion: 3,
				LatestDeployment: &api.Deployment{ID: "d-1", App: "shop", State: "failed", Error: "pull failed", StartedAt: seen},
				Volumes: []api.VolumeStatus{
					{Name: "media", UsedBytes: 95 << 20, CapBytes: 100 << 20, Level: "warn"},
					{Name: "logs", UsedBytes: 1 << 20, Level: "ok"},
				}}},
			Nodes: []api.NodeStatus{{ID: "n-1", NodeInfo: api.NodeInfo{Name: "box", Arch: "amd64"}, LastSeen: seen}},
			Backups: []api.BackupStatus{
				{Resource: "shop/db", State: "protected-offbox", LastOK: seen},
				{Resource: "shop/media", State: "failed", LastError: "repo locked"},
				{Resource: "shop/cache", State: "on-box-only"},
				{Resource: "shop/tmp", State: "off"},
				{Resource: "shop/files", State: "unverified"},
			},
		})
	})
	if code := h.run("status"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	out := h.stdout.String()
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[0], "SheerGlass state: not backed up off-box") {
		t.Errorf("first line = %q", lines[0])
	}
	find := func(sub string) string {
		for _, l := range lines {
			if strings.Contains(l, sub) {
				return l
			}
		}
		t.Errorf("no line with %q in:\n%s", sub, out)
		return ""
	}
	if l := find("d-1"); !strings.Contains(l, "shop") || !strings.Contains(l, "failed") || !strings.Contains(l, "pull failed") {
		t.Errorf("app line = %q", l)
	}
	if l := find("n-1"); !strings.Contains(l, "box") || !strings.Contains(l, "2026-12-01") {
		t.Errorf("node line = %q", l)
	}
	if l := find("shop/db"); strings.Contains(l, "!") {
		t.Errorf("protected backup marked: %q", l)
	}
	for _, r := range []string{"shop/media", "shop/cache", "shop/tmp", "shop/files"} {
		if l := find(r); !strings.Contains(l, "!") {
			t.Errorf("%s not marked: %q", r, l)
		}
	}
	if l := find("media"); l == "" {
		t.Error("no volume line")
	}
	var vol string
	for _, l := range lines {
		if strings.Contains(l, "warn") {
			vol = l
		}
	}
	if !strings.Contains(vol, "media") || !strings.Contains(vol, "!") {
		t.Errorf("volume line = %q", vol)
	}

	h.stdout.Reset()
	if code := h.run("status", "--json"); code != 0 {
		t.Fatalf("--json exit %d", code)
	}
	var back api.Status
	if err := json.Unmarshal(h.stdout.Bytes(), &back); err != nil || back.SelfBackup == "" || len(back.Backups) != 5 {
		t.Errorf("--json = %s (%v)", h.stdout, err)
	}
}

func TestLogsStreams(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/shop/logs", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "2026-12-01T10:00:00Z api hello\n")
	})
	if code := h.run("logs", "shop", "api", "-f", "--since", "2h"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if h.stdout.String() != "2026-12-01T10:00:00Z api hello\n" {
		t.Errorf("stdout = %q", h.stdout)
	}
	if got := h.sent(); len(got) != 1 || got[0] != "GET /v1/apps/shop/logs?follow=true&service=api&since=2h0m0s" {
		t.Errorf("requests = %q", got)
	}
}

// A follow the server refuses (too many streams open): the command exits
// non-zero and prints the reason as the server gave it.
func TestLogsFollowRefusedShowsReason(t *testing.T) {
	h := newHarness(t)
	const reason = "too many log streams are open; close one"
	h.mux.HandleFunc("GET /v1/apps/shop/logs", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusConflict)
		writeJSON(w, api.ErrorBody{Error: reason})
	})
	if code := h.run("logs", "shop", "-f"); code == 0 {
		t.Fatal("exit 0, want non-zero")
	}
	if !strings.Contains(h.stderr.String(), reason) {
		t.Errorf("stderr = %q, want the reason", h.stderr)
	}
}

func TestBackupCommands(t *testing.T) {
	h := newHarness(t)
	var runs []api.BackupRunRequest
	record := func(w http.ResponseWriter, r *http.Request) {
		var req api.BackupRunRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
		}
		runs = append(runs, req)
		writeJSON(w, api.BackupRunResponse{RequestID: "b-1"})
	}
	h.mux.HandleFunc("POST /v1/backups/run", record)
	h.mux.HandleFunc("POST /v1/backups/check", record)
	h.mux.HandleFunc("GET /v1/backups", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, []api.BackupStatus{{Resource: "shop/db", State: "unverified"}})
	})
	if code := h.run("backup", "run", "shop/db"); code != 0 {
		t.Fatalf("run: exit %d; stderr:\n%s", code, h.stderr)
	}
	if code := h.run("backup", "check", "--full", "shop/media"); code != 0 {
		t.Fatalf("check: exit %d; stderr:\n%s", code, h.stderr)
	}
	want := []api.BackupRunRequest{{App: "shop", Resource: "db"}, {App: "shop", Resource: "media", Full: true}}
	if !slices.Equal(runs, want) {
		t.Errorf("runs = %+v", runs)
	}
	if code := h.run("backup", "run", "shop"); code != 1 {
		t.Errorf("bad target: exit %d, want 1", code)
	}
	h.stdout.Reset()
	if code := h.run("backup", "list"); code != 0 || !strings.Contains(h.stdout.String(), "shop/db") ||
		!strings.Contains(h.stdout.String(), "! unverified") {
		t.Errorf("list: exit %d, stdout = %q", code, h.stdout)
	}
}

func TestServerErrorsPrintedWithPrefix(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadRequest)
		writeJSON(w, api.ErrorBody{Error: "limit must be a non-negative number"})
	})
	if code := h.run("audit"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if got := h.stderr.String(); !strings.HasPrefix(got, "sheerglass: ") || !strings.Contains(got, "limit must be") {
		t.Errorf("stderr = %q", got)
	}
	if code := h.run("nope"); code != 1 || !strings.Contains(h.stderr.String(), "unknown command") {
		t.Errorf("unknown command: exit %d, stderr = %q", code, h.stderr)
	}
}

func TestAuditVerifyBrokenChainFails(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditResponse{Entries: []api.AuditEntry{{Seq: 1, Actor: "owner", Action: "deploy.start", Target: "shop"}}})
	})
	h.mux.HandleFunc("GET /v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditVerifyResponse{Verified: false, FirstBad: 1})
	})
	if code := h.run("audit", "--verify"); code != 1 {
		t.Fatalf("exit %d, want 1", code)
	}
	if !strings.Contains(h.stdout.String(), "deploy.start") || !strings.Contains(h.stderr.String(), "seq 1") {
		t.Errorf("stdout = %q, stderr = %q", h.stdout, h.stderr)
	}
}

// The chain is checked whatever the list does, and a damaged entry is
// marked in the table.
func TestAuditVerifiesWhenTheListFails(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, api.ErrorBody{Error: "list-failed"})
	})
	h.mux.HandleFunc("GET /v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditVerifyResponse{Verified: false, FirstBad: 4})
	})
	if code := h.run("audit", "--verify"); code == 0 || !strings.Contains(h.stderr.String(), "seq 4") || !strings.Contains(h.stderr.String(), "list-failed") {
		t.Errorf("exit %d, stderr = %q", code, h.stderr)
	}
}

func TestAuditMarksADamagedEntry(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditResponse{Entries: []api.AuditEntry{{Seq: 1, Actor: "owner", Action: "deploy.start", Target: "shop", Unreadable: true},
			{Seq: 2, Actor: "owner", Action: "deploy.done", Target: "shop"}}})
	})
	if code := h.run("audit"); code != 0 {
		t.Fatalf("exit %d, stderr = %q", code, h.stderr)
	}
	lines := strings.Split(strings.TrimSpace(h.stdout.String()), "\n")
	if len(lines) != 3 || !strings.Contains(lines[1], "can't be opened") || strings.Contains(lines[2], "can't be opened") {
		t.Errorf("stdout = %q", h.stdout)
	}
}

func TestAuditVerifyCLIUsesEndpoint(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditResponse{Entries: []api.AuditEntry{{Seq: 1, Actor: "owner", Action: "deploy.start", Target: "shop"}}})
	})
	h.mux.HandleFunc("GET /v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditVerifyResponse{Verified: true})
	})
	if code := h.run("audit", "--verify"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "audit chain intact") {
		t.Errorf("stdout = %q", h.stdout)
	}
	got := h.sent()
	if len(got) != 2 || got[0] != "GET /v1/audit" || got[1] != "GET /v1/audit/verify" {
		t.Errorf("requests = %q", got)
	}
}

func TestAuditVerifyFallsBackOnOlderServer(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		ok := false
		if r.URL.Query().Get("verify") == "" {
			writeJSON(w, api.AuditResponse{})
			return
		}
		writeJSON(w, api.AuditResponse{Verified: &ok, FirstBad: 3})
	})
	h.mux.HandleFunc("GET /v1/audit/verify", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		writeJSON(w, api.ErrorBody{Error: "not found"})
	})
	if code := h.run("audit", "--verify"); code != 1 || !strings.Contains(h.stderr.String(), "seq 3") {
		t.Errorf("exit %d, stderr = %q", code, h.stderr)
	}
}

func TestAuditPrintsSource(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/audit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.AuditResponse{Entries: []api.AuditEntry{{Seq: 1, Actor: "owner", Source: "ui", Action: "deploy.start", Target: "shop"}}})
	})
	if code := h.run("audit", "--source", "ui", "--app", "shop"); code != 0 {
		t.Fatalf("exit %d, stderr %q", code, h.stderr)
	}
	out := h.stdout.String()
	if !strings.Contains(out, "SOURCE") || !strings.Contains(out, "ui") || !strings.Contains(out, "deploy.start") {
		t.Errorf("stdout = %q", out)
	}
	if got := h.sent(); got[0] != "GET /v1/audit?app=shop&source=ui" {
		t.Errorf("requests = %q", got)
	}
}

func TestConfigFlagsOverride(t *testing.T) {
	h := newHarness(t)
	h.cli.ConfigPath = filepath.Join(t.TempDir(), "missing.yaml")
	if code := h.run("status"); code != 1 || !strings.Contains(h.stderr.String(), "--server") {
		t.Errorf("no config: exit %d, stderr = %q", code, h.stderr)
	}
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Status{SelfBackup: "SheerGlass state: not backed up off-box"})
	})
	h.stderr.Reset()
	if code := h.run("status", "--server", h.url, "--token-file", h.tokenFile); code != 0 {
		t.Errorf("flags: exit %d, stderr = %q", code, h.stderr)
	}
}

// Warnings follow the self-backup line, each marked "!"; the self-backup
// warning repeats that line, so it is not printed again.
func TestStatusPrintsWarnings(t *testing.T) {
	h := newHarness(t)
	const self = "SheerGlass state: not backed up off-box"
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.Status{
			SelfBackup: self,
			Warnings: []api.Warning{
				{Kind: "self-backup", Message: self},
				{Kind: "backup-failed", Message: "backup of shop/media failed: repo locked"},
				{Kind: "setting-apply", Message: "the Backups settings are saved but could not be applied", Key: "backup.schedule"},
			},
		})
	})
	if code := h.run("status"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	out := h.stdout.String()
	lines := strings.Split(out, "\n")
	want := []string{
		self,
		"! backup of shop/media failed: repo locked",
		"! backup.schedule: the Backups settings are saved but could not be applied",
	}
	if len(lines) < len(want) || !slices.Equal(lines[:len(want)], want) {
		t.Errorf("output starts %q, want %q", lines[:min(len(lines), len(want))], want)
	}
	if n := strings.Count(out, self); n != 1 {
		t.Errorf("the self-backup line appears %d times:\n%s", n, out)
	}
}

func TestRecoveryKeyConfirmCommand(t *testing.T) {
	h := newHarness(t)
	h.mux.HandleFunc("POST /v1/recovery-key/confirm", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	if code := h.run("recovery-key", "confirm"); code != 0 {
		t.Fatalf("exit %d; stderr:\n%s", code, h.stderr)
	}
	if got := h.sent(); !slices.Equal(got, []string{"POST /v1/recovery-key/confirm"}) {
		t.Errorf("requests = %q", got)
	}
	out := h.stdout.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, "recovery key") || !strings.Contains(out, "off this box") {
		t.Errorf("stdout = %q, want a one-line reminder", out)
	}
	for _, args := range [][]string{{"recovery-key"}, {"recovery-key", "bogus"}, {"recovery-key", "confirm", "extra"}} {
		if code := h.run(args...); code != exitUsage && code != exitOther {
			t.Errorf("%v: exit %d, want a refusal", args, code)
		}
	}
	h.stdout.Reset()
	h.run("help")
	if !strings.Contains(h.stdout.String(), "recovery-key confirm") {
		t.Error("usage does not list recovery-key confirm")
	}
}

func TestDeployRecordsTheCommit(t *testing.T) {
	h := newHarness(t)
	h.runner.head = testSHA
	h.runner.porcelain = " M api/main.go\n"
	var got api.DeployRequest
	h.serveDeploy(t, &got, nil, api.DeploymentStatus{ID: "d-1", App: "shop", State: "done"})
	dir := writeSpec(t, shopSpec)
	// --image only: no git build, the commit is still recorded.
	if code := h.run("deploy", "--dir", dir, "--image", "api=r/a@sha256:1", "--image", "web=r/w@sha256:2"); code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	if got.Commit != testSHA+"-dirty" {
		t.Errorf("commit = %q", got.Commit)
	}
	if !strings.Contains(h.stdout.String(), "deployed shop at abc1234-dirty") {
		t.Errorf("stdout = %q", h.stdout)
	}
}

func TestDeployOutsideGitSendsNoCommit(t *testing.T) {
	h := newHarness(t) // not a git repo
	var got api.DeployRequest
	h.serveDeploy(t, &got, nil, api.DeploymentStatus{ID: "d-1", App: "shop", State: "done"})
	dir := writeSpec(t, shopSpec)
	if code := h.run("deploy", "--dir", dir, "--image", "api=r/a@sha256:1", "--image", "web=r/w@sha256:2"); code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	if got.Commit != "" {
		t.Errorf("commit = %q, want none", got.Commit)
	}
	if strings.Contains(h.stdout.String(), "deployed shop at") {
		t.Errorf("stdout = %q", h.stdout)
	}
}

// A server that takes the connection and never answers (a server that can't
// start, behind its socket) doesn't hold status up: after a bounded wait it
// says so plainly, and where to look.
func TestStatusDoesntWaitForever(t *testing.T) {
	was := statusWait
	statusWait = 50 * time.Millisecond
	t.Cleanup(func() { statusWait = was })
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	done := make(chan int)
	go func() { done <- h.run("status") }()
	select {
	case code := <-done:
		if code == 0 || !strings.Contains(h.stderr.String(), "didn't answer") || !strings.Contains(h.stderr.String(), "systemctl status sheerglassd") {
			t.Errorf("exit %d: %s", code, h.stderr)
		}
	case <-time.After(time.Minute):
		t.Fatal("status still waits")
	}
}

// status waits statusWait in all: the audit log's comparison runs within what
// is left of the status's own deadline, not one more of its own. Here the
// deadline is a cancel the proof's handler pulls: status then ends, as the
// comparison's request ends with it.
func TestStatusHasOneDeadline(t *testing.T) {
	was, wasWait := statusDeadline, statusWait
	statusWait = time.Hour
	var end context.CancelCauseFunc
	var made atomic.Int32
	statusDeadline = func(ctx context.Context) (context.Context, context.CancelFunc) {
		made.Add(1)
		ctx, cancel := context.WithCancelCause(ctx)
		end = cancel
		return ctx, func() { cancel(nil) }
	}
	t.Cleanup(func() { statusDeadline, statusWait = was, wasWait })
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
	h.mux.HandleFunc("GET /v1/audit/proof", func(w http.ResponseWriter, r *http.Request) {
		end(errNoAnswer)
		<-r.Context().Done()
	})
	done := make(chan int)
	go func() { done <- h.run("status") }()
	select {
	case <-done:
	case <-time.After(time.Minute):
		t.Fatal("the comparison of the audit log outlived the status's deadline")
	}
	if made.Load() != 1 {
		t.Errorf("%d deadlines", made.Load())
	}
}

// A deployment that waits says why, once, while the CLI waits for it.
func TestDeploySaysWhyItWaits(t *testing.T) {
	h := newHarness(t)
	var got api.DeployRequest
	why := "sg-shop-web: Not applied yet. The node is pulling registry.test/me/shop-web@sha256:1; the deploy goes on once it has it."
	h.serveDeploy(t, &got, nil,
		api.DeploymentStatus{ID: "d-1", App: "shop", State: "running", Error: why},
		api.DeploymentStatus{ID: "d-1", App: "shop", State: "running", Error: why},
		api.DeploymentStatus{ID: "d-1", App: "shop", State: "done"})
	dir := writeSpec(t, shopSpec)
	if code := h.run("deploy", "--dir", dir, "--image", "web=registry.test/me/shop-web@sha256:1", "--image", "api=r/a@sha256:2"); code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	if n := strings.Count(h.stderr.String(), "deployment d-1: "+why+"\n"); n != 1 {
		t.Errorf("stderr says why %d times:\n%s", n, h.stderr)
	}
}
