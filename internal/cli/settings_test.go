package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// Against a real server: changing the registry's host or user needs the pull
// token again, which the CLI takes from stdin in the same save.
func TestSettingsSetRegistryNeedsThePullTokenAgain(t *testing.T) {
	s := newSignInServer(t, func(o *api.Options) {
		ss := settings.NewStore(o.Vault, o.Audit)
		o.SettingsStore = ss
		o.Settings = settings.NewHolder(api.DefaultOrg, func(ctx context.Context, org string) (*settings.Snapshot, error) {
			return ss.Snapshot(ctx, allApps(o.Store, org))
		})
	})
	secret := s.account(t, "dana", api.RoleAdmin)
	s.loginInput(t, secret)
	if code := s.h.run("login"); code != 0 {
		t.Fatalf("login: %s", s.h.stderr)
	}
	const old, fresh = "pull-t0ken-old-0001", "pull-t0ken-new-0002"
	set := func(stdin string, args ...string) (int, string) {
		s.h.stdout.Reset()
		s.h.stderr.Reset()
		s.h.cli.Stdin = strings.NewReader(stdin)
		code := s.h.run(append([]string{"settings", "set"}, args...)...)
		return code, s.h.stdout.String() + s.h.stderr.String()
	}
	if code, out := set(old+"\n", "registry=ghcr.io/example", "registry.pull_token"); code != 0 {
		t.Fatalf("the first save: %s", out)
	}
	for _, args := range [][]string{
		{"registry=registry.example/team", "registry.username=eve"},
		{"registry.username=eve"},
		{"--dry-run", "registry.username=eve"},
	} {
		if code, out := set("", args...); code == 0 || !strings.Contains(out, "give registry.pull_token in the same save") || strings.Contains(out, old) {
			t.Errorf("%v: exit %d: %s", args, code, out)
		}
	}
	code, out := set(fresh+"\n", "registry=registry.example/team", "registry.username=eve", "registry.pull_token")
	if code != 0 || strings.Contains(out, fresh) {
		t.Errorf("with the token: exit %d: %s", code, out)
	}
	if v, err := s.svc.Setting(context.Background(), api.OwnerActor(api.DefaultOrg, audit.SourceCLI), "registry"); err != nil || string(v.Value) != `"registry.example/team"` {
		t.Errorf("registry = %s, %v", v.Value, err)
	}
}

func testViews() []api.SettingView {
	return []api.SettingView{
		{Key: "ingress.local_port", Group: "ingress", Type: "int", Apply: "live", Source: "default", Default: json.RawMessage(`18080`), Value: json.RawMessage(`18080`)},
		{Key: "ingress.node", Group: "ingress", Type: "string", Apply: "live", Required: true, Source: "default", Default: json.RawMessage(`""`), Value: json.RawMessage(`""`), Example: "box", Explain: "The node that serves ingress."},
		{Key: "ingress.tags", Group: "ingress", Type: "list", Apply: "live", Source: "default", Default: json.RawMessage(`[]`), Value: json.RawMessage(`[]`)},
		{Key: "ingress.labels", Group: "ingress", Type: "map", Apply: "live", Source: "default", Default: json.RawMessage(`{}`), Value: json.RawMessage(`{}`)},
		{Key: "cloudflare.enabled", Group: "cloudflare", Type: "bool", Apply: "live", Source: "default", Default: json.RawMessage(`false`), Value: json.RawMessage(`false`)},
		{Key: "cloudflare.account_id", Group: "cloudflare", Type: "string", Apply: "live", Source: "default", Default: json.RawMessage(`""`), Value: json.RawMessage(`""`)},
		{Key: "cloudflare.api_token", Group: "cloudflare", Type: "secret", Secret: true, Apply: "live", Source: "set", Set: true},
		{Key: "cloudflare.other_secret", Group: "cloudflare", Type: "secret", Secret: true, Apply: "live", Source: "default"},
		{Key: "backup.token", Group: "backup", Type: "secret", Secret: true, Apply: "live", Source: "default"},
		{Key: "weird.thing", Group: "weird", Type: "duration", Apply: "live", Source: "default"},
	}
}

// serveSettings answers GET /v1/settings and records each PUT body.
func serveSettings(t *testing.T, h *harness, ignored []string, bodies *[]string) {
	t.Helper()
	h.mux.HandleFunc("GET /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.SettingsResponse{Settings: testViews(), Ignored: ignored})
	})
	h.mux.HandleFunc("GET /v1/settings/{key}", func(w http.ResponseWriter, r *http.Request) {
		for _, v := range testViews() {
			if v.Key == r.PathValue("key") {
				writeJSON(w, v)
				return
			}
		}
		http.Error(w, `{"error":"unknown setting"}`, http.StatusNotFound)
	})
	h.mux.HandleFunc("PUT /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if bodies != nil {
			*bodies = append(*bodies, string(b))
		}
		writeJSON(w, api.SettingsResult{Group: "ingress", Effects: []string{"Takes effect now."}, Warnings: []string{"careful"}, DryRun: r.URL.Query().Get("dry_run") == "true"})
	})
}

func TestSettingsSetEncodesByType(t *testing.T) {
	h := newHarness(t)
	var bodies []string
	serveSettings(t, h, nil, &bodies)
	if code := h.run("settings", "set", "ingress.local_port=18081", "ingress.node=box",
		"ingress.tags=[\"a\"]", `ingress.labels={"k":"v"}`); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(bodies) != 1 {
		t.Fatalf("PUTs = %d", len(bodies))
	}
	want := `{"values":{"ingress.labels":{"k":"v"},"ingress.local_port":18081,"ingress.node":"box","ingress.tags":["a"]}}`
	var a, b any
	_ = json.Unmarshal([]byte(bodies[0]), &a)
	_ = json.Unmarshal([]byte(want), &b)
	if !jsonEqual(a, b) {
		t.Errorf("body = %s", bodies[0])
	}
	out := h.stdout.String()
	if !strings.Contains(out, "Takes effect now.") || !strings.Contains(out, "! careful") {
		t.Errorf("stdout = %q", out)
	}
	if strings.Contains(out, "dry run") {
		t.Errorf("not a dry run: %q", out)
	}
}

func jsonEqual(a, b any) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

func TestSettingsSetBadValuesAndUnknownType(t *testing.T) {
	for _, args := range [][]string{
		{"settings", "set", "ingress.local_port=abc"},
		{"settings", "set", "cloudflare.enabled=maybe"},
		{"settings", "set", "ingress.tags=notjson"},
		{"settings", "set", "ingress.tags={}"},
		{"settings", "set", "ingress.labels=[]"},
		{"settings", "set", "weird.thing=5s"},
		{"settings", "set", "no.such.key=1"},
		{"settings", "set", "ingress.node"},
		{"settings", "set"},
	} {
		h := newHarness(t)
		var bodies []string
		serveSettings(t, h, nil, &bodies)
		if code := h.run(args...); code != exitUsage && code != exitOther {
			t.Errorf("%q: exit %d, want a refusal", args, code)
		}
		if len(bodies) != 0 {
			t.Errorf("%q: sent a PUT", args)
		}
	}
}

func TestSettingsSetRefusesTwoGroups(t *testing.T) {
	h := newHarness(t)
	var bodies []string
	serveSettings(t, h, nil, &bodies)
	if code := h.run("settings", "set", "ingress.node=box", "cloudflare.enabled=true"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if len(bodies) != 0 {
		t.Error("sent a PUT")
	}
	if !strings.Contains(h.stderr.String(), "one group") {
		t.Errorf("stderr = %q", h.stderr)
	}
}

func TestSettingsSetSecretFromStdin(t *testing.T) {
	h := newHarness(t)
	var bodies []string
	serveSettings(t, h, nil, &bodies)
	h.cli.Stdin = strings.NewReader(secretValue + "\n")
	if code := h.run("settings", "set", "cloudflare.enabled=true", "cloudflare.account_id=acc", "cloudflare.api_token"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(bodies) != 1 {
		t.Fatalf("PUTs = %d", len(bodies))
	}
	var req api.SettingsRequest
	if err := json.Unmarshal([]byte(bodies[0]), &req); err != nil {
		t.Fatal(err)
	}
	if string(req.Values["cloudflare.api_token"]) != `"`+secretValue+`"` ||
		string(req.Values["cloudflare.enabled"]) != "true" || string(req.Values["cloudflare.account_id"]) != `"acc"` {
		t.Errorf("values = %v", req.Values)
	}
	if strings.Contains(h.stdout.String()+h.stderr.String(), secretValue) {
		t.Error("output shows the secret")
	}
}

func TestSettingsSetRefusesSecretOnArgv(t *testing.T) {
	h := newHarness(t)
	var bodies []string
	serveSettings(t, h, nil, &bodies)
	h.cli.Stdin = strings.NewReader("x\n")
	if code := h.run("settings", "set", "cloudflare.api_token="+secretValue); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if len(h.sent()) != 0 || len(bodies) != 0 {
		t.Errorf("sent %q", h.sent())
	}
	want := "cloudflare.api_token is secret: name it without =<value> and pipe the value on stdin"
	if !strings.Contains(h.stderr.String(), want) || strings.Contains(h.stderr.String(), secretValue) {
		t.Errorf("stderr = %q", h.stderr)
	}
}

func TestSettingsSetRefusesTwoBareSecrets(t *testing.T) {
	h := newHarness(t)
	serveSettings(t, h, nil, nil)
	h.cli.Stdin = strings.NewReader("x\n")
	// Two secrets of one group cannot be read from one stdin.
	if code := h.run("settings", "set", "cloudflare.api_token", "cloudflare.other_secret"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(h.stderr.String(), "one secret") {
		t.Errorf("stderr = %q", h.stderr)
	}
}

func TestSettingsReset(t *testing.T) {
	h := newHarness(t)
	var bodies []string
	serveSettings(t, h, nil, &bodies)
	if code := h.run("settings", "reset", "ingress.node", "ingress.local_port"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if len(bodies) != 1 || !strings.Contains(bodies[0], `"ingress.node":null`) || !strings.Contains(bodies[0], `"ingress.local_port":null`) {
		t.Errorf("bodies = %q", bodies)
	}
}

func TestSettingsDryRunPrintsEffects(t *testing.T) {
	h := newHarness(t)
	serveSettings(t, h, nil, nil)
	if code := h.run("settings", "set", "--dry-run", "ingress.node=box"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	sent := h.sent()
	if got := sent[len(sent)-1]; got != "PUT /v1/settings?dry_run=true" {
		t.Errorf("last request = %q", got)
	}
	if !strings.Contains(h.stdout.String(), "Takes effect now.") || !strings.Contains(h.stdout.String(), "dry run") {
		t.Errorf("stdout = %q", h.stdout)
	}
}

func TestSettingsExplain(t *testing.T) {
	h := newHarness(t)
	serveSettings(t, h, nil, nil)
	if code := h.run("settings", "explain", "ingress.node"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	for _, w := range []string{"ingress.node", "ingress", "live", "required", "box", "The node that serves ingress."} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in %q", w, out)
		}
	}
}

func TestSettingsListColumns(t *testing.T) {
	h := newHarness(t)
	serveSettings(t, h, []string{"ingress_node"}, nil)
	if code := h.run("settings", "list"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	out := h.stdout.String()
	lines := strings.Split(out, "\n")
	for _, w := range []string{"KEY", "VALUE", "SOURCE", "APPLY"} {
		if !strings.Contains(lines[0], w) {
			t.Errorf("header %q lacks %s", lines[0], w)
		}
	}
	if !strings.Contains(out, "(required, unset)") {
		t.Errorf("no required marker: %q", out)
	}
	for _, l := range lines {
		if strings.HasPrefix(l, "cloudflare.api_token") && !strings.Contains(l, "set") {
			t.Errorf("secret row = %q", l)
		}
		if strings.HasPrefix(l, "backup.token") && !strings.Contains(l, "unset") {
			t.Errorf("secret row = %q", l)
		}
	}
	if !strings.Contains(out, "ingress_node") || !strings.Contains(out, "sheerglassd.yaml") {
		t.Errorf("no ignored note: %q", out)
	}
}

func TestSettingsGetJSON(t *testing.T) {
	h := newHarness(t)
	serveSettings(t, h, nil, nil)
	if code := h.run("settings", "get", "--json", "ingress.local_port"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), `"key": "ingress.local_port"`) {
		t.Errorf("stdout = %q", h.stdout)
	}
	h.stdout.Reset()
	if code := h.run("settings", "get", "ingress.local_port"); code != 0 || strings.TrimSpace(h.stdout.String()) != "18080" {
		t.Errorf("plain get = %q", h.stdout)
	}
}

func TestSettingsResetRefusesSecret(t *testing.T) {
	h := newHarness(t)
	var bodies []string
	serveSettings(t, h, nil, &bodies)
	if code := h.run("settings", "reset", "cloudflare.api_token"); code != 1 {
		t.Fatalf("exit %d", code)
	}
	if len(bodies) != 0 || !strings.Contains(h.stderr.String(), "settings set cloudflare.api_token") {
		t.Errorf("bodies %q, stderr %q", bodies, h.stderr)
	}
}

func TestSettingsResetRefusesTwoGroupsAndDuplicates(t *testing.T) {
	for _, args := range [][]string{
		{"settings", "reset", "ingress.node", "cloudflare.enabled"},
		{"settings", "reset", "ingress.node", "ingress.node"},
		{"settings", "set", "ingress.node=a", "ingress.node=b"},
	} {
		h := newHarness(t)
		var bodies []string
		serveSettings(t, h, nil, &bodies)
		if code := h.run(args...); code != 1 || len(bodies) != 0 {
			t.Errorf("%q: exit %d, PUTs %d", args, code, len(bodies))
		}
	}
}

func TestSettingsBoolIsStrict(t *testing.T) {
	for _, v := range []string{"1", "t", "TRUE", "yes"} {
		h := newHarness(t)
		var bodies []string
		serveSettings(t, h, nil, &bodies)
		if code := h.run("settings", "set", "cloudflare.enabled="+v); code != 1 || len(bodies) != 0 {
			t.Errorf("%q accepted", v)
		}
	}
}

func TestSettingsUnknownKeyErrorDoesNotEchoValue(t *testing.T) {
	h := newHarness(t)
	serveSettings(t, h, nil, nil)
	if code := h.run("settings", "set", "no.such="+secretValue); code != 1 {
		t.Errorf("exit %d", code)
	}
	if strings.Contains(h.stderr.String(), secretValue) {
		t.Error("echoed the value")
	}
}

func TestSettingsListJSON(t *testing.T) {
	h := newHarness(t)
	serveSettings(t, h, []string{"x"}, nil)
	if code := h.run("settings", "list", "--json"); code != 0 {
		t.Fatalf("exit %d", code)
	}
	var r api.SettingsResponse
	if err := json.Unmarshal(h.stdout.Bytes(), &r); err != nil || len(r.Settings) != len(testViews()) || len(r.Ignored) != 1 {
		t.Errorf("err %v, resp %+v", err, r)
	}
}

// --accept-stop=<domain>,... sends accept_stop with the domains a dry run
// showed, which a save that stops the app domains the box serves itself
// needs, for settings set and settings reset alike; without it the body has
// none; a dry run prints the domains that would stop and the flag that
// accepts them.
func TestSettingsSetAcceptStop(t *testing.T) {
	h := newHarness(t)
	var bodies []string
	serveSettings(t, h, nil, &bodies)
	if code := h.run("settings", "set", "--accept-stop=shop.example.test,blog.example.test", "ingress.node=box"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if code := h.run("settings", "set", "ingress.node=box"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if code := h.run("settings", "reset", "--accept-stop", "shop.example.test", "ingress.node"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	want := `"accept_stop":["shop.example.test","blog.example.test"]`
	if len(bodies) != 3 || !strings.Contains(bodies[0], want) || strings.Contains(bodies[1], "accept_stop") ||
		!strings.Contains(bodies[2], `"accept_stop":["shop.example.test"]`) {
		t.Errorf("bodies %q, want accept_stop in the first and the third", bodies)
	}
	h2 := newHarness(t)
	h2.mux.HandleFunc("GET /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.SettingsResponse{Settings: testViews()})
	})
	h2.mux.HandleFunc("PUT /v1/settings", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.SettingsResult{Group: "ingress", DryRun: true, Stops: []string{"blog.example.test", "shop.example.test"}})
	})
	if code := h2.run("settings", "set", "--dry-run", "ingress.node=box"); code != 0 {
		t.Fatalf("exit %d: %s", code, h2.stderr)
	}
	if out := h2.stdout.String(); !strings.Contains(out, "--accept-stop=blog.example.test,shop.example.test") {
		t.Errorf("the dry run says %q, want the flag that accepts both", out)
	}
}
