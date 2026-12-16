package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

const oldNameMsg = `"storefront" was renamed to "shop" on 2026-12-15. Nothing was done. If you mean that app, use the name "shop"`

// serveOldName answers every request that names storefront as a server does
// after its rename to shop.
func (h *harness) serveOldName() {
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		if strings.Contains(r.RequestURI, "storefront") || r.ContentLength > 0 {
			writeJSON(w, api.ErrorBody{Error: oldNameMsg, Code: api.CodeAppRenamed, RenamedTo: "shop"})
		} else {
			writeJSON(w, api.ErrorBody{Error: "not found", Code: api.CodeUnknownRoute})
		}
	})
}

// onTerminal has the CLI ask on a terminal that answers with in.
func (h *harness) onTerminal(t *testing.T, in string) {
	t.Helper()
	old := stdinIsTerminal
	stdinIsTerminal = func(io.Reader) bool { return true }
	t.Cleanup(func() { stdinIsTerminal = old })
	h.cli.Stdin = strings.NewReader(in)
}

// TestOldNameNamesTheCommand: every command given a former name ends as for
// an app not found (exit 3), says the name now, and names the command for
// it, without the rest of what was typed: it may be a secret.
func TestOldNameNamesTheCommand(t *testing.T) {
	for _, c := range []struct{ args, want string }{
		{"app storefront", "sheerglass app shop"},
		{"logs storefront", "sheerglass logs shop"},
		{"logs -f storefront", "sheerglass logs -f shop"},
		{"logs storefront web -f", "sheerglass logs shop ... (the rest as before)"},
		{"env storefront", "sheerglass env shop"},
		{"env set storefront web.KEY=s3cret-value", "sheerglass env set shop ... (the rest as before)"},
		{"run --env KEY=s3cret-value storefront web -- true", "sheerglass run shop ... (the rest as before)"},
		{"run --env s3cret=value --secret s3cret storefront web -- true", "sheerglass run shop ... (the rest as before)"},
		{"ps --app storefront", "sheerglass ps --app shop"},
		{"ps --app=storefront", "sheerglass ps --app=shop"},
		{"audit --app storefront", "sheerglass audit --app shop"},
		{"backup run storefront/db", "sheerglass backup run shop/db"},
		{"secret list storefront", "sheerglass secret list shop"},
		{"secret set api KEY --from storefront/KEY", "sheerglass secret set api KEY --from shop/KEY"},
		{"redeploy storefront", "sheerglass redeploy shop"},
		{"apps rename storefront other --yes", "sheerglass apps rename shop ... (the rest as before)"},
	} {
		t.Run(c.args, func(t *testing.T) {
			h := newHarness(t)
			h.serveOldName()
			if code := h.run(strings.Fields(c.args)...); code != exitNotFound {
				t.Errorf("exit %d, want %d", code, exitNotFound)
			}
			got := h.stderr.String()
			if !strings.Contains(got, oldNameMsg) || !strings.HasSuffix(strings.TrimSpace(got), "if you mean shop, the command is: "+strings.TrimSpace(c.want)) {
				t.Errorf("stderr %s", got)
			}
			if strings.Contains(got, "s3cret") {
				t.Errorf("what was typed is repeated: %s", got)
			}
		})
	}
	h := newHarness(t)
	h.serveOldName()
	h.run("app", "storefront", "--json")
	var e errorJSON
	if err := json.Unmarshal(h.stderr.Bytes(), &e); err != nil || e.Code != api.CodeAppRenamed || e.RenamedTo != "shop" || e.Exit != exitNotFound {
		t.Errorf("--json: %s (%v)", h.stderr, err)
	}
}

// oldSpec names storefront in its name (quoted, with a comment), and
// elsewhere, with line ends of both kinds.
const oldSpec = "# storefront's spec\r\nservices:\r\n  web:\n    image: ghcr.io/x/storefront:1 # name: storefront\r\n    env:\n      name: storefront\n" +
	"name:   'storefront'   # storefront, the app\r\n"

// TestDeployOffersTheNewName: on a terminal, a deploy under a former name
// changes the name in the file once it was told yes, and nothing else of
// it, then goes on under the name now.
func TestDeployOffersTheNewName(t *testing.T) {
	h := newHarness(t)
	var got api.DeployRequest
	h.serveDeploy(t, &got, nil, api.DeploymentStatus{State: api.DeployDone})
	h.serveOldName()
	h.onTerminal(t, "y\n")
	dir, other := writeSpec(t, oldSpec), writeSpec(t, oldSpec)
	if code := h.run("deploy", "--dir", dir); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	want := strings.Replace(oldSpec, "'storefront'", "'shop'", 1)
	if b, err := os.ReadFile(filepath.Join(dir, SpecFile)); err != nil || string(b) != want {
		t.Errorf("the file is now %q, %v", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(other, SpecFile)); string(b) != oldSpec {
		t.Error("another folder's file was changed")
	}
	if got.Spec != want || got.NewApp {
		t.Errorf("deployed %+v", got)
	}
	for _, s := range []string{oldNameMsg, "change the name in " + filepath.Join(dir, SpecFile) + " to shop, and deploy to shop? [y/N]", "still has to be committed"} {
		if !strings.Contains(h.stdout.String(), s) {
			t.Errorf("stdout lacks %q: %s", s, h.stdout)
		}
	}
}

// TestDeployLeavesTheFile: a no, no terminal, a name that cannot be changed
// in place and a read-only file leave the file and deploy nothing, also
// when there are images to build.
func TestDeployLeavesTheFile(t *testing.T) {
	const anchored = "name: &n storefront\nservices:\n  web:\n    image: x\n    env: {A: *n}\n"
	for _, c := range []struct {
		name, spec, answer, want string
		readOnly                 bool
	}{
		{name: "no", spec: oldSpec, answer: "n\n", want: "cancelled: nothing changed"},
		{name: "no terminal", spec: oldSpec, want: "then deploy again.\nOnly if a second, empty app called \"storefront\" is wanted: sheerglass deploy --new-app\n"},
		{name: "builds", spec: "name: storefront\nservices:\n  web:\n    build: {context: .}\n", want: "To deploy to it, change the name in "},
		{name: "anchored", spec: anchored, answer: "y\n", want: "can't be changed in place, so the file was left as it is; change its name to shop by hand"},
		{name: "read-only", spec: oldSpec, answer: "y\n", want: "was left as it is", readOnly: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.serveOldName()
			if c.answer != "" {
				h.onTerminal(t, c.answer)
			}
			dir := writeSpec(t, c.spec)
			path := filepath.Join(dir, SpecFile)
			if c.readOnly {
				if os.Getuid() == 0 {
					t.Skip("root writes a read-only file")
				}
				if err := os.Chmod(path, 0o400); err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
			}
			if code := h.run("deploy", "--dir", dir); code == 0 || !strings.Contains(h.stderr.String(), c.want) {
				t.Errorf("exit %d: %s", code, h.stderr)
			}
			if b, _ := os.ReadFile(path); string(b) != c.spec {
				t.Errorf("the file is now %q", b)
			}
			for _, r := range h.sent() {
				if strings.HasPrefix(r, "POST") {
					t.Errorf("sent %s", r)
				}
			}
			if len(h.runner.builds) > 0 {
				t.Errorf("ran %+v", h.runner.builds)
			}
		})
	}
}

// TestDeployNewApp: --new-app is sent as new_app, says what it makes, and
// asks for no change of the file; for an app that exists it is refused
// before anything is built.
func TestDeployNewApp(t *testing.T) {
	h := newHarness(t)
	var got api.DeployRequest
	h.mux.HandleFunc("POST /v1/apps/storefront/deploy", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&got)
		writeJSON(w, api.DeployResponse{DeploymentID: "d-1", NewApp: true})
	})
	h.serveOldName()
	h.onTerminal(t, "")
	if code := h.run("deploy", "--dir", writeSpec(t, oldSpec), "--new-app", "--no-wait"); code != 0 || !got.NewApp || got.Spec != oldSpec {
		t.Errorf("exit %d, sent %+v: %s", code, got, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "this makes a new app") {
		t.Errorf("stdout %s", h.stdout)
	}

	h = newHarness(t)
	h.mux.HandleFunc("GET /v1/apps/shop", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.AppDetail{}) })
	code := h.run("deploy", "--dir", writeSpec(t, "name: shop\nservices:\n  web:\n    build: {context: .}\n"), "--new-app")
	if code != exitConflict || !strings.Contains(h.stderr.String(), "there is an app called shop already") || len(h.runner.builds) > 0 {
		t.Errorf("exit %d: %s (ran %+v)", code, h.stderr, h.runner.builds)
	}
}

// TestWhatAnAgentReads is, word for word, what the commands print for a
// former name against a real server: an agent may read nothing else. The
// deploy of a CLI from before this one prints the server's own text.
func TestWhatAnAgentReads(t *testing.T) {
	s := newSignInServer(t, func(o *api.Options) {
		o.Settings = settings.NewHolder(api.DefaultOrg, func(context.Context, string) (*settings.Snapshot, error) {
			return settings.Build(map[string]json.RawMessage{"registry": json.RawMessage(`"registry.test/team"`),
				"domain": json.RawMessage(`"example.test"`)}, nil)
		})
	})
	ctx, owner := context.Background(), api.OwnerActor(api.DefaultOrg, audit.SourceCLI)
	all := allApps(s.st, api.DefaultOrg)
	const spec = "name: storefront\nservices:\n  web:\n    image: nginx:1.27\n"
	if _, err := all.PutSpec(ctx, "storefront", []byte(spec), "d"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.svc.RenameApp(ctx, owner, "storefront", api.RenameRequest{Name: "shop"}); err != nil {
		t.Fatal(err)
	}
	tok, err := s.svc.CreateToken(ctx, owner, api.TokenRequest{Name: "ci", Scopes: []api.Scope{api.ScopeDeploy}, Integration: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.h.tokenFile, []byte(tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := writeSpec(t, spec)
	day := time.Now().UTC().Format(time.DateOnly)
	head := `sheerglass: sheerglassd: 404: "storefront" was renamed to "shop" on ` + day + `. Nothing was done. If you mean that app, use the name "shop"`
	for _, c := range []struct{ args, want string }{
		{"app storefront", head + "\nif you mean shop, the command is: sheerglass app shop\n"},
		{"logs storefront", head + "\nif you mean shop, the command is: sheerglass logs shop\n"},
		{"env storefront", head + "\nif you mean shop, the command is: sheerglass env shop\n"},
		{"deploy --dir " + dir, head + ".\nTo deploy to it, change the name in " + filepath.Join(dir, SpecFile) + ` to "shop" (name: shop; ask first if the project isn't yours), then deploy again.` +
			"\nOnly if a second, empty app called \"storefront\" is wanted: sheerglass deploy --new-app\n"},
	} {
		s.h.stderr.Reset()
		if code := s.h.run(strings.Fields(c.args)...); code != exitNotFound || s.h.stderr.String() != c.want {
			t.Errorf("%s: exit %d\ngot  %s\nwant %s", c.args, code, s.h.stderr, c.want)
		}
	}
	_, err = api.NewClient(s.h.url, tok).Deploy(ctx, "storefront", spec, nil)
	want := `sheerglassd: 404: "storefront" was renamed to "shop" on ` + day + `. Nothing was deployed. To deploy to that app, change the name in sheerglass.yaml to "shop" (name: shop; ask first if the project isn't yours), then deploy again. ` +
		`Only if a second, empty app called "storefront" is wanted, deploy with --new-app (in the API: "new_app": true)`
	if err == nil || err.Error() != want {
		t.Errorf("an older CLI's deploy:\ngot  %v\nwant %s", err, want)
	}
	if as, err := all.Apps(ctx); err != nil || len(as) != 1 || as[0].Name != "shop" {
		t.Errorf("apps %+v, %v", as, err)
	}
}
