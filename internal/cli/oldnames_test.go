package cli

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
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
	to := "shop"
	h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		if strings.Contains(r.RequestURI, "storefront") || r.ContentLength > 0 {
			writeJSON(w, api.ErrorBody{Error: oldNameMsg, Code: api.CodeNotFound, RenamedTo: &to})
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
		{"logs -f storefront", "sheerglass logs shop ... (the rest as before)"},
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
	if err := json.Unmarshal(h.stderr.Bytes(), &e); err != nil || e.Code != api.CodeNotFound || e.RenamedTo == nil || *e.RenamedTo != "shop" || e.Exit != exitNotFound {
		t.Errorf("--json: %s (%v)", h.stderr, err)
	}
}

// TestOldNameElsewhere: a word that looks like the former name but names
// something else is never replaced, and a deploy names no command.
func TestOldNameElsewhere(t *testing.T) {
	old := &api.Error{Status: http.StatusNotFound, Code: api.CodeNotFound, Message: oldNameMsg, OldName: true, RenamedTo: "shop"}
	for _, c := range []struct{ args, want string }{
		{"logs storefront storefront", "sheerglass logs shop ... (the rest as before)"},
		{"logs --server storefront storefront", "sheerglass logs shop ... (the rest as before)"},
		{"logs --server=storefront storefront", "sheerglass logs shop ... (the rest as before)"},
		{"logs other storefront", ""},
		{"ps --node storefront --app storefront", "sheerglass ps --app shop ... (the rest as before)"},
		{"ps --node storefront", ""},
		{"members set storefront viewer --app storefront", "sheerglass members set storefront viewer --app shop"},
		{"backup restore blog/db --from storefront", ""},
		{"secret set storefront/x KEY --from storefront/KEY", "sheerglass secret set shop/x ... (the rest as before)"},
		{"run blog storefront -- storefront", ""},
	} {
		h := newHarness(t)
		h.serveOldName()
		h.run(strings.Fields(c.args)...)
		if got := h.cli.commandNow(old); got != c.want {
			t.Errorf("%s: %q, want %q", c.args, got, c.want)
		}
	}
	// The command's own word: an app that was called logs.
	h := newHarness(t)
	h.serveOldName()
	h.run("logs", "logs")
	old.Message = strings.Replace(oldNameMsg, "storefront", "logs", 1)
	if got := h.cli.commandNow(old); got != "sheerglass logs shop" {
		t.Errorf("logs logs: %q", got)
	}
	// A folder called like the app.
	dir := filepath.Join(t.TempDir(), "storefront")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, SpecFile), []byte(oldSpec), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(filepath.Dir(dir))
	for _, args := range [][]string{{"--dir", "storefront"}, {"--dir=storefront"}, {"--dir", "storefront/"}} {
		h := newHarness(t)
		h.serveOldName()
		if code := h.run(append([]string{"deploy"}, args...)...); code != exitNotFound || strings.Contains(h.stderr.String(), "the command is") ||
			!strings.HasSuffix(h.stderr.String(), "is wanted: the same command with --new-app\n") {
			t.Errorf("deploy %v: exit %d: %s", args, code, h.stderr)
		}
	}
}

// oldSpec names storefront in its name and elsewhere.
const oldSpec = "name: storefront # the app\nservices:\n  web:\n    image: ghcr.io/x/storefront:1\n"

// TestDeployRefusedBeforeItBuilds: a deploy under a former name ends before
// anything is built or sent, on a terminal too, and leaves the file alone.
// When the app meant can't be told, it says so as the server does.
func TestDeployRefusedBeforeItBuilds(t *testing.T) {
	const built = "name: storefront\nservices:\n  web:\n    build: {context: .}\n"
	for _, c := range []struct{ name, to, want string }{
		{"one app", "shop", ` to "shop" (name: shop; ask first if the project isn't yours), then deploy again.` + "\nOnly if a second, empty app"},
		{"several", "", "use the name \"shop\".\nOnly if a second, empty app"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				writeJSON(w, api.ErrorBody{Error: oldNameMsg, Code: api.CodeNotFound, RenamedTo: &c.to})
			})
			h.onTerminal(t, "y\n")
			dir := writeSpec(t, built)
			if code := h.run("deploy", "--dir", dir); code != exitNotFound || !strings.Contains(h.stderr.String(), c.want) {
				t.Errorf("exit %d: %s", code, h.stderr)
			}
			if b, _ := os.ReadFile(filepath.Join(dir, SpecFile)); string(b) != built {
				t.Errorf("the file is now %q", b)
			}
			if len(h.runner.builds) > 0 || slices.ContainsFunc(h.sent(), func(r string) bool { return strings.HasPrefix(r, "POST") }) {
				t.Errorf("ran %+v, sent %v", h.runner.builds, h.sent())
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
			"\nOnly if a second, empty app called \"storefront\" is wanted: the same command with --new-app\n"},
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

// byteReader hands out one byte at a time, as a terminal does a line: the
// command's second question finds its own answer.
type byteReader struct{ r io.Reader }

func (b byteReader) Read(p []byte) (int, error) { return b.r.Read(p[:min(len(p), 1)]) }

// TestRenameTakesTheProjectAlong: a rename, and a move with a new name, in a
// folder whose spec has the old name, change it once told yes or with --yes;
// --keep-spec, a no, another app's spec and none leave the folder and say
// what is left to do. The command succeeds either way: the app is renamed.
func TestRenameTakesTheProjectAlong(t *testing.T) {
	const spec = "name: \"galerie\" # galerie\r\nservices:\n  web:\n    image: galerie\n"
	changed := strings.Replace(spec, `"galerie"`, `"perline"`, 1)
	other := strings.Replace(spec, `"galerie"`, "blog", 1)
	rename, move := "apps rename galerie perline", "apps move galerie --to acme --name perline"
	for _, c := range []struct{ name, args, answers, spec, want, says string }{
		{"--yes", rename + " --yes", "", spec, changed, "still has to be committed"},
		{"asked", rename, "y\ny\n", spec, changed, "still has to be committed"},
		{"told no", rename, "y\nn\n", spec, spec, "left to do"},
		{"--keep-spec", rename + " --yes --keep-spec", "", spec, spec, "left to do"},
		{"another app's", rename + " --yes", "", other, other, "left to do"},
		{"no spec", rename + " --yes", "", "", "", "left to do"},
		{"move", move + " --yes", "", spec, changed, "still has to be committed"},
		{"move --json", move + " --yes --json", "", spec, changed, "still has to be committed"},
		{"move --keep-spec", move + " --yes --keep-spec", "", spec, spec, "left to do"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			var posted []api.MoveRequest
			var renamed []string
			serveMove(t, h, &posted, &renamed)
			dir := t.TempDir()
			if c.spec != "" {
				dir = writeSpec(t, c.spec)
			}
			t.Chdir(dir)
			if c.answers != "" {
				h.onTerminal(t, "")
				h.cli.Stdin = byteReader{strings.NewReader(c.answers)}
			}
			if code := h.run(strings.Fields(c.args)...); code != 0 {
				t.Fatalf("exit %d: %s", code, h.stderr)
			}
			if b, _ := os.ReadFile(SpecFile); string(b) != c.want {
				t.Errorf("the file is now %q", b)
			}
			out := h.stdout.String()
			if strings.Contains(c.args, "--json") {
				var res api.MoveResult
				if err := json.Unmarshal([]byte(out), &res); err != nil {
					t.Errorf("stdout is not the result alone: %s", out)
				}
				out = h.stderr.String()
			}
			if !strings.Contains(out, c.says) {
				t.Errorf("output lacks %q: %s", c.says, out)
			}
		})
	}
}
