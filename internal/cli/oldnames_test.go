package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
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
		{"apps remove storefront", "sheerglass apps remove shop"},
		{"apps remove storefront --yes", "sheerglass apps remove shop ... (the rest as before)"},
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
// anything is built or sent without a terminal, on a "no", and when the app
// meant can't be told (then there is no question), and leaves the file alone.
func TestDeployRefusedBeforeItBuilds(t *testing.T) {
	const built = "name: storefront\nservices:\n  web:\n    build: {context: .}\n"
	for _, c := range []struct{ name, to, answer, want string }{
		{"told no", "shop", "n\n", "cancelled: nothing changed"},
		{"one app", "shop", "", ` to "shop" (name: shop; ask first if the project isn't yours), then deploy again.` + "\nOnly if a second, empty app"},
		{"several", "", "y\n", "use the name \"shop\".\nOnly if a second, empty app"},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHarness(t)
			h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusNotFound)
				writeJSON(w, api.ErrorBody{Error: oldNameMsg, Code: api.CodeNotFound, RenamedTo: &c.to})
			})
			if c.answer != "" {
				h.onTerminal(t, c.answer)
			}
			dir := writeSpec(t, built)
			if code := h.run("deploy", "--dir", dir); code == 0 || !strings.Contains(h.stderr.String(), c.want) {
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

// TestRemoveUnderAnOldName: apps remove under a former name stops at the
// plan, which names the app now, and asks for no removal, --yes or not.
func TestRemoveUnderAnOldName(t *testing.T) {
	for _, args := range [][]string{{"apps", "remove", "storefront"}, {"apps", "remove", "storefront", "--yes"}} {
		h := newHarness(t)
		var removals int
		to := "shop"
		h.mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodPost {
				removals++
			}
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, api.ErrorBody{Error: oldNameMsg, Code: api.CodeNotFound, RenamedTo: &to})
		})
		if code := h.run(args...); code != exitNotFound || removals != 0 || !strings.Contains(h.stderr.String(), "the command is: sheerglass apps remove shop") {
			t.Errorf("%v: exit %d, %d removals, stderr %s", args, code, removals, h.stderr)
		}
	}
}

// byteReader hands out one byte at a time, as a terminal does a line: the
// command's second question finds its own answer.
type byteReader struct{ r io.Reader }

func (b byteReader) Read(p []byte) (int, error) { return b.r.Read(p[:min(len(p), 1)]) }

// TestRenameTakesTheProjectAlong: a rename in a folder whose spec has the old
// name changes it once told yes on a terminal or with --update-spec. --yes
// alone, a no, another app's spec and none leave the folder and say what is
// left to do. A move never changes it: this session is still signed in to the
// organisation the app left, where the new name would make a second app. The
// command succeeds either way.
func TestRenameTakesTheProjectAlong(t *testing.T) {
	const spec = "name: \"galerie\" # galerie\r\nservices:\n  web:\n    image: galerie\n"
	changed := strings.Replace(spec, `"galerie"`, `"perline"`, 1)
	other := strings.Replace(spec, `"galerie"`, "blog", 1)
	rename, move := "apps rename galerie perline", "apps move galerie --to acme --name perline"
	const moved = "left to do: run sheerglass org use acme first, then change name: in the project's sheerglass.yaml to perline and commit it; until then a deploy of this project does not reach the app"
	const done, left = "still has to be committed", "left to do: change the name in the project's sheerglass.yaml to perline (name: perline) and commit it; a deploy under galerie does not reach this app, and may reach another one"
	for _, c := range []struct{ name, args, answers, spec, want, says string }{
		{"--yes", rename + " --yes", "", spec, spec, left},
		{"--yes on a terminal", rename + " --yes", "y\ny\n", spec, spec, left},
		{"--update-spec", rename + " --yes --update-spec", "", spec, changed, done},
		{"asked", rename, "y\ny\n", spec, changed, done},
		{"asked once", rename + " --update-spec", "y\n", spec, changed, done},
		{"told no", rename, "y\nn\n", spec, spec, left},
		{"another app's", rename + " --yes --update-spec", "", other, other, left},
		{"no spec", rename + " --yes --update-spec", "", "", "", left},
		{"move --yes", move + " --yes", "", spec, spec, moved},
		{"move asked", move, "y\ny\n", spec, spec, moved},
		{"move --json", move + " --yes --json", "", spec, spec, moved},
		{"move, another app's", move + " --yes", "", other, other, moved},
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
			if c.name == "asked" && !strings.Contains(out, "The app was renamed on "+h.url+", in one organisation only") {
				t.Errorf("the question does not name the server: %s", out)
			}
		})
	}
}

// TestRenameWarnsOfAFormerName: before it asks, and from the answer.
func TestRenameWarnsOfAFormerName(t *testing.T) {
	for now, warns := range map[string]bool{"shop": true, "blog": false} { // blog: renamed back
		h := newHarness(t)
		h.mux.HandleFunc("GET /v1/apps/storefront", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, api.ErrorBody{Error: oldNameMsg, Code: api.CodeNotFound, RenamedTo: &now})
		})
		h.onTerminal(t, "n\n")
		h.run("apps", "rename", "blog", "storefront")
		if got := strings.Contains(h.stdout.String(), "warning: storefront was another app's name before"); got != warns {
			t.Errorf("a former name of %s: warned %t: %s", now, got, h.stdout)
		}
	}
	h := newHarness(t)
	h.mux.HandleFunc("POST /v1/apps/blog/rename", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, api.RenameResult{From: "blog", To: "storefront", Warning: "mind the other project"})
	})
	h.mux.HandleFunc("GET /v1/apps/storefront", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.AppDetail{}) })
	t.Chdir(t.TempDir())
	if code := h.run("apps", "rename", "blog", "storefront", "--yes"); code != 0 || !strings.Contains(h.stdout.String(), "warning: mind the other project\n") {
		t.Errorf("exit %d: %s%s", code, h.stdout, h.stderr)
	}
}

// oldSpecCRLF names storefront in its name (quoted, with a comment), and
// elsewhere, with line ends of both kinds.
const oldSpecCRLF = "# storefront's spec\r\nservices:\r\n  web:\n    image: ghcr.io/x/storefront:1 # name: storefront\r\n    env:\n      name: storefront\n" +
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
	dir, other := writeSpec(t, oldSpecCRLF), writeSpec(t, oldSpecCRLF)
	if code := h.run("deploy", "--dir", dir); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	want := strings.Replace(oldSpecCRLF, "'storefront'", "'shop'", 1)
	if b, err := os.ReadFile(filepath.Join(dir, SpecFile)); err != nil || string(b) != want {
		t.Errorf("the file is now %q, %v", b, err)
	}
	if b, _ := os.ReadFile(filepath.Join(other, SpecFile)); string(b) != oldSpecCRLF {
		t.Error("another folder's file was changed")
	}
	if got.Spec != want || got.NewApp {
		t.Errorf("deployed %+v", got)
	}
	for _, s := range []string{oldNameMsg, "The app was renamed on " + h.url + ", in one organisation only: if the project is also deployed elsewhere as storefront, leave it. " +
		"Change the name in " + filepath.Join(dir, SpecFile) + " to shop, and deploy to shop? [y/N]", "still has to be committed"} {
		if !strings.Contains(h.stdout.String(), s) {
			t.Errorf("stdout lacks %q: %s", s, h.stdout)
		}
	}
}

// TestSpecTempFile: the new file is written beside the spec, as
// .sheerglass-tmp-*, a name the docs tell what to do with, and nothing of it
// is left.
func TestSpecTempFile(t *testing.T) {
	dir := writeSpec(t, oldSpec)
	path := filepath.Join(dir, SpecFile)
	var tried string
	renameSpec = func(from, to string) error { tried = from; return os.Rename(from, to) }
	t.Cleanup(func() { renameSpec = os.Rename })
	if _, err := changeSpecName(io.Discard, path, []byte(oldSpec), "shop"); err != nil {
		t.Fatal(err)
	}
	// The spec's folder is the one its links lead to: the temporary folder
	// is a link on macOS (/var is /private/var) and a short name on Windows
	// (RUNNER~1), so the same folder may be named otherwise.
	folder, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if in, err := os.Stat(filepath.Dir(tried)); err != nil || !os.SameFile(in, folder) || !strings.HasPrefix(filepath.Base(tried), ".sheerglass-tmp-") {
		t.Errorf("written as %s, not beside %s (%v)", tried, dir, err)
	}
	if b, _ := os.ReadFile(path); string(b) != strings.Replace(oldSpec, "storefront", "shop", 1) {
		t.Errorf("the file is now %q", b)
	}
	if _, err := os.Stat(tried); err == nil {
		t.Errorf("left behind: %s", tried)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, ".sheerglass-tmp-*")); len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// TestSpecKeepsTheFoldersRules: the replaced file has what its folder gives
// a new file: on Windows the folder's inherited access entries, elsewhere the
// group of a setgid folder.
func TestSpecKeepsTheFoldersRules(t *testing.T) {
	dir := t.TempDir()
	if runtime.GOOS == "windows" {
		// Everyone (S-1-1-0) may read what is made in the folder.
		if out, err := exec.Command("icacls", dir, "/grant", "*S-1-1-0:(OI)(CI)(R)").CombinedOutput(); err != nil {
			t.Skipf("icacls: %v %s", err, out)
		}
	} else {
		gid := secondGroup(t)
		// os.Chmod sets setgid from os.ModeSetgid, not from 0o2000.
		if err := errors.Join(os.Chown(dir, -1, gid), os.Chmod(dir, os.ModeSetgid|0o770)); err != nil {
			t.Skip("the folder's group can't be set: ", err)
		}
		if info, err := os.Stat(dir); err != nil || info.Mode()&os.ModeSetgid == 0 {
			t.Skip("the folder can't be setgid here")
		}
	}
	path := filepath.Join(dir, SpecFile)
	if err := os.WriteFile(path, []byte(oldSpec), 0o640); err != nil {
		t.Fatal(err)
	}
	rules := func() string {
		t.Helper()
		if runtime.GOOS == "windows" {
			out, err := exec.Command("icacls", path).CombinedOutput()
			if err != nil {
				t.Fatalf("icacls: %v", err)
			}
			// The file's own path, the first word, differs from no other line.
			return strings.Join(strings.Fields(string(out))[1:], " ")
		}
		return ""
	}
	before := rules()
	if runtime.GOOS == "windows" && !strings.Contains(before, ":(I)(R)") {
		t.Skipf("the folder's entry is not inherited here: %s", before)
	}
	if runtime.GOOS != "windows" && groupOf(t, path) != groupOf(t, dir) {
		t.Fatalf("the setgid folder gave a new file the group %d, not its own %d", groupOf(t, path), groupOf(t, dir))
	}
	if _, err := changeSpecName(io.Discard, path, []byte(oldSpec), "shop"); err != nil {
		t.Fatal(err)
	}
	if after := rules(); runtime.GOOS == "windows" && after != before {
		t.Errorf("access entries\nnow %s\nwas %s", after, before)
	}
	if runtime.GOOS != "windows" && groupOf(t, path) != groupOf(t, dir) {
		t.Errorf("the file's group is %d, the folder's %d", groupOf(t, path), groupOf(t, dir))
	}
}

// TestSpecKeepsItsGroup: a spec given a group by hand, in a folder with no
// rule of its own, keeps that group, which its group bits are meant for.
func TestSpecKeepsItsGroup(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no groups on Windows")
	}
	dir := t.TempDir()
	path := filepath.Join(dir, SpecFile)
	if err := os.WriteFile(path, []byte(oldSpec), 0o640); err != nil {
		t.Fatal(err)
	}
	gid := secondGroup(t)
	if err := os.Chown(path, -1, gid); err != nil {
		t.Skip("the file's group can't be set: ", err)
	}
	if groupOf(t, dir) == uint64(gid) {
		t.Skip("the folder has that group already")
	}
	if _, err := changeSpecName(io.Discard, path, []byte(oldSpec), "shop"); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != strings.Replace(oldSpec, "storefront", "shop", 1) {
		t.Errorf("the file is now %q", b)
	}
	if got := groupOf(t, path); got != uint64(gid) {
		t.Errorf("the file's group is %d, was %d", got, gid)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o640 {
		t.Errorf("the file's mode is %v, %v", info.Mode(), err)
	}
}

// secondGroup is a group of this process besides its own, or skips the test.
func secondGroup(t *testing.T) int {
	t.Helper()
	gs, _ := os.Getgroups()
	for _, g := range gs {
		if g != os.Getgid() {
			return g
		}
	}
	t.Skip("no second group")
	return -1
}

// groupOf is the group of the file at path (not on Windows).
func groupOf(t *testing.T, path string) uint64 {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return reflect.ValueOf(info.Sys()).Elem().FieldByName("Gid").Uint()
}

// TestChangeSpecName: the file is replaced whole, with its permissions, or
// left as it is with a hint; nothing else is left in its folder.
func TestChangeSpecName(t *testing.T) {
	const anchored = "name: &n storefront\nservices:\n  web:\n    image: x\n    env: {A: *n}\n"
	changed := strings.Replace(oldSpec, "storefront", "shop", 1)
	link := func(t *testing.T, target, at string) {
		if err := os.Symlink(target, at); err != nil {
			t.Skip("no symbolic links here: ", err)
		}
	}
	for _, c := range []struct {
		name, spec, want, says string
		prepare                func(t *testing.T, path string)
	}{
		{name: "plain", spec: oldSpec, want: changed},
		{name: "byte order mark", spec: "\xef\xbb\xbf" + oldSpec, want: "\xef\xbb\xbf" + changed},
		{name: "permissions", spec: oldSpec, want: changed, prepare: func(t *testing.T, path string) {
			if err := os.Chmod(path, 0o640); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "anchored", spec: anchored, want: anchored, says: "can't be changed in place, so the file was left as it is"},
		{name: "changed meanwhile", spec: oldSpec, want: oldSpec + "# more\n", says: "was left as it is: it changed meanwhile", prepare: func(t *testing.T, path string) {
			if err := os.WriteFile(path, []byte(oldSpec+"# more\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}},
		{name: "read-only", spec: oldSpec, want: oldSpec, says: "was left as it is", prepare: func(t *testing.T, path string) {
			if os.Getuid() == 0 {
				t.Skip("root writes a read-only file")
			}
			if err := os.Chmod(path, 0o400); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(path, 0o600) })
		}},
		{name: "link inside", spec: oldSpec, want: changed, prepare: func(t *testing.T, path string) {
			sub := filepath.Join(filepath.Dir(path), "deploy")
			if err := errors.Join(os.Mkdir(sub, 0o700), os.Rename(path, filepath.Join(sub, "app.yaml"))); err != nil {
				t.Fatal(err)
			}
			link(t, filepath.Join("deploy", "app.yaml"), path)
		}},
		{name: "link outside", spec: oldSpec, want: oldSpec, says: "it is a link to a file outside the project's folder", prepare: func(t *testing.T, path string) {
			out := filepath.Join(t.TempDir(), "app.yaml")
			if err := errors.Join(os.WriteFile(out, []byte(oldSpec), 0o600), os.Remove(path)); err != nil {
				t.Fatal(err)
			}
			link(t, out, path)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := writeSpec(t, c.spec)
			path := filepath.Join(dir, SpecFile)
			if c.prepare != nil {
				c.prepare(t, path)
			}
			before, err := os.Lstat(path)
			if err != nil {
				t.Fatal(err)
			}
			entries, _ := os.ReadDir(dir)
			out, err := changeSpecName(io.Discard, path, []byte(c.spec), "shop")
			if c.says == "" && (err != nil || string(out) != c.want) {
				t.Errorf("%q, %v", out, err)
			}
			if c.says != "" && (err == nil || !strings.Contains(err.Error(), c.says) || !strings.HasSuffix(err.Error(), "; change its name to shop by hand (name: shop)")) {
				t.Errorf("%v", err)
			}
			if b, _ := os.ReadFile(path); string(b) != c.want {
				t.Errorf("the file is now %q", b)
			}
			after, err := os.Lstat(path)
			if err != nil || after.Mode() != before.Mode() {
				t.Errorf("mode %v, was %v, %v", after.Mode(), before.Mode(), err)
			}
			if now, _ := os.ReadDir(dir); len(now) != len(entries) {
				t.Errorf("left in the folder: %v", now)
			}
		})
	}
}
