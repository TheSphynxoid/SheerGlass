package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// okRestic is a restic that always succeeds and records argv and the
// names of its env.
type okRestic struct {
	mu   sync.Mutex
	args [][]string
}

func (r *okRestic) Run(_ context.Context, c backup.Cmd) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.args = append(r.args, c.Args)
	return nil
}

func (r *okRestic) ran(sub string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, a := range r.args {
		if a[0] == sub {
			return true
		}
	}
	return false
}

func (fs *fakeServer) backupResults() []api.BackupResult {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return append([]api.BackupResult(nil), fs.results...)
}

func TestAgentRunsRequestedBackups(t *testing.T) {
	const pw = "r3stic-p4ssword-value"
	as := asg(1, "sg-a-web")
	as.Backups = []model.BackupJob{{Org: "default", App: "a", Resource: "files", Kind: model.BackupVolume,
		Path: "default/a/files", Schedule: "0 3 * * *",
		Targets: []model.BackupTarget{{Name: backup.LocalTarget, Repo: backup.LocalRepo, Password: pw}}}}
	fs := newFakeServer(t, as)
	fs.backupReqs = []api.BackupRequest{{ID: "br-1", App: "a", Resource: "files", Kind: backup.KindBackup}}
	rt := &fakeRuntime{}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), rt)
	a.DataRoot = t.TempDir()
	r := &okRestic{}
	a.EnableBackups(&backup.Restic{Runner: r, DataRoot: a.DataRoot})
	runFor(t, a, func() bool { return len(fs.backupResults()) > 0 })

	res := fs.backupResults()
	if len(res) != 1 || res[0].RequestID != "br-1" || !res[0].OK || res[0].Target != backup.LocalTarget {
		t.Fatalf("results = %+v", res)
	}
	if !r.ran("backup") {
		t.Error("restic backup did not run")
	}
	// Requests are fetched on the poll cycle.
	fs.mu.Lock()
	polls := fs.reqPolls
	fs.mu.Unlock()
	if polls < 1 {
		t.Errorf("backup requests fetched %d times", polls)
	}
	for _, raw := range fs.rawReports() {
		if strings.Contains(raw, pw) {
			t.Errorf("restic password in a report: %s", raw)
		}
	}
}

func (fs *fakeServer) importResults() []api.ImportResult {
	fs.mu.Lock()
	defer fs.mu.Unlock()
	return append([]api.ImportResult(nil), fs.imports...)
}

func TestAgentRunsRequestedImports(t *testing.T) {
	as := asg(1, "sg-a-web")
	as.Backups = []model.BackupJob{{Org: "default", App: "a", Resource: "files", Kind: model.BackupVolume,
		Path: "default/a/files", Schedule: "0 3 * * *", Off: true}}
	src := t.TempDir()
	fs := newFakeServer(t, as)
	fs.backupReqs = []api.BackupRequest{{ID: "im-1", App: "a", Resource: "files", Kind: backup.KindImport,
		Import: &backup.ImportSpec{Kind: backup.ImportVolume, FromPath: src}}}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	a.DataRoot = t.TempDir()
	if err := os.MkdirAll(filepath.Join(a.DataRoot, "volumes", "default", "a", "files"), 0o750); err != nil {
		t.Fatal(err)
	}
	rsync := &okRestic{}
	a.Rsync = rsync
	a.ImportRoots = []string{src}
	a.EnableBackups(&backup.Restic{Runner: &okRestic{}, DataRoot: a.DataRoot})
	runFor(t, a, func() bool { return len(fs.importResults()) > 0 })

	res := fs.importResults()
	if len(res) != 1 || res[0].RequestID != "im-1" || !res[0].OK || res[0].Kind != backup.ImportVolume {
		t.Fatalf("import results = %+v", res)
	}
	if len(rsync.args) != 1 || rsync.args[0][0] != "-aHAX" {
		t.Errorf("rsync argv = %q", rsync.args)
	}
	if len(fs.backupResults()) != 0 {
		t.Errorf("an import reported backup results: %+v", fs.backupResults())
	}
}

func TestRejectedBackupReportsArePermanent(t *testing.T) {
	for status, permanent := range map[int]bool{400: true, 403: true, 404: true, 408: false, 429: false, 500: false, 503: false} {
		err := reportError(&api.Error{Status: status, Message: "x"})
		if got := errors.Is(err, backup.ErrRejected); got != permanent {
			t.Errorf("HTTP %d: rejected = %v, want %v", status, got, permanent)
		}
	}
	if err := reportError(errors.New("connection refused")); errors.Is(err, backup.ErrRejected) {
		t.Error("a network error is permanent")
	}
	if reportError(nil) != nil {
		t.Error("nil error changed")
	}
}

// On a node two organisations share, a job's result names the job's
// organisation: o2's job reports o2, beside o1's.
func TestBackupResultCarriesOrg(t *testing.T) {
	as := asg(1, "sg-a-web")
	tg := []model.BackupTarget{{Name: backup.LocalTarget, Repo: backup.LocalRepo, Password: "pw-one-value"}}
	as.Backups = []model.BackupJob{
		{Org: "o1", App: "a", Resource: "files", Kind: model.BackupVolume, Path: "o1/a/files", Schedule: "0 3 * * *", Targets: tg},
		{Org: "o2", App: "b", Resource: "files", Kind: model.BackupVolume, Path: "o2/b/files", Schedule: "0 3 * * *", Targets: tg},
	}
	fs := newFakeServer(t, as)
	fs.backupReqs = []api.BackupRequest{{ID: "br-2", App: "b", Resource: "files", Kind: backup.KindBackup}}
	a := newTestAgent(t, fs.srv.URL, t.TempDir(), &fakeRuntime{})
	a.DataRoot = t.TempDir()
	a.EnableBackups(&backup.Restic{Runner: &okRestic{}, DataRoot: a.DataRoot})
	runFor(t, a, func() bool { return len(fs.backupResults()) > 0 })
	res := fs.backupResults()
	if len(res) != 1 || res[0].RequestID != "br-2" || res[0].App != "b" || res[0].Org != "o2" {
		t.Fatalf("results = %+v, want br-2 of b with org o2", res)
	}
}

// A server older than a result's org (a box rolled back from A2b) refuses
// it: the result still arrives, without it, and it is not sent again.
func TestAnOlderServerRefusingResultOrgStillGetsResults(t *testing.T) {
	var mu sync.Mutex
	var got []string
	refused := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if strings.Contains(string(b), `"org"`) {
			refused++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: `bad request body: json: unknown field "org"`})
			return
		}
		got = append(got, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	a := newTestAgent(t, srv.URL, t.TempDir(), &fakeRuntime{})
	for range 2 {
		if err := a.reportBackup(context.Background(), backup.Result{Org: "o1", App: "a", Resource: "files", Target: "local", Kind: backup.KindBackup, OK: true}); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || refused != 1 || !a.orgRefused.Load() {
		t.Fatalf("%d results arrived, %d refused, orgRefused %v; want 2, 1, true", len(got), refused, a.orgRefused.Load())
	}
}

// The agent tells the server which backends of its backup targets lack their
// access keys in its environment, by name only, and a server older than the
// field gets the report without it, and not again.
func TestReportNamesBackupKeysMissing(t *testing.T) {
	var mu sync.Mutex
	var got []string
	refused := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/report") {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		got = append(got, string(b))
		if strings.Contains(string(b), `"backup_keys_missing"`) && refused == 0 {
			refused++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(api.ErrorBody{Error: `bad request body: json: unknown field "backup_keys_missing"`})
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	a := newTestAgent(t, srv.URL, t.TempDir(), &fakeRuntime{})
	env := map[string]string{"B2_ACCOUNT_ID": "id", "B2_ACCOUNT_KEY": "s3cr3t-v4lue"}
	a.EnableBackups(&backup.Restic{Runner: &okRestic{}, DataRoot: t.TempDir(), Getenv: func(k string) string { return env[k] }})
	a.current = &model.Assignment{Backups: []model.BackupJob{{Org: "o1", App: "a", Resource: "files", Targets: []model.BackupTarget{
		{Name: "local", Repo: backup.LocalRepo}, {Name: "cloud", Repo: "s3:https://s3.example.com/b"},
		{Name: "other", Repo: "s3:https://s3.example.com/c"}, {Name: "b2", Repo: "b2:bucket:/x"}}}}}
	if m := a.backupKeysMissing(); len(m) != 1 || m[0] != "s3" {
		t.Errorf("missing = %v, want [s3]", m)
	}
	lockedReport(a)
	lockedReport(a)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 3 || !strings.Contains(got[0], `"backup_keys_missing":["s3"]`) || strings.Contains(got[1]+got[2], "backup_keys_missing") ||
		!a.keysRefused || strings.Contains(strings.Join(got, ""), "s3cr3t") {
		t.Fatalf("reports %q, keysRefused %v", got, a.keysRefused)
	}
}
