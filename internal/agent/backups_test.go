package agent

import (
	"context"
	"errors"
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
