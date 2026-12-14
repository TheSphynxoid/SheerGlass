//go:build docker

package docker

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/pkg/stdcopy"
	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

const (
	pgImage     = "postgres:17-alpine"
	pgSentinel  = "S0URCE-pg-p4ss-must-not-leak"
	exportCount = "SELECT count(*) FROM items"
)

// source starts an unmanaged postgres container (only the test label, so
// cleanup finds it; no "sg-" name) holding table items with three rows,
// empty table notes and sequence s, and waits until it answers. It is the stand-in for a
// hand-run database such as galerie-postgres-1.
func (e *env) source() string {
	e.t.Helper()
	if _, err := e.d.ensureImage(e.ctx, pgImage, ""); err != nil {
		e.t.Fatal(err)
	}
	name := "sgtest-src-" + e.id
	cfg := &container.Config{Image: pgImage, Labels: map[string]string{testLabel: e.id},
		Env: []string{"POSTGRES_USER=galerie", "POSTGRES_DB=galerie", "POSTGRES_PASSWORD=" + pgSentinel}}
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name, Config: cfg, HostConfig: &container.HostConfig{}})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		e.t.Fatal(err)
	}
	// The test writes its fixture with a plain exec of its own: ExportFrom
	// cannot write.
	setup := "CREATE TABLE items(id int); INSERT INTO items VALUES (1),(2),(3); CREATE TABLE notes(t text); CREATE SEQUENCE s;"
	deadline := time.Now().Add(90 * time.Second)
	for {
		code, out := e.rawExec(r.ID, []string{"psql", "-v", "ON_ERROR_STOP=1", "-U", "galerie", "-d", "galerie", "-c", setup})
		if code == 0 {
			break
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("source postgres not ready: exit %d: %s", code, out)
		}
		time.Sleep(time.Second)
	}
	return name
}

// rawExec runs cmd in the test's own container with the Docker client.
func (e *env) rawExec(id string, cmd []string) (int, string) {
	e.t.Helper()
	ex, err := e.d.cli.ExecCreate(e.ctx, id, client.ExecCreateOptions{Cmd: cmd, AttachStdout: true, AttachStderr: true})
	if err != nil {
		e.t.Fatal(err)
	}
	att, err := e.d.cli.ExecAttach(e.ctx, ex.ID, client.ExecAttachOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	var out bytes.Buffer
	_, _ = stdcopy.StdCopy(&out, &out, att.Reader)
	att.Close()
	st, err := e.d.cli.ExecInspect(e.ctx, ex.ID, client.ExecInspectOptions{})
	if err != nil {
		e.t.Fatal(err)
	}
	return st.ExitCode, out.String()
}

func psqlQuery(q string) []string {
	return []string{"psql", "-X", "-q", "-A", "-t", "-U", "galerie", "-d", "galerie", "-c", q}
}

func TestExportFromReadsUnmanagedSource(t *testing.T) {
	e := newEnv(t)
	src := e.source()
	before := e.inspect(src)

	var dump bytes.Buffer
	if err := e.d.ExportFrom(e.ctx, src, []string{"pg_dump", "-Fc", "-U", "galerie", "galerie"}, &dump); err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(dump.Bytes(), []byte("PGDMP")) {
		t.Errorf("pg_dump -Fc output starts %q, want a custom-format archive", dump.Bytes()[:min(16, dump.Len())])
	}
	var out bytes.Buffer
	if err := e.d.ExportFrom(e.ctx, src, psqlQuery(exportCount), &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "3" {
		t.Errorf("count = %q, want 3", got)
	}

	// Every transaction is read-only: nextval writes, so it fails.
	err := e.d.ExportFrom(e.ctx, src, psqlQuery("SELECT nextval('s')"), io.Discard)
	if err == nil {
		t.Error("a writing SELECT succeeded through ExportFrom")
	} else if strings.Contains(err.Error(), pgSentinel) {
		t.Errorf("error carries the source's env: %v", err)
	}
	if code, o := e.rawExec(src, []string{"psql", "-X", "-A", "-t", "-U", "galerie", "-d", "galerie", "-c", "SELECT last_value, is_called FROM s"}); code != 0 || strings.TrimSpace(o) != "1|f" {
		t.Errorf("sequence changed through ExportFrom: exit %d %q", code, o)
	}

	// Commands other than pg_dump and psql never run.
	for _, cmd := range [][]string{{"sh", "-c", "touch /tmp/pwned"}, {"psql", "-U", "galerie", "-d", "galerie", "-c", `\! touch /tmp/pwned`}} {
		err := e.d.ExportFrom(e.ctx, src, cmd, io.Discard)
		if err == nil {
			t.Errorf("%q ran", cmd)
		} else if strings.Contains(err.Error(), pgSentinel) {
			t.Errorf("error carries the source's env: %v", err)
		}
	}
	if code, _ := e.rawExec(src, []string{"test", "-e", "/tmp/pwned"}); code == 0 {
		t.Error("a refused command ran in the source")
	}

	// The source is untouched: still running, never restarted.
	after := e.inspect(src)
	if !after.State.Running || after.State.StartedAt != before.State.StartedAt || after.RestartCount != before.RestartCount {
		t.Errorf("source state changed: before %+v after %+v", before.State, after.State)
	}
}

func TestExportFromRefusesManagedSource(t *testing.T) {
	e := newEnv(t)
	cmd := psqlQuery("SELECT 1")

	// A managed container (sg- name and labels).
	web := e.web("h1")
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{web}}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.ExportFrom(e.ctx, web.Name, cmd, io.Discard); err == nil || !strings.Contains(err.Error(), "managed") {
		t.Errorf("export from managed %s: %v", web.Name, err)
	}
	// Its id instead of its name.
	if err := e.d.ExportFrom(e.ctx, e.inspect(web.Name).ID, cmd, io.Discard); err == nil {
		t.Error("export from a managed container by id succeeded")
	}

	// An unmanaged container whose name starts with sg-.
	plain := e.name("hand")
	e.unlabeled(plain)
	if err := e.d.ExportFrom(e.ctx, plain, cmd, io.Discard); err == nil || !strings.Contains(err.Error(), "managed") {
		t.Errorf("export from sg- named %s: %v", plain, err)
	}

	// A container labelled managed under another name.
	lbl := "sgtest-lbl-" + e.id
	cfg := &container.Config{Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: map[string]string{testLabel: e.id, resolve.LabelManaged: "true"}}
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: lbl, Config: cfg, HostConfig: &container.HostConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := e.d.ExportFrom(e.ctx, lbl, cmd, io.Discard); err == nil || !strings.Contains(err.Error(), "managed") {
		t.Errorf("export from managed-labelled %s: %v", lbl, err)
	}

	// A stopped source is not started.
	stopped := "sgtest-stopped-" + e.id
	r, err = e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: stopped,
		Config:     &container.Config{Image: plainImage, Cmd: []string{"sleep", "3600"}, Labels: map[string]string{testLabel: e.id}},
		HostConfig: &container.HostConfig{}})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.d.ExportFrom(e.ctx, stopped, cmd, io.Discard); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Errorf("export from a stopped container: %v", err)
	}
	if e.inspect(stopped).State.Running {
		t.Error("ExportFrom started a stopped source")
	}
}

// TestImportPostgresEndToEnd runs the agent's import (backup.Scheduler)
// with this driver: pg_dump read-only in an unmanaged source, pg_restore
// into a managed postgres, and the row counts of both, for real.
func TestImportPostgresEndToEnd(t *testing.T) {
	e := newEnv(t)
	src := e.source()
	before := e.inspect(src)

	db := model.Container{Name: e.name("db"), Image: pgImage, Labels: e.labels(resolve.LabelResource, "db"),
		Env: map[string]string{"POSTGRES_USER": "app", "POSTGRES_DB": "app", "POSTGRES_PASSWORD": "t4rget-pw"}}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{db}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(90 * time.Second)
	for e.d.Exec(e.ctx, db.Name, []string{"psql", "-U", "app", "-d", "app", "-c", "SELECT 1"}, io.Discard) != nil {
		if time.Now().After(deadline) {
			t.Fatal("managed postgres not ready")
		}
		time.Sleep(time.Second)
	}

	var results []backup.ImportResult
	s := backup.NewScheduler(&backup.Restic{}, e.d, e.root, t.TempDir(), func(context.Context, backup.Result) error { return nil })
	s.Export = e.d
	s.Logf = t.Logf
	s.ReportImport = func(_ context.Context, r backup.ImportResult) error { results = append(results, r); return nil }
	s.SetJobs([]model.BackupJob{{Org: "default", App: "app", Resource: "db", Kind: model.BackupPostgres,
		Container: db.Name, User: "app", Database: "app", Schedule: "0 3 * * *"}})
	run := func(id string, replace bool) backup.ImportResult {
		t.Helper()
		s.Request(backup.Request{ID: id, App: "app", Resource: "db", Kind: backup.KindImport,
			Import: &backup.ImportSpec{Kind: backup.ImportPostgres, FromContainer: src, Database: "galerie", User: "galerie", Replace: replace}})
		s.Tick(e.ctx)
		if len(results) == 0 || results[len(results)-1].RequestID != id {
			t.Fatalf("no result for %s: %+v", id, results)
		}
		r := results[len(results)-1]
		if strings.Contains(r.Error, pgSentinel) || strings.Contains(r.Error, "t4rget-pw") {
			t.Errorf("password in result %+v", r)
		}
		return r
	}

	r := run("im-1", false)
	if !r.OK || r.Tables != 2 || r.Rows != 3 {
		t.Fatalf("import: %+v", r)
	}
	var out bytes.Buffer
	if err := e.d.Exec(e.ctx, db.Name, []string{"psql", "-X", "-A", "-t", "-U", "app", "-d", "app", "-c",
		"SELECT count(*), pg_get_userbyid(relowner) FROM items, pg_class WHERE relname = 'items' GROUP BY 2"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "3|app" {
		t.Errorf("target items: %q, want 3 rows owned by app", got)
	}

	// The target has tables now: refused without --replace, done with it.
	if r = run("im-2", false); r.OK || !strings.Contains(r.Error, "already has 2 tables") {
		t.Errorf("second import without replace: %+v", r)
	}
	if r = run("im-3", true); !r.OK || r.Rows != 3 {
		t.Errorf("import with replace: %+v", r)
	}

	// The source is untouched.
	if code, o := e.rawExec(src, []string{"psql", "-X", "-A", "-t", "-U", "galerie", "-d", "galerie", "-c",
		"SELECT (SELECT count(*) FROM items), (SELECT last_value FROM s), (SELECT is_called FROM s)"}); code != 0 || strings.TrimSpace(o) != "3|1|f" {
		t.Errorf("source changed: exit %d %q", code, o)
	}
	after := e.inspect(src)
	if !after.State.Running || after.State.StartedAt != before.State.StartedAt {
		t.Errorf("source restarted or stopped: %+v", after.State)
	}
}
