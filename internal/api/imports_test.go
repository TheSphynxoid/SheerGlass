package api

import (
	"context"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

var pgImportReq = ImportRequest{Kind: backup.ImportPostgres, FromContainer: "galerie-postgres-1", Database: "galerie", User: "galerie"}

// deployedGalerie is a fixture with galerie deployed on its node.
func deployedGalerie(t *testing.T) *fixture {
	t.Helper()
	f := newFixture(t, time.Second)
	if _, err := f.owner.Deploy(context.Background(), "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	return f
}

// noSecretsIn fails if any audit entry or v carries a secret value.
func noSecretsIn(t *testing.T, f *fixture, vs ...any) {
	t.Helper()
	ctx := context.Background()
	secrets := []string{sessionSecret, dbPassword}
	if local, err := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, backup.LocalPasswordSecret); err == nil {
		secrets = append(secrets, local)
	}
	var texts []string
	for _, e := range f.auditActions(t) {
		texts = append(texts, e.Action+" "+e.Target+" "+toJSON(t, e.Data))
	}
	for _, v := range vs {
		texts = append(texts, toJSON(t, v))
	}
	for _, s := range texts {
		for _, secret := range secrets {
			if strings.Contains(s, secret) {
				t.Errorf("secret value in %s", s)
			}
		}
	}
}

func TestImportQueuesForTheNode(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	id, err := f.owner.Import(ctx, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(id, "im-") {
		t.Errorf("request id %q", id)
	}
	reqs, err := f.node.BackupRequests(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	spec := backup.ImportSpec(pgImportReq)
	if len(reqs) != 1 || reqs[0].ID != id || reqs[0].App != "galerie" || reqs[0].Resource != "db" ||
		reqs[0].Kind != backup.KindImport || reqs[0].Import == nil || *reqs[0].Import != spec {
		t.Fatalf("node requests = %+v", reqs)
	}
	st, err := f.owner.ImportStatus(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != ImportPending || st.App != "galerie" || st.Resource != "db" || st.Kind != backup.ImportPostgres {
		t.Errorf("status %+v", st)
	}
	e, ok := findEntry(f.auditActions(t), "import.request")
	if !ok || e.Target != "galerie/db" || e.Data["request"] != id || e.Data["from"] != "galerie-postgres-1" || e.Data["node"] != f.nodeID {
		t.Errorf("import.request audit = %+v", e)
	}

	// One import per resource at a time.
	_, err = f.owner.Import(ctx, "galerie", "db", pgImportReq)
	wantStatus(t, err, http.StatusConflict)

	// A volume import of the other resource is its own request.
	vid, err := f.owner.Import(ctx, "galerie", "media", ImportRequest{Kind: backup.ImportVolume, FromPath: "/data/galerie"})
	if err != nil {
		t.Fatal(err)
	}
	if reqs, _ = f.node.BackupRequests(ctx, f.nodeID); len(reqs) != 2 || reqs[1].ID != vid || reqs[1].Import.FromPath != "/data/galerie" {
		t.Errorf("node requests = %+v", reqs)
	}
	noSecretsIn(t, f, reqs, st)
}

func TestImportRefusesManagedSource(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	for _, from := range []string{"sg-galerie-db", "sg-other-api"} {
		req := pgImportReq
		req.FromContainer = from
		_, err := f.owner.Import(ctx, "galerie", "db", req)
		wantStatus(t, err, http.StatusBadRequest)
		if !strings.Contains(err.Error(), "managed by SheerGlass") {
			t.Errorf("import from %s: %v", from, err)
		}
	}
	if reqs, _ := f.node.BackupRequests(ctx, f.nodeID); len(reqs) != 0 {
		t.Errorf("queued %+v", reqs)
	}
}

func TestImportValidation(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	for _, c := range []struct {
		app, resource string
		req           ImportRequest
		code          int
		want          string
	}{
		{"galerie", "nope", pgImportReq, http.StatusNotFound, "galerie/nope"},
		{"blog", "db", pgImportReq, http.StatusNotFound, "blog/db"},
		{"galerie", "media", pgImportReq, http.StatusBadRequest, "volume"},
		{"galerie", "db", ImportRequest{Kind: backup.ImportVolume, FromPath: "/data"}, http.StatusBadRequest, "postgres"},
		{"galerie", "media", ImportRequest{Kind: backup.ImportVolume, FromPath: "data/galerie"}, http.StatusBadRequest, "absolute"},
		{"galerie", "media", ImportRequest{Kind: backup.ImportVolume, FromPath: "/"}, http.StatusBadRequest, "root"},
		{"galerie", "db", ImportRequest{Kind: backup.ImportPostgres, FromContainer: "galerie-postgres-1", Database: "-f", User: "galerie"}, http.StatusBadRequest, "database"},
		{"galerie", "db", ImportRequest{Kind: "mysql"}, http.StatusBadRequest, "kind"},
		{"Bad_App", "db", pgImportReq, http.StatusBadRequest, "app name"},
	} {
		_, err := f.owner.Import(ctx, c.app, c.resource, c.req)
		wantStatus(t, err, c.code)
		if !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s/%s %+v: %v, want it to say %q", c.app, c.resource, c.req, err, c.want)
		}
	}
	// Nodes cannot ask for imports.
	_, err := f.node.Import(ctx, "galerie", "db", pgImportReq)
	wantStatus(t, err, http.StatusForbidden)
}

func TestImportResultIsAudited(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	id, err := f.owner.Import(ctx, "galerie", "media", ImportRequest{Kind: backup.ImportVolume, FromPath: "/data/galerie"})
	if err != nil {
		t.Fatal(err)
	}
	// A failed verification: the status and audit record the failure.
	res := ImportResult{RequestID: id, App: "galerie", Resource: "media", Kind: backup.ImportVolume,
		Error:       "the copy differs: the source has 3 files (15 bytes), the volume 2 files (10 bytes)",
		SourceFiles: 3, SourceBytes: 15, Files: 2, Bytes: 10, At: time.Now()}
	if err := f.node.ReportImport(ctx, f.nodeID, res); err != nil {
		t.Fatal(err)
	}
	st, err := f.owner.ImportStatus(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if st.State != ImportFailed || st.Error != res.Error || st.Result == nil || st.Result.Files != 2 || st.FinishedAt.IsZero() {
		t.Errorf("status %+v", st)
	}
	e, ok := findEntry(f.auditActions(t), "import.volume")
	if !ok || e.Actor != "node:box" || e.Target != "galerie/media" || e.Data["ok"] != false ||
		e.Data["request"] != id || e.Data["error"] != res.Error || e.Data["files"] != float64(2) || e.Data["source_files"] != float64(3) ||
		e.Data["from"] != "/data/galerie" {
		t.Errorf("import.volume audit = %+v", e)
	}
	if reqs, _ := f.node.BackupRequests(ctx, f.nodeID); len(reqs) != 0 {
		t.Errorf("a finished import is still requested: %+v", reqs)
	}
	// A request is answered once.
	res.Error, res.OK = "", true
	wantStatus(t, f.node.ReportImport(ctx, f.nodeID, res), http.StatusBadRequest)

	// A postgres import that succeeded.
	id, err = f.owner.Import(ctx, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	ok2 := ImportResult{RequestID: id, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true, Tables: 3, Rows: 263, At: time.Now()}
	if err := f.node.ReportImport(ctx, f.nodeID, ok2); err != nil {
		t.Fatal(err)
	}
	if st, err = f.owner.ImportStatus(ctx, id); err != nil || st.State != ImportDone || st.Result.Rows != 263 {
		t.Errorf("status %+v, %v", st, err)
	}
	var pg audit.Entry
	for _, e := range f.auditActions(t) {
		if e.Action == "import.postgres" {
			pg = e
		}
	}
	if pg.Target != "galerie/db" || pg.Data["ok"] != true || pg.Data["tables"] != float64(3) || pg.Data["rows"] != float64(263) ||
		pg.Data["from"] != "galerie-postgres-1" || pg.Data["database"] != "galerie" {
		t.Errorf("import.postgres audit = %+v", pg)
	}
	noSecretsIn(t, f, st)
}

func TestImportResultRefusals(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	id, err := f.owner.Import(ctx, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	good := ImportResult{RequestID: id, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true}
	for _, bad := range []func(r *ImportResult){
		func(r *ImportResult) { r.RequestID = "im-nope" },
		func(r *ImportResult) { r.Resource = "media" },
		func(r *ImportResult) { r.Kind = backup.ImportVolume },
	} {
		r := good
		bad(&r)
		wantStatus(t, f.node.ReportImport(ctx, f.nodeID, r), http.StatusBadRequest)
	}
	// The owner cannot report results.
	wantStatus(t, f.owner.ReportImport(ctx, f.nodeID, good), http.StatusForbidden)
	_, err = f.owner.ImportStatus(ctx, "im-nope")
	wantStatus(t, err, http.StatusNotFound)

	// A long error is cut.
	good.OK, good.Error = false, strings.Repeat("x", 3*maxRunError)
	if err := f.node.ReportImport(ctx, f.nodeID, good); err != nil {
		t.Fatal(err)
	}
	if st, _ := f.owner.ImportStatus(ctx, id); len(st.Error) > maxRunError+3 {
		t.Errorf("stored error of %d bytes", len(st.Error))
	}
}

func TestDeployPlansVolumeOwnerInBackupJob(t *testing.T) {
	f := deployedGalerie(t)
	a, err := f.node.Assignment(context.Background(), f.nodeID, 0)
	if err != nil {
		t.Fatal(err)
	}
	var media model.BackupJob
	for _, j := range a.Backups {
		if j.Resource == "media" {
			media = j
		}
	}
	if media.Owner != "10001:10001" {
		t.Errorf("media job owner %q, want the volume's 10001:10001", media.Owner)
	}
}

func TestImportResultAfterTTLIsRefused(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	id, err := f.owner.Import(ctx, "galerie", "db", pgImportReq)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-requestTTL - time.Minute).UnixNano()
	if _, err := store.Unscoped(f.st, "test").ExecContext(ctx, `UPDATE imports SET created_at=? WHERE org_id=? AND id=?`, old, org, id); err != nil {
		t.Fatal(err)
	}
	st, err := f.owner.ImportStatus(ctx, id)
	if err != nil || st.State != ImportFailed {
		t.Fatalf("expired import: %+v, %v", st, err)
	}
	late := ImportResult{RequestID: id, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true, Tables: 1, Rows: 1}
	err = f.node.ReportImport(ctx, f.nodeID, late)
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("late result: %v", err)
	}
	if st, _ = f.owner.ImportStatus(ctx, id); st.State != ImportFailed || st.Result != nil {
		t.Errorf("a late result changed the import: %+v", st)
	}
	if _, ok := findEntry(f.auditActions(t), "import.postgres"); ok {
		t.Error("a late result was audited")
	}
}
