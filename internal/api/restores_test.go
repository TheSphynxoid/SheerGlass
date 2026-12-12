package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

// A restore is an import from one of the resource's own backups; its kind
// comes from the resource.
func TestRestoreFromBackupQueuesForTheNode(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	id, err := f.owner.Import(ctx, "galerie", "db", ImportRequest{FromBackup: backup.LocalTarget, Replace: true})
	if err != nil {
		t.Fatal(err)
	}
	reqs, err := f.node.BackupRequests(ctx, f.nodeID)
	if err != nil {
		t.Fatal(err)
	}
	want := backup.ImportSpec{Kind: backup.ImportPostgres, FromBackup: backup.LocalTarget, Replace: true}
	if len(reqs) != 1 || reqs[0].ID != id || reqs[0].Import == nil || *reqs[0].Import != want {
		t.Fatalf("node requests = %+v", reqs)
	}
	e, ok := findEntry(f.auditActions(t), "import.request")
	if !ok || e.Data["from"] != "backup local" || e.Data["kind"] != backup.ImportPostgres || e.Data["replace"] != true {
		t.Errorf("import.request audit = %+v", e)
	}
	if _, has := e.Data["database"]; has {
		t.Errorf("a restore's audit names a source database: %+v", e.Data)
	}

	res := ImportResult{RequestID: id, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, OK: true,
		Tables: 3, Rows: 263, Snapshot: strings.Repeat("ab", 32), At: time.Now()}
	if err := f.node.ReportImport(ctx, f.nodeID, res); err != nil {
		t.Fatal(err)
	}
	st, err := f.owner.ImportStatus(ctx, id)
	if err != nil || st.State != ImportDone || st.Result == nil || st.Result.Snapshot != res.Snapshot {
		t.Fatalf("status %+v, %v", st, err)
	}
	e, ok = findEntry(f.auditActions(t), "import.postgres")
	if !ok || e.Data["snapshot"] != res.Snapshot || e.Data["from"] != "backup local" || e.Data["rows"] != float64(263) {
		t.Errorf("import.postgres audit = %+v", e)
	}

	// A volume restore of a named snapshot.
	vid, err := f.owner.Import(ctx, "galerie", "media", ImportRequest{FromBackup: backup.LocalTarget, Snapshot: "1a2b3c4d"})
	if err != nil {
		t.Fatal(err)
	}
	if reqs, _ = f.node.BackupRequests(ctx, f.nodeID); len(reqs) != 1 || reqs[0].ID != vid || reqs[0].Import.Kind != backup.ImportVolume ||
		reqs[0].Import.Snapshot != "1a2b3c4d" {
		t.Errorf("node requests = %+v", reqs)
	}
	noSecretsIn(t, f, reqs, st)
}

func TestRestoreFromBackupValidation(t *testing.T) {
	f := deployedGalerie(t)
	ctx := context.Background()
	for _, c := range []struct {
		resource string
		req      ImportRequest
		code     int
		want     string
	}{
		{"db", ImportRequest{FromBackup: "b2"}, http.StatusBadRequest, `not backed up to "b2" (its targets: local)`},
		{"db", ImportRequest{FromBackup: "Local!"}, http.StatusBadRequest, "from_backup"},
		{"db", ImportRequest{FromBackup: backup.LocalTarget, Snapshot: "latest"}, http.StatusBadRequest, "snapshot"},
		{"db", ImportRequest{Snapshot: "1a2b3c4d"}, http.StatusBadRequest, "from_backup"},
		{"db", ImportRequest{Kind: backup.ImportVolume, FromBackup: backup.LocalTarget}, http.StatusBadRequest, "postgres"},
		{"db", ImportRequest{FromBackup: backup.LocalTarget, FromContainer: "galerie-postgres-1"}, http.StatusBadRequest, "takes no"},
		{"nope", ImportRequest{FromBackup: backup.LocalTarget}, http.StatusNotFound, "galerie/nope"},
	} {
		_, err := f.owner.Import(ctx, "galerie", c.resource, c.req)
		wantStatus(t, err, c.code)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s %+v: %v, want it to say %q", c.resource, c.req, err, c.want)
		}
	}
	if reqs, _ := f.node.BackupRequests(ctx, f.nodeID); len(reqs) != 0 {
		t.Errorf("queued %+v", reqs)
	}
}
