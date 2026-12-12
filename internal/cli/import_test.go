package cli

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
)

// serveImport answers the import request for app/resource (recording its
// body) and then the import's states in turn (the last one repeats).
func (h *harness) serveImport(t *testing.T, app, resource string, got *api.ImportRequest, states ...api.ImportStatus) {
	t.Helper()
	h.mux.HandleFunc("POST /v1/apps/"+app+"/resources/"+resource+"/import", func(w http.ResponseWriter, r *http.Request) {
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(got); err != nil {
			t.Error(err)
		}
		writeJSON(w, api.ImportResponse{RequestID: "im-1"})
	})
	var n int
	h.mux.HandleFunc("GET /v1/imports/im-1", func(w http.ResponseWriter, r *http.Request) {
		s := states[min(n, len(states)-1)]
		n++
		writeJSON(w, s)
	})
}

func TestImportPostgresArgv(t *testing.T) {
	h := newHarness(t)
	var got api.ImportRequest
	h.serveImport(t, "galerie", "db", &got,
		api.ImportStatus{ID: "im-1", State: api.ImportPending},
		api.ImportStatus{ID: "im-1", App: "galerie", Resource: "db", Kind: "postgres", State: api.ImportDone,
			Result: &api.ImportResult{OK: true, Kind: "postgres", Tables: 3, Rows: 263}})
	code := h.run("resource", "import", "postgres", "galerie/db",
		"--from-container", "galerie-postgres-1", "--database", "galerie_db", "--user", "galerie_user")
	if code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	want := api.ImportRequest{Kind: backup.ImportPostgres, FromContainer: "galerie-postgres-1", Database: "galerie_db", User: "galerie_user"}
	if got != want {
		t.Errorf("request = %+v, want %+v", got, want)
	}
	if sent := h.sent(); len(sent) < 3 || sent[0] != "POST /v1/apps/galerie/resources/db/import" || sent[1] != "GET /v1/imports/im-1" {
		t.Errorf("requests = %q", sent)
	}
	out := h.stdout.String()
	for _, s := range []string{"im-1", "galerie/db", "3 tables", "263 rows", "match"} {
		if !strings.Contains(out, s) {
			t.Errorf("stdout %q does not say %q", out, s)
		}
	}

	// --replace is passed on.
	h = newHarness(t)
	h.serveImport(t, "galerie", "db", &got, api.ImportStatus{ID: "im-1", State: api.ImportDone, Result: &api.ImportResult{OK: true}})
	if code := h.run("resource", "import", "postgres", "galerie/db", "--from-container", "galerie-postgres-1",
		"--database", "galerie", "--user", "galerie", "--replace"); code != 0 || !got.Replace {
		t.Errorf("exit %d, request %+v, stderr %s", code, got, h.stderr)
	}
}

func TestImportRefusesManagedSource(t *testing.T) {
	h := newHarness(t)
	var got api.ImportRequest
	h.serveImport(t, "galerie", "db", &got, api.ImportStatus{ID: "im-1", State: api.ImportDone})
	code := h.run("resource", "import", "postgres", "galerie/db", "--from-container", "sg-galerie-db",
		"--database", "galerie", "--user", "galerie")
	if code == 0 {
		t.Fatal("import from a managed container accepted")
	}
	if !strings.Contains(h.stderr.String(), "managed by SheerGlass") {
		t.Errorf("stderr = %q", h.stderr)
	}
	if sent := h.sent(); len(sent) != 0 {
		t.Errorf("sent %q", sent)
	}
}

func TestImportVolumeVerifies(t *testing.T) {
	h := newHarness(t)
	var got api.ImportRequest
	const verr = "the copy differs: the source has 3 files (15 bytes), the volume 2 files (10 bytes)"
	h.serveImport(t, "galerie", "media", &got,
		api.ImportStatus{ID: "im-1", State: api.ImportPending},
		api.ImportStatus{ID: "im-1", App: "galerie", Resource: "media", Kind: "volume", State: api.ImportFailed, Error: verr,
			Result: &api.ImportResult{Kind: "volume", Error: verr, SourceFiles: 3, SourceBytes: 15, Files: 2, Bytes: 10}})
	code := h.run("resource", "import", "volume", "galerie/media", "--from-path", "/data/galerie")
	if code == 0 {
		t.Fatalf("a failed verification exited 0; stdout %s", h.stdout)
	}
	if want := (api.ImportRequest{Kind: backup.ImportVolume, FromPath: "/data/galerie"}); got != want {
		t.Errorf("request = %+v, want %+v", got, want)
	}
	if e := h.stderr.String(); !strings.Contains(e, "im-1") || !strings.Contains(e, "failed") || !strings.Contains(e, verr) {
		t.Errorf("stderr = %q", e)
	}

	// A verified copy.
	h = newHarness(t)
	h.serveImport(t, "galerie", "media", &got, api.ImportStatus{ID: "im-1", App: "galerie", Resource: "media", Kind: "volume",
		State: api.ImportDone, Result: &api.ImportResult{OK: true, Kind: "volume", SourceFiles: 3, SourceBytes: 15_000_000, Files: 3, Bytes: 15_000_000}})
	if code := h.run("resource", "import", "volume", "galerie/media", "--from-path", "/data/galerie"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	for _, s := range []string{"3 files", "15.0 MB", "match"} {
		if !strings.Contains(h.stdout.String(), s) {
			t.Errorf("stdout %q does not say %q", h.stdout, s)
		}
	}
}

func TestImportUsage(t *testing.T) {
	for _, args := range [][]string{
		{"resource"},
		{"resource", "import"},
		{"resource", "import", "mysql", "galerie/db"},
		{"resource", "import", "postgres", "galerie", "--from-container", "x", "--database", "d", "--user", "u"},
		{"resource", "import", "postgres", "galerie/db/x", "--from-container", "x", "--database", "d", "--user", "u"},
		{"resource", "import", "postgres", "galerie/db", "--database", "d", "--user", "u"},
		{"resource", "import", "postgres", "galerie/db", "--from-container", "x", "--user", "u"},
		{"resource", "import", "postgres", "galerie/db", "--from-container", "x", "--database", "-f", "--user", "u"},
		{"resource", "import", "volume", "galerie/media"},
		{"resource", "import", "volume", "galerie/media", "--from-path", "data/galerie"},
		{"resource", "import", "volume", "galerie/media", "--from-path", "/"},
		{"resource", "import", "volume", "galerie/media", "--from-path", "/data", "--user", "u"},
	} {
		h := newHarness(t)
		if code := h.run(args...); code == 0 {
			t.Errorf("%q exited 0", args)
		}
		if sent := h.sent(); len(sent) != 0 {
			t.Errorf("%q sent %q", args, sent)
		}
	}
}

func TestImportNoWaitAndTimeout(t *testing.T) {
	h := newHarness(t)
	var got api.ImportRequest
	h.serveImport(t, "galerie", "media", &got, api.ImportStatus{ID: "im-1", State: api.ImportPending})
	if code := h.run("resource", "import", "volume", "galerie/media", "--from-path", "/data/galerie", "--no-wait"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "im-1") || slices.Contains(h.sent(), "GET /v1/imports/im-1") {
		t.Errorf("--no-wait: stdout %q, requests %q", h.stdout, h.sent())
	}

	h = newHarness(t)
	h.serveImport(t, "galerie", "media", &got, api.ImportStatus{ID: "im-1", State: api.ImportPending})
	if code := h.run("resource", "import", "volume", "galerie/media", "--from-path", "/data/galerie", "--timeout", "20ms"); code == 0 {
		t.Fatal("a pending import past its timeout exited 0")
	}
	if !strings.Contains(h.stderr.String(), "timed out") || !strings.Contains(h.stderr.String(), "im-1") {
		t.Errorf("stderr = %q", h.stderr)
	}
}

func TestBackupRestore(t *testing.T) {
	h := newHarness(t)
	var got api.ImportRequest
	snap := strings.Repeat("ab", 32)
	h.serveImport(t, "galerie", "db", &got,
		api.ImportStatus{ID: "im-1", State: api.ImportPending},
		api.ImportStatus{ID: "im-1", App: "galerie", Resource: "db", Kind: "postgres", State: api.ImportDone,
			Result: &api.ImportResult{OK: true, Kind: "postgres", Tables: 3, Rows: 263, Snapshot: snap}})
	if code := h.run("backup", "restore", "galerie/db", "--from", "b2", "--replace"); code != 0 {
		t.Fatalf("exit %d, stderr:\n%s", code, h.stderr)
	}
	if want := (api.ImportRequest{FromBackup: "b2", Replace: true}); got != want {
		t.Errorf("request = %+v, want %+v", got, want)
	}
	out := h.stdout.String()
	for _, s := range []string{"restore im-1", "newest snapshot on backup target b2", "snapshot ababab", "263 rows"} {
		if !strings.Contains(out, s) {
			t.Errorf("stdout %q does not say %q", out, s)
		}
	}

	h, got = newHarness(t), api.ImportRequest{}
	h.serveImport(t, "galerie", "media", &got, api.ImportStatus{ID: "im-1", State: api.ImportFailed, Error: "volume galerie/media is not empty"})
	if code := h.run("backup", "restore", "galerie/media", "--from", "local", "--snapshot", "1a2b3c4d"); code == 0 {
		t.Fatal("a failed restore exited 0")
	}
	if want := (api.ImportRequest{FromBackup: "local", Snapshot: "1a2b3c4d"}); got != want {
		t.Errorf("request = %+v, want %+v", got, want)
	}
	if e := h.stderr.String(); !strings.Contains(e, "restore im-1 into galerie/media failed: volume galerie/media is not empty") {
		t.Errorf("stderr = %q", e)
	}

	for _, args := range [][]string{
		{"backup", "restore", "galerie/db"},
		{"backup", "restore", "galerie", "--from", "b2"},
		{"backup", "restore", "--from", "b2"},
	} {
		h := newHarness(t)
		if code := h.run(args...); code == 0 {
			t.Errorf("%q exited 0", args)
		}
		if sent := h.sent(); len(sent) != 0 {
			t.Errorf("%q sent %q", args, sent)
		}
	}
}
