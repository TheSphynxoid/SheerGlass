package backup

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A tool's text loses a repository password in every form a tool writes it
// in, URL-encoded inside a repository URL above all (root review R3).
func TestScrubTakesEveryForm(t *testing.T) {
	const pw, other = "p@ss/w&rd:1-x", "an0ther-pa$$"
	base := errors.New("inner")
	err := scrub(errors.Join(base, errors.New("Fatal: unable to open rest:https://u:"+url.QueryEscape(pw)+"@backup.example.net/ "+url.PathEscape(pw))), pw)
	if got := err.Error(); strings.Contains(got, url.QueryEscape(pw)) || strings.Contains(got, url.PathEscape(pw)) || !strings.Contains(got, "[redacted]") {
		t.Errorf("scrub left a form: %q", got)
	}
	j := model.BackupJob{Targets: []model.BackupTarget{{Password: pw}, {Password: other}}}
	got := scrubTargets(errors.New("target a: "+url.QueryEscape(other)+" b: "+pw), j)
	if strings.Contains(got, url.QueryEscape(other)) || strings.Contains(got, pw) {
		t.Errorf("scrubTargets left a password: %q", got)
	}
}

// A tool's text in an import's error loses the secret values the node gave
// the assignment's containers (SetJobs), in the result and in the agent's
// journal alike: pg_dump may quote one.
func TestImportErrorLosesTheAssignmentsSecrets(t *testing.T) {
	const appSecret = "app-secret-value-quoted"
	h := newImportHarness(t)
	var logged strings.Builder
	h.s.Logf = func(f string, args ...any) { fmt.Fprintf(&logged, f+"\n", args...) }
	h.world.src = pgDB{"users": 3}
	h.pg.handle = func(c pgCall) (string, error) {
		if c.export && c.cmd[0] == "pg_dump" {
			return "", errors.New(`pg_dump: error: password authentication failed (password "` + appSecret + `")`)
		}
		return h.world.handle(c)
	}
	h.s.SetJobs([]model.BackupJob{pgJob()}, appSecret)
	h.s.Request(Request{ID: "im-1", App: "galerie", Resource: "db", Kind: KindImport, Import: &ImportSpec{Kind: ImportPostgres,
		FromContainer: srcContainer, Database: "galerie", User: "galerie"}})
	h.s.Tick(context.Background())
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.imports) != 1 || h.imports[0].OK || !strings.Contains(h.imports[0].Error, "[redacted]") {
		t.Fatalf("imports = %+v", h.imports)
	}
	if strings.Contains(h.imports[0].Error, appSecret) || strings.Contains(logged.String(), appSecret) {
		t.Errorf("the secret stays: %q / %q", h.imports[0].Error, logged.String())
	}
}
