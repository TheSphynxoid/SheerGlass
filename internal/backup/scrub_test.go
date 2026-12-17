package backup

import (
	"errors"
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
