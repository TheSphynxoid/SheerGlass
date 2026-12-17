package ui

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

func TestBackupsPageStates(t *testing.T) {
	now := time.Now()
	st := api.Status{SelfBackup: backup.NoSelfBackup, Warnings: []api.Warning{{Kind: api.WarnSelfBackup, Message: backup.NoSelfBackup}},
		Backups: []api.BackupStatus{
			{Resource: "a/protected", State: backup.StateProtectedOffbox, LastOK: now, LastCheck: now, SizeBytes: 2 << 20, EstMonthlyCost: "$0.01", Targets: []string{"local", "b2"}},
			{Resource: "b/onbox", State: backup.StateOnBoxOnly, LastOK: now},
			{Resource: "c/failed", State: backup.StateFailed, LastError: "restic: out of space"},
			{Resource: "d/unverified", State: backup.StateUnverified, LastOK: now},
			{Resource: "e/off", State: backup.StateOff},
		}}
	self, rows := backupsRows(st, "0 3 * * *")
	var buf bytes.Buffer
	if err := pages.BackupsTable(pages.BackupsProps{CSRF: "c", Self: self, Rows: rows}).Render(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{"Protected off-box", "On-box only", "Failed", "Unverified", "Off", "out of space", "≈ $0.01 (est.)", "local, b2", "Targets", "0 3 * * *", "<svg"} {
		if !strings.Contains(out, want) {
			t.Errorf("the table lacks %q", want)
		}
	}
	if strings.Count(out, `action="/backups/run"`) != 5 || strings.Count(out, `action="/backups/check"`) != 5 {
		t.Errorf("run/check forms: %d, %d (want one per job, none for self)",
			strings.Count(out, `action="/backups/run"`), strings.Count(out, `action="/backups/check"`))
	}
	// The app page and this page share one state mapping.
	for _, s := range []string{backup.StateProtectedOffbox, backup.StateOnBoxOnly, backup.StateFailed, backup.StateUnverified, backup.StateOff} {
		r := backupRow(api.BackupStatus{Resource: "x/y", State: s})
		k, w := backupBadge(s)
		if r.Kind != k || r.Word != w {
			t.Errorf("state %s: app row %v %q, shared %v %q", s, r.Kind, r.Word, k, w)
		}
	}
	if k, _ := backupBadge(backup.StateFailed); k != components.BadgeErr {
		t.Error("failed is not an error badge")
	}
}

func TestSelfBackupRowFirst(t *testing.T) {
	f := newSecretsFixture(t)
	b := getPage(t, f, "/backups")
	self, job := strings.Index(b, "SheerGlass state"), strings.Index(b, "galerie/db")
	if self < 0 || job < 0 || self > job {
		t.Fatalf("self row at %d, galerie/db at %d", self, job)
	}
	if !strings.Contains(b, backup.NoSelfBackup) || !strings.Contains(b, "On-box only") {
		t.Error("the self row does not say it is not backed up off-box")
	}
	if strings.Contains(b[self:job], `/backups/run`) {
		t.Error("the self row has a Run button the service cannot honour")
	}
	if !strings.Contains(b, `name="full"`) {
		t.Error("the check form has no full checkbox")
	}
	if res := f.get(t, newClient(t), "/backups", nil); res.StatusCode != http.StatusSeeOther {
		t.Errorf("signed out: %d", res.StatusCode)
	}
}

func TestRunAndCheckQueue(t *testing.T) {
	f := newSecretsFixture(t)
	job := url.Values{"app": {"galerie"}, "resource": {"db"}}
	res, b := f.hxPost(t, "/backups/run", job)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "queued") || !strings.Contains(b, `id="backups-panel"`) {
		t.Fatalf("run: %d %s", res.StatusCode, b)
	}
	res, b = f.hxPost(t, "/backups/check", job)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "queued") {
		t.Fatalf("check: %d %s", res.StatusCode, b)
	}
	full := url.Values{"app": {"galerie"}, "resource": {"db"}, "full": {"true"}}
	if res, b = f.hxPost(t, "/backups/check", full); res.StatusCode != http.StatusOK {
		t.Fatalf("full check: %d %s", res.StatusCode, b)
	}
	es := f.auditOf(t, "backup.request")
	if len(es) != 3 {
		t.Fatalf("backup.request audited %d times", len(es))
	}
	for i, kind := range []string{"backup", "check", "check-full"} {
		if es[i].Source != audit.SourceUI || es[i].Target != "galerie/db" || es[i].Data["kind"] != kind {
			t.Errorf("entry %d = %+v, want kind %s from ui", i, es[i], kind)
		}
	}
	// A plain post goes back to the page; a refusal is an error banner.
	res = f.post(t, "/backups/run", job)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/backups" {
		t.Errorf("plain run: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	res, b = f.hxPost(t, "/backups/run", url.Values{"app": {"galerie"}, "resource": {"nope"}})
	if res.StatusCode != http.StatusNotFound || res.Header.Get("HX-Retarget") != "#backups-notice" || !strings.Contains(b, "banner-err") {
		t.Errorf("unknown job: %d %q", res.StatusCode, res.Header.Get("HX-Retarget"))
	}
	res = f.post(t, "/backups/run", url.Values{"app": {"galerie"}, "resource": {"nope"}})
	pb := body(t, res)
	if res.StatusCode != http.StatusNotFound || !strings.Contains(pb, "<html") || !strings.Contains(pb, "banner-err") {
		t.Errorf("plain refusal: %d", res.StatusCode)
	}
}

func TestSelfBackupStateBadges(t *testing.T) {
	for _, c := range []struct {
		state, word string
		kind        components.BadgeKind
	}{
		{backup.SelfProtected, "Protected off-box", components.BadgeOK},
		{backup.SelfNone, "On-box only", components.BadgeWarn},
		{backup.SelfFailed, "Failed", components.BadgeErr},
		{backup.SelfStale, "Stale", components.BadgeWarn},
		{backup.SelfNever, "Never run", components.BadgeWarn},
	} {
		self, _ := backupsRows(api.Status{SelfBackup: "line", SelfBackupState: c.state, SelfBackupTarget: "b2"}, "")
		if self.Word != c.word || self.Kind != c.kind || self.Target != "b2" {
			t.Errorf("%s: %v %q target %q", c.state, self.Kind, self.Word, self.Target)
		}
	}
}
