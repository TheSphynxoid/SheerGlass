package api

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// adminOf is a non-operator admin of o; operatorOf is the same with
// the operator flag.
func adminOf(o string) Actor {
	return Actor{Org: o, Name: "alice", Account: "alice", Source: SourceCLI, Access: testAccess(o, "alice", RoleAdmin)}
}

func operatorOf(o string) Actor {
	a := adminOf(o)
	a.Operator = true
	return a
}

func saveAs(t *testing.T, f *fixture, a Actor, values map[string]any, dry bool) error {
	t.Helper()
	_, err := f.srv.Service().SaveSettings(context.Background(), a, settingsRequest(t, values), dry)
	return err
}

func wantForbidden(t *testing.T, what string, err error, parts ...string) {
	t.Helper()
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindForbidden {
		t.Errorf("%s: err = %v, want KindForbidden", what, err)
		return
	}
	for _, p := range parts {
		if !strings.Contains(se.Message, p) {
			t.Errorf("%s: message %q lacks %q", what, se.Message, p)
		}
	}
}

func notForbidden(t *testing.T, what string, err error) {
	t.Helper()
	var se *ServiceError
	if errors.As(err, &se) && se.Kind == KindForbidden {
		t.Errorf("%s: refused: %v", what, err)
	}
}

// systemValues is a value for each system key that Propose accepts or
// refuses as invalid, never as forbidden.
var systemValues = map[string]any{
	"backup.schedule":       "0 3 * * *",
	"backup.self_target":    "",
	"cloudflare.enabled":    false,
	"cloudflare.account_id": "0123456789abcdef0123456789abcdef",
	"cloudflare.zones":      []config.ZoneConf{},
	"cloudflare.api_token":  "cf-t0ken",
	"ingress.local_port":    18081,
	"telemetry.vm_port":     18429,
	"updates.auto_patch":    false,
	"listen.plain_http":     false,
	"smtp.host":             "",
	"smtp.port":             587,
	"smtp.username":         "mailer",
	"smtp.password":         "cf-t0ken",
	"smtp.from":             "notify@example.net",
	"smtp.tls":              "starttls",
}

func TestSystemSettingsNeedOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	before, err := f.holder.For(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	was := *before
	n := 0
	for _, e := range settings.All() {
		if e.ReadOnly || !e.IsSystem(org, org) {
			continue
		}
		n++
		v, ok := systemValues[e.Key]
		if !ok {
			// A key with no entry above still must be refused before its value is read.
			v = "x"
		}
		for _, dry := range []bool{true, false} {
			err := saveAs(t, f, adminOf(org), map[string]any{e.Key: v}, dry)
			wantForbidden(t, e.Key, err, "system setting", "operator")
			if err != nil && strings.Contains(err.Error(), "cf-t0ken") {
				t.Errorf("%s: the error carries the value: %v", e.Key, err)
			}
		}
		notForbidden(t, e.Key+" as operator", saveAs(t, f, operatorOf(org), map[string]any{e.Key: v}, true))
	}
	if n == 0 {
		t.Fatal("no system entries")
	}
	after, err := f.holder.For(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(was, *after) {
		t.Errorf("a refused save changed the settings")
	}
	// The refusal is audited with the key and no value.
	es := f.auditActions(t)
	e, ok := findEntry(es, "settings.refused")
	if !ok {
		t.Fatal("no settings.refused audit entry")
	}
	if e.Actor != "alice" {
		t.Errorf("audit actor = %q", e.Actor)
	}
	b, _ := json.Marshal(e.Data)
	if strings.Contains(string(b), "cf-t0ken") || strings.Contains(string(b), "0123456789abcdef") {
		t.Errorf("audit entry carries a value: %s", b)
	}
}

func TestOrgSettingsStayOrgsOwn(t *testing.T) {
	f := newFixture(t, time.Second)
	for k, v := range map[string]any{"backup.schedule": "0 3 * * *", "cloudflare.enabled": false} {
		if err := saveAs(t, f, adminOf("acme"), map[string]any{k: v}, false); err != nil {
			t.Errorf("acme admin saving %s: %v", k, err)
		}
	}
}

func TestDefaultOrgAdminSavesOwnSettings(t *testing.T) {
	f := newFixture(t, time.Second)
	if err := saveAs(t, f, adminOf(org), map[string]any{"domain": "other.example.com"}, false); err != nil {
		t.Errorf("domain: %v", err)
	}
	if err := saveAs(t, f, adminOf(org), map[string]any{"ui.checklist.dismissed": []string{}}, false); err != nil {
		t.Errorf("ui.checklist.dismissed: %v", err)
	}
}

func TestSelfTargetEntryNeedsOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	offsite := config.TargetConf{Name: "offsite", Repo: "sftp:backup@example.com:/srv/restic",
		PasswordSecret: "OFFSITE_RESTIC_PASSWORD", Offbox: true}
	other := config.TargetConf{Name: "other", Repo: "sftp:backup@example.com:/srv/other",
		PasswordSecret: "OTHER_RESTIC_PASSWORD", Offbox: true}
	for _, o := range []string{org, "acme"} {
		for _, tc := range []config.TargetConf{offsite, other} {
			if err := f.vault.Set(ctx, allApps(f.st, o), backup.PlatformApp, tc.PasswordSecret, "p4ssword-"+tc.Name, "owner"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(o, SourceCLI), settingsRequest(t, map[string]any{
			"backup.targets": []config.TargetConf{offsite, other}, "backup.self_target": "offsite"}), false); err != nil {
			t.Fatal(err)
		}
	}
	stored := func() []config.TargetConf {
		t.Helper()
		snap, err := f.holder.For(ctx, org)
		if err != nil {
			t.Fatal(err)
		}
		return snap.Backup.Targets
	}
	was := stored()
	changed := offsite
	changed.Repo = "sftp:backup@example.com:/srv/elsewhere"
	for _, dry := range []bool{true, false} {
		wantForbidden(t, "changed", saveAs(t, f, adminOf(org), map[string]any{
			"backup.targets": []config.TargetConf{changed, other}}, dry), "operator", "offsite")
		wantForbidden(t, "removed", saveAs(t, f, adminOf(org), map[string]any{
			"backup.targets": []config.TargetConf{other}}, dry), "operator", "offsite")
		wantForbidden(t, "null", saveAs(t, f, adminOf(org), map[string]any{
			"backup.targets": nil}, dry), "operator")
	}
	if !reflect.DeepEqual(was, stored()) {
		t.Errorf("a refused save changed the targets: %+v", stored())
	}
	// Changing another entry's fields but its repository is fine, and so is
	// leaving offsite as it is. A new repository needs an operator
	// (TestTargetRepositoryNeedsOperator).
	other2 := other
	other2.PricePerGBMonth = 0.02
	if err := saveAs(t, f, adminOf(org), map[string]any{"backup.targets": []config.TargetConf{offsite, other2}}, false); err != nil {
		t.Errorf("another entry: %v", err)
	}
	extra := config.TargetConf{Name: "extra", Repo: "sftp:backup@example.com:/srv/extra", PasswordSecret: "OTHER_RESTIC_PASSWORD"}
	notForbidden(t, "operator adds a target", saveAs(t, f, operatorOf(org), map[string]any{
		"backup.targets": []config.TargetConf{offsite, other2, extra}}, false))
	// A save that names offsite as the self target in the same request is guarded too.
	wantForbidden(t, "same-request self target", saveAs(t, f, adminOf(org), map[string]any{
		"backup.targets": []config.TargetConf{offsite, other2, extra}, "backup.self_target": "extra"}, false), "system setting")
	// An operator gets past the check.
	notForbidden(t, "operator", saveAs(t, f, operatorOf(org), map[string]any{
		"backup.targets": []config.TargetConf{changed, other2, extra}}, false))
	// In another organisation the control plane's target is not guarded:
	// its admin keeps or drops its targets, an operator adds them.
	acmeOther := other
	acmeOther.PricePerGBMonth = 0.03
	if err := saveAs(t, f, adminOf("acme"), map[string]any{"backup.targets": []config.TargetConf{acmeOther}, "backup.self_target": "other"}, false); err != nil {
		t.Errorf("acme targets: %v", err)
	}
	notForbidden(t, "operator, acme targets", saveAs(t, f, operatorOf("acme"), map[string]any{"backup.targets": []config.TargetConf{acmeOther, extra}}, false))
}

// targetsFixture is a fixture whose default organisation has the targets
// offsite (a repository URL with a password) and other, both with their
// passwords stored, and backup.self_target set to self.
func targetsFixture(t *testing.T, self string) (*fixture, config.TargetConf, config.TargetConf) {
	t.Helper()
	f := newFixture(t, time.Second)
	ctx := context.Background()
	offsite := config.TargetConf{Name: "offsite", Repo: "rest:https://backup:r3po-pw@backup.example.com/restic",
		PasswordSecret: "OFFSITE_RESTIC_PASSWORD", Offbox: true}
	other := config.TargetConf{Name: "other", Repo: "sftp:backup@example.com:/srv/other",
		PasswordSecret: "OTHER_RESTIC_PASSWORD", Offbox: true}
	for _, tc := range []config.TargetConf{offsite, other} {
		if err := f.vault.Set(ctx, allApps(f.st, org), backup.PlatformApp, tc.PasswordSecret, "p4ssword-"+tc.Name, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := f.srv.Service().SaveSettings(ctx, OwnerActor(org, SourceCLI), settingsRequest(t, map[string]any{
		"backup.targets": []config.TargetConf{offsite, other}, "backup.self_target": self}), false); err != nil {
		t.Fatal(err)
	}
	return f, offsite, other
}

func storedTargets(t *testing.T, f *fixture) []config.TargetConf {
	t.Helper()
	snap, err := f.holder.For(context.Background(), org)
	if err != nil {
		t.Fatal(err)
	}
	return snap.Backup.Targets
}

// The UI sends the self target back with its repository password masked: a
// re-save that changes nothing else is not a change to it; changing another
// field of the masked entry is.
func TestSelfTargetMaskedRepoResave(t *testing.T) {
	f, offsite, other := targetsFixture(t, "offsite")
	masked := offsite
	masked.Repo = settings.MaskRepo(offsite.Repo)
	if masked.Repo == offsite.Repo {
		t.Fatal("the repository has no password to mask")
	}
	other2 := other
	other2.PricePerGBMonth = 0.02
	if err := saveAs(t, f, adminOf(org), map[string]any{"backup.targets": []config.TargetConf{masked, other2}}, false); err != nil {
		t.Errorf("re-saving the masked self target: %v", err)
	}
	if got := storedTargets(t, f); len(got) != 2 || got[0].Repo != offsite.Repo || got[1].Repo != other2.Repo || got[1].PricePerGBMonth != 0.02 {
		t.Error("the stored targets are not offsite unchanged and other2") // no repo printed: it carries a password
	}
	changed := masked
	changed.PasswordSecret = "OTHER_RESTIC_PASSWORD"
	for _, dry := range []bool{true, false} {
		wantForbidden(t, "masked and changed", saveAs(t, f, adminOf(org), map[string]any{
			"backup.targets": []config.TargetConf{changed, other2}}, dry), "operator", "offsite")
	}
	if got := storedTargets(t, f); got[0].PasswordSecret != offsite.PasswordSecret {
		t.Errorf("a refused save changed the self target's password secret to %s", got[0].PasswordSecret)
	}
}

// The check runs again under the save lock against the snapshot the save
// replaces: an operator naming offsite the self target between the admin's
// check and its save still stops the admin's change to offsite.
func TestSelfTargetCheckUnderSaveLock(t *testing.T) {
	f, offsite, other := targetsFixture(t, "other")
	svc := f.srv.Service()
	hook := func() {
		svc.beforeSettingsSave.Store(nil)
		if err := saveAs(t, f, operatorOf(org), map[string]any{"backup.self_target": "offsite"}, false); err != nil {
			t.Errorf("operator: %v", err)
		}
	}
	svc.beforeSettingsSave.Store(&hook)
	defer svc.beforeSettingsSave.Store(nil)
	changed := offsite
	changed.Repo = "sftp:backup@example.com:/srv/elsewhere"
	wantForbidden(t, "raced", saveAs(t, f, adminOf(org), map[string]any{
		"backup.targets": []config.TargetConf{changed, other}}, false), "operator", "offsite")
	if got := storedTargets(t, f); got[0].Repo != offsite.Repo {
		t.Error("the admin changed the self target") // no repo printed: it carries a password
	}
	if es := f.auditActions(t); len(es) == 0 {
		t.Fatal("no audit entries")
	} else if _, ok := findEntry(es, "settings.refused"); !ok {
		t.Error("the refusal under the lock is not audited")
	}
}

// A target's repository is what every node's backup agent (root) runs
// restic against, with the node's own credentials and paths: in any
// organisation, only an operator adds a target or changes its repository.
// An admin keeps a target's repository (as stored or sent back masked),
// changes its other fields, or removes it. A refused save is audited and
// changes nothing.
func TestTargetRepositoryNeedsOperator(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	for _, o := range []string{org, "acme"} {
		for _, repo := range []string{"local:/srv/sheerglass/default/shop/data", "/var/lib/sheerglass", "../../etc",
			"sftp:-oProxyCommand=x:/r", "rclone:remote:path", "s3:s3.amazonaws.com/bucket", "rest:https://backup.example.com/r"} {
			ts := []config.TargetConf{{Name: "x", Repo: repo, PasswordSecret: "X_RESTIC_PASSWORD"}}
			for _, dry := range []bool{true, false} {
				wantForbidden(t, o+" admin adds "+repo, saveAs(t, f, adminOf(o), map[string]any{"backup.targets": ts}, dry), "operator")
			}
		}
		snap, err := f.holder.For(ctx, o)
		if err != nil {
			t.Fatal(err)
		}
		if len(snap.Backup.Targets) != 0 {
			t.Errorf("%s: a refused save stored targets", o)
		}
		keep := config.TargetConf{Name: "offsite", Repo: "rest:https://backup:r3po-pw@backup.example.com/restic", PasswordSecret: "X_RESTIC_PASSWORD"}
		notForbidden(t, o+" operator adds", saveAs(t, f, operatorOf(o), map[string]any{"backup.targets": []config.TargetConf{keep}}, false))
		masked := keep
		masked.Repo = settings.MaskRepo(keep.Repo)
		masked.Offbox = true
		notForbidden(t, o+" admin keeps the masked repository", saveAs(t, f, adminOf(o), map[string]any{"backup.targets": []config.TargetConf{masked}}, false))
		moved := keep
		moved.Repo = "rest:https://elsewhere.example.com/restic"
		wantForbidden(t, o+" admin moves the repository", saveAs(t, f, adminOf(o), map[string]any{"backup.targets": []config.TargetConf{moved}}, false), "operator")
		notForbidden(t, o+" admin removes it", saveAs(t, f, adminOf(o), map[string]any{"backup.targets": []config.TargetConf{}}, false))
	}
}

// SheerGlass doesn't give restic an s3: repository's access keys yet, so a new
// s3: target is refused, an operator's too, with a reason that says what to use
// instead. A target stored before (as stored or sent back masked) is kept, so
// that the other targets can be saved; TestStoredS3TargetShowsAsFailed shows it
// failed.
func TestS3TargetRefusedUntilItGetsItsKeys(t *testing.T) {
	old := config.TargetConf{Name: "b2", Repo: "s3:https://key:s3cr3t@s3.example.com/bucket", PasswordSecret: "B2_RESTIC_PASSWORD", Offbox: true}
	f := newFixtureWith(t, time.Second, func(c *fixtureConf) { c.Settings["backup.targets"] = []config.TargetConf{old} })
	for _, repo := range []string{"s3:https://s3.example.com/new", "s3:s3.amazonaws.com/bucket"} {
		ts := []config.TargetConf{old, {Name: "new", Repo: repo, PasswordSecret: "NEW_RESTIC_PASSWORD", Offbox: true}}
		for _, dry := range []bool{true, false} {
			err := saveAs(t, f, operatorOf(org), map[string]any{"backup.targets": ts}, dry)
			var se *ServiceError
			if !errors.As(err, &se) || se.Kind != KindInvalid || !strings.Contains(err.Error(), "access keys") || !strings.Contains(err.Error(), "sftp:") {
				t.Errorf("%s (dry %v): %v", repo, dry, err)
			}
		}
	}
	masked := old
	masked.Repo = settings.MaskRepo(old.Repo)
	masked.PricePerGBMonth = 0.006
	for _, kept := range []config.TargetConf{old, masked} {
		if err := saveAs(t, f, operatorOf(org), map[string]any{"backup.targets": []config.TargetConf{kept}}, false); err != nil {
			t.Errorf("kept %s: %v", kept.Repo, err)
		}
	}
	moved := old
	moved.Repo = "s3:https://s3.example.com/elsewhere"
	if err := saveAs(t, f, operatorOf(org), map[string]any{"backup.targets": []config.TargetConf{moved}}, false); err == nil || !strings.Contains(err.Error(), "access keys") {
		t.Errorf("moved to another s3: repository: %v", err)
	}
}
