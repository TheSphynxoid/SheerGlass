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
// PermOperator.
func adminOf(o string) Actor {
	return Actor{Org: o, Name: "alice", Account: "alice", Source: SourceCLI, Perms: adminPerms}
}

func operatorOf(o string) Actor {
	a := adminOf(o)
	a.Perms |= PermOperator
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
			if err := f.vault.Set(ctx, o, backup.PlatformApp, tc.PasswordSecret, "p4ssword-"+tc.Name, "owner"); err != nil {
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
	// Adding or changing another entry is fine; so is leaving offsite as it is.
	other2 := other
	other2.Repo = "sftp:backup@example.com:/srv/other2"
	extra := config.TargetConf{Name: "extra", Repo: "sftp:backup@example.com:/srv/extra", PasswordSecret: "OTHER_RESTIC_PASSWORD"}
	if err := saveAs(t, f, adminOf(org), map[string]any{"backup.targets": []config.TargetConf{offsite, other2, extra}}, false); err != nil {
		t.Errorf("another entry: %v", err)
	}
	// A save that names offsite as the self target in the same request is guarded too.
	wantForbidden(t, "same-request self target", saveAs(t, f, adminOf(org), map[string]any{
		"backup.targets": []config.TargetConf{offsite, other2, extra}, "backup.self_target": "extra"}, false), "system setting")
	// An operator gets past the check.
	notForbidden(t, "operator", saveAs(t, f, operatorOf(org), map[string]any{
		"backup.targets": []config.TargetConf{changed, other2, extra}}, false))
	// In another organisation its own targets are its own.
	if err := saveAs(t, f, adminOf("acme"), map[string]any{"backup.targets": []config.TargetConf{other2, extra}, "backup.self_target": "extra"}, false); err != nil {
		t.Errorf("acme targets: %v", err)
	}
}
