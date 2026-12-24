package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// A value is read once: what the checks read is what is stored. A key given
// twice, in any case, or a field's name in another case, is refused for a
// person as for an agent, through the API and the service (the UI's way), so
// that no check reads one repository while the store keeps another.
func TestTargetRepositoryReadOnce(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	const cur = "rest:https://backup:r3po-pw@backup.example.com/restic"
	const other = "rest:https://other:0ther-pw@other.example.com/restic"
	for _, o := range []string{org, "acme"} {
		keep := []config.TargetConf{
			{Name: "offsite", Repo: cur, PasswordSecret: "X_RESTIC_PASSWORD", Offbox: true},
			{Name: "second", Repo: other, PasswordSecret: "X_RESTIC_PASSWORD"},
		}
		if o == org {
			keep[0].Name = "self"
		}
		values := map[string]any{"backup.targets": keep}
		if o == org {
			values["backup.self_target"] = "self"
		}
		if err := saveAs(t, f, operatorOf(o), values, false); err != nil {
			t.Fatalf("%s: operator adds the targets: %v", o, err)
		}
		name := keep[0].Name
		masked := settings.MaskRepo(other)
		for what, raw := range map[string]string{
			"repo then REPO": fmt.Sprintf(`[{"name":%q,"repo":"/var/tmp/elsewhere","REPO":%q,"password_secret":"X_RESTIC_PASSWORD","offbox":true},{"name":"second","repo":%q,"password_secret":"X_RESTIC_PASSWORD"}]`, name, settings.MaskRepo(cur), masked),
			"REPO then repo": fmt.Sprintf(`[{"name":%q,"REPO":"/var/tmp/elsewhere","repo":%q,"password_secret":"X_RESTIC_PASSWORD","offbox":true},{"name":"second","repo":%q,"password_secret":"X_RESTIC_PASSWORD"}]`, name, settings.MaskRepo(cur), masked),
			"Repo alone":     fmt.Sprintf(`[{"name":%q,"Repo":"/var/tmp/elsewhere","password_secret":"X_RESTIC_PASSWORD","offbox":true}]`, name),
			"password twice": fmt.Sprintf(`[{"name":%q,"repo":%q,"password_secret":"MINE","PASSWORD_SECRET":"X_RESTIC_PASSWORD","offbox":true},{"name":"second","repo":%q,"password_secret":"X_RESTIC_PASSWORD"}]`, name, settings.MaskRepo(cur), masked),
		} {
			for _, dry := range []bool{true, false} {
				_, err := f.srv.Service().SaveSettings(ctx, adminOf(o), SettingsRequest{Values: map[string]json.RawMessage{"backup.targets": json.RawMessage(raw)}}, dry)
				if err == nil {
					t.Errorf("%s: an admin's save with %s was taken", o, what)
				}
			}
			// A save of something else afterwards brings nothing in.
			if err := saveAs(t, f, adminOf(o), map[string]any{"backup.offbox_default": ""}, false); err != nil {
				t.Fatalf("%s: a later save: %v", o, err)
			}
			snap, err := f.holder.For(ctx, o)
			if err != nil {
				t.Fatal(err)
			}
			if len(snap.Backup.Targets) != 2 || snap.Backup.Targets[0].Repo != cur || snap.Backup.Targets[0].PasswordSecret != "X_RESTIC_PASSWORD" {
				t.Errorf("%s: after %s the targets are %+v", o, what, snap.Backup.Targets)
			}
		}
	}

	// Through the API, a person's body is read as an agent's is.
	acc := putMember(t, f.st, "acme", "ada", RoleAdmin, false)
	tok := putToken(t, f.st, "acme", acc.ID, "personal", "laptop", []string{"admin"}, time.Time{})
	for _, body := range []string{
		`{"values":{"backup.targets":[{"name":"offsite","repo":"/x","REPO":"/y"}]}}`,
		`{"values":{"backup.offbox_default":"","BACKUP.OFFBOX_DEFAULT":"x"},"VALUES":{}}`,
		`{"Values":{"backup.offbox_default":""}}`,
		`{"values":{"backup.offbox_default":""}} {"values":{}}`,
	} {
		code, msg := postAs(t, f, http.MethodPut, "/v1/settings", tok, body)
		if code != http.StatusBadRequest || !strings.HasPrefix(msg, "bad request body: ") {
			t.Errorf("PUT /v1/settings %s = %d %q, want 400", body, code, msg)
		}
	}
	if code, msg := postAs(t, f, http.MethodPut, "/v1/settings", tok, `{"values":{"backup.offbox_default":""}}`); code != http.StatusOK {
		t.Errorf("a plain save = %d %q", code, msg)
	}
}
