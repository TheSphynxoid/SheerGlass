package ui

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The Backups page sets a target's password, write-only: the answer and
// the audit entry never carry the value; a box secret's name is refused;
// a deployer (no secrets.write) is offered nothing and refused.
func TestBackupsSetTargetPassword(t *testing.T) {
	f := newSecretsFixtureUI(t, nil)
	const value = "b2-passw0rd-v4lue-0001"
	if page := body(t, f.get(t, f.client, "/backups", nil)); !strings.Contains(page, `action="/backups/secrets"`) {
		t.Fatal("the owner is not offered the backup password")
	}
	res := f.post(t, "/backups/secrets", url.Values{"name": {"B2_PASSWORD"}, "value": {value}})
	b := body(t, res)
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "Set the backup password B2_PASSWORD.") {
		t.Fatalf("set: %d", res.StatusCode)
	}
	if strings.Contains(b, value) {
		t.Error("the answer carries the value")
	}
	es := f.auditOf(t, "secret.set")
	if len(es) == 0 {
		t.Fatal("no secret.set entry")
	}
	for _, e := range es {
		if strings.Contains(fmt.Sprint(e), value) {
			t.Error("the audit entry carries the value")
		}
	}
	res = f.post(t, "/backups/secrets", url.Values{"name": {"TUNNEL_TOKEN"}, "value": {value}})
	if b := body(t, res); res.StatusCode != http.StatusForbidden || strings.Contains(b, value) {
		t.Errorf("a box secret: %d (value echoed: %v)", res.StatusCode, strings.Contains(b, value))
	}

	dee := f.account(t, "dee", api.RoleDeployer)
	f.signInAs(t, dee)
	if page := body(t, f.get(t, f.client, "/backups", nil)); strings.Contains(page, `action="/backups/secrets"`) {
		t.Error("a deployer is offered the backup password")
	}
	if res := f.post(t, "/backups/secrets", url.Values{"name": {"B2_PASSWORD"}, "value": {value}}); res.StatusCode != http.StatusForbidden {
		t.Errorf("deployer: %d, want 403", res.StatusCode)
	}
}

// Both pages say what the old local password is still needed for, when a new
// one replaces one that couldn't be read.
func TestReplacingAnUnreadableLocalPassword(t *testing.T) {
	for _, path := range []string{"/backups/secrets", "/secrets/_platform"} {
		for _, htmx := range []bool{false, true} {
			f := newSecretsFixtureUI(t, nil)
			ctx := context.Background()
			q := store.Unscoped(f.st, "damage a value")
			var sealed []byte
			where := ` WHERE org_id=? AND app=? AND name=?`
			if err := q.QueryRowContext(ctx, `SELECT value_enc FROM secrets`+where, fixtureOrg, backup.PlatformApp, backup.LocalPasswordSecret).Scan(&sealed); err != nil {
				t.Fatal(err)
			}
			sealed[len(sealed)-1] ^= 1
			if _, err := q.ExecContext(ctx, `UPDATE secrets SET value_enc=?`+where, sealed, fixtureOrg, backup.PlatformApp, backup.LocalPasswordSecret); err != nil {
				t.Fatal(err)
			}
			form := url.Values{"name": {backup.LocalPasswordSecret}, "value": {"new-v4lue-0001"}}
			var b string
			if htmx {
				_, b = f.hxPost(t, path, form)
			} else {
				b = body(t, f.post(t, path, form))
			}
			if !strings.Contains(b, "still need the old password") || strings.Contains(b, "new-v4lue-0001") {
				t.Errorf("%s (htmx %v): the page does not say it, or shows the value", path, htmx)
			}
		}
	}
}
