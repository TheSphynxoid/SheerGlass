package ui

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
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
