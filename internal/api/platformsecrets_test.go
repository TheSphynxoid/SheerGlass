package api

import (
	"bytes"
	"context"
	"io"
	"log"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
)

// putSecret PUTs {"value": value} at path as tok and returns the status, the
// Sheerglass-Notice header and the body.
func putSecret(t *testing.T, f *fixture, path, tok, value string) (int, string, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodPut, f.http.URL+path, strings.NewReader(`{"value":"`+value+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, res.Header.Get("Sheerglass-Notice"), string(b)
}

// vaultHas reports whether org's _platform holds name.
func vaultHas(t *testing.T, f *fixture, o, name string) bool {
	t.Helper()
	ms, err := f.vault.List(context.Background(), o, backup.PlatformApp)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range ms {
		if m.Name == name {
			return true
		}
	}
	return false
}

// adminToken is a token of a non-operator admin of o.
func adminToken(t *testing.T, f *fixture, o, name string) string {
	t.Helper()
	a := memberActor(t, f.st, o, name, RoleAdmin)
	return putToken(t, f.st, o, a.Account, kindPersonal, "t", []string{"admin"}, time.Time{})
}

var selfConf = config.BackupConf{Schedule: "0 3 * * *", SelfTarget: "offsite", Targets: []config.TargetConf{
	{Name: "offsite", Repo: "s3:https://s3.example.com/self", PasswordSecret: "OFFSITE_PW", Offbox: true},
	{Name: "b2", Repo: "s3:https://s3.example.com/bucket", PasswordSecret: "B2_RESTIC_PASSWORD", Offbox: true},
}}

func TestBoxSecretNeedsOperator(t *testing.T) {
	f := newBackupFixture(t, selfConf)
	ctx := context.Background()
	tok := adminToken(t, f, org, "ann")

	for _, name := range []string{"TUNNEL_TOKEN", "OFFSITE_PW"} {
		path := "/v1/apps/" + backup.PlatformApp + "/secrets/" + name
		if code, notice, body := putSecret(t, f, path, tok, "adm1n-value"); code != http.StatusForbidden || notice != "" {
			t.Errorf("admin PUT %s = %d, notice %q, body %s", path, code, notice, body)
		}
		if code, _, body := putSecret(t, f, "/v1/backups/secrets/"+name, tok, "adm1n-value"); code != http.StatusForbidden {
			t.Errorf("admin PUT /v1/backups/secrets/%s = %d, body %s", name, code, body)
		} else if !strings.Contains(body, "/v1/platform/secrets/") {
			t.Errorf("the refusal does not name the platform route: %s", body)
		}
		if code, _, _ := putSecret(t, f, "/v1/platform/secrets/"+name, tok, "adm1n-value"); code != http.StatusForbidden {
			t.Errorf("admin PUT /v1/platform/secrets/%s = %d", name, code)
		}
		if vaultHas(t, f, org, name) {
			t.Errorf("%s was stored by a non-operator", name)
		}
	}
	// The operator's route stores in the default organisation's _platform.
	if err := f.owner.SetPlatformSecret(ctx, "TUNNEL_TOKEN", "0perat0r-value"); err != nil {
		t.Fatal(err)
	}
	if !vaultHas(t, f, org, "TUNNEL_TOKEN") {
		t.Error("TUNNEL_TOKEN not stored")
	}
	// An operator may also go through the old route (with a notice naming the new one).
	owner := f.owner.Token
	code, notice, _ := putSecret(t, f, "/v1/apps/_platform/secrets/OFFSITE_PW", owner, "0perat0r-value2")
	if code != http.StatusNoContent || notice != "platform secrets moved: use `sheerglass platform secret set OFFSITE_PW` (PUT /v1/platform/secrets/OFFSITE_PW)" {
		t.Errorf("operator via the apps route = %d, notice %q", code, notice)
	}
	// The backups route refuses a box secret for an operator too.
	if err := f.owner.SetBackupSecret(ctx, "TUNNEL_TOKEN", "x"); kindOfHTTP(err) != http.StatusForbidden {
		t.Errorf("operator on the backups route: %v", err)
	}
	// A name that is no box secret is refused at the platform route, with the order.
	err := f.owner.SetPlatformSecret(ctx, "B2_RESTIC_PASSWORD", "x")
	wantStatus(t, err, http.StatusBadRequest)
	if !strings.Contains(err.Error(), "/v1/backups/secrets/") {
		t.Errorf("the refusal does not name the backups route: %v", err)
	}
}

// kindOfHTTP is err's HTTP status, 0 for none.
func kindOfHTTP(err error) int {
	if e, ok := err.(*Error); ok {
		return e.Status
	}
	return 0
}

func TestSelfTargetPasswordFollowsSetting(t *testing.T) {
	f := newBackupFixture(t, selfConf)
	ctx := context.Background()
	svc := f.srv.Service()
	for name, want := range map[string]bool{"OFFSITE_PW": true, "B2_RESTIC_PASSWORD": false, "TUNNEL_TOKEN": true, "RESTIC_LOCAL_PASSWORD": false} {
		got, err := svc.boxSecret(ctx, org, name)
		if err != nil || got != want {
			t.Errorf("boxSecret(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
	if got, _ := svc.boxSecret(ctx, "acme", "OFFSITE_PW"); got {
		t.Error("another organisation's OFFSITE_PW is a box secret")
	}
	tok := adminToken(t, f, org, "ann")
	if code, _, _ := putSecret(t, f, "/v1/backups/secrets/OFFSITE_PW", tok, "v1"); code != http.StatusForbidden {
		t.Errorf("admin set the self target's password: %d", code)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"backup.self_target": "b2"}, false); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"OFFSITE_PW": false, "B2_RESTIC_PASSWORD": true} {
		got, err := svc.boxSecret(ctx, org, name)
		if err != nil || got != want {
			t.Errorf("after the change boxSecret(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
	if code, _, body := putSecret(t, f, "/v1/backups/secrets/OFFSITE_PW", tok, "v1"); code != http.StatusNoContent {
		t.Errorf("admin set OFFSITE_PW once it is the organisation's: %d %s", code, body)
	}
	// With no self target only the tunnel token is the box's.
	if err := saveAs(t, f, operatorOf(org), map[string]any{"backup.self_target": ""}, false); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"B2_RESTIC_PASSWORD": false, "TUNNEL_TOKEN": true} {
		if got, err := svc.boxSecret(ctx, org, name); err != nil || got != want {
			t.Errorf("with no self target boxSecret(%s) = %v, %v; want %v", name, got, err, want)
		}
	}
}

func TestOrgBackupSecretKeepsWorking(t *testing.T) {
	f := newBackupFixture(t, selfConf)
	ctx := context.Background()
	if _, err := f.st.CreateOrg(ctx, "acme", "Acme"); err != nil {
		t.Fatal(err)
	}
	tok := adminToken(t, f, "acme", "bea")
	code, notice, body := putSecret(t, f, "/v1/apps/_platform/secrets/OFFSITE_PW", tok, "acme-pw-1")
	if code != http.StatusNoContent {
		t.Fatalf("apps route = %d %s", code, body)
	}
	if notice != "platform secrets moved: use `sheerglass backup secret set OFFSITE_PW` (PUT /v1/backups/secrets/OFFSITE_PW)" {
		t.Errorf("notice = %q", notice)
	}
	if code, notice, body := putSecret(t, f, "/v1/backups/secrets/OFFSITE_PW", tok, "acme-pw-2"); code != http.StatusNoContent || notice != "" {
		t.Errorf("backups route = %d, notice %q, %s", code, notice, body)
	}
	if !vaultHas(t, f, "acme", "OFFSITE_PW") || vaultHas(t, f, org, "OFFSITE_PW") {
		t.Error("the password is not in acme's _platform alone")
	}
	// An operator route never stores into acme.
	if err := f.owner.SetPlatformSecret(ctx, "TUNNEL_TOKEN", "t"); err != nil {
		t.Fatal(err)
	}
	if vaultHas(t, f, "acme", "TUNNEL_TOKEN") || !vaultHas(t, f, org, "TUNNEL_TOKEN") {
		t.Error("the platform route did not store in the default organisation")
	}
}

func TestLocalPasswordNotReplacedOnAnyRoute(t *testing.T) {
	f := newBackupFixture(t, selfConf)
	ctx := context.Background()
	if err := f.vault.Set(ctx, org, backup.PlatformApp, backup.LocalPasswordSecret, "l0cal-pw-value", "owner"); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/apps/_platform/secrets/" + backup.LocalPasswordSecret, "/v1/backups/secrets/" + backup.LocalPasswordSecret} {
		code, _, body := putSecret(t, f, path, f.owner.Token, "n3w-value")
		if code != http.StatusConflict {
			t.Errorf("PUT %s = %d %s, want 409", path, code, body)
		}
	}
	got, err := f.vault.Resolve(ctx, org, backup.PlatformApp, backup.LocalPasswordSecret)
	if err != nil || got != "l0cal-pw-value" {
		t.Errorf("the local password changed")
	}
}

func TestPlatformSecretsNeverInOutput(t *testing.T) {
	f := newBackupFixture(t, selfConf)
	var logs bytes.Buffer
	log.SetOutput(&logs)
	t.Cleanup(func() { log.SetOutput(io.Discard) })
	const v1, v2, v3 = "pl4tf0rm-secret-aaa", "pl4tf0rm-secret-bbb", "pl4tf0rm-secret-ccc"
	tok := adminToken(t, f, org, "ann")
	var seen strings.Builder
	record := func(code int, notice, body string) {
		seen.WriteString(notice + "\n" + body + "\n")
		_ = code
	}
	record(putSecret(t, f, "/v1/platform/secrets/TUNNEL_TOKEN", f.owner.Token, v1))
	record(putSecret(t, f, "/v1/apps/_platform/secrets/OFFSITE_PW", f.owner.Token, v2))
	record(putSecret(t, f, "/v1/backups/secrets/TUNNEL_TOKEN", f.owner.Token, v3))
	record(putSecret(t, f, "/v1/apps/_platform/secrets/TUNNEL_TOKEN", tok, v3))
	record(putSecret(t, f, "/v1/platform/secrets/B2_RESTIC_PASSWORD", f.owner.Token, v3))
	record(putSecret(t, f, "/v1/backups/secrets/lower", tok, v3))
	vs := []string{v1, v2, v3}
	noneIn(t, "responses and notices", seen.String(), vs)
	noneIn(t, "server log", logs.String(), vs)
	var texts []string
	for _, e := range f.auditActions(t) {
		texts = append(texts, e.Action+" "+e.Target+" "+toJSON(t, e.Data))
	}
	noneIn(t, "audit log", strings.Join(texts, "\n"), vs)
	if !strings.Contains(strings.Join(texts, "\n"), "secret.set") {
		t.Error("no secret.set audit entry")
	}
}
