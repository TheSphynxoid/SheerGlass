package ui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// The app's secrets page shows a value on request (escaped, with a copy
// button, kept by no cache), downloads them all, and needs a recent proof:
// the sign-in gives one, it lapses, and a code gives another.
func TestShowAndDownloadSecrets(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	const odd = `<script>alert(1)</script>"&x`
	if _, err := f.svc.SetSecret(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", "ODD_ONE", odd); err != nil {
		t.Fatal(err)
	}
	page := getPage(t, f, "/apps/galerie/env")
	for _, want := range []string{`action="/apps/galerie/secrets/ODD_ONE/show"`, `action="/apps/galerie/secrets/export"`, "Values can be shown and downloaded until", " UTC."} {
		if !strings.Contains(page, want) {
			t.Errorf("the secrets page lacks %q", want)
		}
	}
	if strings.Contains(page, "&lt;script&gt;") || strings.Contains(page, odd) {
		t.Error("the page shows a value nobody asked for")
	}

	res, b := f.hxPost(t, "/apps/galerie/secrets/ODD_ONE/show", url.Values{"csrf": {f.csrf()}})
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" || !strings.Contains(b, "data-shown-secret") {
		t.Fatalf("show: %d %q %.300s", res.StatusCode, res.Header.Get("Cache-Control"), b)
	}
	if strings.Contains(b, "<script>alert") || !strings.Contains(b, "<code>&lt;script&gt;alert(1)&lt;/script&gt;&#34;&amp;x</code>") ||
		!strings.Contains(b, `data-copy="&lt;script&gt;alert(1)&lt;/script&gt;&#34;&amp;x"`) {
		t.Errorf("the value is not shown escaped, as code with a copy button: %s", b)
	}
	n := 0
	for _, e := range f.auditOf(t, "secret.reveal") {
		if e.Data["name"] == "ODD_ONE" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d secret.reveal entries of ODD_ONE, want 1", n)
	}
	if page := getPage(t, f, "/apps/galerie/env"); strings.Contains(page, "&lt;script&gt;alert") {
		t.Error("the page read again still shows the value")
	}

	res = f.post(t, "/apps/galerie/secrets/export", nil)
	d := body(t, res)
	if res.StatusCode != http.StatusOK || res.Header.Get("Cache-Control") != "no-store" ||
		res.Header.Get("Content-Disposition") != `attachment; filename="galerie.env"` || !strings.Contains(d, "ODD_ONE=\"<script>alert(1)</script>\\\"&x\"\n") {
		t.Fatalf("download: %d %v %q", res.StatusCode, res.Header, d)
	}
	if es := f.auditOf(t, "secrets.export"); len(es) != 1 || !strings.Contains(toJSONString(es[0].Data["names"]), "ODD_ONE") {
		t.Errorf("secrets.export entries %+v", es)
	}

	// Past the proof's 15 minutes the service asks for a code; a code gives
	// another 15.
	f.clock.mu.Lock()
	f.clock.t = f.clock.t.Add(api.SecretsProofFor + time.Minute)
	f.clock.mu.Unlock()
	res, b = f.hxPost(t, "/apps/galerie/secrets/ODD_ONE/show", url.Values{"csrf": {f.csrf()}})
	if res.StatusCode != http.StatusForbidden || !strings.Contains(b, "enter a code from your authenticator first") || strings.Contains(b, "alert(1)") {
		t.Errorf("show past the proof: %d %s", res.StatusCode, b)
	}
	res, b = f.hxPost(t, "/apps/galerie/secrets/prove", url.Values{"csrf": {f.csrf()}, "code": {"000000"}})
	if res.StatusCode < 400 {
		t.Errorf("a wrong code: %d %s", res.StatusCode, b)
	}
	code := totpAt(f.dana.Secret, f.clock.next())
	res, b = f.hxPost(t, "/apps/galerie/secrets/prove", url.Values{"csrf": {f.csrf()}, "code": {code}})
	if res.StatusCode != http.StatusOK || !strings.Contains(b, "Code accepted") || strings.Contains(b, code) {
		t.Fatalf("prove: %d %s", res.StatusCode, b)
	}
	if res, _ = f.hxPost(t, "/apps/galerie/secrets/ODD_ONE/show", url.Values{"csrf": {f.csrf()}}); res.StatusCode != http.StatusOK {
		t.Errorf("show after a code: %d", res.StatusCode)
	}
}

// The resources page offers a query of each database, behind the same
// proof; a query is a run, which the answer opens. Letting it write is
// offered to whoever holds secrets.read (and deploy); a read-only query to
// whoever holds db.read: a deployer sees the box without the tick, a viewer
// no box.
func TestQueryDatabaseUI(t *testing.T) {
	f := newSecretsFixture(t)
	page := getPage(t, f, "/apps/galerie/resources")
	if !strings.Contains(page, `action="/apps/galerie/resources/db/query"`) || !strings.Contains(page, `name="sql"`) || !strings.Contains(page, `name="write"`) {
		t.Fatal("the resources page has no query box, or no tick to let it write")
	}
	query := func(v url.Values) (run, fp string) {
		t.Helper()
		before := len(f.auditOf(t, "db.query"))
		res := f.post(t, "/apps/galerie/resources/db/query", v)
		if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/apps/galerie/runs/rn-") {
			t.Fatalf("query: %d %q %s", res.StatusCode, loc, body(t, res))
		}
		es := f.auditOf(t, "db.query")
		if len(es) != before+1 || es[len(es)-1].Data["sql_fp"] == nil || strings.Contains(toJSONString(es), "select 1") {
			t.Fatalf("db.query entries %+v", es)
		}
		fp, _ = es[len(es)-1].Data["sql_fp"].(string)
		return res.Header.Get("Location"), fp
	}
	// Whoever holds secrets.read queries as the owner (as in v0.20.5).
	if !strings.Contains(page, "It runs as the database's owner, read-only by default") {
		t.Error("the owner's query box does not say it runs as the owner")
	}
	ownerRun, ownerFP := query(url.Values{"sql": {"select 1"}})
	writeRun, writeFP := query(url.Values{"sql": {"select 1 as w"}, "write": {"yes"}})
	for run, fp := range map[string]string{ownerRun: ownerFP, writeRun: writeFP} {
		if page := getPage(t, f, run); !strings.Contains(page, "SQL fingerprint <code>"+fp+"</code>") || strings.Contains(page, "select 1") {
			t.Errorf("the run page for whoever holds secrets.read lacks the fingerprint, or shows the SQL")
		}
	}

	// A deployer holds db.read, not secrets.read: it is offered a read-only
	// query, run as the read-only role, and sees its run whole; of a query
	// run as the owner, it sees the run and its state, neither its output
	// nor its SQL's fingerprint.
	f.signInAs(t, f.account(t, "dep", api.RoleDeployer))
	page = getPage(t, f, "/apps/galerie/resources")
	if !strings.Contains(page, `action="/apps/galerie/resources/db/query"`) || strings.Contains(page, `name="write"`) {
		t.Error("a deployer is not offered a read-only query, or is offered to let it write")
	}
	if !strings.Contains(page, "It runs as the database's read-only role") || strings.Contains(page, "as the database's owner") {
		t.Error("the deployer's query box does not say it runs as the read-only role")
	}
	readRun, readFP := query(url.Values{"sql": {"select 1"}})
	if page := getPage(t, f, readRun); !strings.Contains(page, "SQL fingerprint <code>"+readFP+"</code>") {
		t.Error("a deployer's page of its read-only query lacks its fingerprint")
	}
	for _, run := range []string{ownerRun, writeRun} {
		page = getPage(t, f, run)
		for _, want := range []string{"Database query", "Its SQL and output need the secrets.read permission", "database&#39;s content"} {
			if !strings.Contains(page, want) {
				t.Errorf("a deployer's run page lacks %q", want)
			}
		}
		if strings.Contains(page, writeFP) || strings.Contains(page, ownerFP) || strings.Contains(page, "sse-connect") || strings.Contains(page, "psql") {
			t.Error("a deployer's run page shows the fingerprint, the command or the output")
		}
		if res := f.get(t, f.client, run+"/output?from=0", nil); res.StatusCode != http.StatusForbidden {
			t.Errorf("a deployer's output stream: %d", res.StatusCode)
		}
	}
	res := f.post(t, "/apps/galerie/resources/db/query", url.Values{"sql": {"select 2"}, "write": {"yes"}})
	if b := body(t, res); res.StatusCode < 400 || !strings.Contains(b, "secrets.read") {
		t.Errorf("a deployer's query that may write: %d %s", res.StatusCode, b)
	}

	// A viewer holds neither: no box, and no query's run.
	f.signInAs(t, f.account(t, "vic", api.RoleViewer))
	if page := getPage(t, f, "/apps/galerie/resources"); strings.Contains(page, `/resources/db/query"`) {
		t.Error("a viewer is offered a query")
	}
	if res := f.get(t, f.client, readRun, nil); res.StatusCode == http.StatusOK && strings.Contains(body(t, res), readFP) {
		t.Error("a viewer's page of a read-only query shows its fingerprint")
	}
}

// toJSONString is v as JSON, for a look inside an audit entry's data.
func toJSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// Past the proof, the forms that lead to a secret's value ask for a code
// and take one typed with them: a run given secrets and a token with the
// secrets scope. A run given none, and a read token, ask for none.
func TestFormsToSecretsAskForTheProof(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	if _, err := f.svc.SetSecret(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), "galerie", "RUN_ME", "run-v4lue"); err != nil {
		t.Fatal(err)
	}
	f.ui.now = f.clock.Now
	f.clock.mu.Lock()
	f.clock.t = f.clock.t.Add(api.SecretsProofFor + time.Minute)
	f.clock.mu.Unlock()
	if page := getPage(t, f, "/apps/galerie"); !strings.Contains(page, `name="code"`) {
		t.Error("the run form past the proof has no field for a code")
	}
	run := url.Values{"service": {"web"}, "command": {"printenv\nRUN_ME"}, "image": {"ghcr.io/x/galerie-web@sha256:bbb"}}
	if res := f.post(t, "/apps/galerie/runs", run); res.StatusCode != http.StatusSeeOther {
		t.Errorf("a run given no secret: %d %s", res.StatusCode, body(t, res))
	}
	run.Set("secret", "RUN_ME")
	res := f.post(t, "/apps/galerie/runs", run)
	if b := body(t, res); res.StatusCode != http.StatusForbidden || !strings.Contains(b, "enter a code from your authenticator first") {
		t.Errorf("a run given a secret past the proof: %d %s", res.StatusCode, b)
	}
	token := url.Values{"name": {"t"}, "scope": {"secrets"}, "expires": {"3600"}}
	res = f.post(t, "/tokens", token)
	if b := body(t, res); res.StatusCode != http.StatusForbidden || !strings.Contains(b, "enter a code from your authenticator first") {
		t.Errorf("a secrets token past the proof: %d %s", res.StatusCode, b)
	}
	if res := f.post(t, "/tokens", url.Values{"name": {"r"}, "scope": {"read"}, "expires": {"3600"}}); res.StatusCode != http.StatusOK {
		t.Errorf("a read token: %d", res.StatusCode)
	}
	if page := getPage(t, f, "/tokens"); !strings.Contains(page, `name="code"`) {
		t.Error("the token form past the proof has no field for a code")
	}

	run.Set("code", totpAt(f.dana.Secret, f.clock.next()))
	res = f.post(t, "/apps/galerie/runs", run)
	if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/apps/galerie/runs/rn-") {
		t.Errorf("a run given a secret, with a code: %d %s", res.StatusCode, body(t, res))
	}
	if page := getPage(t, f, "/tokens"); strings.Contains(page, `name="code"`) {
		t.Error("the token form asks for a code within the proof")
	}
	if res := f.post(t, "/tokens", token); res.StatusCode != http.StatusOK {
		t.Errorf("a secrets token within the proof: %d", res.StatusCode)
	}
}

// Past the proof, a join token asks for a code and takes one typed with it,
// and the nodes page offers the field.
func TestJoinTokenAsksForTheProof(t *testing.T) {
	f := newSecretsFixture(t)
	f.ui.now = f.clock.Now
	f.clock.mu.Lock()
	f.clock.t = f.clock.t.Add(api.SecretsProofFor + time.Minute)
	f.clock.mu.Unlock()
	if page := getPage(t, f, "/nodes"); !strings.Contains(page, `name="code"`) {
		t.Error("the join token form past the proof has no field for a code")
	}
	res := f.post(t, "/nodes/join-token", url.Values{"replace": {""}})
	if b := body(t, res); res.StatusCode != http.StatusForbidden || !strings.Contains(b, "enter a code from your authenticator first") {
		t.Errorf("a join token past the proof: %d %s", res.StatusCode, b)
	}
	res = f.post(t, "/nodes/join-token", url.Values{"replace": {""}, "code": {totpAt(f.dana.Secret, f.clock.next())}})
	if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, "sheerglass-agent join") {
		t.Errorf("a join token with a code: %d %.300s", res.StatusCode, b)
	}
}

// Past the proof, unlocking an account and resetting its authenticator ask
// for a code on their confirmation, and take one typed with it.
func TestAccountRecoveryAsksForTheProof(t *testing.T) {
	f := newSecretsFixture(t)
	f.ui.now = f.clock.Now
	f.account(t, "vera", api.RoleViewer)
	f.clock.mu.Lock()
	f.clock.t = f.clock.t.Add(api.SecretsProofFor + time.Minute)
	f.clock.mu.Unlock()
	for _, action := range []string{"unlock", "reset-totp"} {
		path := "/platform/accounts/vera/" + action
		res := f.post(t, path, url.Values{"reason": {"ticket 4412"}})
		if b := body(t, res); res.StatusCode != http.StatusOK || !strings.Contains(b, `name="code"`) {
			t.Errorf("%s's confirmation past the proof has no field for a code: %d", action, res.StatusCode)
		}
		confirm := url.Values{"reason": {"ticket 4412"}, "confirm": {"yes"}}
		res = f.post(t, path, confirm)
		if b := body(t, res); res.StatusCode != http.StatusForbidden || !strings.Contains(b, "enter a code from your authenticator first") {
			t.Errorf("%s past the proof: %d %.300s", action, res.StatusCode, b)
		}
		confirm.Set("code", totpAt(f.dana.Secret, f.clock.next()))
		if res := f.post(t, path, confirm); res.StatusCode != http.StatusOK {
			t.Errorf("%s with a code: %d %.300s", action, res.StatusCode, body(t, res))
		}
		f.clock.mu.Lock()
		f.clock.t = f.clock.t.Add(api.SecretsProofFor + time.Minute)
		f.clock.mu.Unlock()
	}
}
