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
// proof; a query is a run, which the answer opens.
func TestQueryDatabaseUI(t *testing.T) {
	f := newSecretsFixture(t)
	page := getPage(t, f, "/apps/galerie/resources")
	if !strings.Contains(page, `action="/apps/galerie/resources/db/query"`) || !strings.Contains(page, `name="sql"`) {
		t.Fatal("the resources page has no query box")
	}
	res := f.post(t, "/apps/galerie/resources/db/query", url.Values{"sql": {"select 1"}})
	if loc := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/apps/galerie/runs/rn-") {
		t.Fatalf("query: %d %q %s", res.StatusCode, loc, body(t, res))
	}
	es := f.auditOf(t, "db.query")
	if len(es) != 1 || es[0].Data["sql_fp"] == nil || strings.Contains(toJSONString(es[0].Data), "select 1") {
		t.Fatalf("db.query entries %+v", es)
	}
	fp, _ := es[0].Data["sql_fp"].(string)
	run := res.Header.Get("Location")
	if page := getPage(t, f, run); !strings.Contains(page, "SQL fingerprint <code>"+fp+"</code>") || strings.Contains(page, "select 1") {
		t.Errorf("the run page for whoever holds secrets.read lacks the fingerprint, or shows the SQL")
	}

	// A deployer, without secrets.read, sees the run and its state, and
	// neither its output nor its SQL's fingerprint.
	f.signInAs(t, f.account(t, "dep", api.RoleDeployer))
	page = getPage(t, f, run)
	for _, want := range []string{"Database query", "Its SQL and output need the secrets.read permission", "database&#39;s content"} {
		if !strings.Contains(page, want) {
			t.Errorf("a deployer's run page lacks %q", want)
		}
	}
	if strings.Contains(page, fp) || strings.Contains(page, "sse-connect") || strings.Contains(page, "psql") {
		t.Error("a deployer's run page shows the fingerprint, the command or the output")
	}
	if res := f.get(t, f.client, run+"/output?from=0", nil); res.StatusCode != http.StatusForbidden {
		t.Errorf("a deployer's output stream: %d", res.StatusCode)
	}
}

// toJSONString is v as JSON, for a look inside an audit entry's data.
func toJSONString(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}
