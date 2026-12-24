package ui

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
)

// addAudit appends an entry with the given source.
func addAudit(t *testing.T, f *secretsFixture, source, actor, action, target string, data map[string]any) {
	t.Helper()
	ctx := audit.WithSource(context.Background(), source)
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: fixtureOrg, Actor: actor, Action: action, Target: target, Data: data}); err != nil {
		t.Fatal(err)
	}
}

func TestAuditPageNewestFirstAndFilters(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.first", "galerie", nil)
	addAudit(t, f, "cli", "owner", "zz.second", "galerie", nil)
	b := getPage(t, f, "/audit")
	i1, i2 := strings.Index(b, "zz.first"), strings.Index(b, "zz.second")
	if i1 < 0 || i2 < 0 || i2 > i1 {
		t.Errorf("not newest first: first at %d, second at %d", i1, i2)
	}
	for _, want := range []string{">Intact<", `name="source"`, `name="actor"`, `name="action"`, `name="app"`, `<option value="oauth"`} {
		if !strings.Contains(b, want) {
			t.Errorf("the audit page lacks %q", want)
		}
	}
	b = getPage(t, f, "/audit?source=ui")
	if !strings.Contains(b, "zz.first") || strings.Contains(b, "zz.second") {
		t.Error("the source filter does not keep only UI entries")
	}
	b = getPage(t, f, "/audit?action=zz.second&app=galerie&actor=owner")
	if strings.Contains(b, "zz.first") || !strings.Contains(b, "zz.second") {
		t.Error("the action filter is wrong")
	}
	if res := f.get(t, f.client, "/audit?before=banana", nil); res.StatusCode != 400 {
		t.Errorf("a bad cursor: %d", res.StatusCode)
	}
	if res := f.get(t, f.client, "/audit?app=A%20B", nil); res.StatusCode != 400 {
		t.Errorf("a bad app: %d", res.StatusCode)
	}
}

func TestAuditPaging(t *testing.T) {
	f := newSecretsFixture(t)
	for i := 0; i < 70; i++ {
		addAudit(t, f, "ui", "owner", fmt.Sprintf("pg.n%03d", i), "galerie", nil)
	}
	b := getPage(t, f, "/audit?source=ui")
	if !strings.Contains(b, "pg.n069") || strings.Contains(b, "pg.n000") {
		t.Error("the first page is not the newest")
	}
	i := strings.Index(b, "Older than #")
	if i < 0 {
		t.Fatal("no older link")
	}
	if !strings.Contains(b, `href="/audit?before=`) || !strings.Contains(b, "source=ui") {
		t.Errorf("the older link loses the filters or the cursor")
	}
	// Follow it: the next page holds the older entries and not the newest.
	rest := b[strings.Index(b, `href="/audit?before=`)+len(`href="`):]
	link := html.UnescapeString(rest[:strings.Index(rest, `"`)])
	b2 := getPage(t, f, link)
	if strings.Contains(b2, "pg.n069") || !strings.Contains(b2, "pg.n000") {
		t.Error("the second page is wrong")
	}
}

func TestAuditBrokenBadge(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.one", "galerie", nil)
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE audit SET actor='mallory' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	b := getPage(t, f, "/audit")
	if !strings.Contains(b, "Something is wrong from entry #1 on") || strings.Contains(b, ">Intact<") {
		t.Errorf("no broken badge")
	}
}

// A damaged entry is listed as far as it can be read, and the page still
// says that the chain is broken there.
func TestAuditListsADamagedEntry(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.one", "galerie", map[string]any{"k": "kept-data"})
	addAudit(t, f, "ui", "owner", "zz.two", "galerie", nil)
	var seq int64
	q := store.Unscoped(f.st, "test")
	if err := q.QueryRowContext(context.Background(), `SELECT seq FROM audit WHERE action='zz.one'`).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int64{seq, seq + 1} { // an older entry, then the newest too
		if _, err := q.ExecContext(context.Background(), `UPDATE audit SET old_hashes_enc=data_enc WHERE seq=?`, at); err != nil {
			t.Fatal(err)
		}
		b := getPage(t, f, "/audit")
		for _, want := range []string{">Can\u2019t be checked<", "zz.one", "zz.two", "Can\u2019t be opened"} {
			if !strings.Contains(b, want) {
				t.Errorf("entry %d damaged: the page has no %q", at, want)
			}
		}
	}
}

func TestAuditVerifyCache(t *testing.T) {
	f := newSecretsFixture(t)
	b := getPage(t, f, "/audit")
	if !strings.Contains(b, ">Intact<") {
		t.Fatal("not verified")
	}
	// Same head: the result is reused (a quiet tamper stays unseen by the page
	// until the head moves; the verify endpoint and the CLI always re-check).
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE audit SET actor='mallory' WHERE seq=1`); err != nil {
		t.Fatal(err)
	}
	if b = getPage(t, f, "/audit"); !strings.Contains(b, ">Intact<") {
		t.Error("the cached result was not reused for the same head")
	}
	// A new entry moves the head and re-verifies.
	addAudit(t, f, "ui", "owner", "zz.more", "galerie", nil)
	if b = getPage(t, f, "/audit"); !strings.Contains(b, "Something is wrong from entry #1 on") {
		t.Error("a new head did not invalidate the cache")
	}
}

// The verification cache holds the organisation's result: a member bound
// to one app gets no orgReader, so never the cached state, even when the
// newest entry it reads is the organisation's head; VerifyAudit refuses it
// too.
func TestAuditVerifyCacheGatedFirst(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: fixtureOrg, Actor: "owner", Action: "zz.head", Target: "galerie", App: "galerie"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "/audit", nil)
	o, ok := f.ui.orgReads(api.OwnerActor(fixtureOrg, api.SourceUI))
	if !ok {
		t.Fatal("the owner has no orgReader")
	}
	if s, err := o.chainState(r); err != nil || s.state != "intact" {
		t.Fatalf("owner's chain state = %+v, %v", s, err)
	}
	every := f.st.For(store.NewScope(fixtureOrg, store.AppSet{All: true}))
	apps, err := every.Apps(ctx)
	if err != nil {
		t.Fatal(err)
	}
	acc, err := f.st.CreateAccount(ctx, "vera", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := every.SetMember(ctx, acc.ID, string(api.RoleViewer), ""); err != nil {
		t.Fatal(err)
	}
	var id string
	for _, a := range apps {
		if a.Name == "galerie" {
			id = a.ID
		}
	}
	vera := api.Actor{Org: fixtureOrg, Name: "vera", Account: acc.ID, Source: api.SourceUI, Access: authz.Principal{Org: fixtureOrg, Account: acc.ID,
		Bindings: []authz.Binding{{Role: api.RoleViewer, Scope: authz.BindingScope{Kind: authz.ScopeApp, App: id}}}}}
	head, err := f.svc.Audit(ctx, vera, api.AuditQuery{Newest: true, Limit: 1})
	if err != nil || len(head) != 1 || head[0].Action != "zz.head" {
		t.Fatalf("vera's newest entry = %v, %v; want the organisation's head", head, err)
	}
	if _, ok := f.ui.orgReads(vera); ok {
		t.Error("an app-scoped member has an orgReader")
	}
	if _, err := f.svc.VerifyAudit(ctx, vera); err == nil {
		t.Error("VerifyAudit admitted an app-scoped member")
	}
	if b := getPageAs(t, f, vera, "/audit"); strings.Contains(b, ">Intact<") || strings.Contains(b, "complete and unchanged") {
		t.Error("an app-scoped member's audit page shows the chain state")
	}
}

func TestAuditPolish(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.big", "galerie", map[string]any{"blob": strings.Repeat("x", 10000)})
	b := getPage(t, f, "/audit?source=ui")
	if strings.Contains(b, strings.Repeat("x", 5000)) || !strings.Contains(b, "\u2026") {
		t.Error("large data is not truncated")
	}
	b = getPage(t, f, "/audit?source=weird")
	if !strings.Contains(b, `<option value="weird" selected`) {
		t.Error("an unknown source is not kept in the dropdown")
	}
}

func TestAuditDataEscaped(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.xss", "galerie", map[string]any{"note": "<script>alert(1)</script>"})
	b := getPage(t, f, "/audit")
	if strings.Contains(b, "<script>alert(1)") || !strings.Contains(b, "&lt;script&gt;alert(1)") {
		t.Error("audit data is not escaped")
	}
}

// The operators' page says what is wrong with the logs and takes the reason;
// accepted, the break stays named.
func TestPlatformAuditAccept(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.one", "galerie", nil)
	b := getPage(t, f, "/platform/audit")
	if !strings.Contains(b, ">Intact<") || strings.Contains(b, `action="/platform/audit/accept"`) {
		t.Fatal("an intact log: no badge, or a form")
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `UPDATE audit SET actor='mallory' WHERE seq=1 AND org_id=?`, fixtureOrg); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Unscoped(f.st, "test").ExecContext(context.Background(), `CREATE TRIGGER helper AFTER INSERT ON runs BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	if b = getPage(t, f, "/platform/audit"); !strings.Contains(b, ">Intact<") {
		t.Error("the page checks everything at each view")
	}
	b = getPage(t, f, "/platform/audit?check=now")
	for _, want := range []string{">Broken<", "the entry does not fit its hash", "#1", "All logs", "trigger helper on runs: added", `action="/platform/audit/accept"`, "own takeover", `name="problems_id" value="`} {
		if !strings.Contains(b, want) {
			t.Errorf("the page has no %q", want)
		}
	}
	if strings.Contains(b, "mallory") {
		t.Error("the page shows something from an organisation's entry")
	}
}

// The head to download is the organisation's newest entry, as the CLI reads it;
// a member limited to an app gets none.
func TestAuditHeadDownload(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.one", "galerie", nil)
	if b := getPage(t, f, "/audit/head"); !strings.HasPrefix(b, "# The audit log isn't signed yet") {
		t.Errorf("before the first signature: %q", b)
	}
	if b := getPage(t, f, "/audit"); !strings.Contains(b, `href="/audit/head"`) {
		t.Error("the page has no download")
	}
}

// A log intact since a break that an operator accepted is never shown Intact
// alone: the Audit page names the break, when it was accepted and its first
// bad entry, and so does the operators' page. (The fixture's log isn't
// signed, so the check's result is the one the page keeps for the head.)
func TestAcceptedBreakNeverHidden(t *testing.T) {
	f := newSecretsFixture(t)
	ctx := context.Background()
	addAudit(t, f, "ui", "owner", "zz.one", "galerie", nil)
	head, err := f.svc.Audit(ctx, api.OwnerActor(fixtureOrg, api.SourceUI), api.AuditQuery{Newest: true, Limit: 1})
	if err != nil || len(head) != 1 {
		t.Fatal(head, err)
	}
	accepted := time.Date(2026, 12, 16, 9, 30, 0, 0, time.UTC)
	f.ui.verify.put(fixtureOrg, verified{head[0].Seq, head[0].Hash, logState{state: "intact", at: time.Now(),
		breaks: []api.AuditBreak{{At: accepted, FirstBad: 3}}}})
	b := getPage(t, f, "/audit")
	for _, want := range []string{">Intact since a break<", "Intact since the break accepted on 2026-12-16 09:30 UTC", "Breaks that an operator accepted",
		"This log was broken from entry #3 on."} {
		if !strings.Contains(b, want) {
			t.Errorf("the Audit page has no %q", want)
		}
	}
	if strings.Contains(b, ">Intact<") {
		t.Error("the Audit page shows Intact alone for a log with an accepted break")
	}
	c := auditCheckProps(&api.PlatformAuditVerify{State: "intact", CheckedAt: accepted, Breaks: []api.PlatformAuditBreak{{At: accepted, By: "dana", Reason: "restored a backup"}}})
	if c.Word == components.StatusIntact.Word || len(c.Breaks) != 1 {
		t.Errorf("the operators' page: %q with %d breaks", c.Word, len(c.Breaks))
	}
}

// Downloading the head logs nothing: only a failure is logged, once.
func TestAuditHeadDownloadLogsNothing(t *testing.T) {
	f := newSecretsFixture(t)
	addAudit(t, f, "ui", "owner", "zz.one", "galerie", nil)
	var logged bytes.Buffer
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	getPage(t, f, "/audit/head")
	if s := logged.String(); s != "" {
		t.Errorf("a download logged %q", s)
	}
}

// A page cut by size, before it holds a page's worth of entries, still
// links to the older ones, in the organisation's log and the platform's.
func TestAuditPageCutBySizeLinksOlder(t *testing.T) {
	f := newSecretsFixture(t)
	big := strings.Repeat("b", 3<<20)
	for _, o := range []string{fixtureOrg, api.PlatformSessionOrg} {
		for _, e := range []audit.Entry{
			{OrgID: o, Actor: "owner", Action: "pg.small", Target: "galerie"},
			{OrgID: o, Actor: "owner", Action: "pg.big", Target: "galerie", Data: map[string]any{"names": big}},
			{OrgID: o, Actor: "owner", Action: "pg.big", Target: "galerie", Data: map[string]any{"names": big}},
		} {
			if _, err := f.log.Append(audit.WithSource(context.Background(), "ui"), e); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, page := range []string{"/audit?source=ui", "/platform/audit?actor=owner"} {
		b, seen := getPage(t, f, page), 0
		for !strings.Contains(b, "pg.small") {
			if seen++; seen > 3 {
				t.Fatalf("%s: pg.small not reached", page)
			}
			i := strings.Index(b, "Older than #")
			if i < 0 {
				t.Fatalf("%s: a page cut by size has no older link", page)
			}
			rest := b[strings.LastIndex(b[:i], `href="`)+len(`href="`):]
			b = getPage(t, f, html.UnescapeString(rest[:strings.Index(rest, `"`)]))
		}
	}
}

// A page that holds exactly the last entries links to no older page.
func TestAuditFullLastPageLinksNoOlder(t *testing.T) {
	f := newSecretsFixture(t)
	for i := 0; i < auditPageSize; i++ {
		addAudit(t, f, "ui", "owner", "pg.exact", "galerie", nil)
	}
	if b := getPage(t, f, "/audit?action=pg.exact"); strings.Contains(b, "Older than #") {
		t.Error("a page of exactly the last entries links to an older one")
	}
}
