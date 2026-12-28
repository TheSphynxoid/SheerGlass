package api

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// auditFixture is two organisations whose logs are signed, as sheerglassd's are.
type auditFixture struct {
	*routeFixture
	dir string
}

func newAuditFixture(t *testing.T) auditFixture {
	t.Helper()
	f := auditFixture{newRouteFixture(t, nil), t.TempDir()}
	*f.log = *audit.New(f.st, audit.WithSigner(audit.FileSigner(f.dir, storetest.Master)))
	for _, o := range []string{f.o1, f.o2} {
		for range 3 {
			f.entry(t, o)
		}
	}
	if err := f.log.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.entry(t, f.o1)
	f.entry(t, f.o2)
	return f
}

func (f auditFixture) entry(t *testing.T, org string) {
	t.Helper()
	if _, err := f.log.Append(context.Background(), audit.Entry{OrgID: org, Actor: "owner", Action: "spec.put", Target: "s3cret-target", Data: map[string]any{"k": "s3cret-data"}}); err != nil {
		t.Fatal(err)
	}
}

func (f auditFixture) sql(t *testing.T, q string, args ...any) {
	t.Helper()
	if _, err := store.Unscoped(f.st, "an attack").ExecContext(context.Background(), q, args...); err != nil {
		t.Fatal(err)
	}
}

// check is one round of sheerglassd's loop, after d, and the routing after it.
func (f auditFixture) check(t *testing.T, d time.Duration, from int64, daily bool) {
	t.Helper()
	now := f.t0.Add(d)
	if err := f.svc.CheckAudit(context.Background(), now, from, daily); err != nil {
		t.Errorf("CheckAudit after %v: %v", d, err)
	}
	f.route(t, now)
}

// sent is the audit events that reached people: org's, or the box's.
func (f auditFixture) sent(t *testing.T, org string, box bool) []store.NotifyEvent {
	t.Helper()
	rows, err := storetest.Read(t, f.st).QueryContext(context.Background(),
		`SELECT kind, severity, subject, title, body FROM notify_events WHERE org_id=? AND box=? AND kind LIKE 'audit.%' AND state='routed' ORDER BY at, rowid`, org, box)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []store.NotifyEvent
	for rows.Next() {
		var e store.NotifyEvent
		if err := rows.Scan(&e.Kind, &e.Severity, &e.Subject, &e.Title, &e.Body); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func kindsOf(es []store.NotifyEvent) string {
	var out []string
	for _, e := range es {
		out = append(out, strings.TrimPrefix(e.Kind, "audit.")+":"+e.Severity)
	}
	return strings.Join(out, " ")
}

func (f auditFixture) want(t *testing.T, when, o1, o2, box string) {
	t.Helper()
	for _, c := range []struct{ who, got, want string }{
		{"o1", kindsOf(f.sent(t, f.o1, false)), o1}, {"o2", kindsOf(f.sent(t, f.o2, false)), o2}, {"the operators", kindsOf(f.sent(t, org, true)), box},
	} {
		if c.got != c.want {
			t.Errorf("%s: %s heard %q, want %q", when, c.who, c.got, c.want)
		}
	}
}

// A changed entry is told of by itself, once, to the organisation whose log it
// is and to the operators; another break is told of too; accepted, it is over.
func TestBrokenLogAlertsByItself(t *testing.T) {
	f := newAuditFixture(t)
	f.check(t, 0, 0, false)
	f.want(t, "intact", "", "", "")
	if err := f.log.MoveKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.sql(t, `UPDATE audit SET actor='mallory' WHERE org_id=? AND seq=2`, f.o1)
	f.check(t, 15*time.Minute, 2, false)
	f.want(t, "the newest part", "", "", "") // an old entry is for the daily check
	f.check(t, 24*time.Hour, 1, true)
	f.want(t, "the daily check", "broken:critical", "", "box_broken:critical")
	for h := 25; h < 30; h++ { // work goes on, and so do the checks
		f.entry(t, f.o1)
		f.check(t, time.Duration(h)*time.Hour, 1, h == 27)
	}
	f.want(t, "the same break", "broken:critical", "", "box_broken:critical")

	// In the newest part, seen within a quarter of an hour.
	f.sql(t, `UPDATE audit SET actor='mallory' WHERE org_id=? AND seq=(SELECT MAX(seq) FROM audit WHERE org_id=?)`, f.o2, f.o2)
	f.check(t, 48*time.Hour, 1, false)
	f.want(t, "another log", "broken:critical", "broken:critical", "box_broken:critical box_broken:critical")
	f.sql(t, `UPDATE audit SET actor='mallory' WHERE org_id=? AND seq=1`, f.o1)
	f.check(t, 72*time.Hour, 1, true)
	f.want(t, "another break", "broken:critical broken:critical", "broken:critical", "box_broken:critical box_broken:critical")

	v, err := f.svc.PlatformAuditVerify(context.Background(), operatorActor())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.log.Accept(context.Background(), audit.Acceptance{By: "dana", Reason: "why", Seen: v.ProblemsID}); err != nil {
		t.Fatal(err)
	}
	f.check(t, 73*time.Hour, 0, true)
	f.check(t, 74*time.Hour, 0, true)
	f.want(t, "accepted", "broken:critical broken:critical accepted:info", "broken:critical accepted:info", "box_broken:critical box_broken:critical box_accepted:info")
	for who, es := range map[string][]store.NotifyEvent{"o1": f.sent(t, f.o1, false), "the operators": f.sent(t, org, true)} {
		if b := es[len(es)-1].Body; !strings.Contains(b, "An operator accepted the break") || strings.Contains(b, "by itself") {
			t.Errorf("%s: the end isn't told as an acceptance:\n%s", who, b)
		}
	}
	f.sql(t, `UPDATE audit SET actor='again' WHERE org_id=? AND seq=2`, f.o1)
	f.check(t, 99*time.Hour, 0, true)
	if got := kindsOf(f.sent(t, f.o1, false)); got != "broken:critical broken:critical accepted:info broken:critical" {
		t.Errorf("changed again after it was accepted: %q", got)
	}
}

func operatorActor() Actor { return Actor{Name: "dana", Operator: true, Source: audit.SourceCLI} }

// What concerns every log is told once, to the operators, and not to each
// organisation.
func TestOneAlertForAllLogs(t *testing.T) {
	for what, c := range map[string]struct {
		o2    string // what the organisation whose own log is gone hears
		spoil func(f auditFixture)
	}{
		"the list of logs": {"broken:critical", func(f auditFixture) {
			if err := f.log.MoveKey(context.Background()); err != nil {
				t.Fatal(err)
			}
			f.sql(t, `DELETE FROM audit_heads WHERE org_id=?`, f.o2)
			f.sql(t, `DELETE FROM audit WHERE org_id=?`, f.o2)
		}},
		"no signing periods": {"", func(f auditFixture) { f.sql(t, `DELETE FROM audit_epochs`); f.entry(t, f.o1) }},
		"a trigger": {"", func(f auditFixture) {
			f.sql(t, `CREATE TRIGGER accept_this_after_the_upgrade AFTER INSERT ON runs BEGIN SELECT 1; END`)
			f.entry(t, f.o1)
		}},
	} {
		t.Run(what, func(t *testing.T) {
			f := newAuditFixture(t)
			c.spoil(f)
			// After a start: nothing in memory.
			*f.log = *audit.New(f.st, audit.WithSigner(audit.FileSigner(f.dir, storetest.Master)))
			f.check(t, 0, 0, false)
			f.check(t, 2*time.Hour, 1, false)
			f.want(t, what, "", c.o2, "box_broken:critical")
			body := f.sent(t, org, true)[0].Body
			for _, s := range []string{"a backup of the database was put back", "If you know the cause, accept it", "SheerGlass goes on working"} {
				if !strings.Contains(strings.ToLower(body), strings.ToLower(s)) {
					t.Errorf("the message doesn't say %q:\n%s", s, body)
				}
			}
			// Names that somebody chose are on the page and in the CLI alone.
			if what == "a trigger" && (strings.Contains(body, "accept_this") || !strings.Contains(body, "1 trigger added")) {
				t.Errorf("the trigger isn't counted, or is named:\n%s", body)
			}
		})
	}
}

// What can't be read is a warning, and critical after a day. It never counts as
// intact.
func TestCouldNotCheckIsNotIntact(t *testing.T) {
	f := newAuditFixture(t)
	key := filepath.Join(f.dir, audit.KeyFile)
	raw, err := os.ReadFile(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(key); err != nil {
		t.Fatal(err)
	}
	*f.log = *audit.New(f.st, audit.WithSigner(audit.FileSigner(f.dir, storetest.Master)))
	f.check(t, 0, 0, false)
	f.check(t, time.Hour, 1, false)
	f.want(t, "the key is missing", "", "", "box_broken:warning")
	if b := f.sent(t, org, true)[0].Body; strings.Contains(b, "somebody changed it") || !strings.Contains(b, "something can't be read") {
		t.Errorf("a missing file is told as more than it is:\n%s", b)
	}
	if v, err := f.svc.VerifyAudit(context.Background(), OwnerActor(f.o1, SourceCLI)); err != nil || v.State != audit.Unknown || v.FirstBad == 0 {
		t.Errorf("VerifyAudit = %+v, %v", v, err)
	}
	f.check(t, 25*time.Hour, 1, true)
	f.check(t, 50*time.Hour, 1, true)
	f.want(t, "for a day", "", "", "box_broken:warning box_broken:critical")
	// Put back, it is over, with nobody accepting anything.
	if err := os.WriteFile(key, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	f.check(t, 51*time.Hour, 1, false)
	f.want(t, "the key is back", "", "", "box_broken:warning box_broken:critical box_accepted:info")

	// An entry that can't be opened is its organisation's.
	f.sql(t, `CREATE TABLE kept AS SELECT data_enc x FROM audit WHERE org_id=? AND seq=2`, f.o1)
	// Its last byte changed, to a value it never had (x'00' alone would leave
	// a byte that was 0 as it was).
	f.sql(t, `UPDATE audit SET data_enc=CAST(substr(data_enc,1,length(data_enc)-1)||
		CASE WHEN substr(data_enc,-1)=x'00' THEN x'01' ELSE x'00' END AS BLOB) WHERE org_id=? AND seq=2`, f.o1)
	var same int
	if err := store.Unscoped(f.st, "an attack").QueryRowContext(context.Background(),
		`SELECT COUNT(*) FROM audit a JOIN kept k ON a.data_enc=k.x WHERE a.org_id=? AND a.seq=2`, f.o1).Scan(&same); err != nil || same != 0 {
		t.Fatalf("the entry is not damaged: %d, %v", same, err)
	}
	f.check(t, 75*time.Hour, 0, true)
	f.sql(t, `UPDATE audit SET data_enc=(SELECT x FROM kept) WHERE org_id=? AND seq=2`, f.o1) // or the test can't read the database
	f.sql(t, `DROP TABLE kept`)
	if got := kindsOf(f.sent(t, f.o1, false)); got != "broken:warning" {
		t.Errorf("a damaged entry: %q", got)
	}

	// A check that is stopped, or fails, says so and leaves no "intact" behind.
	f = newAuditFixture(t)
	f.check(t, 0, 0, false)
	f.sql(t, `ALTER TABLE audit_epochs RENAME TO gone`)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.svc.CheckAudit(ctx, f.t0.Add(time.Hour), 0, true); err == nil {
		t.Error("a stopped check succeeded")
	}
	now := f.t0.Add(2 * time.Hour)
	if err := f.svc.CheckAudit(context.Background(), now, 0, true); err == nil {
		t.Error("a check that failed succeeded")
	}
	f.route(t, now)
	if got := kindsOf(f.sent(t, org, true)); got != "box_broken:warning" {
		t.Errorf("a table that is gone: %q", got)
	}
}

// Numbers, fixed sentences and names of things in the database: nothing from an
// entry, and nothing of another organisation.
func TestAuditAlertHoldsNoContent(t *testing.T) {
	f := newAuditFixture(t)
	f.sql(t, `UPDATE audit SET actor='s3cret-actor' WHERE org_id=? AND seq IN (2,4)`, f.o1)
	f.check(t, 0, 0, false)
	for who, es := range map[string][]store.NotifyEvent{"o1": f.sent(t, f.o1, false), "the operators": f.sent(t, org, true)} {
		if len(es) != 1 {
			t.Fatalf("%s: %d messages", who, len(es))
		}
		s := fmt.Sprintf("%+v", es[0])
		for _, no := range []string{"s3cret", f.o1, f.o2, "Org o"} {
			if strings.Contains(s, no) {
				t.Errorf("%s: the message has %q: %s", who, no, s)
			}
		}
	}
	if b := f.sent(t, f.o1, false)[0].Body; !strings.Contains(b, "Entry 2: the entry does not fit its hash.") || !strings.Contains(b, "Found on 2026-12-15 09:00 UTC.") {
		t.Errorf("the message doesn't say what was found, and when:\n%s", b)
	}
	if b := f.sent(t, org, true)[0].Body; !strings.Contains(b, "The logs of 1 organisation(s)") {
		t.Errorf("the operators aren't told how many:\n%s", b)
	}
}

// Once a check of everything takes long, it is done every week, and daily only
// what was written since the last one.
func TestDailyCheckStaysQuick(t *testing.T) {
	f := newAuditFixture(t)
	f.check(t, 0, 0, false)
	at := f.svc.audits.fullAt
	f.check(t, 24*time.Hour, 1, true)
	if !f.svc.audits.fullAt.After(at) {
		t.Error("while it is quick, everything is checked daily")
	}
	f.svc.audits.took = 2 * auditSlow
	at = f.svc.audits.fullAt
	for d := 2; d < 8; d++ {
		f.check(t, time.Duration(d)*24*time.Hour, 1, true)
		if f.svc.audits.fullAt != at {
			t.Fatalf("day %d: everything was checked again", d)
		}
	}
	f.check(t, 8*24*time.Hour, 1, true)
	if f.svc.audits.fullAt == at {
		t.Error("after a week, everything wasn't checked")
	}
	// Anything new in the part brings a check of everything at once.
	f.svc.audits.took = 2 * auditSlow
	at = f.svc.audits.fullAt
	f.sql(t, `UPDATE audit SET actor='x' WHERE org_id=? AND seq=(SELECT MAX(seq) FROM audit WHERE org_id=?)`, f.o1, f.o1)
	f.check(t, 8*24*time.Hour+time.Hour, 1, false)
	if f.svc.audits.fullAt == at || kindsOf(f.sent(t, f.o1, false)) != "broken:critical" {
		t.Error("a finding in the newest part wasn't followed up")
	}
}

// A break that keeps changing is told of once an hour at most.
func TestChangingBreakIsNoFlood(t *testing.T) {
	f := newAuditFixture(t)
	for i := range 4 {
		f.sql(t, `UPDATE audit SET actor='x' WHERE org_id=? AND seq=?`, f.o1, i+1)
		f.check(t, time.Duration(i)*15*time.Minute, 0, true)
	}
	f.want(t, "within an hour", "broken:critical", "", "box_broken:critical")
}

// A broken log, and no key, stop nothing that people do.
func TestServerKeepsWorkingWithABrokenLog(t *testing.T) {
	f := newAuditFixture(t)
	f.sql(t, `UPDATE audit SET actor='mallory'`)
	if err := os.Remove(filepath.Join(f.dir, audit.KeyFile)); err != nil {
		t.Fatal(err)
	}
	*f.log = *audit.New(f.st, audit.WithSigner(audit.FileSigner(f.dir, storetest.Master)))
	ctx := context.Background()
	f.check(t, 0, 0, false)
	if _, err := f.owner.Deploy(ctx, "blog", blogSpec, nil); err != nil {
		t.Errorf("deploy: %v", err)
	}
	if _, err := f.svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "blog", "KEY", "value"); err != nil {
		t.Errorf("secret set: %v", err)
	}
	if _, err := f.owner.AuditList(ctx, AuditQuery{}); err != nil {
		t.Errorf("the list: %v", err)
	}
}

// Accepting is an operator's, with a reason, for exactly what was shown.
func TestAcceptRefused(t *testing.T) {
	f := newAuditFixture(t)
	ctx := context.Background()
	f.sql(t, `UPDATE audit SET actor='x' WHERE org_id=? AND seq=2`, f.o1)
	v, err := f.svc.PlatformAuditVerify(ctx, operatorActor())
	if err != nil || v.State != "broken" || len(v.Problems) != 1 || v.Problems[0].Org != "o1" || v.Problems[0].From != 2 {
		t.Fatalf("PlatformAuditVerify = %+v, %v", v, err)
	}
	ok := PlatformAuditAcceptRequest{LogID: v.LogID, ProblemsID: v.ProblemsID, Reason: "restored a backup"}
	change := func(fn func(r *PlatformAuditAcceptRequest)) PlatformAuditAcceptRequest { r := ok; fn(&r); return r }
	orgOwner := OwnerActor(f.o1, SourceCLI)
	orgOwner.Operator = false
	agent := operatorActor()
	agent.GrantID = "g1"
	for what, c := range map[string]struct {
		a    Actor
		req  PlatformAuditAcceptRequest
		kind Kind
	}{
		"an owner who is no operator": {orgOwner, ok, KindForbidden},
		"an agent":                    {agent, ok, KindForbidden},
		"no reason":                   {operatorActor(), change(func(r *PlatformAuditAcceptRequest) { r.Reason = " " }), KindInvalid},
		"other problems":              {operatorActor(), change(func(r *PlatformAuditAcceptRequest) { r.ProblemsID = "x" }), KindConflict},
		"another log":                 {operatorActor(), change(func(r *PlatformAuditAcceptRequest) { r.LogID = "x" }), KindConflict},
	} {
		_, err := f.svc.AcceptAuditBreak(ctx, c.a, c.req)
		wantKind(t, what, err, c.kind)
	}
	// Something came in since it was shown.
	f.sql(t, `UPDATE audit SET actor='x' WHERE org_id=? AND seq=1`, f.o2)
	_, err = f.svc.AcceptAuditBreak(ctx, operatorActor(), ok)
	wantKind(t, "a later break", err, KindConflict)
	if v, _ := f.svc.PlatformAuditVerify(ctx, operatorActor()); len(v.Breaks) != 0 || v.LogID != ok.LogID {
		t.Errorf("something was accepted: %+v", v)
	}
	// Not through the public listener.
	for _, r := range routeTable {
		if strings.Contains(r.pattern, "/platform/audit/") && r.class != ClassPrivate {
			t.Errorf("%s is served in public", r.pattern)
		}
	}
}

// The API's answer to an operator, and to the people of the two organisations,
// before and after.
func TestAcceptThroughTheAPI(t *testing.T) {
	f := newAuditFixture(t)
	ctx := context.Background()
	f.sql(t, `UPDATE audit SET actor='x' WHERE org_id=? AND seq=2`, f.o1)
	f.check(t, 0, 0, false)
	v, err := f.svc.PlatformAuditVerify(ctx, operatorActor())
	if err != nil {
		t.Fatal(err)
	}
	after, err := f.svc.AcceptAuditBreak(ctx, operatorActor(), PlatformAuditAcceptRequest{LogID: v.LogID, ProblemsID: v.ProblemsID, Reason: "restored a backup"})
	if err != nil {
		t.Fatal(err)
	}
	if after.State != "intact" || after.LogID == v.LogID || len(after.Breaks) != 1 || after.Breaks[0].By != "dana" || after.Breaks[0].Reason != "restored a backup" {
		t.Errorf("after it: %+v", after)
	}
	es, err := f.svc.PlatformAudit(ctx, operatorActor(), AuditQuery{Action: audit.AcceptAction})
	if err != nil || len(es) != 1 || es[0].Actor != "dana" {
		t.Errorf("the platform's log: %+v, %v", es, err)
	}
	for o, bad := range map[string]int64{f.o1: 2, f.o2: 0} {
		r, err := f.svc.VerifyAudit(ctx, OwnerActor(o, SourceCLI))
		if err != nil || r.State != audit.Intact || len(r.Breaks) != 1 || r.Breaks[0].FirstBad != bad {
			t.Errorf("%s: %+v, %v", o, r, err)
		}
		if s := fmt.Sprintf("%+v", r); strings.Contains(s, "dana") || strings.Contains(s, "restored") {
			t.Errorf("%s reads who accepted it and why: %s", o, s)
		}
	}
	if code, body := rawGet(t, f.fixture, "/v1/audit/verify"); code != http.StatusOK || !strings.Contains(body, `"state":"intact"`) || !strings.Contains(body, `"log_id":"`+after.LogID) {
		t.Errorf("GET /v1/audit/verify = %d %s", code, body)
	}
	// The list's own check says intact only with the break beside it.
	if code, body := rawGet(t, f.fixture, "/v1/audit?verify=1"); code != http.StatusOK || !strings.Contains(body, `"verified":true`) ||
		!strings.Contains(body, `"state":"intact"`) || !strings.Contains(body, `"breaks":[{"at":`) {
		t.Errorf("GET /v1/audit?verify=1 = %d %s, want the accepted break with the verdict", code, body)
	}
}

// The proof goes to who may verify the log, and to nobody else.
func TestProofNeedsWholeLog(t *testing.T) {
	f := newAuditFixture(t)
	ctx := context.Background()
	p, err := f.svc.AuditProof(ctx, OwnerActor(f.o1, SourceCLI), 0, true)
	if err != nil || p.Org != f.o1 || len(p.Links) == 0 || p.Links[0].Entry == "" || p.Seq != 5 {
		t.Fatalf("AuditProof = %+v, %v", p, err)
	}
	for _, name := range []string{"o1-a1-viewer", "o2-owner"} {
		i := slices.Index([]string{"o1-a1-viewer", "o2-owner"}, name)
		a := OwnerActor(f.o1, SourceCLI)
		if acc, ok := f.people[name]; ok {
			a.Account, a.Name = acc.ID, acc.Name
		}
		a.Access.Bindings = nil
		_, verr := f.svc.VerifyAudit(ctx, a)
		_, perr := f.svc.AuditProof(ctx, a, 0, true)
		if verr == nil || perr == nil || verr.Error() != perr.Error() {
			t.Errorf("%d %s: verify says %v, the proof %v", i, name, verr, perr)
		}
	}
	top, err := f.svc.AuditProof(ctx, OwnerActor(f.o1, SourceCLI), 1<<62, false)
	if err != nil {
		t.Fatal(err)
	}
	if h, _, err := audit.ParseHead(top.HeadLine); err != nil || h.Seq != top.Seq || h.Hash != top.Hash || len(top.Links) != 0 {
		t.Errorf("the head line %q: %+v, %v", top.HeadLine, h, err)
	}
	orgOwner := OwnerActor(f.o1, SourceCLI)
	orgOwner.Operator = false
	if _, err := f.svc.PlatformAuditProof(ctx, orgOwner, 0, false); err == nil {
		t.Error("an owner gets the platform's proof")
	}
	if p, err := f.svc.PlatformAuditProof(ctx, operatorActor(), 0, false); err != nil || p.Org != platformOrg {
		t.Errorf("the operator's: %+v, %v", p, err)
	}
}

// What goes away without anybody accepting it is said so: somebody may have
// undone their own change.
func TestGoneByItselfIsSaidSo(t *testing.T) {
	f := newAuditFixture(t)
	f.check(t, 0, 0, false)
	f.sql(t, `CREATE TRIGGER x AFTER INSERT ON runs BEGIN SELECT 1; END`)
	f.check(t, time.Hour, 1, true)
	f.sql(t, `DROP TRIGGER x`)
	f.check(t, 2*time.Hour, 1, true)
	f.want(t, "gone", "", "", "box_broken:critical box_accepted:info")
	if b := f.sent(t, org, true)[1].Body; !strings.Contains(b, "nobody accepted") || strings.Contains(b, "An operator accepted") {
		t.Errorf("the end isn't told as it was:\n%s", b)
	}
}
