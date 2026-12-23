package api

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// A refused request writes little into the audit log, whatever it names;
// and a read of the log answers a page at a time, each text of an entry cut
// to what a listing shows, so that no read holds the whole log.
func TestAuditGrowsAndAnswersInBounds(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	acc := putMember(t, f.st, org, "vic", RoleViewer, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	huge := strings.Repeat("a", 900<<10)
	code, _, _ := f.call(t, tok, "PUT", "/v1/apps/"+huge+"/env/X", `{"value":"1"}`, nil)
	if code != 403 && code != 404 {
		t.Fatalf("the refused write = %d", code)
	}
	es, err := f.log.List(ctx, allApps(f.st, org), audit.Filter{Action: "auth.refuse"})
	if err != nil || len(es) == 0 {
		t.Fatalf("no auth.refuse entry: %v", err)
	}
	if raw, _ := json.Marshal(es[len(es)-1]); len(raw) > 4<<10 {
		t.Errorf("a refused request wrote %d bytes", len(raw))
	}

	// An old entry as large, and more entries than a page.
	if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "x", Action: "old.big", Target: "x", Data: map[string]any{"app": huge}}); err != nil {
		t.Fatal(err)
	}
	for range MaxAuditPage + 10 {
		if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "x", Action: "spec.put", Target: "galerie", Data: map[string]any{}}); err != nil {
			t.Fatal(err)
		}
	}
	owner := putToken(t, f.st, org, putMember(t, f.st, org, "olive", RoleOwner, false).ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	code, _, body := f.call(t, owner, "GET", "/v1/audit", "", nil)
	var res AuditResponse
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil {
		t.Fatalf("GET /v1/audit = %d", code)
	}
	if len(res.Entries) != MaxAuditPage || !res.More {
		t.Errorf("a read with no limit: %d entries, more %v", len(res.Entries), res.More)
	}
	if len(body) > 2<<20 {
		t.Errorf("a page is %d bytes", len(body))
	}
	// The client reads every page.
	all, err := NewClient(f.http.URL, owner).AuditList(ctx, AuditQuery{})
	if err != nil || all.More || len(all.Entries) < MaxAuditPage+10 {
		t.Fatalf("every page: %d entries, %v", len(all.Entries), err)
	}
	for i := 1; i < len(all.Entries); i++ {
		if all.Entries[i].Seq != all.Entries[i-1].Seq+1 {
			t.Fatalf("pages skip or repeat at %d", all.Entries[i].Seq)
		}
	}
}

// A caller refused again and again writes once per route, permission and
// app in a window, and its apps past a bound share one entry a route; the
// next refusal after the window writes what it counted.
func TestRefusedWritesAreCounted(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	acc := putMember(t, f.st, org, "vic", RoleViewer, false)
	tok := putToken(t, f.st, org, acc.ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	refusals := func() int {
		es, err := f.log.List(ctx, allApps(f.st, org), audit.Filter{Action: "auth.refuse"})
		if err != nil {
			t.Fatal(err)
		}
		return len(es)
	}
	before := refusals()
	for range 50 {
		f.call(t, tok, "PUT", "/v1/apps/galerie/env/X", `{"value":"1"}`, nil)
	}
	if n := refusals() - before; n != 1 {
		t.Errorf("50 refusals of one write wrote %d entries", n)
	}
	before = refusals()
	for i := range 500 {
		f.call(t, tok, "PUT", fmt.Sprintf("/v1/apps/app%d/env/X", i), `{"value":"1"}`, nil)
	}
	if n := refusals() - before; n > maxRefusedKeysPerCaller+1 {
		t.Errorf("500 refusals naming apps wrote %d entries", n)
	}
}

// A page of large old entries loads only so much: it ends sooner, says there
// is more, and the client reads them all.
func TestAuditPageOfLargeEntries(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, time.Second)
	big := strings.Repeat("a", 1<<20)
	for range 12 {
		if _, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "x", Action: "old.big", Target: "x", Data: map[string]any{"app": big}}); err != nil {
			t.Fatal(err)
		}
	}
	owner := putToken(t, f.st, org, putMember(t, f.st, org, "olive", RoleOwner, false).ID, kindPersonal, "laptop", []string{"read"}, time.Time{})
	code, _, body := f.call(t, owner, "GET", "/v1/audit?action=old.big", "", nil)
	var res AuditResponse
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil {
		t.Fatalf("GET /v1/audit = %d", code)
	}
	if len(res.Entries) > maxAuditPageBytes>>20+1 || !res.More {
		t.Errorf("a page of 1 MB entries: %d entries, more %v", len(res.Entries), res.More)
	}
	all, err := NewClient(f.http.URL, owner).AuditList(ctx, AuditQuery{Action: "old.big"})
	if err != nil || len(all.Entries) != 12 {
		t.Fatalf("every page: %d entries, %v", len(all.Entries), err)
	}
}

// An operator's client reads the whole platform log page by page, and ends:
// what its own reads add is not one more page.
func TestPlatformAuditPagesEnd(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	f := newFixture(t, time.Second)
	for range MaxAuditPage + 10 {
		if _, err := f.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: "x", Action: "old.entry", Target: "x"}); err != nil {
			t.Fatal(err)
		}
	}
	es, err := NewClient(f.http.URL, f.owner.Token).PlatformAudit(ctx, AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	if len(es) < MaxAuditPage+10 {
		t.Errorf("%d entries", len(es))
	}
}
