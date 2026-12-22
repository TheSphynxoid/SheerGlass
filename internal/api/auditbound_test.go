package api

import (
	"context"
	"encoding/json"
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
