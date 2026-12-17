package api

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// noteWentBack writes the server's record of a rollback that took lost away.
func noteWentBack(t *testing.T, dir string, lost ...audit.LostRange) {
	t.Helper()
	b, err := json.Marshal(audit.WentBack{Time: time.Date(2026, 12, 15, 8, 0, 0, 0, time.UTC), Cause: "rollback", Backup: "20261215T080000Z", Lost: lost})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, audit.WentBackFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// After a rollback (and an upgrade again), the server, a node and the CLI (in
// internal/cli) report the entries that are gone, and each alert says whether
// the recorded rollback (audit.went-back.json) explains them. One more entry
// missing than it took away is said not to fit. The record holds no alert back.
func TestRollbackAndAgain(t *testing.T) {
	for name, c := range map[string]struct {
		lost []audit.LostRange
		says string
	}{
		"the rollback took them": {lost: []audit.LostRange{{Org: "", From: 4, To: 5}}, says: "that fits what is missing"},
		"one more than it took":  {lost: []audit.LostRange{{Org: "", From: 5, To: 5}}, says: "which doesn't explain entry 4"},
		"no record":              {},
	} {
		t.Run(name, func(t *testing.T) {
			t.Run("the server's check", func(t *testing.T) {
				f := newAuditFixture(t)
				f.svc.atRest.StateDir = f.dir
				ctx := context.Background()
				if err := f.log.Keep(ctx); err != nil {
					t.Fatal(err)
				}
				// The database of before the last two entries of o1 comes back.
				f.sql(t, `DELETE FROM audit WHERE org_id=? AND seq>=4`, f.o1)
				f.sql(t, `DELETE FROM audit_heads WHERE org_id=? AND seq>=4`, f.o1)
				*f.log = *audit.New(f.st, audit.WithSigner(audit.FileSigner(f.dir, storetest.Master)))
				if c.lost != nil {
					for i := range c.lost {
						c.lost[i].Org = f.o1
					}
					noteWentBack(t, f.dir, c.lost...)
				}
				f.check(t, time.Minute, 0, true)
				es := f.sent(t, f.o1, false)
				if len(es) == 0 {
					t.Fatal("nothing was raised")
				}
				body := es[len(es)-1].Body
				if !strings.Contains(body, "entries that this server wrote are gone") || !strings.Contains(body, c.says) {
					t.Errorf("the alert says:\n%s", body)
				}
				if c.says == "" && strings.Contains(body, audit.WentBackFile) {
					t.Errorf("a record that isn't there is named:\n%s", body)
				}
			})
			t.Run("a node", func(t *testing.T) {
				f := newWitnessFixture(t)
				f.svc.atRest.StateDir = f.dir
				ctx := context.Background()
				if c.lost != nil {
					for i := range c.lost {
						c.lost[i].Org = f.o1
					}
					noteWentBack(t, f.dir, c.lost...)
				}
				other := strings.Repeat("ab", 32)
				if _, err := f.n1.AuditWitness(ctx, f.n1ID, AuditWitnessRequest{Known: []AuditWitnessKnown{{Org: f.o1, Seq: 5}},
					Conflicts: []AuditWitnessConflict{{Org: f.o1, Seq: 4, Hash: other}, {Org: f.o1, Seq: 5, Hash: other}}}); err != nil {
					t.Fatal(err)
				}
				f.route(t, f.t0.Add(time.Minute))
				es := f.sent(t, f.o1, false)
				if len(es) == 0 {
					t.Fatal("nothing was raised")
				}
				body := es[len(es)-1].Body
				if !strings.Contains(body, "saw entries 4, 5") || !strings.Contains(body, c.says) || es[len(es)-1].Severity != "critical" {
					t.Errorf("the alert (%s) says:\n%s", es[len(es)-1].Severity, body)
				}
			})
		})
	}
}
