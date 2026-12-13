package api

import (
	"context"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// TestUpgradeRecordsTodaysDataIdentity: on the v0.15.3 fixture, migrated
// through 0022, every app's recorded data identity is what the code
// derived until now: its organisation and its name. Every volume path,
// postgres role and database, and backup job the stored assignments hold
// (what the box runs) names an app by that identity, so reading the
// identity instead of deriving it changes nothing on an upgraded box.
func TestUpgradeRecordsTodaysDataIdentity(t *testing.T) {
	st, _, _ := openV0153(t)
	ctx := context.Background()
	orgs, err := st.Orgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// byData is each organisation's apps by their data identity's name.
	byData := map[string]map[string]store.App{}
	napps := 0
	for _, o := range orgs {
		sc := st.For(store.NewScope(o.ID, store.AppSet{All: true}))
		apps, err := sc.Apps(ctx)
		if err != nil {
			t.Fatal(err)
		}
		byData[o.ID] = map[string]store.App{}
		for _, a := range apps {
			napps++
			if a.DataOrg != o.ID || a.DataName != a.Name {
				t.Errorf("%s/%s: data identity %s/%s, want %s/%s (derived until now)", o.ID, a.Name, a.DataOrg, a.DataName, o.ID, a.Name)
			}
			if d, err := sc.AppData(ctx, a.Name); err != nil || d != (store.DataIdentity{Org: o.ID, Name: a.Name}) {
				t.Errorf("AppData(%s/%s) = %v, %v", o.ID, a.Name, d, err)
			}
			if state, since, err := sc.AppState(ctx, a.Name); err != nil || state != store.AppStateNone || !since.IsZero() {
				t.Errorf("%s/%s: state %q since %v (%v), want settled", o.ID, a.Name, state, since, err)
			}
			byData[o.ID][a.DataName] = a
		}
	}
	if napps < 3 {
		t.Fatalf("the fixture has %d apps, want galerie, shop and blog at least", napps)
	}

	// What runs: the stored assignments' volume paths, postgres roles and
	// databases, and backup jobs.
	as, _ := storedNodes(t, st)
	var vols, pgs, jobs int
	for node, a := range as {
		for _, v := range a.Volumes {
			parts := strings.SplitN(v.Path, "/", 3)
			if len(parts) != 3 || strings.HasPrefix(parts[1], "_") {
				continue // a platform volume (the _platform pseudo-app): no app's
			}
			if _, ok := byData[parts[0]][parts[1]]; !ok {
				t.Errorf("node %s: volume %s at %s: no app's data identity is %s/%s", node, v.Name, v.Path, parts[0], parts[1])
			}
			vols++
		}
		for _, c := range a.Containers {
			user, ok := c.Env["POSTGRES_USER"]
			if !ok {
				continue
			}
			org, app := c.Labels[resolve.LabelOrg], c.Labels[resolve.LabelApp]
			d, ok := byData[org][user]
			if !ok || d.Name != app || c.Env["POSTGRES_DB"] != d.DataName {
				t.Errorf("node %s: postgres %s of %s/%s runs role %q, database %q; want the app's data name", node, c.Name, org, app, user, c.Env["POSTGRES_DB"])
			}
			pgs++
		}
		for _, j := range a.Backups {
			d, ok := byData[j.Org][j.App]
			if !ok || d.DataOrg != j.Org {
				t.Errorf("node %s: backup job %s/%s/%s: no app's data identity", node, j.Org, j.App, j.Resource)
			}
			if j.User != "" && (j.User != d.DataName || j.Database != d.DataName) {
				t.Errorf("node %s: backup job %s/%s/%s: user %q, database %q; want %q", node, j.Org, j.App, j.Resource, j.User, j.Database, d.DataName)
			}
			jobs++
		}
	}
	t.Logf("checked %d apps, %d app volumes, %d postgres containers, %d backup jobs", napps, vols, pgs, jobs)
	if vols == 0 || pgs == 0 || jobs == 0 {
		t.Error("an app volume, a postgres container and a backup job are each wanted in the stored assignments: the fixture is not what this test expects")
	}
}
