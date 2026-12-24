package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// rehomeApps is the rehome world: o1 {shop, blog}, o2 {shop, wiki}. Data
// names are the apps' names but two: o2's shop's is shop-2a, so o1's shop
// (data name shop) may move to o2 under another name; o2's wiki holds data
// name blog (as if renamed from blog), so o1's blog may not move to o2.
var rehomeApps = []struct{ org, app, dataName string }{
	{"o1", "shop", "shop"}, {"o1", "blog", "blog"}, {"o2", "shop", "shop-2a"}, {"o2", "wiki", "blog"},
}

// seedRehome makes the rehome world with a row of every owned app table
// for each app, a container and a volume recorded for each, the volume's
// measured use on two nodes, an app-scoped binding and an audit entry for
// each.
func seedRehome(t *testing.T) *Store {
	t.Helper()
	s := openTest(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if err := execPlain(s, q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	for i, a := range rehomeApps {
		o, app := a.org, a.app
		id := "id-" + o + "-" + app
		mk := func(rest string) string { return "m-" + o + "-" + app + "-" + rest }
		exec(`INSERT INTO apps(id,org_id,name,created_at,names,data_org,data_name) VALUES(?,?,?,7,'legacy',?,?)`, id, o, app, o, a.dataName)
		exec(`INSERT INTO objects(org_id,app_id,kind,ref,name,created_at) VALUES(?,?,'container','web',?,1)`, o, id, "sg-"+o+"-"+app+"-web")
		exec(`INSERT INTO objects(org_id,app_id,kind,ref,name,created_at) VALUES(?,?,'volume','data',?,1)`, o, id, "sg-"+o+"-"+app+"-data")
		for v := 1; v <= 2; v++ {
			exec(`INSERT INTO specs(org_id,app,version,raw,created_at) VALUES(?,?,?,?,1)`, o, app, v, []byte(mk(fmt.Sprint("spec", v))))
		}
		exec(`INSERT INTO overrides(org_id,app,path,value,actor,at) VALUES(?,?,'p',?,'x',1)`, o, app, mk("override"))
		exec(`INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at)
			VALUES(?,?,?,2,'{}','done',?,'x',1,1)`, o, "dep-"+o+"-"+app, app, mk("deployment"))
		exec(`INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES(?,?,'S',?,'set','x',1)`, o, app, []byte(mk("secret")))
		exec(`INSERT INTO job_state(org_id,app,job,last_fire,schedule) VALUES(?,?,'job',1,?)`, o, app, mk("schedule"))
		exec(`INSERT INTO approved_commands(org_id,account_id,app,argv_hash) VALUES(?,'acc',?,?)`, o, app, mk("argv"))
		exec(`INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash,app_id) VALUES(?,?,'x','app.x',?,'{}',1,'','',?)`,
			o, i+1, mk("audit"), id)
		exec(`INSERT INTO role_bindings(org_id,principal_kind,principal_id,role_id,scope_kind,scope_id,created_at,created_by)
			VALUES(?,'account','acc','viewer','app',?,1,?)`, o, id, mk("binding"))
		for _, n := range []string{"n1", "n2"} {
			exec(`INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES(?,?,?,?,'d',1)`, o, app, n, mk(n+"-fragment"))
			exec(`INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at) VALUES(?,?,?,?,'r',?,'k',1,'',0,1)`,
				o, 10*i+int(n[1]-'0'), n, app, mk(n+"-run"))
			// n1's request was answered; n2's never was, and is past the cut.
			exec(`INSERT INTO backup_requests(org_id,id,node_id,app,resource,kind,actor,created_at,done_at) VALUES(?,?,?,?,'r','k',?,10,?)`,
				o, "breq-"+o+"-"+app+"-"+n, n, app, mk(n+"-request"), map[string]int{"n1": 20, "n2": 0}[n])
			exec(`INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at) VALUES(?,?,?,?,'r',?,'x',10)`,
				o, "imp-"+o+"-"+app+"-"+n, n, app, mk(n+"-import"))
			exec(`INSERT INTO runs(org_id,id,app,service,job,trigger,actor,node_id,image,command,timeout_ns,state,created_at)
				VALUES(?,?,?,'s','job','manual',?,?,'i','["x"]',1,'queued',1)`, o, "run-"+o+"-"+app+"-"+n, app, mk(n+"-actor"), n)
			exec(`INSERT INTO volume_usage(org_id,node_id,name,used_bytes,cap_bytes,at) VALUES(?,?,?,?,0,1)`, o, n, "sg-"+o+"-"+app+"-data", 100+i)
		}
	}
	// The organisations' own rows that name an app (its id): none is the
	// rehome's to change.
	for _, o := range []string{"o1", "o2"} {
		id := "id-" + o + "-shop"
		exec(`INSERT INTO settings(org_id,key,value,updated_at,updated_by) VALUES(?,'k','"v"',1,'x')`, o)
		exec(`INSERT INTO host_assignments(host,subtree,org_id,created_at,created_by) VALUES(?,1,?,1,'x')`, o+".example.net", o)
		exec(`INSERT INTO api_tokens(hash,id,org_id,account_id,kind,name,scopes,created_by,created_at,apps) VALUES(?,?,?,'acc','integration','t','read','acc',1,?)`,
			"h-"+o, "tok-"+o, o, `["`+id+`"]`)
		exec(`INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at,apps) VALUES(?,?,'acc','c','read',1,2,?)`,
			"grant-"+o, o, `["`+id+`"]`)
		exec(`INSERT INTO invites(hash,org_id,role,created_by,expires_at,apps) VALUES(?,?,'viewer','x',2,?)`, "inv-"+o, o, `["`+id+`"]`)
		exec(`INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,summary,request_hash,state,created_at,expires_at,app_id)
			VALUES(?,?,?,'acc','M','s','x','pending',1,2,?)`, "hold-"+o, o, "grant-"+o, id)
	}
	return s
}

// rehomeCut is the cut-off the rehome tests give for stale backup
// requests: the seeded unanswered ones (made at 10) are older.
var rehomeCut = time.Unix(0, 1000)

// rehomeSeeded is how many rows each table holds for one app of the world.
var rehomeSeeded = map[string]int{
	"apps": 1, "specs": 2, "overrides": 1, "deployments": 1, "app_fragments": 2, "imports": 2, "runs": 2, "job_state": 1,
	"approved_commands": 1, "objects": 2, "volume_usage": 2, "backup_runs": 2, "backup_requests": 2, "secrets": 1,
}

// rawSecrets is the rehome tests' SecretsRehomer: it moves the app's
// secrets as they are (the vault, which re-encrypts them, imports the
// store; internal/secrets tests the two together).
type rawSecrets struct{}

func (rawSecrets) Rehome(ctx context.Context, from, to *Scoped, app, newName string) ([]string, error) {
	rows, err := from.st.q.QueryContext(ctx, `SELECT name FROM secrets WHERE org_id=? AND app=? ORDER BY name`, from.scope.org, app)
	if err != nil {
		return nil, err
	}
	var names []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			rows.Close()
			return nil, err
		}
		names = append(names, n)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	return names, from.st.resealMoved(ctx, "secrets", from.scope.org, app, to.scope.org, newName, func() error {
		_, err := from.st.q.ExecContext(ctx, `UPDATE secrets SET org_id=?, app=? WHERE org_id=? AND app=?`, to.scope.org, newName, from.scope.org, app)
		return err
	})
}

// rehomeRows is what a move of one app of the world changes: every row,
// but of its two backup requests one follows it (answered) and one is
// deleted (stale), and its known command is deleted.
var rehomeRows = func() map[string]int {
	m := maps.Clone(rehomeSeeded)
	m["backup_requests"], m[RowsStaleRequests] = 1, 1
	m[knownCommands], m[RowsDroppedCommands] = 0, 1
	return m
}()

// rowsWhere reads the rows of table where where holds, each as its columns
// and values, sorted.
func rowsWhere(t *testing.T, s *Store, table, where string) []map[string]any {
	t.Helper()
	rows, err := s.q.QueryContext(context.Background(), `SELECT * FROM `+table+` WHERE `+where)
	if err != nil {
		t.Fatalf("read %s: %v", table, err)
	}
	defer rows.Close()
	cols, _ := rows.Columns()
	var out []map[string]any
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			t.Fatal(err)
		}
		cols := slices.Clone(cols)
		openRow(t, s, table, cols, vals)
		m := map[string]any{}
		for i, c := range cols {
			v := vals[i]
			if b, ok := v.([]byte); ok {
				v = string(b)
			}
			m[c] = v
		}
		out = append(out, m)
	}
	sort.Slice(out, func(i, j int) bool { return fmt.Sprint(out[i]) < fmt.Sprint(out[j]) })
	return out
}

// appWhere selects one app's rows of table (by its org and name, its id,
// or its volume's name); "" for a table no app's rows are in.
func appWhere(table, org, name, id, volume string) string {
	switch {
	case table == "apps":
		return fmt.Sprintf("id='%s'", id)
	case table == "objects":
		return fmt.Sprintf("app_id='%s'", id)
	case table == "volume_usage":
		return fmt.Sprintf("name='%s'", volume)
	case slices.Contains(rehomeByName, table) || table == knownCommands || table == "backup_runs" || table == "secrets":
		return fmt.Sprintf("org_id='%s' AND app='%s'", org, name)
	}
	return ""
}

// othersExcept snapshots every row of every owned table but the moving
// app's rows (where its own rows are excluded by appWhere).
func othersExcept(t *testing.T, s *Store, org, name, id, volume string) map[string][]string {
	t.Helper()
	return protectedRows(t, s, func(table string) string {
		if w := appWhere(table, org, name, id, volume); w != "" {
			return "NOT (" + w + ")"
		}
		return "1"
	})
}

// rehomeIn runs RehomeApp in a transaction of s with all-apps handles on
// from and to, committing even when it fails (so a refusal is shown to
// have written nothing by itself, not by the rollback).
func rehomeIn(t *testing.T, s *Store, from, to, app, newName string) (Rehomed, error) {
	t.Helper()
	var got Rehomed
	var rerr error
	if err := s.Tx(context.Background(), func(tx *Store) error {
		got, rerr = RehomeApp(context.Background(), scopeAll(s, from).In(tx), scopeAll(s, to).In(tx), app, newName, rehomeCut, rawSecrets{})
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return got, rerr
}

// checkRehomed checks that the app (org, name, id) now is (newOrg,
// newName): each of its rows is as before but for its organisation and
// name; its apps row keeps id, created_at, state and data identity and is
// names=final; nothing is left under the old organisation and name. Its
// stale backup request is gone; its known commands follow a rename and
// are gone after a move; its backup runs record, on a move, the source as
// their repository (their seq is checked apart).
func checkRehomed(t *testing.T, s *Store, before map[string][]map[string]any, org, name, newOrg, newName, id, volume string) {
	t.Helper()
	noSeq := func(rows []map[string]any) []map[string]any {
		var out []map[string]any
		for _, r := range rows {
			r = maps.Clone(r)
			delete(r, "seq")
			out = append(out, r)
		}
		return out
	}
	for table, rows := range before {
		var want []map[string]any
		for _, r := range rows {
			r = maps.Clone(r)
			if table == "backup_requests" && r["done_at"] == int64(0) {
				continue // stale: deleted
			}
			if table == knownCommands && newOrg != org {
				continue // a move deletes them
			}
			if _, ok := r["org_id"]; ok {
				r["org_id"] = newOrg
			}
			switch {
			case table == "apps":
				r["name"], r["names"] = newName, NamesFinal
			case table == "backup_runs":
				r["app"] = newName
				if newOrg != org && r["repo_org"] == "" {
					r["repo_org"] = org
				}
			case slices.Contains(rehomeByName, table) || table == knownCommands || table == "secrets":
				r["app"] = newName
			}
			want = append(want, r)
		}
		got := rowsWhere(t, s, table, appWhere(table, newOrg, newName, id, volume))
		if table == "backup_runs" {
			want, got = noSeq(want), noSeq(got)
		}
		sort.Slice(want, func(i, j int) bool { return fmt.Sprint(want[i]) < fmt.Sprint(want[j]) })
		sort.Slice(got, func(i, j int) bool { return fmt.Sprint(got[i]) < fmt.Sprint(got[j]) })
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Errorf("%s after the rehome:\n got %v\nwant %v", table, got, want)
		}
		if (slices.Contains(rehomeByName, table) || table == knownCommands || table == "backup_runs" || table == "secrets") && (org != newOrg || name != newName) {
			if left := rowsWhere(t, s, table, appWhere(table, org, name, id, volume)); len(left) != 0 {
				t.Errorf("%s still holds %d rows under %s/%s", table, len(left), org, name)
			}
		}
	}
	app := rowsWhere(t, s, "apps", "id='"+id+"'")
	if len(app) != 1 || app[0]["org_id"] != newOrg || app[0]["name"] != newName || app[0]["names"] != NamesFinal {
		t.Errorf("apps row = %v; want %s/%s, names final", app, newOrg, newName)
	}
}

// appRows reads every row of one app (org, name, id, volume), by table.
func appRows(t *testing.T, s *Store, org, name, id, volume string) map[string][]map[string]any {
	t.Helper()
	out := map[string][]map[string]any{}
	for table := range rehomeSeeded {
		out[table] = rowsWhere(t, s, table, appWhere(table, org, name, id, volume))
		if len(out[table]) != rehomeSeeded[table] {
			t.Fatalf("seeded %d rows of %s for %s/%s, want %d", len(out[table]), table, org, name, rehomeSeeded[table])
		}
	}
	return out
}

// TestRehomeMovesEveryRow: o1's shop moved to o2 as store. Every row of it
// is o2's store's now, as it was but for those two columns; objects keep
// name, ref and app_id; the apps row keeps its id and its data identity
// (o1, shop) and is names=final; its backup history follows it (see
// TestRehomeKeepsBackupHistory), and its secrets follow it through the
// SecretsRehomer. Every other row (o1's blog, o2's shop and wiki, the
// organisations' own rows naming the app, and shop's audit and bindings)
// is byte-identical.
func TestRehomeMovesEveryRow(t *testing.T) {
	s := seedRehome(t)
	const id, vol = "id-o1-shop", "sg-o1-shop-data"
	before := appRows(t, s, "o1", "shop", id, vol)
	others := othersExcept(t, s, "o1", "shop", id, vol)

	got, err := rehomeIn(t, s, "o1", "o2", "shop", "store")
	if err != nil {
		t.Fatalf("RehomeApp: %v", err)
	}
	if got.AppID != id {
		t.Errorf("AppID = %q, want %q", got.AppID, id)
	}
	if !maps.Equal(got.Rows, rehomeRows) {
		t.Errorf("Rows = %v, want %v", got.Rows, rehomeRows)
	}
	checkRehomed(t, s, before, "o1", "shop", "o2", "store", id, vol)
	checkUnchanged(t, "o1 shop moved to o2 store", others, othersExcept(t, s, "o2", "store", id, vol))

	// The data identity is the one the app was made with.
	if d, err := scopeAll(s, "o2").AppData(context.Background(), "store"); err != nil || d != (DataIdentity{"o1", "shop"}) {
		t.Errorf("AppData(o2 store) = %v, %v; want {o1 shop}", d, err)
	}
	objs, err := scopeAll(s, "o2").Objects(context.Background(), "store")
	if err != nil || len(objs) != 2 || objs[0].Name != "sg-o1-shop-web" && objs[1].Name != "sg-o1-shop-web" {
		t.Errorf("o2 store's objects = %+v, %v; want its two recorded names", objs, err)
	}
	if _, err := scopeAll(s, "o1").AppIDByName(context.Background(), "shop"); !errors.Is(err, ErrNotFound) {
		t.Errorf("o1 still has an app shop: %v", err)
	}
}

// TestRehomeRenameInPlace: o1's shop renamed store in o1. Its rows follow
// the name; its objects and volume use stay where they are (Rows 0); o2's
// shop, and everything else, is untouched; the data identity is kept.
func TestRehomeRenameInPlace(t *testing.T) {
	s := seedRehome(t)
	const id, vol = "id-o1-shop", "sg-o1-shop-data"
	before := appRows(t, s, "o1", "shop", id, vol)
	others := othersExcept(t, s, "o1", "shop", id, vol)

	got, err := rehomeIn(t, s, "o1", "o1", "shop", "store")
	if err != nil {
		t.Fatalf("RehomeApp: %v", err)
	}
	want := maps.Clone(rehomeRows)
	want["objects"], want["volume_usage"] = 0, 0
	want[knownCommands], want[RowsDroppedCommands] = 1, 0 // a rename keeps them
	if got.AppID != id || !maps.Equal(got.Rows, want) {
		t.Errorf("Rehomed = %+v, want %s %v", got, id, want)
	}
	checkRehomed(t, s, before, "o1", "shop", "o1", "store", id, vol)
	checkUnchanged(t, "o1 shop renamed store", others, othersExcept(t, s, "o1", "store", id, vol))
	if d, err := scopeAll(s, "o1").AppData(context.Background(), "store"); err != nil || d != (DataIdentity{"o1", "shop"}) {
		t.Errorf("AppData(o1 store) = %v, %v; want {o1 shop}", d, err)
	}
	if d, err := scopeAll(s, "o2").AppData(context.Background(), "shop"); err != nil || d != (DataIdentity{"o2", "shop-2a"}) {
		t.Errorf("AppData(o2 shop) = %v, %v; want {o2 shop-2a}", d, err)
	}
}

// TestRehomeRefusals: a name in use in the target (an app's, the app's
// own, or rows left under it with no app), another app's data name in the
// target, and an unknown app are refused, and leave every row as it was.
func TestRehomeRefusals(t *testing.T) {
	everything := func(t *testing.T, s *Store) map[string][]string {
		return protectedRows(t, s, func(string) string { return "1" })
	}
	for _, c := range []struct {
		name               string
		from, to, app, new string
		left               string // a table holding rows under new in to, with no app
		fresh              bool   // an unanswered backup request of app, after the cut
		movedAway          bool   // an app of o3 whose data was made in to under app's data name
		want               error
	}{
		{"name taken in place", "o1", "o1", "shop", "blog", "", false, false, ErrAppExists},
		{"own name", "o1", "o1", "shop", "shop", "", false, false, ErrAppExists},
		{"name taken in target", "o1", "o2", "shop", "wiki", "", false, false, ErrAppExists},
		{"same name in target", "o1", "o2", "shop", "shop", "", false, false, ErrAppExists},
		{"rows left under the name", "o1", "o2", "shop", "ghost", "job_state", false, false, ErrAppExists},
		{"backup runs left under the name", "o1", "o2", "shop", "ghost", "backup_runs", false, false, ErrAppExists},
		{"secrets left under the name", "o1", "o1", "shop", "ghost", "secrets", false, false, ErrAppExists},
		{"backup request in flight", "o1", "o1", "shop", "store", "", true, false, ErrRequestInFlight},
		{"data name taken", "o1", "o2", "blog", "journal", "", false, false, ErrDataNameTaken},
		{"data name held by an app moved away from the target", "o1", "o2", "shop", "journal", "", false, true, ErrDataNameTaken},
		{"unknown app", "o1", "o2", "nope", "journal", "", false, false, ErrNotFound},
		{"other organisation's app", "o1", "o1", "wiki", "journal", "", false, false, ErrNotFound},
	} {
		t.Run(c.name, func(t *testing.T) {
			s := seedRehome(t)
			seed := map[string]string{
				"job_state":   `INSERT INTO job_state(org_id,app,job,last_fire,schedule) VALUES(?,?,'job',1,'')`,
				"backup_runs": `INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at) VALUES(?,99,'n1',?,'r','t','k',1,'',0,1)`,
				"secrets":     `INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES(?,?,'S','c','set','x',1)`,
			}
			if c.left != "" {
				if err := execPlain(s, seed[c.left], c.to, c.new); err != nil {
					t.Fatal(err)
				}
			}
			if c.movedAway {
				// Made in o2 as shop (data o2/shop), moved to o3 since.
				if _, err := s.EnsureOrg(context.Background(), "o3"); err != nil {
					t.Fatal(err)
				}
				if _, err := s.q.ExecContext(context.Background(), `INSERT INTO apps(id,org_id,name,created_at,names,data_org,data_name)
					VALUES('id-gone','o3','gone',7,'prefixed','o2','shop')`); err != nil {
					t.Fatal(err)
				}
			}
			if c.fresh {
				if _, err := s.q.ExecContext(context.Background(), `INSERT INTO backup_requests(org_id,id,node_id,app,resource,kind,actor,created_at)
					VALUES(?,'breq-fresh','n1',?,'r','k','x',?)`, c.from, c.app, rehomeCut.UnixNano()+1); err != nil {
					t.Fatal(err)
				}
			}
			before := everything(t, s)
			_, err := rehomeIn(t, s, c.from, c.to, c.app, c.new)
			if !errors.Is(err, c.want) {
				t.Fatalf("RehomeApp(%s %s → %s %s) = %v, want %v", c.from, c.app, c.to, c.new, err, c.want)
			}
			checkUnchanged(t, c.name, before, everything(t, s))
		})
	}
}

// TestRehomeNeedsOneTransaction: handles outside a transaction, in
// another, or on some apps only are refused, and nothing changes.
func TestRehomeNeedsOneTransaction(t *testing.T) {
	s := seedRehome(t)
	ctx := context.Background()
	before := protectedRows(t, s, func(string) string { return "1" })
	o1, o2 := scopeAll(s, "o1"), scopeAll(s, "o2")
	if _, err := RehomeApp(ctx, o1, o2, "shop", "store", rehomeCut, rawSecrets{}); err == nil {
		t.Error("RehomeApp outside a transaction was accepted")
	}
	some := s.For(NewScope("o1", AppSet{IDs: []string{"id-o1-shop"}}))
	if err := s.Tx(ctx, func(tx *Store) error {
		if _, err := RehomeApp(ctx, o1.In(tx), o2, "shop", "store", rehomeCut, rawSecrets{}); err == nil {
			t.Error("RehomeApp with one handle outside the transaction was accepted")
		}
		if _, err := RehomeApp(ctx, o1, o2.In(tx), "shop", "store", rehomeCut, rawSecrets{}); err == nil {
			t.Error("RehomeApp with the other handle outside the transaction was accepted")
		}
		if _, err := RehomeApp(ctx, some.In(tx), o2.In(tx), "shop", "store", rehomeCut, rawSecrets{}); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("RehomeApp from a handle on some apps = %v, want ErrOutOfScope", err)
		}
		if _, err := RehomeApp(ctx, o1.In(tx), s.For(NewScope("o2", AppSet{})).In(tx), "shop", "store", rehomeCut, rawSecrets{}); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("RehomeApp to a handle on no app = %v, want ErrOutOfScope", err)
		}
		if _, err := RehomeApp(ctx, o1.In(tx), o2.In(tx), "shop", "_platform", rehomeCut, rawSecrets{}); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("RehomeApp onto a pseudo-app = %v, want ErrOutOfScope", err)
		}
		if _, err := RehomeApp(ctx, o1.In(tx), o2.In(tx), "shop", "store", time.Time{}, rawSecrets{}); err == nil {
			t.Error("RehomeApp with no cut-off for stale requests was accepted")
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	checkUnchanged(t, "refused rehomes", before, protectedRows(t, s, func(string) string { return "1" }))

	// A failure after the rehome, in the same transaction, undoes it.
	boom := errors.New("boom")
	err := s.Tx(ctx, func(tx *Store) error {
		if _, err := RehomeApp(ctx, o1.In(tx), o2.In(tx), "shop", "store", rehomeCut, rawSecrets{}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Tx = %v, want boom", err)
	}
	checkUnchanged(t, "a rolled-back rehome", before, protectedRows(t, s, func(string) string { return "1" }))
}

// TestRewriteSpecsKeepsVersions: every version of the app is rewritten in
// place: its number kept, its raw the rewrite;
// the deployments' spec versions and the other apps' specs are unchanged.
// An error from fn changes no version.
func TestRewriteSpecsKeepsVersions(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	o1, o2 := scopeAll(s, "o1"), scopeAll(s, "o2")
	spec := func(v int) string {
		return fmt.Sprintf("# v%d\nname: galerie # codename\nservices:\n  web:\n    image: example.net/web:%d\n", v, v)
	}
	for v := 1; v <= 3; v++ {
		for _, sc := range []*Scoped{o1, o2} {
			if _, err := sc.PutSpec(ctx, "galerie", []byte(spec(v))); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := o1.PutDeployment(ctx, Deployment{ID: "dep-1", App: "galerie", SpecVersion: 2, State: "done"}); err != nil {
		t.Fatal(err)
	}
	others := protectedRows(t, s, func(table string) string {
		if table == "specs" {
			return "NOT (org_id='o1' AND app='galerie')"
		}
		return "1"
	})

	// A failing rewrite (at the second version) changes nothing.
	boom := errors.New("boom")
	n := 0
	err := o1.RewriteSpecs(ctx, "galerie", func(raw []byte) ([]byte, error) {
		if n++; n == 2 {
			return nil, boom
		}
		return []byte("changed"), nil
	})
	if !errors.Is(err, boom) {
		t.Fatalf("RewriteSpecs = %v, want boom", err)
	}
	for v := 1; v <= 3; v++ {
		if raw, err := o1.Spec(ctx, "galerie", v); err != nil || string(raw) != spec(v) {
			t.Fatalf("after a failed rewrite, version %d = %q, %v", v, raw, err)
		}
	}

	if err := o1.RewriteSpecs(ctx, "galerie", func(raw []byte) ([]byte, error) {
		return []byte(strings.Replace(string(raw), "name: galerie", "name: perline", 1)), nil
	}); err != nil {
		t.Fatal(err)
	}
	got := rowsWhere(t, s, "specs", "org_id='o1' AND app='galerie'")
	if len(got) != 3 {
		t.Fatalf("o1 galerie has %d versions, want 3", len(got))
	}
	sort.Slice(got, func(i, j int) bool { return got[i]["version"].(int64) < got[j]["version"].(int64) })
	for i, r := range got {
		v := i + 1
		want := fmt.Sprintf("# v%d\nname: perline # codename\nservices:\n  web:\n    image: example.net/web:%d\n", v, v)
		if r["version"] != int64(v) || r["raw"] != want {
			t.Errorf("version %d = %v; want raw %q", v, r, want)
		}
	}
	if d, err := o1.Deployment(ctx, "dep-1"); err != nil || d.SpecVersion != 2 {
		t.Errorf("deployment's spec version = %d, %v; want 2", d.SpecVersion, err)
	}
	checkUnchanged(t, "RewriteSpecs of o1 galerie", others, protectedRows(t, s, func(table string) string {
		if table == "specs" {
			return "NOT (org_id='o1' AND app='galerie')"
		}
		return "1"
	}))

	// A handle on another app reaches none of galerie's specs.
	if _, err := o1.EnsureApp(ctx, "blog"); err != nil {
		t.Fatal(err)
	}
	id, err := o1.AppIDByName(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	blogOnly := s.For(NewScope("o1", AppSet{IDs: []string{id}}))
	if err := blogOnly.RewriteSpecs(ctx, "galerie", func([]byte) ([]byte, error) { return []byte("x"), nil }); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("RewriteSpecs from a handle on blog = %v, want ErrOutOfScope", err)
	}
}

// runsOf lists org's backup runs filed under app, by seq: "seq repo_org
// target".
func runsOf(t *testing.T, s *Store, org, app string) []string {
	t.Helper()
	var out []string
	for _, r := range rowsWhere(t, s, "backup_runs", fmt.Sprintf("org_id='%s' AND app='%s'", org, app)) {
		out = append(out, fmt.Sprintf("%d %s %s", r["seq"], r["repo_org"], r["target"]))
	}
	sort.Strings(out)
	return out
}

// requestsOf lists org's backup request ids filed under app.
func requestsOf(t *testing.T, s *Store, org, app string) []string {
	t.Helper()
	var out []string
	for _, r := range rowsWhere(t, s, "backup_requests", fmt.Sprintf("org_id='%s' AND app='%s'", org, app)) {
		out = append(out, r["id"].(string))
	}
	sort.Strings(out)
	return out
}

// TestRehomeKeepsBackupHistory: the backup history follows the app.
//   - Renamed in o1: its runs are listed under the new name, as they were
//     (same seq, no repo_org); a new app given the freed name lists none,
//     and no request is left under the old name (the answered one follows,
//     the stale one is gone).
//   - Moved to o2: its runs are o2's, numbered after o2's last in their
//     old order, and marked as in o1's repository; a run reported after
//     the move is not marked; a later rename in o2 keeps the mark.
func TestRehomeKeepsBackupHistory(t *testing.T) {
	ctx := context.Background()
	t.Run("rename", func(t *testing.T) {
		s := seedRehome(t)
		if _, err := rehomeIn(t, s, "o1", "o1", "shop", "store"); err != nil {
			t.Fatal(err)
		}
		if got, want := runsOf(t, s, "o1", "store"), []string{"1  m-o1-shop-n1-run", "2  m-o1-shop-n2-run"}; !slices.Equal(got, want) {
			t.Errorf("o1 store's runs = %q, want %q", got, want)
		}
		if got, want := requestsOf(t, s, "o1", "store"), []string{"breq-o1-shop-n1"}; !slices.Equal(got, want) {
			t.Errorf("o1 store's requests = %q, want %q", got, want)
		}
		if _, err := scopeAll(s, "o1").EnsureApp(ctx, "shop"); err != nil {
			t.Fatal(err)
		}
		if got := runsOf(t, s, "o1", "shop"); len(got) != 0 {
			t.Errorf("a new o1 shop lists runs %q", got)
		}
		if got := requestsOf(t, s, "o1", "shop"); len(got) != 0 {
			t.Errorf("a new o1 shop lists requests %q", got)
		}
	})
	t.Run("move", func(t *testing.T) {
		s := seedRehome(t)
		if _, err := rehomeIn(t, s, "o1", "o2", "shop", "store"); err != nil {
			t.Fatal(err)
		}
		// o2's own runs end at 32 (wiki's).
		if got, want := runsOf(t, s, "o2", "store"), []string{"33 o1 m-o1-shop-n1-run", "34 o1 m-o1-shop-n2-run"}; !slices.Equal(got, want) {
			t.Errorf("o2 store's runs = %q, want %q", got, want)
		}
		if got := runsOf(t, s, "o1", "shop"); len(got) != 0 {
			t.Errorf("o1 still lists shop's runs %q", got)
		}
		if got := requestsOf(t, s, "o1", "shop"); len(got) != 0 {
			t.Errorf("o1 still lists shop's requests %q", got)
		}
		if got, want := requestsOf(t, s, "o2", "store"), []string{"breq-o1-shop-n1"}; !slices.Equal(got, want) {
			t.Errorf("o2 store's requests = %q, want %q", got, want)
		}
		o2 := scopeAll(s, "o2")
		if err := o2.PutBackupRun(ctx, BackupRun{App: "store", Resource: "r", Target: "after", Kind: "k", At: time.Unix(0, 50)}); err != nil {
			t.Fatal(err)
		}
		if err := s.Tx(ctx, func(tx *Store) error {
			_, err := RehomeApp(ctx, o2.In(tx), o2.In(tx), "store", "market", rehomeCut, rawSecrets{})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		want := []string{"33 o1 m-o1-shop-n1-run", "34 o1 m-o1-shop-n2-run", "35  after"}
		if got := runsOf(t, s, "o2", "market"); !slices.Equal(got, want) {
			t.Errorf("o2 market's runs = %q, want %q", got, want)
		}
		if _, err := scopeAll(s, "o1").EnsureApp(ctx, "shop"); err != nil {
			t.Fatal(err)
		}
		if got := runsOf(t, s, "o1", "shop"); len(got) != 0 {
			t.Errorf("a new o1 shop lists runs %q", got)
		}
	})
}

// secretsFunc is a SecretsRehomer made of a function.
type secretsFunc func(ctx context.Context, from, to *Scoped, app, newName string) ([]string, error)

func (f secretsFunc) Rehome(ctx context.Context, from, to *Scoped, app, newName string) ([]string, error) {
	return f(ctx, from, to, app, newName)
}

// TestRehomeMovesSecretsOrNothing: the app's rows and its secrets move
// together. RehomeApp needs a SecretsRehomer, calls it once the app is at
// its new home, and refuses whatever it did unless every secret moved;
// any failure in it, or after the rows moved, leaves every row as it was
// even when the caller commits its transaction.
func TestRehomeMovesSecretsOrNothing(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom")
	moveThen := func(err error) secretsFunc {
		return func(ctx context.Context, from, to *Scoped, app, newName string) ([]string, error) {
			names, merr := rawSecrets{}.Rehome(ctx, from, to, app, newName)
			if merr != nil {
				return nil, merr
			}
			return names, err
		}
	}
	for _, c := range []struct {
		name    string
		secrets SecretsRehomer
		want    error // nil: any error
	}{
		{"no rehomer", nil, nil},
		{"rehomer fails after moving", moveThen(boom), boom},
		{"rehomer moves nothing", secretsFunc(func(context.Context, *Scoped, *Scoped, string, string) ([]string, error) {
			return []string{"S"}, nil
		}), nil},
		{"rehomer deletes the secrets", secretsFunc(func(ctx context.Context, from, to *Scoped, app, _ string) ([]string, error) {
			_, err := from.st.q.ExecContext(ctx, `DELETE FROM secrets WHERE org_id=? AND app=?`, from.scope.org, app)
			return []string{"S"}, err
		}), nil},
		{"rehomer names none", secretsFunc(func(ctx context.Context, from, to *Scoped, app, newName string) ([]string, error) {
			_, err := rawSecrets{}.Rehome(ctx, from, to, app, newName)
			return nil, err
		}), nil},
	} {
		for _, to := range []string{"o1", "o2"} {
			t.Run(c.name+" to "+to, func(t *testing.T) {
				s := seedRehome(t)
				before := protectedRows(t, s, func(string) string { return "1" })
				var rerr error
				if err := s.Tx(ctx, func(tx *Store) error {
					_, rerr = RehomeApp(ctx, scopeAll(s, "o1").In(tx), scopeAll(s, to).In(tx), "shop", "store", rehomeCut, c.secrets)
					return nil // committed whatever happened
				}); err != nil {
					t.Fatal(err)
				}
				if rerr == nil || c.want != nil && !errors.Is(rerr, c.want) {
					t.Fatalf("RehomeApp = %v, want a refusal (%v)", rerr, c.want)
				}
				checkUnchanged(t, c.name, before, protectedRows(t, s, func(string) string { return "1" }))
			})
		}
	}

	// The rehomer runs once, after the rows: the app is to's store, and
	// from has no shop; a refusal before any write never calls it.
	s := seedRehome(t)
	calls := 0
	spy := secretsFunc(func(ctx context.Context, from, to *Scoped, app, newName string) ([]string, error) {
		calls++
		if _, err := to.AppIDByName(ctx, newName); err != nil {
			t.Errorf("the rehomer ran before the app was at its new home: %v", err)
		}
		if _, err := from.AppIDByName(ctx, app); !errors.Is(err, ErrNotFound) {
			t.Errorf("the rehomer ran while from still had the app: %v", err)
		}
		return rawSecrets{}.Rehome(ctx, from, to, app, newName)
	})
	if err := s.Tx(ctx, func(tx *Store) error {
		if _, err := RehomeApp(ctx, scopeAll(s, "o1").In(tx), scopeAll(s, "o2").In(tx), "shop", "wiki", rehomeCut, spy); !errors.Is(err, ErrAppExists) {
			t.Errorf("RehomeApp onto wiki = %v, want ErrAppExists", err)
		}
		got, err := RehomeApp(ctx, scopeAll(s, "o1").In(tx), scopeAll(s, "o2").In(tx), "shop", "store", rehomeCut, spy)
		if err != nil {
			return err
		}
		if !slices.Equal(got.Secrets, []string{"S"}) || got.Rows["secrets"] != 1 {
			t.Errorf("Rehomed secrets = %v, rows %d; want [S], 1", got.Secrets, got.Rows["secrets"])
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Errorf("the rehomer ran %d times, want once", calls)
	}
}

// sealedCell is one encrypted value as it lies in the database.
type sealedCell struct {
	SealedColumn
	rowid int64
	org   string
	app   string // "" in a table without one
	row   []string
	v     atrest.Sealed
}

// sealedCells is every encrypted value of s, by column and rowid.
func sealedCells(t *testing.T, s *Store) map[string]sealedCell {
	t.Helper()
	ctx := context.Background()
	out := map[string]sealedCell{}
	for _, c := range SealedColumns {
		org, app := "''", "''"
		if c.Org != "" {
			org = c.Org
		}
		if hasColumn(t, s, c.Table, "app") {
			app = "app"
		}
		rows, err := s.q.QueryContext(ctx, `SELECT rowid, `+org+`, `+app+`, `+c.New+`, `+strings.Join(c.Row, ", ")+` FROM `+c.Table+` WHERE `+c.New+` IS NOT NULL`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			cell := sealedCell{SealedColumn: c}
			key := make([]any, len(c.Row))
			dest := []any{&cell.rowid, &cell.org, &cell.app, &cell.v}
			for i := range key {
				dest = append(dest, &key[i])
			}
			if err := rows.Scan(dest...); err != nil {
				t.Fatal(err)
			}
			if cell.row, err = RowKey(key...); err != nil {
				t.Fatal(err)
			}
			out[fmt.Sprintf("%s.%s/%d", c.Table, c.New, cell.rowid)] = cell
		}
		if err := rows.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return out
}

func hasColumn(t *testing.T, s *Store, table, column string) bool {
	t.Helper()
	var n int
	if err := s.q.QueryRowContext(context.Background(), `SELECT COUNT(*) FROM pragma_table_info('`+table+`') WHERE name=?`, column).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// rehomedSealed are the tables with encrypted values that follow an app; and
// staysSealed those that name an app and stay with their organisation.
var (
	rehomedSealed = append([]string{"backup_runs", "secrets"}, rehomeByName...)
	staysSealed   = map[string]string{
		"audit":          "an entry stays in the log it was written to",
		"approval_holds": "a move revokes the grant; the hold stays with it",
		"notify_events":  "a notice stays with the people who got it",
	}
)

// seedSealed is seedRehome with a value in every encrypted column of a table
// that follows an app. It fails for one that has none: a new encrypted column
// needs a value here, or the tests below prove nothing about it.
func seedSealed(t *testing.T) *Store {
	t.Helper()
	s := seedRehome(t)
	for _, q := range []string{
		`UPDATE runs SET pending_env='{"A":"env of ' || id || '"}', output='output of ' || id, error='error of ' || id WHERE 1`,
		`UPDATE backup_runs SET error='error of ' || app || node_id WHERE 1`,
		`UPDATE imports SET error='error of ' || id, result='result of ' || id WHERE 1`,
		`UPDATE deployments SET warnings='["warning of ' || id || '"]' WHERE 1`,
	} {
		if err := execPlain(s, q); err != nil {
			t.Fatal(err)
		}
	}
	cells := sealedCells(t, s)
	for _, c := range SealedColumns {
		if !slices.Contains(rehomedSealed, c.Table) {
			if why := staysSealed[c.Table]; why == "" && (hasColumn(t, s, c.Table, "app") || hasColumn(t, s, c.Table, "app_id")) {
				t.Fatalf("%s names an app and has encrypted values: add it to rehomeByName, or to staysSealed with the reason", c.Table)
			}
			continue
		}
		for _, a := range rehomeApps {
			if !slices.ContainsFunc(slices.Collect(maps.Values(cells)), func(x sealedCell) bool {
				return x.Table == c.Table && x.New == c.New && x.org == a.org && x.app == a.app
			}) {
				t.Fatalf("%s.%s has no value for %s/%s: seed one", c.Table, c.New, a.org, a.app)
			}
		}
	}
	return s
}

// After a rename and after a move every encrypted value of the app opens to
// what it was at its new place and, where the place changed, no longer at the
// old one. Every other value in the database keeps its exact bytes.
func TestRehomeResealsEveryColumn(t *testing.T) {
	ctx := context.Background()
	for _, to := range []string{"o1", "o2"} {
		t.Run("to "+to, func(t *testing.T) {
			s := seedSealed(t)
			before := sealedCells(t, s)
			text := map[string][]byte{}
			for k, c := range before {
				b, err := s.unseal(ctx, c.Table, c.New, c.org, c.row, c.v)
				if err != nil {
					t.Fatal(err)
				}
				text[k] = b
			}
			if _, err := rehomeIn(t, s, "o1", to, "shop", "store"); err != nil {
				t.Fatal(err)
			}
			after := sealedCells(t, s)
			if len(after) != len(before) {
				t.Errorf("%d values, were %d", len(after), len(before))
			}
			moved := map[string]int{}
			for k, was := range before {
				now, ok := after[k]
				if !ok {
					t.Errorf("%s is gone", k)
					continue
				}
				if was.org != "o1" || was.app != "shop" {
					if !reflect.DeepEqual(was, now) {
						t.Errorf("%s of %s/%s changed", k, was.org, was.app)
					}
					continue
				}
				if now.org != to || now.app != "store" {
					t.Errorf("%s is at %s/%s", k, now.org, now.app)
				}
				b, err := s.unseal(ctx, now.Table, now.New, now.org, now.row, now.v)
				if err != nil || !bytes.Equal(b, text[k]) {
					t.Errorf("%s at its new place: %v", k, err)
				}
				if was.org == now.org && slices.Equal(was.row, now.row) {
					if !reflect.DeepEqual(was.v, now.v) {
						t.Errorf("%s was encrypted again, and its place is the same", k)
					}
					continue
				}
				moved[was.Table+"."+was.New]++
				if b, err := s.unseal(ctx, was.Table, was.New, was.org, was.row, now.v); err == nil {
					t.Errorf("%s still opens at its old place (%d bytes)", k, len(b))
				}
			}
			for _, c := range SealedColumns {
				if slices.Contains(rehomedSealed, c.Table) && (to != "o1" || slices.Contains(c.Row, "app")) && moved[c.Table+"."+c.New] == 0 {
					t.Errorf("no value of %s.%s was looked at", c.Table, c.New)
				}
			}
		})
	}
}

// After a move the target's keys open the app's values and none needs the
// source's, which goes when the source organisation is deleted.
func TestMoveUsesTheTargetsKey(t *testing.T) {
	ctx := context.Background()
	s := seedSealed(t)
	if _, err := rehomeIn(t, s, "o1", "o2", "shop", "store"); err != nil {
		t.Fatal(err)
	}
	n := 0
	for k, c := range sealedCells(t, s) {
		if c.org != "o2" || c.app != "store" {
			continue
		}
		n++
		id, _ := c.v.KeyID()
		var org string
		if err := s.q.QueryRowContext(ctx, `SELECT org_id FROM data_keys WHERE id=?`, id.String()).Scan(&org); err != nil || org != "o2" {
			t.Errorf("%s is encrypted with a key of organisation %q, %v", k, org, err)
		}
	}
	if n == 0 {
		t.Fatal("no value moved")
	}
	// So it stays readable with every key of the source gone.
	if _, err := s.q.ExecContext(ctx, `DELETE FROM data_keys WHERE org_id='o1'`); err != nil {
		t.Fatal(err)
	}
	ring, err := newKeyring(testOptions)
	if err != nil {
		t.Fatal(err)
	}
	s.ring = ring // nothing in memory
	for k, c := range sealedCells(t, s) {
		if c.org == "o2" {
			if _, err := s.unseal(ctx, c.Table, c.New, c.org, c.row, c.v); err != nil {
				t.Errorf("%s without the source's keys: %v", k, err)
			}
		}
	}
}

// One value of the app that doesn't open undoes the whole rename or move, also
// for a caller that commits after the error: every row and every byte is as it
// was, and once the value is put right the same rename goes through.
func TestRehomeFailsWhole(t *testing.T) {
	ctx := context.Background()
	s := seedSealed(t)
	for _, to := range []string{"o1", "o2"} {
		for _, c := range SealedColumns {
			if !slices.Contains(rehomedSealed, c.Table) || to == "o1" && !slices.Contains(c.Row, "app") {
				continue // not encrypted again: it is not opened
			}
			t.Run(c.Table+"."+c.New+" to "+to, func(t *testing.T) {
				// The app's last row, so the others are done by then.
				var id int64
				var was []byte
				if err := s.q.QueryRowContext(ctx, `SELECT rowid, `+c.New+` FROM `+c.Table+` WHERE org_id='o1' AND app='shop' ORDER BY rowid DESC LIMIT 1`).Scan(&id, &was); err != nil {
					t.Fatal(err)
				}
				mustExec(t, s.db, `UPDATE `+c.Table+` SET `+c.New+`=`+flipLast(c.New)+` WHERE rowid=?`, id)
				defer mustExec(t, s.db, `UPDATE `+c.Table+` SET `+c.New+`=? WHERE rowid=?`, was, id)
				before := dumpTables(t, s.db)
				if _, err := rehomeIn(t, s, "o1", to, "shop", "store"); !errors.Is(err, atrest.ErrCannotOpen) {
					t.Errorf("err = %v, want ErrCannotOpen", err)
				}
				if after := dumpTables(t, s.db); !maps.Equal(before, after) {
					t.Error("the database changed")
				}
			})
		}
	}
	if _, err := rehomeIn(t, s, "o1", "o2", "shop", "store"); err != nil {
		t.Errorf("with nothing damaged: %v", err)
	}
}
