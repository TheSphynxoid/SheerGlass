package store

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The removal world: two organisations, o1 and o2, each with the apps shop
// and blog, none of them ever deployed, and a row of every table that can
// hold something of such an app.
const (
	removeID = "id-o1-shop"
	removeBy = "acc-dee"
)

func seedUndeployed(t *testing.T) *Store {
	t.Helper()
	s := openTest(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		// Encrypted columns by their plain names (v0.20.0).
		if err := execPlain(s, q, args...); err != nil {
			t.Fatalf("seed %q: %v", q, err)
		}
	}
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
		both := `["id-` + o + `-shop","id-` + o + `-blog"]`
		exec(`INSERT INTO notify_rules(org_id,id,name,apps,created_by,updated_at) VALUES(?,'rule-both','both',?,'x',1)`, o, both)
		exec(`INSERT INTO notify_rules(org_id,id,name,apps,created_by,updated_at) VALUES(?,'rule-every','every','[]','x',1)`, o)
		for i, app := range []string{"shop", "blog"} {
			id := "id-" + o + "-" + app
			k := o + "-" + app
			only := `["` + id + `"]`
			exec(`INSERT INTO apps(id,org_id,name,created_at,data_org,data_name) VALUES(?,?,?,1,?,?)`, id, o, app, o, app)
			exec(`INSERT INTO overrides(org_id,app,path,value,actor,at) VALUES(?,?,'web.env.MODE','v','x',1)`, o, app)
			exec(`INSERT INTO approved_commands(org_id,account_id,app,argv_hash) VALUES(?,'acc',?,'h')`, o, app)
			exec(`INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES(?,?,'S',x'00','cli','x',1)`, o, app)
			// The password of its database's read-only role, SheerGlass's own.
			exec(`INSERT INTO secrets(org_id,app,name,ciphertext,source,set_by,set_at) VALUES(?,?,?,x'00','generated','sheerglass',1)`,
				o, DBReaderApp, DBReaderSecretPrefix(DataIdentity{Org: o, Name: app})+"r")
			exec(`INSERT INTO audit(org_id,seq,actor,action,target,data,at,prev_hash,hash,app_id) VALUES(?,?,'x','secret.set',?,'{}',1,'','',?)`, o, i+1, app+"/S", id)
			exec(`INSERT INTO role_bindings(org_id,principal_kind,principal_id,role_id,scope_kind,scope_id,created_at,created_by)
				VALUES(?,'account',?,'viewer','app',?,1,'x')`, o, removeBy, id)
			exec(`INSERT INTO api_tokens(hash,id,org_id,account_id,kind,name,scopes,created_by,created_at,apps) VALUES(?,?,?,'acc','integration','t','read','acc',1,?)`, "h-"+k, "tok-"+k, o, only)
			exec(`INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at,apps) VALUES(?,?,'acc','c','read',1,2,?)`, "grant-"+k, o, only)
			exec(`INSERT INTO invites(hash,org_id,role,created_by,expires_at,apps) VALUES(?,?,'viewer','x',2,?)`, "inv-"+k, o, only)
			exec(`INSERT INTO oauth_codes(hash,kind,client_id,account_id,org_id,scopes,expires_at,apps) VALUES(?,'code','c','acc',?,'read',2,?)`, "code-"+k, o, only)
			exec(`INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,summary,request_hash,state,created_at,expires_at,app_id)
				VALUES(?,?,?,'acc','M','s','x','pending',1,2,?)`, "hold-"+k, o, "grant-"+k, id)
			exec(`INSERT INTO notify_events(org_id,id,kind,severity,app_id,app,title,body,dedup_key,at) VALUES(?,?,'deploy.failed','critical',?,?,'t','b','k',1)`, o, "ev-"+k, id, app)
			exec(`INSERT INTO notify_inbox(org_id,account_id,event_id,app_id,at) VALUES(?,'acc',?,?,1)`, o, "ev-"+k, id)
			exec(`INSERT INTO notify_deliveries(org_id,id,event_id,medium,next_at,created_at) VALUES(?,?,?,'email',1,1)`, o, "del-"+k, "ev-"+k)
			exec(`INSERT INTO notify_mutes(org_id,id,account_id,app_id,created_at) VALUES(?,?,'acc',?,1)`, o, "mute-"+k, id)
			exec(`INSERT INTO notify_rules(org_id,id,name,apps,created_by,updated_at) VALUES(?,?,?,?,'x',1)`, o, "rule-"+k, "only-"+app, only)
			exec(`INSERT INTO notify_state(org_id,key) VALUES(?,?)`, o, "deploy.failed/"+id+"//")
		}
	}
	return s
}

// removeShop does what the caller of RemoveApp does: drop the access, delete
// the secrets (the vault's work), then remove the app.
func removeShop(t *testing.T, s *Store) (AppRecords, error) {
	t.Helper()
	ctx := context.Background()
	var out AppRecords
	var rerr error
	if err := s.Tx(ctx, func(tx *Store) error {
		sc := everyApp(tx, "o1")
		if _, err := sc.DropAppAccess(ctx, removeID, time.Unix(0, 5)); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM secrets WHERE org_id='o1' AND app='shop'`); err != nil {
			return err
		}
		out, rerr = sc.RemoveApp(ctx, "shop")
		return nil // a refusal has to have written nothing itself
	}); err != nil {
		t.Fatal(err)
	}
	return out, rerr
}

// appColumns are, by table, the columns that can name an app: by name, by
// id, in a list of ids, or in a key.
func appColumns(t *testing.T, s *Store) map[string][]string {
	t.Helper()
	ctx := context.Background()
	rows, err := s.q.QueryContext(ctx, `SELECT m.name, c.name FROM sqlite_schema m, pragma_table_info(m.name) c
		WHERE m.type='table' AND m.name NOT LIKE 'sqlite_%' ORDER BY m.name, c.cid`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string][]string{}
	for rows.Next() {
		var table, col string
		if err := rows.Scan(&table, &col); err != nil {
			t.Fatal(err)
		}
		if slices.Contains([]string{"app", "app_id", "apps", "scope_id"}, col) || table == "notify_state" && col == "key" || table == "apps" && col == "id" {
			out[table] = append(out[table], col)
		}
	}
	return out
}

// TestRemoveAppClassifiesEveryTable: every table says what the removal of
// an app does with it. A table added later fails here until somebody has
// decided it: kept under an app that is gone, it would belong to the next
// app of that name, or to nobody.
func TestRemoveAppClassifiesEveryTable(t *testing.T) {
	s := openTest(t)
	how := func(table string) (ways []string) {
		if slices.Contains(removedByName, table) {
			ways = append(ways, "deleted")
		}
		if slices.Contains(deployedByName(), table) {
			ways = append(ways, "refuses")
		}
		if why, ok := removeOtherwise[table]; ok {
			if why == "" {
				t.Errorf("%s has no reason in removeOtherwise", table)
			}
			ways = append(ways, why)
		}
		return ways
	}
	cols := appColumns(t, s)
	for table := range OwnedTables {
		cols[table] = append(cols[table], "")
	}
	for table := range cols {
		if len(how(table)) != 1 {
			t.Errorf("table %s is classified %d times (%q), want once: say in removeapp.go what removing an app does with it", table, len(how(table)), how(table))
		}
	}
	for table := range removeOtherwise {
		if _, ok := cols[table]; !ok {
			t.Errorf("removeOtherwise names %s, which holds nothing of an organisation", table)
		}
	}
}

// TestRemoveAppLeavesNothing: no row but the audit log's and the decided
// approvals' names the app afterwards, and every other row of both
// organisations is as it was.
func TestRemoveAppLeavesNothing(t *testing.T) {
	s := seedUndeployed(t)
	cols := appColumns(t, s)
	shopReader := DBReaderSecretPrefix(DataIdentity{Org: "o1", Name: "shop"})
	mentions := func(table string) string {
		var or []string
		for _, c := range cols[table] {
			or = append(or, `instr(`+c+`,'`+removeID+`')>0`)
			if c == "app" {
				or = append(or, `(org_id='o1' AND app='shop')`)
			}
			if table == "secrets" && c == "app" {
				or = append(or, `(org_id='o1' AND app='`+DBReaderApp+`' AND substr(name,1,`+strconv.Itoa(len(shopReader))+`)='`+shopReader+`')`)
			}
		}
		if table == "notify_deliveries" {
			or = append(or, `event_id='ev-o1-shop'`)
		}
		return strings.Join(or, " OR ")
	}
	others := func() map[string][]string {
		return protectedRows(t, s, func(table string) string {
			if m := mentions(table); m != "" {
				return "NOT (" + m + ")"
			}
			return "1"
		})
	}
	before := others()
	refusing := deployedByName()
	for table := range cols {
		seeded := len(rowsWhere(t, s, table, mentions(table))) > 0
		if want := !slices.Contains(refusing, table) && table != "objects"; seeded != want {
			t.Errorf("%s: a row of the app seeded = %v, want %v", table, seeded, want)
		}
	}

	got, err := removeShop(t, s)
	if err != nil {
		t.Fatal(err)
	}
	want := AppRecords{ID: removeID, Overrides: []string{"web.env.MODE"}, OverridesAt: []time.Time{fromTS(1)}, RulesRemoved: []string{"only-shop"}, RulesNarrowed: []string{"both"}, Mutes: 1}
	if fmt.Sprintf("%+v", got) != fmt.Sprintf("%+v", want) {
		t.Errorf("removed %+v, want %+v", got, want)
	}
	for _, table := range slices.Sorted(maps.Keys(cols)) {
		left := rowsWhere(t, s, table, mentions(table))
		switch table {
		case "audit":
			if len(left) != 1 {
				t.Errorf("the audit log has %d entries of the app, want its one", len(left))
			}
		case "approval_holds":
			if len(left) != 1 || left[0]["state"] != "expired" {
				t.Errorf("approvals = %v, want one, expired", left)
			}
		default:
			if len(left) != 0 {
				t.Errorf("%s still names the app: %v", table, left)
			}
		}
	}
	// The rule on both apps is blog's alone now, and never every app's.
	if r := rowsWhere(t, s, "notify_rules", "org_id='o1' AND id='rule-both'"); len(r) != 1 || r[0]["apps"] != `["id-o1-blog"]` {
		t.Errorf("the rule on both apps = %v", r)
	}
	checkUnchanged(t, "the removal of o1's shop", before, func() map[string][]string {
		after := others()
		after["notify_rules"] = slices.DeleteFunc(after["notify_rules"], func(r string) bool {
			return strings.Contains(r, "org_id=o1 ") && strings.Contains(r, "id=rule-both ")
		})
		return after
	}())

	// The name is free, and a new app on it is another one.
	a, err := everyApp(s, "o1").EnsureApp(context.Background(), "shop")
	if err != nil || a.ID == removeID || a.DataName != "shop" {
		t.Errorf("a new shop = %+v, %v", a, err)
	}
}

// TestRemoveAppRefusesADeployedOne: one row of any record a deployment
// makes is enough, and nothing is written.
func TestRemoveAppRefusesADeployedOne(t *testing.T) {
	inserts := map[string]string{
		"specs": `INSERT INTO specs(org_id,app,version,raw,created_at) VALUES('o1','shop',1,'name: shop',1)`,
		"deployments": `INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at)
			VALUES('o1','d','shop',1,'{}','failed','e','x',1,1)`,
		"app_fragments": `INSERT INTO app_fragments(org_id,app,node_id,fragment,deployment,generation) VALUES('o1','shop','n','{}','d',1)`,
		"imports":       `INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at) VALUES('o1','i','n','shop','r','{}','x',1)`,
		"runs": `INSERT INTO runs(org_id,id,app,service,job,trigger,actor,node_id,image,command,timeout_ns,state,created_at)
			VALUES('o1','r','shop','s','','manual','x','n','i','["x"]',1,'done',1)`,
		"job_state":       `INSERT INTO job_state(org_id,app,job,last_fire,schedule) VALUES('o1','shop','j',1,'s')`,
		"backup_requests": `INSERT INTO backup_requests(org_id,id,node_id,app,resource,kind,actor,created_at) VALUES('o1','b','n','shop','r','k','x',1)`,
		"backup_runs":     `INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at) VALUES('o1',1,'n','shop','r','t','k',1,'',0,1)`,
		"objects":         `INSERT INTO objects(org_id,app_id,kind,ref,name,created_at) VALUES('o1','id-o1-shop','volume','data','sg-x',1)`,
	}
	want := append(deployedByName(), "objects")
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(inserts)); !slices.Equal(got, want) {
		t.Fatalf("the test inserts into %v; a record of any of %v refuses the removal", got, want)
	}
	for table, q := range inserts {
		t.Run(table, func(t *testing.T) {
			s := seedUndeployed(t)
			ctx := context.Background()
			if err := execPlain(s, q); err != nil {
				t.Fatal(err)
			}
			recs, err := everyApp(s, "o1").AppRecords(ctx, "shop")
			if err != nil || !slices.Equal(recs.Deployed, []string{table}) {
				t.Errorf("AppRecords = %+v, %v; want deployed by %s", recs, err, table)
			}
			_, err = removeShop(t, s)
			if !errors.Is(err, ErrAppDeployed) || !strings.Contains(err.Error(), table) {
				t.Errorf("RemoveApp = %v, want ErrAppDeployed naming %s", err, table)
			}
			if n := len(rowsWhere(t, s, "apps", "id='"+removeID+"'")) + len(rowsWhere(t, s, "overrides", "org_id='o1' AND app='shop'")) +
				len(rowsWhere(t, s, "notify_mutes", "app_id='"+removeID+"'")) + len(rowsWhere(t, s, "notify_rules", "id='rule-o1-shop'")); n != 4 {
				t.Errorf("the refusal left %d of 4 rows", n)
			}
		})
	}
}

// TestRemoveAppNeedsItsAccessAndSecretsGone: the access and the secrets are
// the caller's to take away first; left, they refuse the removal.
func TestRemoveAppNeedsItsAccessAndSecretsGone(t *testing.T) {
	s := seedUndeployed(t)
	ctx := context.Background()
	sc := everyApp(s, "o1")
	if _, err := sc.RemoveApp(ctx, "shop"); err == nil || !strings.Contains(err.Error(), "secrets") {
		t.Errorf("with its secrets there: %v", err)
	}
	if _, err := s.q.ExecContext(ctx, `DELETE FROM secrets WHERE org_id='o1' AND app='shop'`); err != nil {
		t.Fatal(err)
	}
	if _, err := sc.RemoveApp(ctx, "shop"); err == nil || !strings.Contains(err.Error(), "access") {
		t.Errorf("with its access there: %v", err)
	}
	if len(rowsWhere(t, s, "apps", "id='"+removeID+"'")) != 1 {
		t.Error("the app is gone")
	}
	for _, app := range []string{"nosuch", "_platform", ""} {
		if _, err := sc.RemoveApp(ctx, app); !errors.Is(err, ErrNotFound) {
			t.Errorf("RemoveApp(%q) = %v, want ErrNotFound", app, err)
		}
	}
}
