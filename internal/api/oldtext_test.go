package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// Texts from before v0.18.0, when a message of Docker's was kept as it came.

// quoted is the env value that the messages below quote.
const quoted = "hunter2-pa55"

const (
	oldPort = `start: Error response from daemon: driver failed programming external connectivity on endpoint sg-x (DB_PASS=` + quoted + `): Bind for 0.0.0.0:8080 failed: port is already allocated`
	oldOdd  = `create: Error response from daemon: a fault nobody has seen: "DB_PASS=` + quoted + `"`
	oldTool = `pg_dump: error: connection to server failed: FATAL: password "` + quoted + `"`
)

// oldDB is a copy of a release's fixture, changed by edit.
func oldDB(t *testing.T, version string, edit func(exec func(q string, args ...any), applied23 int64)) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", version, "sheerglass.db"))
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.db")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	db, err := sql.Open("sqlite", path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	var at sql.NullInt64
	if err := db.QueryRow(`SELECT MAX(applied_at) FROM schema_migrations WHERE version=23`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	edit(func(q string, args ...any) {
		t.Helper()
		if _, err := db.Exec(q, args...); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}, at.Int64)
	return path
}

// upgraded opens the database at path with this release, as sheerglassd does.
func upgraded(t *testing.T, path string) *store.Store {
	t.Helper()
	st, err := store.Open(path, store.Options{Master: fixtureMaster(), OldText: OldText})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return st
}

// oldReportBody is a report of an agent from before v0.18.0.
func oldReportBody(t *testing.T) string {
	b, err := json.Marshal(Report{Generation: 7, Seen: 8,
		Containers: []ContainerState{{Name: "sg-galerie-web", State: "restarting", Health: "unhealthy", Error: oldOdd}, {Name: "sg-galerie-api", State: StateRunning}},
		Events:     []Event{{Kind: "apply.failed", Message: oldPort}},
		Volumes:    []VolumeUsage{{Name: "sg-galerie-files", UsedBytes: 5, CapBytes: 9}}, Disks: []DiskUsage{{Name: "docker", UsedBytes: 1, TotalBytes: 2}},
		RegistryHosts: []string{"ghcr.io", "a host with " + quoted}, EdgeGateway: "172.30.0.1", Upgrade: &UpgradeRecord{Event: "failed", Error: oldTool}})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// plantTexts puts text into each column of ruling 13's table, in rows of
// time at. The rows' names begin with id.
func plantTexts(t *testing.T, exec func(q string, args ...any), id string, seq int, at int64) {
	for i, e := range []string{"sg-galerie-web: " + oldPort + "; sg-galerie-api: " + oldOdd, "sg-galerie-web: " + oldPort + "; sg-galerie-api: " + oldPort, oldOdd} {
		exec(`INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at) VALUES('default',?,'galerie',1,'{}','failed',?,'o',1,?)`,
			id+string(rune('a'+i)), e, at)
	}
	exec(`INSERT INTO deployments(org_id,id,app,spec_version,images,state,error,actor,started_at,finished_at) VALUES('default',?,'galerie',1,'{}','running',?,'o',?,0)`, id+"u", oldOdd, at)
	for i, e := range []string{"could not start the container: run rn-0a: " + oldPort, oldOdd} {
		exec(`INSERT INTO runs(org_id,id,app,service,trigger,actor,image,command,timeout_ns,state,error,output,created_at,finished_at)
			VALUES('default',?,'galerie','web','manual','o','nginx','["migrate"]',1,'failed',?,'its output',1,?)`, id+string(rune('a'+i)), e, at)
	}
	exec(`INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at) VALUES('default',?,'n','galerie','db','local','backup',0,?,0,?)`, seq, oldTool, at)
	exec(`INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at) VALUES('default',?,'n','galerie','db','local','backup',1,'',3,?)`, seq+1, at)
	result, err := json.Marshal(ImportResult{RequestID: id, App: "galerie", Resource: "db", Kind: backup.ImportPostgres, Error: oldTool, Tables: 4, Rows: 12,
		Mismatched: []string{"public.users", quoted + " is not a table"}, Snapshot: oldOdd})
	if err != nil {
		t.Fatal(err)
	}
	exec(`INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at,done_at,ok,error,result) VALUES('default',?,'n','galerie','db','{"kind":"postgres"}','o',1,?,0,?,?)`,
		id, at, oldTool, string(result))
	exec(`INSERT INTO imports(org_id,id,node_id,app,resource,spec,actor,created_at,done_at,ok,error,result) VALUES('default',?,'n','galerie','db','{}','o',1,?,0,'e',?)`,
		id+"x", at, "no JSON: "+oldTool)
	exec(`INSERT INTO node_reports(node_id,body,at) VALUES(?,?,?)`, id, oldReportBody(t), at)
	exec(`INSERT INTO node_reports(node_id,body,at) VALUES(?,?,?)`, id+"x", "no JSON: "+oldOdd, at)
}

// checkOldTexts wants of plantTexts' rows what ruling 13 says.
func checkOldTexts(t *testing.T, st *store.Store, id string, seq int) {
	t.Helper()
	ctx := context.Background()
	one := func(table, column, where string, args ...any) string {
		t.Helper()
		v, err := storetest.Plain(ctx, st, table, column, where, args...)
		if err != nil || len(v) != 1 {
			t.Fatalf("%s.%s where %s %v: %q, %v", table, column, where, args, v, err)
		}
		return v[0]
	}
	const port = "A host port it needs is already in use on the node."
	for _, c := range []struct{ table, column, key, want string }{
		{"deployments", "error", "a", port + " " + OldReasonHidden},
		{"deployments", "error", "b", port},
		{"deployments", "error", "c", OldReasonHidden},
		{"deployments", "error", "u", OldReasonHidden},
		{"runs", "error", "a", port},
		{"runs", "error", "b", OldReasonHidden},
		{"runs", "output", "a", "its output"},
		{"runs", "command", "a", `["migrate"]`},
		{"imports", "error", "", OldReasonHidden},
		{"imports", "spec", "", `{"kind":"postgres"}`},
		{"imports", "result", "x", ""},
	} {
		if got := one(c.table, c.column, "id=?", id+c.key); got != c.want {
			t.Errorf("%s.%s of %s = %q, want %q", c.table, c.column, id+c.key, got, c.want)
		}
	}
	if got := one("backup_runs", "error", "seq=? AND org_id='default'", seq); got != OldReasonHidden {
		t.Errorf("backup_runs.error = %q", got)
	}
	if got := one("backup_runs", "error", "seq=? AND org_id='default'", seq+1); got != "" {
		t.Errorf("a good backup has the error %q", got)
	}
	var res ImportResult
	if err := json.Unmarshal([]byte(one("imports", "result", "id=?", id)), &res); err != nil || res.Error != OldReasonHidden || res.Tables != 4 || res.Rows != 12 ||
		len(res.Mismatched) != 1 || res.Mismatched[0] != "public.users" || res.Snapshot != "" {
		t.Errorf("imports.result = %+v, %v", res, err)
	}
	var rep Report
	if err := json.Unmarshal([]byte(one("node_reports", "body", "node_id=?", id)), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Generation != 7 || rep.Seen != 8 || len(rep.Containers) != 2 || rep.Containers[0] != (ContainerState{Name: "sg-galerie-web", State: "restarting", Health: "unhealthy"}) ||
		rep.Containers[1].State != StateRunning || len(rep.Events) != 0 || len(rep.Volumes) != 1 || rep.Volumes[0].UsedBytes != 5 || len(rep.Disks) != 1 ||
		len(rep.RegistryHosts) != 1 || rep.EdgeGateway != "172.30.0.1" || rep.Upgrade != nil {
		t.Errorf("node_reports.body = %+v", rep)
	}
	// One that can't be read says that nothing is known, not that nothing runs.
	rep = Report{}
	if err := json.Unmarshal([]byte(one("node_reports", "body", "node_id=?", id+"x")), &rep); err != nil || !rep.ContainersUnknown {
		t.Errorf("a report that can't be read = %+v, %v", rep, err)
	}
}

func TestOldTextPerPlace(t *testing.T) {
	path := oldDB(t, "v0_18_0", func(exec func(string, ...any), applied int64) {
		plantTexts(t, exec, "old", 5000, applied-1)
	})
	st := upgraded(t, path)
	checkOldTexts(t, st, "old", 5000)
	if text := storetest.Text(t, st); strings.Contains(text, quoted) || strings.Contains(text, "daemon") {
		t.Error("a part of an old message is left")
	}
}

// A text that v0.18.0 wrote is SheerGlass's own already.
func TestNewTextKept(t *testing.T) {
	ctx := context.Background()
	path := oldDB(t, "v0_18_0", func(exec func(string, ...any), applied int64) {
		plantTexts(t, exec, "new", 5000, applied)
	})
	st := upgraded(t, path)
	for _, c := range []struct{ table, column, where, want string }{
		{"deployments", "error", "id='newc'", oldOdd}, {"deployments", "error", "id='newu'", oldOdd}, {"runs", "error", "id='newb'", oldOdd},
		{"backup_runs", "error", "seq=5000", oldTool}, {"imports", "error", "id='new'", oldTool}, {"imports", "result", "id='newx'", "no JSON: " + oldTool},
		{"node_reports", "body", "node_id='new'", oldReportBody(t)},
	} {
		if v, err := storetest.Plain(ctx, st, c.table, c.column, c.where); err != nil || len(v) != 1 || v[0] != c.want {
			t.Errorf("%s.%s = %q, %v; want it unchanged", c.table, c.column, v, err)
		}
	}
}

// From before v0.18.0 straight to this release, 0023 and 0024 run in one
// start: every text is an old one, also one that a clock ahead of time wrote.
func TestUpgradeFromV0174(t *testing.T) {
	path := oldDB(t, "v0_17_4", func(exec func(string, ...any), _ int64) {
		plantTexts(t, exec, "old", 5000, 1)
		plantTexts(t, exec, "ahead", 5010, math.MaxInt64)
	})
	st := upgraded(t, path)
	checkOldTexts(t, st, "old", 5000)
	checkOldTexts(t, st, "ahead", 5010)
	if strings.Contains(storetest.Text(t, st), quoted) {
		t.Error("a part of an old message is left")
	}
}

// A run's entry from before v0.20.0 is shown with its program, as a new one
// is, to everyone who reads the log. What is stored stays, and verifies.
func TestOldRunEntriesShowNoCommand(t *testing.T) {
	st := upgraded(t, oldDB(t, "v0_18_0", func(func(string, ...any), int64) {}))
	ctx := context.Background()
	log := audit.New(st)
	orgs, err := st.Orgs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var programs []string
	for _, o := range orgs {
		sc := allApps(st, o.ID)
		// Whatever was written in place of a program.
		for _, command := range []any{[]string{"/bin/rake", "db:migrate", quoted}, []string{"psql postgres://app:" + quoted + "@db/app"}, []string{}, quoted, []any{1}, nil} {
			if _, err := log.Append(ctx, audit.Entry{OrgID: o.ID, Actor: "owner", Action: "run.started", Target: "x/y", Data: map[string]any{"command": command}}); err != nil {
				t.Fatal(err)
			}
		}
		es, err := log.List(ctx, sc, audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range es {
			if b := toJSON(t, e); e.Data["command"] != nil || strings.Contains(b, "marker-command") || strings.Contains(b, quoted) {
				t.Errorf("entry %d shows %s", e.Seq, b)
			}
			if e.Action == "run.started" {
				p, _ := e.Data["program"].(string)
				programs = append(programs, p)
			}
		}
		if bad, err := log.Verify(ctx, sc); err != nil || bad.FirstBad != 0 {
			t.Errorf("the log of %s: entry %+v doesn't verify, %v", o.Slug, bad, err)
		}
		stored, err := storetest.Plain(ctx, st, "audit", "data", "org_id=? AND action='run.started'", o.ID)
		if err != nil || !strings.Contains(strings.Join(stored, ""), "marker-command") {
			t.Errorf("the stored entries of %s lost their command, %v", o.Slug, err)
		}
	}
	slices.Sort(programs)
	if want := []string{"", "", "", "", "", "", "", "", "", "", "echo", "rake", "rake", "sh"}; !slices.Equal(programs, want) {
		t.Errorf("the programs shown are %q, want %q", programs, want)
	}
}

// The audit log keeps what was written, and shows no reason from before
// v0.18.0: under "error", and under "message" in a node's event. That no hash is
// given with which a guess of one could be tested is
// TestNoHashWithoutASaltInTheAnswers.
func TestOldAuditErrorHiddenButVerified(t *testing.T) {
	f := newFixture(t, time.Second)
	ctx := context.Background()
	before, err := f.st.OldTextBefore(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sc := allApps(f.st, org)
	add := func(action, key, text string, at time.Time) int64 {
		e, err := f.log.Append(ctx, audit.Entry{OrgID: org, Actor: "node:box", Action: action, Target: "galerie", At: at,
			Data: map[string]any{key: text, "deployment": "d-1"}})
		if err != nil {
			t.Fatal(err)
		}
		return e.Seq
	}
	want := map[int64][2]string{}
	failed := add("deploy.failed", "error", oldOdd, before.Add(-time.Nanosecond))
	want[failed] = [2]string{"error", OldReasonHidden}
	want[add("node.event", "message", oldPort, before.Add(-time.Hour))] = [2]string{"message", OldReasonHidden}
	want[add("deploy.failed", "error", "", before.Add(-time.Hour))] = [2]string{"error", ""}
	want[add("deploy.failed", "error", "A reason of v0.18.0.", before)] = [2]string{"error", "A reason of v0.18.0."}
	// An upgrade's record that a later upgrade sent, to a server older than
	// recorded_late, says its real reason: the upgrader wrote it.
	late := audit.UpgradeLateNote + "; it happened at 2026-12-19T14:30:00Z: the server did not start: no space left on device"
	want[add("upgrade.failed", "error", late, before.Add(-time.Hour))] = [2]string{"error", late}
	want[add("upgrade.failed", "error", oldOdd, before.Add(-time.Hour))] = [2]string{"error", OldReasonHidden}
	want[add("deploy.failed", "error", audit.UpgradeLateNote+": "+oldOdd, before.Add(-time.Hour))] = [2]string{"error", OldReasonHidden}

	check := func(how string, es []AuditEntry) {
		t.Helper()
		seen := 0
		for _, e := range es {
			w, ok := want[e.Seq]
			if !ok {
				continue
			}
			seen++
			if e.Data[w[0]] != w[1] || e.Data["deployment"] != "d-1" {
				t.Errorf("%s: entry %d = %v, want %s: %q", how, e.Seq, e.Data, w[0], w[1])
			}
		}
		if seen != len(want) {
			t.Errorf("%s: %d of the entries are listed, want %d", how, seen, len(want))
		}
	}
	// What the UI's pages read, and what the CLI gets.
	es, err := f.srv.Service().Audit(ctx, OwnerActor(org, SourceUI), AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	check("the service", es)
	res, err := f.owner.AuditList(ctx, AuditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	check("the API", res.Entries)
	if _, body := rawGet(t, f, "/v1/audit"); strings.Contains(body, quoted) || !strings.Contains(body, OldReasonHidden) {
		t.Error("the answer holds a part of an old message")
	}
	if bad, err := f.log.Verify(ctx, sc); bad.FirstBad != 0 || err != nil {
		t.Errorf("Verify = %+v, %v", bad, err)
	}
	if v, err := storetest.Plain(ctx, f.st, "audit", "data", "org_id=? AND seq=?", org, failed); err != nil || len(v) != 1 || !strings.Contains(v[0], quoted) {
		t.Errorf("the stored entry = %q, %v; want it as it was written", v, err)
	}
}
