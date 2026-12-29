//go:build docker

package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// dbTestLabel labels what these tests make, and only that is removed.
const dbTestLabel = "sheerglass.test=dbquery"

// pgOnNetwork starts postgres version as galerie's database (user and
// database galerie, password ownerPW) on a network of its own, answering to
// "db" there, as a resource does beside its services; both are labelled and
// removed after the test. It returns the container and the network.
func pgOnNetwork(t *testing.T, version, ownerPW string) (id, network string) {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	network = "sgtest-dbread-" + hex.EncodeToString(b)
	if out, err := exec.Command("docker", "network", "create", "--label", dbTestLabel, network).CombinedOutput(); err != nil {
		t.Fatalf("docker network create: %v: %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", network).Run() })
	out, err := exec.Command("docker", "run", "-d", "--label", dbTestLabel, "--network", network, "--network-alias", "db",
		"-e", "POSTGRES_USER=galerie", "-e", "POSTGRES_DB=galerie", "-e", "POSTGRES_PASSWORD="+ownerPW, postgres.Image(version)).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	id = strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	testwait.For(t, "postgres to take queries", func() bool {
		out, err := ownerSQL(id, "select 1")
		return err == nil && strings.TrimSpace(out) == "1" &&
			strings.Count(containerLogs(t, id), "database system is ready to accept connections") >= 2
	})
	return id, network
}

// ownerSQL runs sql as the owner inside the database's container.
func ownerSQL(id, sql string) (string, error) {
	b, err := exec.Command("docker", "exec", id, "psql", "-U", "galerie", "-X", "-v", "ON_ERROR_STOP=1", "-tA", "-c", sql).CombinedOutput()
	return string(b), err
}

// runContainer runs what the node would: the run's image and command, with
// its env, on network; labelled and removed when it ends.
func runContainer(t *testing.T, network, image string, env map[string]string, cmd []string) (string, error) {
	t.Helper()
	args := []string{"run", "--rm", "--label", dbTestLabel, "--network", network}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(append(args, image), cmd...)
	b, err := exec.Command("docker", args...).CombinedOutput()
	return string(b), err
}

// readerRig is galerie deployed on postgres version, its database a real
// one (pgOnNetwork, with the table photos and the sequence s), queried by a
// deployer, who holds db.read and no secrets.read, as the node would run it.
type readerRig struct {
	f           *fixture
	db, network string
	role        string
	dep         Actor
	// outputs are what every query's container printed, readerPW the
	// role's password seen in a run's env, and runs the queries' ids.
	outputs  []string
	readerPW string
	runs     []string
}

func newReaderRig(t *testing.T, version string) *readerRig {
	t.Helper()
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("no docker")
	}
	r := &readerRig{}
	r.db, r.network = pgOnNetwork(t, version, dbPassword)
	// postgres 14 lets every role create in schema public: the owner takes
	// that away first, as the setup's refusal says (TestDBReaderRefusesWhatLiftsIt).
	if _, err := ownerSQL(r.db, "create table photos(id int primary key, owner text); insert into photos values (1, 'canary-row-31'); create sequence s; "+
		"revoke create on schema public from public"); err != nil {
		t.Fatal(err)
	}
	r.f = newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := r.f.owner.Deploy(ctx, "galerie", strings.Replace(galerieSpec(t), `postgres: "17"`, `postgres: "`+version+`"`, 1), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, r.f, "galerie")
	if err := r.f.vault.Set(ctx, allApps(r.f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	r.dep = memberActor(t, r.f.st, org, "dep", RoleDeployer)
	id, _ := allApps(r.f.st, org).AppData(ctx, "galerie")
	r.role = names.DBReader(id.Org, id.Name)
	return r
}

// start is the deployer's query of sql as the node fetches it.
func (r *readerRig) start(t *testing.T, sql string) NodeRun {
	t.Helper()
	ctx := context.Background()
	info, err := r.f.srv.Service().DBQuery(ctx, r.dep, "galerie", DBQueryRequest{SQL: sql, Timeout: "2m"})
	if err != nil {
		t.Fatalf("query %q: %v", sql, err)
	}
	nr, err := r.f.node.NodeRuns(ctx, r.f.nodeID, 8)
	if err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != info.ID {
		t.Fatalf("node runs %+v, %v", nr, err)
	}
	if err := r.f.node.RunStarted(ctx, r.f.nodeID, info.ID); err != nil {
		t.Fatal(err)
	}
	r.readerPW = nr.Runs[0].Container.Env[queryReaderEnv]
	r.runs = append(r.runs, info.ID)
	return nr.Runs[0]
}

// query runs sql to its end, as the node would, and reports its output
// and end to the server.
func (r *readerRig) query(t *testing.T, sql string) (string, error) {
	t.Helper()
	run := r.start(t, sql)
	c := run.Container
	out, err := runContainer(t, r.network, c.Image, c.Env, c.Cmd)
	r.outputs = append(r.outputs, out)
	r.finish(t, run.ID, out, err)
	return out, err
}

// finish reports run id's output and end to the server.
func (r *readerRig) finish(t *testing.T, id, out string, err error) {
	t.Helper()
	ctx := context.Background()
	if out != "" {
		if _, err := r.f.node.AppendRunOutput(ctx, r.f.nodeID, id, 0, []byte(out)); err != nil {
			t.Fatal(err)
		}
	}
	state := store.RunSucceeded
	if err != nil {
		state = store.RunFailed
	}
	if err := r.f.node.FinishRun(ctx, r.f.nodeID, id, RunFinish{State: state}); err != nil {
		t.Fatal(err)
	}
}

// sessions is how many sessions the role has now.
func (r *readerRig) sessions(t *testing.T) string {
	t.Helper()
	out, err := ownerSQL(r.db, "select count(*) from pg_stat_activity where usename = '"+r.role+"'")
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(out)
}

// noPasswords looks for the owner's password, and the role's, in what
// the queries printed, the database server's log, the audit log, and the
// runs' output as the server keeps it.
func (r *readerRig) noPasswords(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	texts := map[string]string{"the output": strings.Join(r.outputs, "\n"), "the server's log": containerLogs(t, r.db)}
	var audit []string
	for _, e := range r.f.auditActions(t) {
		audit = append(audit, toJSON(t, e))
	}
	texts["the audit log"] = strings.Join(audit, "\n")
	var kept []string
	for _, id := range r.runs {
		out, err := r.f.srv.Service().RunOutput(ctx, r.dep, id, 0, 0)
		if err != nil {
			t.Fatalf("the deployer's read of run %s: %v", id, err)
		}
		info, err := r.f.srv.Service().RunInfo(ctx, r.dep, id)
		if err != nil {
			t.Fatal(err)
		}
		kept = append(kept, string(out.Data), toJSON(t, info))
	}
	texts["the runs' output"] = strings.Join(kept, "\n")
	if r.readerPW == "" {
		t.Fatal("no role's password seen")
	}
	for what, s := range texts {
		if strings.Contains(s, dbPassword) {
			t.Errorf("the owner's password is in %s", what)
		}
		if strings.Contains(s, r.readerPW) || strings.Contains(s, "SCRAM-SHA-256$") {
			t.Errorf("the role's password or its verifier is in %s", what)
		}
	}
}

// The read-only role against a real postgres 14, 16 and 17, through what DBQuery
// gives the node: a deployer's query reads the app's tables as the role, and
// every way out of reading is refused (the server's files, its programs,
// another role, the catalog of passwords, writing with read-only lifted,
// creating, altering a role, ending another's session, lifting its
// temp_file_limit). What it did to the role in between is undone by the next
// query, which sets it up again. Neither password shows in the output, the
// server's log, the audit log, the runs' output or what docker keeps, and the
// server logs none of the role's statements.
func TestDBReaderAgainstPostgres(t *testing.T) {
	for _, version := range []string{"14", "16", "17"} {
		t.Run("postgres "+version, func(t *testing.T) { readerAgainstPostgres(t, version) })
	}
}

func readerAgainstPostgres(t *testing.T, version string) {
	r := newReaderRig(t, version)
	db, role := r.db, r.role
	// One statement: psql before 15 prints only the last one's result.
	out, err := r.query(t, "select current_user || '/' || owner || '/' || (select last_value from s) || '/' || current_setting('search_path') || '/' || current_setting('temp_file_limit') from photos")
	if err != nil || !strings.Contains(out, role) || !strings.Contains(out, "canary-row-31") || !strings.Contains(out, "pg_catalog, public") ||
		!strings.Contains(out, readerTempFileLimit) {
		t.Fatalf("a read of the app's table = %v:\n%s", err, out)
	}

	refused := []string{
		"select pg_read_file('/proc/1/environ') -- marker-reader-01",
		"copy (select 1) to program 'id' -- marker-reader-02",
		"set role galerie -- marker-reader-03",
		"set session authorization galerie -- marker-reader-04",
		"select * from pg_authid -- marker-reader-05",
		"set default_transaction_read_only = off; insert into photos values (2, 'marker-reader-06')",
		"create table marker_reader_07(id int)",
		"set default_transaction_read_only = off; create table marker_reader_08(id int)",
		"alter role galerie password 'marker-reader-09'",
		"set default_transaction_read_only = off; alter role galerie superuser -- marker-reader-10",
		"select lo_import('/etc/passwd') -- marker-reader-11",
		"set default_transaction_read_only = off; select nextval('s') -- marker-reader-12",
		"select pg_reload_conf() -- marker-reader-13",
		"set temp_file_limit = -1 -- marker-reader-14",
	}
	for _, sql := range refused {
		if out, err := r.query(t, sql); err == nil {
			t.Errorf("as the read-only role %q went through:\n%s", sql, out)
		}
	}
	// Another role's session is not the role's to end.
	sleeper := exec.Command("docker", "exec", db, "psql", "-U", "galerie", "-X", "-c", "select pg_sleep(120) -- sleeper-41")
	if err := sleeper.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sleeper.Process.Kill(); _ = sleeper.Wait() })
	testwait.For(t, "the owner's session to show", func() bool {
		out, _ := ownerSQL(db, "select count(*) from pg_stat_activity where query like '%sleeper-41' and pid <> pg_backend_pid()")
		return strings.TrimSpace(out) == "1"
	})
	// The role sees no other role's statements, so it is given the pid.
	pid, err := ownerSQL(db, "select pid from pg_stat_activity where query like '%sleeper-41' and pid <> pg_backend_pid()")
	if err != nil || strings.TrimSpace(pid) == "" {
		t.Fatalf("the owner's session's pid: %q %v", pid, err)
	}
	if out, err := r.query(t, "select pg_terminate_backend("+strings.TrimSpace(pid)+")"); err == nil {
		t.Errorf("the read-only role ended the owner's session:\n%s", out)
	}
	if out, _ := ownerSQL(db, "select count(*) from pg_stat_activity where query like '%sleeper-41' and pid <> pg_backend_pid()"); strings.TrimSpace(out) != "1" {
		t.Error("the owner's session is gone")
	}
	if out, _ := ownerSQL(db, "select count(*) from photos"); strings.TrimSpace(out) != "1" {
		t.Errorf("photos holds %s rows, want the one", out)
	}

	// Whatever was done to the role meanwhile, the next query sets it up
	// again: its password, its memberships, its settings, its own rights.
	if _, err := ownerSQL(db, "alter role "+role+" password 'changed'; grant galerie to "+role+"; alter role "+role+" set default_transaction_read_only = off; "+
		"grant insert on photos to "+role+"; grant create on schema public to "+role+"; grant usage on sequence s to "+role); err != nil {
		t.Fatal(err)
	}
	if out, err := r.query(t, "select current_setting('default_transaction_read_only') || '/' || "+
		"(select count(*) from pg_auth_members m where m.member = (select oid from pg_roles where rolname = current_user)) || '/' || "+
		"has_table_privilege('photos', 'INSERT')::text || has_schema_privilege('public', 'CREATE')::text || has_sequence_privilege('s', 'USAGE')::text"); err != nil ||
		!strings.Contains(out, "on/0/falsefalsefalse") {
		t.Errorf("the role after it was changed = %v:\n%s", err, out)
	}
	if out, err := r.query(t, "set role galerie"); err == nil {
		t.Errorf("the role took the owner's again:\n%s", out)
	}
	if out, _ := ownerSQL(db, "select count(*) from pg_roles where rolname like 'sg_read_%'"); strings.TrimSpace(out) != "1" {
		t.Errorf("%s read-only roles, want one", out)
	}

	r.noPasswords(t)
	inspect, err := exec.Command("docker", "inspect", db, r.network).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(inspect), r.readerPW) || strings.Contains(string(inspect), "SCRAM-SHA-256$") {
		t.Error("the role's password or its verifier is in what docker keeps of the database")
	}
	logs := containerLogs(t, db)
	if strings.Contains(logs, "marker-reader") || strings.Contains(logs, "marker_reader") || strings.Contains(logs, "canary-row") {
		t.Errorf("the server logged the role's statements:\n%s", logs)
	}
}

// What every role may do in the app's database, beyond reading, would be
// the read-only role's too: the setup refuses such a database, in one of
// SheerGlass's sentences that names what to change and nothing of the
// database or a password, until the owner took it away. Each case on
// postgres 14 and 16: CREATE on any schema, a SECURITY DEFINER function, a
// function in an untrusted language (internal, and C outside the extensions
// postgres ships; a shipped extension's is fine), and a write right on a
// table or a sequence.
func TestDBReaderRefusesWhatLiftsIt(t *testing.T) {
	for _, version := range []string{"14", "16", "17"} {
		t.Run("postgres "+version, func(t *testing.T) {
			r := newReaderRig(t, version)
			for _, c := range []struct {
				name, grant, revoke, sentence string
			}{
				{"create on a schema", "create schema s2; grant create on schema s2 to public", "drop schema s2", setupCreate},
				{"create on public", "grant create on schema public to public", "revoke create on schema public from public", setupCreate},
				{"a definer function", "create function public.sd() returns text language sql security definer as 'select current_user::text'",
					"revoke execute on function public.sd() from public; alter function public.sd() security invoker", setupDefiner},
				// No right to run it is needed when an aggregate, a type or a
				// cast reaches it: a superuser's is refused all the same.
				{"a superuser's definer function no role may run", "create function public.sd2() returns int language sql security definer as 'select 1'; " +
					"revoke execute on function public.sd2() from public", "alter function public.sd2() security invoker", setupDefiner},
				// Its function runs as its owner when the role makes a
				// temporary table.
				{"an event trigger", "create function public.et() returns event_trigger language plpgsql as 'begin end'; " +
					"create event trigger et on ddl_command_start execute function public.et()", "drop event trigger et; drop function public.et()", setupEvent},
				{"an internal function", "create function public.rf(text, bigint, bigint) returns text language internal strict as 'pg_read_file_off_len'",
					"revoke execute on function public.rf(text, bigint, bigint) from public", setupUntrusted},
				{"a C function of no extension", "create function public.dg(bytea, text) returns bytea language c immutable strict as '$libdir/pgcrypto', 'pg_digest'",
					"drop function public.dg(bytea, text); create extension pgcrypto", setupUntrusted},
				{"a table every role may write", "grant insert, update on photos to public", "revoke insert, update on photos from public", setupWritable},
				{"a column every role may write", "grant update (owner) on photos to public", "revoke update (owner) on photos from public", setupWritable},
				{"a sequence every role may use", "grant usage on sequence s to public", "revoke usage on sequence s from public", setupWritable},
			} {
				t.Run(c.name, func(t *testing.T) {
					if _, err := ownerSQL(r.db, c.grant); err != nil {
						t.Fatal(err)
					}
					out, err := r.query(t, "select owner from photos")
					if err == nil || strings.TrimSpace(out) != c.sentence || strings.Contains(out, "canary-row") {
						t.Errorf("the query = %v:\n%s\nwant %q", err, out, c.sentence)
					}
					if _, err := ownerSQL(r.db, c.revoke); err != nil {
						t.Fatal(err)
					}
					if out, err := r.query(t, "select owner from photos"); err != nil || !strings.Contains(out, "canary-row-31") {
						t.Errorf("after it was taken away = %v:\n%s", err, out)
					}
				})
			}
			r.noPasswords(t)
		})
	}
}

// startContainer starts what runContainer runs, in the background: labelled,
// and removed with the test.
func startContainer(t *testing.T, network, image string, env map[string]string, cmd []string) string {
	t.Helper()
	args := []string{"run", "-d", "--label", dbTestLabel, "--network", network}
	for k, v := range env {
		args = append(args, "-e", k+"="+v)
	}
	args = append(append(args, image), cmd...)
	b, err := exec.Command("docker", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v", err) // not the output: the env holds the passwords
	}
	id := strings.TrimSpace(string(b))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	return id
}

// A read-only session that lifts its statement timeout and its client
// check, and holds an advisory lock, is gone once its run is stopped: by the
// run itself when it is stopped (SIGTERM), and by SheerGlass's end run when
// its container was killed outright and the node reported it stopped. On
// postgres 14 and 16.
func TestDBReaderSessionEndsWithItsRun(t *testing.T) {
	const hold = "set statement_timeout = 0; set client_connection_check_interval = 0; set idle_session_timeout = 0; " +
		"select pg_advisory_lock(4242); select pg_sleep(600)"
	for _, version := range []string{"14", "16", "17"} {
		for _, how := range []string{"stop", "kill"} {
			t.Run("postgres "+version+" "+how, func(t *testing.T) {
				r := newReaderRig(t, version)
				ctx := context.Background()
				run := r.start(t, hold)
				c := run.Container
				ctr := startContainer(t, r.network, c.Image, c.Env, c.Cmd)
				testwait.For(t, "the role to hold the lock", func() bool {
					out, _ := ownerSQL(r.db, "select count(*) from pg_locks l join pg_stat_activity a using (pid) where l.locktype = 'advisory' and l.granted and a.usename = '"+r.role+"'")
					return strings.TrimSpace(out) == "1"
				})
				if how == "stop" {
					if out, err := exec.Command("docker", "stop", "-t", "10", ctr).CombinedOutput(); err != nil {
						t.Fatalf("docker stop: %v: %s", err, out)
					}
					testwait.For(t, "the role's session to end", func() bool { return r.sessions(t) == "0" })
					r.finish(t, run.ID, "", errors.New("stopped"))
					return
				}
				if out, err := exec.Command("docker", "kill", ctr).CombinedOutput(); err != nil {
					t.Fatalf("docker kill: %v: %s", err, out)
				}
				if n := r.sessions(t); n != "1" {
					t.Fatalf("after the kill the role has %s sessions, want its one left", n)
				}
				if err := r.f.node.FinishRun(ctx, r.f.nodeID, run.ID, RunFinish{State: store.RunStopped}); err != nil {
					t.Fatal(err)
				}
				nr, err := r.f.node.NodeRuns(ctx, r.f.nodeID, 8)
				if err != nil || len(nr.Runs) != 1 {
					t.Fatalf("node runs after the stop %+v, %v", nr, err)
				}
				end := nr.Runs[0].Container
				out, err := runContainer(t, r.network, end.Image, end.Env, end.Cmd)
				if err != nil || out != "" {
					t.Errorf("the end run = %v:\n%s", err, out)
				}
				if n := r.sessions(t); n != "0" {
					t.Errorf("after the end run the role has %s sessions", n)
				}
				if out, _ := ownerSQL(r.db, "select pg_try_advisory_lock(4242)"); strings.TrimSpace(out) != "t" {
					t.Error("the advisory lock is still held")
				}
			})
		}
	}
}

// postgres 13 has no role made by the setup: run as it would be against a
// real one, it ends at once with SheerGlass's sentence and makes no role.
// (DBQuery refuses such a query before; this is the setup's own guard.)
func TestDBReaderSetupRefusesPostgres13(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("no docker")
	}
	db, network := pgOnNetwork(t, "13", dbPassword)
	role := names.DBReader("org-1", "galerie")
	verifier, err := postgres.SCRAMVerifier("reader-pw-canary")
	if err != nil {
		t.Fatal(err)
	}
	setup, err := readerSetup(role, verifier, true)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PGHOST": "db", "PGPORT": postgres.Port, "PGDATABASE": "galerie", "PGUSER": role,
		"PGOPTIONS": readerOptions(time.Minute, "13"), querySQLEnv: "select 1", queryOwnerEnv: "galerie",
		queryOwnerOptionsEnv: quietOptions + " " + timeOptions(time.Minute, "13"), querySetupEnv: setup,
		queryReaderEnv: "reader-pw-canary", queryEndEnv: readerEnd(role), "DB_PASSWORD": dbPassword}
	out, err := runContainer(t, network, postgres.Image("13"), env, []string{"sh", "-c", readerScript("DB_PASSWORD")})
	if err == nil || strings.TrimSpace(out) != setupOld {
		t.Errorf("the setup on postgres 13 = %v:\n%s", err, out)
	}
	if out, _ := ownerSQL(db, "select count(*) from pg_roles where rolname = '"+role+"'"); strings.TrimSpace(out) != "0" {
		t.Errorf("postgres 13 got the role (%s)", out)
	}
}

// Two read-only queries overlap: the first makes a temporary view (over
// pg_authid, which it may not read) and a large object, and sleeps; the
// second's setup runs meanwhile. Nothing of the role's is handed to another
// role, so the first can't write pg_authid through its view as a superuser:
// afterwards the role is no superuser, owns nothing, and no large object it
// made is left. On postgres 14 and 16.
func TestDBReaderOverlapLeavesTheRoleNothing(t *testing.T) {
	const first = "set default_transaction_read_only = off; set statement_timeout = 0; " +
		"begin read write; create temp view v as select * from pg_authid; grant all on v to public; select lo_create(0); commit; " +
		"select pg_sleep(40); update v set rolsuper = true where rolname = current_user"
	for _, version := range []string{"14", "16", "17"} {
		t.Run("postgres "+version, func(t *testing.T) {
			r := newReaderRig(t, version)
			run := r.start(t, first)
			c := run.Container
			ctr := startContainer(t, r.network, c.Image, c.Env, c.Cmd)
			t.Cleanup(func() {
				if t.Failed() { // what psql said, which carries no password
					b, _ := exec.Command("docker", "logs", ctr).CombinedOutput()
					t.Logf("the first query printed:\n%s", b)
				}
			})
			testwait.For(t, "the first query's view and large object", func() bool {
				out, _ := ownerSQL(r.db, "select (select count(*) from pg_class where relname = 'v' and relpersistence = 't') || '/' || (select count(*) from pg_largeobject_metadata)")
				return strings.TrimSpace(out) == "1/1"
			})
			if out, err := r.query(t, "select owner from photos"); err != nil || !strings.Contains(out, "canary-row-31") {
				t.Errorf("the second query = %v:\n%s", err, out)
			}
			b, _ := exec.Command("docker", "wait", ctr).CombinedOutput()
			code := strings.TrimSpace(string(b))
			r.finish(t, run.ID, "", errors.New("exit "+code))
			out, err := ownerSQL(r.db, "select (select rolsuper::text from pg_roles where rolname = '"+r.role+"') || '/' || "+
				"(select count(*) from pg_shdepend where refobjid = (select oid from pg_roles where rolname = '"+r.role+"') and deptype = 'o') || '/' || "+
				"(select count(*) from pg_largeobject_metadata)")
			if err != nil || strings.TrimSpace(out) != "false/0/0" {
				t.Errorf("after the overlap the role is superuser / owns / large objects = %q, %v (want false/0/0); the first query exited %s", out, err, code)
			}
		})
	}
}

// Under the no-downtime rule the setup leaves the app's tables be: on a
// database where nothing changed since the last query, a second query's
// setup rewrites no table's grants (its catalog row keeps its xmin); and a
// query runs while the app's migration holds an ALTER TABLE open on a table,
// which then commits. On postgres 14, 16 and 17.
func TestDBReaderSetupLeavesTheAppsTablesBe(t *testing.T) {
	xmin := func(t *testing.T, r *readerRig) string {
		t.Helper()
		out, err := ownerSQL(r.db, "select xmin from pg_class where relname = 'photos'")
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(out)
	}
	for _, version := range []string{"14", "16", "17"} {
		t.Run("postgres "+version, func(t *testing.T) {
			r := newReaderRig(t, version)
			if out, err := r.query(t, "select owner from photos"); err != nil || !strings.Contains(out, "canary-row-31") {
				t.Fatalf("the first query = %v:\n%s", err, out)
			}
			before := xmin(t, r)
			if out, err := r.query(t, "select owner from photos"); err != nil || !strings.Contains(out, "canary-row-31") {
				t.Fatalf("the second query = %v:\n%s", err, out)
			}
			if after := xmin(t, r); after != before {
				t.Errorf("the second setup rewrote photos' grants (xmin %s, then %s)", before, after)
			}

			migration := exec.Command("docker", "exec", r.db, "psql", "-U", "galerie", "-X", "-v", "ON_ERROR_STOP=1", "-c",
				"begin; alter table photos add column extra int; select pg_sleep(20); commit;")
			if err := migration.Start(); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- migration.Wait() }()
			t.Cleanup(func() { _ = migration.Process.Kill(); <-done })
			testwait.For(t, "the migration to hold photos", func() bool {
				out, _ := ownerSQL(r.db, "select count(*) from pg_locks l join pg_class c on c.oid = l.relation where c.relname = 'photos' and l.mode = 'AccessExclusiveLock' and l.granted")
				return strings.TrimSpace(out) == "1"
			})
			if out, err := r.query(t, "select 1 as beside"); err != nil || !strings.Contains(out, "beside") {
				t.Errorf("a query beside the migration = %v:\n%s", err, out)
			}
			select {
			case err := <-done:
				done <- err
				t.Fatalf("the migration ended before the query did: %v", err)
			default:
			}
			if err := <-done; err != nil {
				t.Errorf("the migration = %v", err)
			}
			done <- nil
			if out, _ := ownerSQL(r.db, "select count(*) from information_schema.columns where table_name = 'photos' and column_name = 'extra'"); strings.TrimSpace(out) != "1" {
				t.Error("the migration's column is not there")
			}
		})
	}
}
