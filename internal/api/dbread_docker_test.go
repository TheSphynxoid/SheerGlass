//go:build docker

package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data/postgres"
	"github.com/TheSphynxoid/sheerglass/internal/names"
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

// The read-only role against a real postgres 16, through what DBQuery gives
// the node: a deployer's query reads the app's tables as the role, and every
// way out of reading is refused (the server's files, its programs, another
// role, the catalog of passwords, writing with read-only lifted, creating,
// altering a role, ending another's session). What it did to the role in
// between is undone by the next query, which sets it up again; a database
// where any role may create is refused with SheerGlass's sentence. The role's
// password never shows in the output, the server's log or what docker keeps,
// and the server logs none of the role's statements.
func TestDBReaderAgainstPostgres(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("no docker")
	}
	db, network := pgOnNetwork(t, "16", dbPassword)
	if _, err := ownerSQL(db, "create table photos(id int primary key, owner text); insert into photos values (1, 'canary-row-31'); create sequence s"); err != nil {
		t.Fatal(err)
	}

	f := newFixture(t, time.Second)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", strings.Replace(galerieSpec(t), `postgres: "17"`, `postgres: "16"`, 1), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	if err := f.vault.Set(ctx, allApps(f.st, org), "galerie", "DB_PASSWORD", dbPassword, "owner"); err != nil {
		t.Fatal(err)
	}
	dep := memberActor(t, f.st, org, "dep", RoleDeployer)
	id, _ := allApps(f.st, org).AppData(ctx, "galerie")
	role := names.DBReader(id.Org, id.Name)
	var readerPW string
	var outputs []string
	query := func(sql string) (string, error) {
		t.Helper()
		info, err := f.srv.Service().DBQuery(ctx, dep, "galerie", DBQueryRequest{SQL: sql, Timeout: "2m"})
		if err != nil {
			t.Fatalf("query %q: %v", sql, err)
		}
		nr, err := f.node.NodeRuns(ctx, f.nodeID, 8)
		if err != nil || len(nr.Runs) != 1 || nr.Runs[0].ID != info.ID {
			t.Fatalf("node runs %+v, %v", nr, err)
		}
		c := nr.Runs[0].Container
		readerPW = c.Env[queryReaderEnv]
		out, err := runContainer(t, network, c.Image, c.Env, c.Cmd)
		outputs = append(outputs, out)
		return out, err
	}

	out, err := query("select current_user, owner from photos; select last_value from s")
	if err != nil || !strings.Contains(out, role) || !strings.Contains(out, "canary-row-31") {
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
	}
	for _, sql := range refused {
		if out, err := query(sql); err == nil {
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
	if out, err := query("select pg_terminate_backend(" + strings.TrimSpace(pid) + ")"); err == nil {
		t.Errorf("the read-only role ended the owner's session:\n%s", out)
	}
	if out, _ := ownerSQL(db, "select count(*) from pg_stat_activity where query like '%sleeper-41' and pid <> pg_backend_pid()"); strings.TrimSpace(out) != "1" {
		t.Error("the owner's session is gone")
	}
	if out, _ := ownerSQL(db, "select count(*) from photos"); strings.TrimSpace(out) != "1" {
		t.Errorf("photos holds %s rows, want the one", out)
	}

	// Whatever was done to the role meanwhile, the next query sets it up
	// again: its password, its memberships, its settings.
	if _, err := ownerSQL(db, "alter role "+role+" password 'changed'; grant galerie to "+role+"; alter role "+role+" set default_transaction_read_only = off"); err != nil {
		t.Fatal(err)
	}
	if out, err := query("show default_transaction_read_only; select rolname from pg_roles r join pg_auth_members m on m.roleid = r.oid where m.member = (select oid from pg_roles where rolname = current_user)"); err != nil ||
		!strings.Contains(out, " on") || strings.Contains(out, "galerie") {
		t.Errorf("the role after it was changed = %v:\n%s", err, out)
	}
	if out, err := query("set role galerie"); err == nil {
		t.Errorf("the role took the owner's again:\n%s", out)
	}
	if out, _ := ownerSQL(db, "select count(*) from pg_roles where rolname like 'sg_read_%'"); strings.TrimSpace(out) != "1" {
		t.Errorf("%s read-only roles, want one", out)
	}

	// A database where every role may create: refused, in SheerGlass's words.
	if _, err := ownerSQL(db, "grant create on schema public to public"); err != nil {
		t.Fatal(err)
	}
	if out, err := query("select 1"); err == nil || !strings.Contains(out, setupCreate) || strings.Contains(out, "ERROR") {
		t.Errorf("a database where any role may create = %v:\n%s", err, out)
	}
	if _, err := ownerSQL(db, "revoke create on schema public from public"); err != nil {
		t.Fatal(err)
	}
	if out, err := query("select owner from photos"); err != nil || !strings.Contains(out, "canary-row-31") {
		t.Errorf("after the right was taken away = %v:\n%s", err, out)
	}

	// The password: in no output, not in the server's log, not in what
	// docker keeps of the database; and none of the role's statements logged.
	if readerPW == "" {
		t.Fatal("no password seen")
	}
	logs := containerLogs(t, db)
	inspect, err := exec.Command("docker", "inspect", db, network).CombinedOutput()
	if err != nil {
		t.Fatal(err)
	}
	for what, s := range map[string]string{"output": strings.Join(outputs, "\n"), "the server's log": logs, "docker inspect": string(inspect)} {
		if strings.Contains(s, readerPW) || strings.Contains(s, "SCRAM-SHA-256$") {
			t.Errorf("the role's password or its verifier is in %s", what)
		}
	}
	if strings.Contains(logs, "marker-reader") || strings.Contains(logs, "marker_reader") || strings.Contains(logs, "canary-row") {
		t.Errorf("the server logged the role's statements:\n%s", logs)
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
	setup, err := readerSetup(role, verifier)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"PGHOST": "db", "PGPORT": postgres.Port, "PGDATABASE": "galerie", "PGUSER": role,
		"PGOPTIONS": readerOptions(time.Minute, "13"), querySQLEnv: "select 1", queryOwnerEnv: "galerie",
		queryOwnerOptionsEnv: quietOptions + " " + timeOptions(time.Minute, "13"), querySetupEnv: setup,
		queryReaderEnv: "reader-pw-canary", "DB_PASSWORD": dbPassword}
	out, err := runContainer(t, network, postgres.Image("13"), env, []string{"sh", "-c", readerScript("DB_PASSWORD")})
	if err == nil || strings.TrimSpace(out) != setupOld {
		t.Errorf("the setup on postgres 13 = %v:\n%s", err, out)
	}
	if out, _ := ownerSQL(db, "select count(*) from pg_roles where rolname = '"+role+"'"); strings.TrimSpace(out) != "0" {
		t.Errorf("postgres 13 got the role (%s)", out)
	}
}
