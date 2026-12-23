//go:build docker

package api

import (
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// The session options of a query, against a real postgres in a container of
// this test's own (labelled, and removed after): a failed query's SQL and
// the values its error quotes stay out of the server's log, which a query
// without them does reach; a statement that outlives the run's time is
// cancelled and its write is not committed; and a psql that goes away
// mid-statement takes its statement with it.
func TestDBQueryOptionsAgainstPostgres(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skip("no docker")
	}
	out, err := exec.Command("docker", "run", "-d", "--label", "sheerglass.test=dbquery", "-e", "POSTGRES_PASSWORD=pw",
		"postgres:17-alpine").CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v: %s", err, out)
	}
	id := strings.TrimSpace(string(out))
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	psql := func(opts, sql string) (string, error) {
		args := []string{"exec"}
		if opts != "" {
			args = append(args, "-e", "PGOPTIONS="+opts)
		}
		args = append(args, id, "psql", "-U", "postgres", "-X", "-v", "ON_ERROR_STOP=1", "-tA", "-c", sql)
		b, err := exec.Command("docker", args...).CombinedOutput()
		return string(b), err
	}
	testwait.For(t, "postgres to take queries", func() bool {
		// The image's first start restarts the server once: wait for the
		// one that stays.
		out, err := psql("", "select 1")
		return err == nil && strings.TrimSpace(out) == "1" &&
			strings.Count(containerLogs(t, id), "database system is ready to accept connections") >= 2
	})
	if _, err := psql("", "create table t(id int primary key); insert into t values (4242); create table w(id int)"); err != nil {
		t.Fatal(err)
	}

	// Without the options, the server logs the failed statement: the check
	// below can see one.
	if _, err := psql("", "select 'marker-plain-71' from no_such_table"); err == nil {
		t.Fatal("a query of no table went through")
	}
	testwait.For(t, "the plain query's statement in the log", func() bool { return strings.Contains(containerLogs(t, id), "marker-plain-71") })

	quiet := queryOptions(true, time.Minute, "17")
	if _, err := psql(quiet, "select 'marker-quiet-72' from no_such_table"); err == nil {
		t.Fatal("a query of no table went through")
	}
	if _, err := psql(quiet, "insert into t values (4242) -- marker-quiet-73"); err == nil {
		t.Fatal("a duplicate key went through")
	}
	if _, err := psql(quiet, "select 'marker-quiet-74'::int"); err == nil {
		t.Fatal("a bad cast went through")
	}
	// A later plain statement's line shows the log has caught up.
	if _, err := psql("", "select 'marker-after-75' from no_such_table"); err == nil {
		t.Fatal("a query of no table went through")
	}
	testwait.For(t, "the log to catch up", func() bool { return strings.Contains(containerLogs(t, id), "marker-after-75") })
	if logs := containerLogs(t, id); strings.Contains(logs, "marker-quiet") || strings.Contains(logs, "(4242)") {
		t.Errorf("a quiet session's SQL or values reached the log:\n%s", logs)
	}

	// The run's time: a write that would end after it is cancelled, and
	// nothing of it stays.
	short := queryOptions(true, 2*time.Second, "17")
	if out, err := psql(short, "insert into w select 1 from pg_sleep(600)"); err == nil || !strings.Contains(out, "statement timeout") {
		t.Errorf("a statement past the run's time: %v %s", err, out)
	}

	// psql gone mid-statement: the server notices and the write is not
	// committed.
	slow := exec.Command("docker", "exec", "-e", "PGOPTIONS="+queryOptions(true, time.Hour, "17"), id,
		"psql", "-U", "postgres", "-X", "-c", "insert into w select 2 from pg_sleep(600)")
	if err := slow.Start(); err != nil {
		t.Fatal(err)
	}
	testwait.For(t, "the slow insert to run", func() bool {
		out, _ := psql("", "select count(*) from pg_stat_activity where query like 'insert into w select 2%'")
		return strings.TrimSpace(out) == "1"
	})
	if out, err := exec.Command("docker", "exec", id, "pkill", "-KILL", "-f", "pg_sleep.600").CombinedOutput(); err != nil {
		t.Fatalf("kill psql: %v %s", err, out)
	}
	_ = slow.Wait()
	testwait.For(t, "the slow insert to end", func() bool {
		out, _ := psql("", "select count(*) from pg_stat_activity where query like 'insert into w select 2%'")
		return strings.TrimSpace(out) == "0"
	})
	if out, err := psql("", "select count(*) from w"); err != nil || strings.TrimSpace(out) != "0" {
		t.Errorf("rows in w after the timeout and the stop: %q %v, want 0", out, err)
	}
}

// containerLogs is what the container id has logged.
func containerLogs(t *testing.T, id string) string {
	t.Helper()
	b, err := exec.Command("docker", "logs", id).CombinedOutput()
	if err != nil {
		t.Fatalf("docker logs: %v", err)
	}
	return string(b)
}
