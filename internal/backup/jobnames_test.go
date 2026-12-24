package backup

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A job's names are plain names on the node: one that could be read as an
// option of restic, rsync or a tool in the container (a leading -), or that
// holds what a tag or a path would read otherwise, makes the job none the
// node runs. A dump's name reaches restic after --.
func TestJobNamesArePlainAndNoOption(t *testing.T) {
	h := newHarness(t)
	bad := pgJob()
	bad.App = "--password-command=sh -c 'id>/tmp/p' x"
	odd := []func(*model.BackupJob){
		func(j *model.BackupJob) { j.App = bad.App },
		func(j *model.BackupJob) { j.Resource = "-r" },
		func(j *model.BackupJob) { j.Org = "o,app=x" },
		func(j *model.BackupJob) { j.User = "--help" },
		func(j *model.BackupJob) { j.Database = "-d" },
		func(j *model.BackupJob) { j.Container = "--privileged" },
		func(j *model.BackupJob) { j.App = "a/b" },
	}
	for i, f := range odd {
		j := pgJob()
		f(&j)
		if err := checkJobNames(j); err == nil {
			t.Errorf("case %d: %+v taken", i, j)
		}
	}
	h.s.SetJobs([]model.BackupJob{bad, pgJob()})
	h.s.Request(Request{ID: "r1", App: bad.App, Resource: bad.Resource, Kind: KindCheck})
	h.s.Tick(context.Background())
	for _, c := range h.r.all() {
		for _, a := range c.args {
			if strings.Contains(a, "password-command") {
				t.Fatalf("restic got %q", c.args)
			}
		}
	}
	if err := checkJobNames(pgJob()); err != nil {
		t.Errorf("a plain job: %v", err)
	}
}

// restic dump gets the dump's name after --, so no name is read as a flag.
func TestDumpNameAfterDoubleDash(t *testing.T) {
	h := newHarness(t)
	j := pgJob()
	if rs := h.s.Backup(context.Background(), j); len(rs) != 1 || !rs[0].OK {
		t.Fatalf("backup: %+v", rs)
	}
	h.s.SetJobs([]model.BackupJob{j})
	h.s.Request(Request{ID: "r1", App: j.App, Resource: j.Resource, Kind: KindCheck})
	h.s.Tick(context.Background())
	dumps := h.r.sub("dump")
	if len(dumps) == 0 {
		t.Fatal("no restic dump ran")
	}
	for _, d := range dumps {
		i := slices.Index(d.args, "--")
		if i < 0 || slices.Index(d.args, dumpName(j)) < i {
			t.Errorf("restic dump %q: the dump's name is not after --", d.args)
		}
	}
}
