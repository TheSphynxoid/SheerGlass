package docker

import (
	"context"
	"io"
	"slices"
	"testing"

	"github.com/moby/moby/api/types/container"
)

// An exec whose caller stops waiting for it (its job ended, the agent
// stops) is ended in its container: the engine never ends a command whose
// output nobody reads, so a dump would otherwise run on until its own
// timeout. The exec's process is asked to stop by its pid, with its
// container and its command's words, for endProcess to check before it
// signals. An exec that ended by itself is never signalled.
func TestExecEndsWhenItsCallerStopsWaiting(t *testing.T) {
	db, dbRunning := holdApp("aa", "shop", "db", "postgres:17-alpine")
	f := &fakeEngine{images: true, live: true, containers: []container.Summary{dbRunning},
		execHang: true, execPID: 4242, execStarted: make(chan struct{}), execStop: make(chan struct{})}
	t.Cleanup(func() { close(f.execStop) })
	d := newDriver(f.client(t), t.TempDir())
	type ended struct {
		pid         int
		containerID string
		progs       []string
	}
	var got []ended
	d.endProcess = func(pid int, containerID string, progs []string) error {
		got = append(got, ended{pid, containerID, progs})
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-f.execStarted
		cancel()
	}()
	cmd := []string{"timeout", "21600", "pg_dump", "-Fc", "shop"}
	if err := d.Exec(ctx, db.Name, cmd, io.Discard); err == nil {
		t.Fatal("an exec whose caller went reports no error")
	}
	if len(got) != 1 || got[0].pid != 4242 || got[0].containerID != dbRunning.ID || !slices.Equal(got[0].progs, cmd) {
		t.Fatalf("ended %+v, want the exec's process 4242 in %s, with its command (calls %q)", got, dbRunning.ID, f.calls)
	}

	got = nil
	f.execHang = false
	if err := d.Exec(context.Background(), db.Name, []string{"psql", "-c", "select 1"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	if len(got) != 0 {
		t.Errorf("an exec that ended by itself was signalled: %+v", got)
	}
}
