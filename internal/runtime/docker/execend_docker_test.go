//go:build docker

package docker

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A command run in a container whose caller stops waiting (the job ended,
// the agent stops) ends there at once, where the engine would let it run.
// On an engine whose processes this test can't see (a Docker Desktop, in
// another pid namespace) nothing is signalled, and the test says so.
func TestExecEndsInItsContainerWhenItsCallerGoes(t *testing.T) {
	if os.Geteuid() != 0 {
		// The agent runs as root; another user may not signal the
		// container's process, which root's own run of this test does.
		t.Skip("signalling a container's process needs root, as the agent has")
	}
	e := newEnv(t)
	web := e.web("h1")
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{web}}); err != nil {
		t.Fatal(err)
	}
	id := e.inspect(web.Name).ID
	inner := e.d.endProcess
	if inner == nil {
		inner = endProcess
	}
	elsewhere := false
	e.d.endProcess = func(pid int, containerID string, progs []string) error {
		cg, _ := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
		if !strings.Contains(string(cg), containerID) {
			elsewhere = true
		}
		return inner(pid, containerID, progs)
	}
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- e.d.Exec(ctx, web.Name, []string{"sleep", "300"}, io.Discard) }()
	var execID string
	testwait.For(t, "the command to run", func() bool {
		ex, err := e.d.cli.ContainerInspect(e.ctx, id, client.ContainerInspectOptions{})
		if err != nil || len(ex.Container.ExecIDs) == 0 {
			return false
		}
		execID = ex.Container.ExecIDs[0]
		st, err := e.d.cli.ExecInspect(e.ctx, execID, client.ExecInspectOptions{})
		return err == nil && st.Running && st.PID > 0
	})
	cancel()
	if err := <-done; err == nil {
		t.Fatal("an exec whose caller went reports no error")
	}
	if elsewhere {
		t.Skip("the engine's processes are in another pid namespace (Docker Desktop): nothing is signalled there")
	}
	// Well before its 300 seconds.
	testwait.For(t, "the command to end in its container", func() bool {
		st, err := e.d.cli.ExecInspect(e.ctx, execID, client.ExecInspectOptions{})
		return err == nil && !st.Running
	})
}
