//go:build docker

package docker

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// syncBuffer is a bytes.Buffer safe to read while RunLogs writes.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// runEnv applies a one-service assignment (so its network and volume
// exist) and returns a run spec for that service with cmd.
func (e *env) runEnv(id string, cmd ...string) runtime.RunSpec {
	e.t.Helper()
	v4, _ := subnet()
	net := e.name("default")
	vol := model.VolumeSpec{Name: e.name("data")}
	svc := model.Container{
		Name: e.name("svc"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "svc"), Networks: []string{net},
		Mounts: []model.Mount{{Volume: vol.Name, ContainerPath: "/data"}},
		CPUs:   0.5, MemoryMB: 64, ConfigHash: "h1",
	}
	a := &model.Assignment{
		Containers: []model.Container{svc},
		Networks:   []model.NetworkSpec{{Name: net, IPv4Subnet: v4, Labels: e.labels(resolve.LabelNetwork, "default")}},
		Volumes:    []model.VolumeSpec{vol},
	}
	if rep, err := e.d.Apply(e.ctx, a); err != nil || len(rep.Held) > 0 {
		e.t.Fatalf("apply: %v, held %q", err, rep.Held)
	}
	c := svc
	c.Cmd = cmd
	c.Env = map[string]string{"GREETING": "hello"}
	return runtime.RunSpec{ID: id, Container: c, Networks: a.Networks, Volumes: a.Volumes,
		Deadline: time.Now().Add(time.Hour)}
}

func TestRunLifecycleDocker(t *testing.T) {
	e := newEnv(t)
	spec := e.runEnv("rn-"+e.id, "sh", "-c", "echo out; echo err >&2; exit 3")
	if err := e.d.StartRun(e.ctx, spec); err != nil {
		t.Fatal(err)
	}
	name := "sg-t" + e.id + "_run_" + e.id
	ins := e.inspect(name)
	if ins.HostConfig.RestartPolicy.Name != "no" {
		t.Errorf("restart policy %q", ins.HostConfig.RestartPolicy.Name)
	}
	var out syncBuffer
	if err := e.d.RunLogs(e.ctx, spec.ID, time.Time{}, &out); err != nil {
		t.Fatal(err)
	}
	code, err := e.d.WaitRun(e.ctx, spec.ID)
	if err != nil || code != 3 {
		t.Fatalf("WaitRun = %d, %v; want 3", code, err)
	}
	if s := out.String(); !strings.Contains(s, "out\n") || !strings.Contains(s, "err\n") {
		t.Errorf("output %q lacks stdout or stderr", s)
	}
	runs, err := e.d.Runs(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, r := range runs {
		if r.ID == spec.ID {
			found = true
			if r.Running || r.ExitCode != 3 || r.Deadline.Unix() != spec.Deadline.Unix() || r.StartedAt.IsZero() {
				t.Errorf("Runs entry = %+v", r)
			}
		}
	}
	if !found {
		t.Fatalf("Runs = %+v, want %s", runs, spec.ID)
	}

	// A reconcile that drops the service leaves the run container alone.
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Networks: spec.Networks, Volumes: spec.Volumes}); err != nil {
		t.Fatal(err)
	}
	if !e.exists(name) {
		t.Fatal("Apply removed the run container")
	}
	if err := e.d.RemoveRun(e.ctx, spec.ID); err != nil {
		t.Fatal(err)
	}
	if e.exists(name) {
		t.Fatal("RemoveRun left the container")
	}
}

func TestStopRunDocker(t *testing.T) {
	e := newEnv(t)
	// The shell ignores SIGTERM, so only the SIGKILL after 10 s ends it.
	spec := e.runEnv("rn-"+e.id, "sh", "-c", "trap '' TERM; while true; do sleep 1; done")
	if err := e.d.StartRun(e.ctx, spec); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := e.d.StopRun(e.ctx, spec.ID); err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 9*time.Second || took > 40*time.Second {
		t.Errorf("stop took %v, want about 10 s", took)
	}
	code, err := e.d.WaitRun(e.ctx, spec.ID)
	if err != nil || code != 137 {
		t.Errorf("WaitRun = %d, %v; want 137 (killed)", code, err)
	}
	if err := e.d.RemoveRun(e.ctx, spec.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.d.StopRun(e.ctx, spec.ID); err == nil {
		t.Error("StopRun of a removed run succeeded")
	}
}
