//go:build docker

package docker

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

func TestContainerLogsRefusesUnmanaged(t *testing.T) {
	e := newEnv(t)
	name := e.unlabeled(e.name("plain"))
	var out strings.Builder
	if err := e.d.ContainerLogs(e.ctx, name, time.Time{}, &out); err == nil {
		t.Fatal("an unmanaged container's logs were read")
	}
	if out.Len() != 0 {
		t.Errorf("a refusal wrote %q", out.String())
	}
	if err := e.d.ContainerLogs(e.ctx, e.name("missing"), time.Time{}, &out); !errors.Is(err, runtime.ErrNoContainer) {
		t.Errorf("missing container: err = %v, want ErrNoContainer", err)
	}
}

func TestContainerLogsSince(t *testing.T) {
	e := newEnv(t)
	c := model.Container{
		Name: e.name("talker"), Image: plainImage,
		Cmd:    []string{"sh", "-c", "echo before; sleep 3; echo after; sleep 3600"},
		Labels: e.labels(resolve.LabelService, "talker"),
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{c}}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1500 * time.Millisecond)
	since := time.Now().Add(time.Second) // Docker filters at whole seconds
	deadline := time.Now().Add(30 * time.Second)
	for {
		var out strings.Builder
		if err := e.d.ContainerLogs(e.ctx, c.Name, since, &out); err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if strings.Contains(got, "after") {
			if strings.Contains(got, "before") {
				t.Errorf("a line before since was returned: %q", got)
			}
			if _, err := time.Parse(time.RFC3339Nano, strings.SplitN(got, " ", 2)[0]); err != nil {
				t.Errorf("no timestamp: %q", got)
			}
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("the later line never appeared: %q", got)
		}
		time.Sleep(300 * time.Millisecond)
	}
}
