//go:build docker

package docker

import (
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"
	"github.com/moby/moby/client/pkg/versions"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// On a real engine of any version, Running reports the health Docker's own
// check gives a running container, and none for a service without a check.
// A paused or stopped one, which Docker calls unhealthy, has the health the
// list gives it, or none where the list has no health.
func TestHealthRealDaemon(t *testing.T) {
	e := newEnv(t)
	service := func(svc string, h *model.Health) model.Container {
		return model.Container{Name: e.name(svc), Image: plainImage, Cmd: []string{"sleep", "3600"},
			Labels: e.labels(resolve.LabelService, svc), CPUs: 0.25, MemoryMB: 32, ConfigHash: svc, Health: h}
	}
	check := func(cmd string, every time.Duration) *model.Health {
		return &model.Health{Cmd: []string{cmd}, Interval: every, Timeout: 5 * time.Second, Retries: 1}
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Containers: []model.Container{
		service("plain", nil), service("well", check("true", time.Second)),
		service("ill", check("false", time.Second)), service("new", check("true", time.Hour)),
	}}); err != nil {
		t.Fatal(err)
	}
	observed := func() map[string]runtime.Observed {
		t.Helper()
		obs, err := e.d.Running(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]runtime.Observed{}
		for _, o := range obs {
			out[o.Name] = o
		}
		return out
	}
	testwait.For(t, "the checks' results in the report", func() bool {
		o := observed()
		return o[e.name("well")].Health == "healthy" && o[e.name("ill")].Health == "unhealthy"
	})
	o := observed()
	if h := o[e.name("plain")].Health; h != "" {
		t.Errorf("a service without a check is reported %q, want nothing", h)
	}
	if h := o[e.name("new")].Health; h != "starting" {
		t.Errorf("a service before its first check is reported %q, want starting", h)
	}

	if _, err := e.d.cli.ContainerPause(e.ctx, e.name("well"), client.ContainerPauseOptions{}); err != nil {
		t.Fatal(err)
	}
	now := 0
	if _, err := e.d.cli.ContainerStop(e.ctx, e.name("ill"), client.ContainerStopOptions{Timeout: &now}); err != nil {
		t.Fatal(err)
	}
	list, err := e.d.cli.ContainerList(e.ctx, client.ContainerListOptions{All: true,
		Filters: make(client.Filters).Add("label", testLabel+"="+e.id)})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range list.Items {
		t.Logf("API %s lists %s: %s, %q, health %+v", e.d.cli.ClientVersion(), containerName(c), c.State, c.Status, c.Health)
	}
	want := ""
	if versions.GreaterThanOrEqualTo(e.d.cli.ClientVersion(), "1.52") {
		want = "unhealthy"
	}
	// An engine's list may show a stop a moment after it returned.
	testwait.For(t, "the paused and the stopped container in the report", func() bool {
		o = observed()
		return o[e.name("well")].State == "paused" && o[e.name("ill")].State == "exited"
	})
	for svc, state := range map[string]string{"well": "paused", "ill": "exited"} {
		if h := e.inspect(e.name(svc)).State.Health; h == nil || h.Status != container.Unhealthy {
			t.Errorf("Docker's inspect calls the %s container %+v, want unhealthy", state, h)
		}
		if got := o[e.name(svc)]; got.Health != want {
			t.Errorf("the %s container is reported %q, want %q", state, got.Health, want)
		}
	}
	if _, err := e.d.cli.ContainerUnpause(e.ctx, e.name("well"), client.ContainerUnpauseOptions{}); err != nil {
		t.Fatal(err)
	}
}
