package docker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// healthAPIs are Docker 19.03, 28 and 29: the container list has a
// container's health only from 1.52 on.
var healthAPIs = []string{"1.40", "1.51", "1.52"}

// A running container's health is Docker's own on every engine, and there is
// none without a health check. A paused or stopped one, which Docker calls
// unhealthy, has the health the list gives it, or none. One removed between
// the list and its inspect stays as listed. Reading the health costs no
// call beside the list and one inspect for each container.
func TestRunningHealthOnEveryEngine(t *testing.T) {
	for _, api := range healthAPIs {
		t.Run(api, func(t *testing.T) {
			f := &fakeEngine{api: api, gone: map[string]bool{"id-gone": true}}
			want := map[string][2]string{}
			add := func(name string, state container.ContainerState, health container.HealthStatus, reported string) {
				s := summary(name, managedLabels, state)
				if health != "" {
					s.Health = &container.HealthSummary{Status: health}
				}
				f.containers = append(f.containers, s)
				want[name] = [2]string{string(state), reported}
			}
			add("plain", container.StateRunning, "", "")
			add("none", container.StateRunning, container.NoHealthcheck, "")
			add("starting", container.StateRunning, container.Starting, "starting")
			add("healthy", container.StateRunning, container.Healthy, "healthy")
			add("unhealthy", container.StateRunning, container.Unhealthy, "unhealthy")
			stopped := ""
			if api == "1.52" {
				stopped = "unhealthy"
			}
			add("paused", container.StatePaused, container.Unhealthy, stopped)
			add("restarting", container.StateRestarting, container.Unhealthy, stopped)
			add("exited", container.StateExited, container.Unhealthy, stopped)
			add("gone", container.StateRunning, "", "")

			obs, err := newDriver(f.client(t), t.TempDir()).Running(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(obs) != len(want) {
				t.Fatalf("observed %+v, want %d containers", obs, len(want))
			}
			for _, o := range obs {
				if got := [2]string{o.State, o.Health}; got != want[o.Name] {
					t.Errorf("%s is reported %q, want %q", o.Name, got, want[o.Name])
				}
			}
			calls := slices.DeleteFunc(slices.Clone(f.calls), func(c string) bool { return c == "HEAD /_ping" || c == "GET /_ping" })
			if len(calls) != 1+len(want) {
				t.Errorf("calls %v, want the list and one inspect per container", calls)
			}
		})
	}
}

// Docker's own health check (an image may declare one) wins over the HTTP
// check the agent makes, which is then not made, on every engine.
func TestRunningDockerHealthBeforeProbe(t *testing.T) {
	var probes atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { probes.Add(1) }))
	t.Cleanup(app.Close)
	u, _ := url.Parse(app.URL)
	port, _ := strconv.Atoi(u.Port())
	for _, api := range healthAPIs {
		t.Run(api, func(t *testing.T) {
			probes.Store(0)
			nets := &container.NetworkSettingsSummary{Networks: map[string]*network.EndpointSettings{
				"n": {IPAddress: netip.MustParseAddr("127.0.0.1")}}}
			own, probed := summary("own", managedLabels, container.StateRunning), summary("probed", managedLabels, container.StateRunning)
			own.Health, own.NetworkSettings, probed.NetworkSettings = &container.HealthSummary{Status: container.Unhealthy}, nets, nets
			f := &fakeEngine{api: api, containers: []container.Summary{own, probed}}
			d := newDriver(f.client(t), t.TempDir())
			d.checks["own"] = httpCheck{network: "n", path: "/", port: port}
			d.checks["probed"] = d.checks["own"]
			obs, err := d.Running(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if len(obs) != 2 || obs[0].Health != "unhealthy" || obs[1].Health != "healthy" {
				t.Errorf("observed %+v, want own unhealthy and probed healthy", obs)
			}
			if n := probes.Load(); n != 1 {
				t.Errorf("%d probes, want 1", n)
			}
		})
	}
}

// The report of an apply says healthy for a service whose Docker health
// check passes, on every engine: the server ends the deployment on that.
func TestApplyReportsHealthy(t *testing.T) {
	for _, api := range healthAPIs {
		t.Run(api, func(t *testing.T) {
			f := &fakeEngine{api: api, images: true, live: true}
			d := newDriver(f.client(t), t.TempDir())
			rep, err := d.Apply(context.Background(), &model.Assignment{Containers: []model.Container{{
				Name: "sg-shop-web", Image: "shop:1", ConfigHash: "h1",
				Labels: map[string]string{resolve.LabelApp: "shop", resolve.LabelService: "web"},
				Health: &model.Health{Cmd: []string{"true"}, Interval: time.Second},
			}}})
			if err != nil {
				t.Fatal(err)
			}
			if len(rep.Containers) != 1 || rep.Containers[0].State != "running" || rep.Containers[0].Health != "healthy" {
				t.Errorf("report %+v, want one container, running and healthy", rep.Containers)
			}
		})
	}
}

// A container on two networks, which Docker before 25 refuses to create,
// fails there with an error that names the cause.
func TestTwoNetworksOnAnOldEngine(t *testing.T) {
	for api, old := range map[string]bool{"1.43": true, "1.44": false} {
		t.Run(api, func(t *testing.T) {
			f := &fakeEngine{api: api, images: true, live: true}
			d := newDriver(f.client(t), t.TempDir())
			c := model.Container{Name: "sg-caddy", Image: "caddy:2", ConfigHash: "h1", Networks: []string{"n1", "n2"}}
			_, err := d.create(context.Background(), c, nil, fileSet{}, 0)
			if !old {
				if err != nil {
					t.Fatal(err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "Docker before 25") || !strings.Contains(err.Error(), "speaks API 1.43") {
				t.Fatalf("err = %v, want one that says Docker is too old", err)
			}
		})
	}
}
