package telemetry

import (
	"reflect"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

func containersByName(cs []model.Container) map[string]model.Container {
	out := map[string]model.Container{}
	for _, c := range cs {
		out[c.Name] = c
	}
	return out
}

// Without stats=1 sg-otel is as before v0.20.0: the socket and docker_stats.
// With it there is no socket, no docker_stats and no filter/managed, and only
// sg-otel changes on the node. The operator can keep the socket on purpose.
func TestSocketGoesWithTheAgent(t *testing.T) {
	nets := []AppNet{{Name: "sg-galerie-default", Org: "default", App: "galerie"}, {Name: "sg-shop-default", Org: "default", App: "shop"}}
	old, _, _, err := Platform(telConf, "default", "d-1", "box", nets, false)
	if err != nil {
		t.Fatal(err)
	}
	now, _, _, err := Platform(telConf, "default", "d-1", "box", nets, true)
	if err != nil {
		t.Fatal(err)
	}
	before, after := containersByName(old), containersByName(now)
	if b := before[OtelName]; len(b.Mounts) != 1 || b.Mounts[0].HostPath != DockerSocket || !b.Mounts[0].ReadOnly ||
		!strings.Contains(string(b.Files[0].Content), "docker_stats") {
		t.Errorf("an old agent's sg-otel: %+v", b.Mounts)
	}
	want, _ := CollectorConfig("box", "http://"+VMName+":8428", "http://"+VLName+":9428", nets, true)
	if string(before[OtelName].Files[0].Content) != string(want) {
		t.Error("an old agent's collector config changed")
	}
	a := after[OtelName]
	cfg := string(a.Files[0].Content)
	if len(a.Mounts) != 0 || strings.Contains(cfg, "docker_stats") || strings.Contains(cfg, "filter/managed:") ||
		strings.Contains(cfg, "metrics/containers") || strings.Contains(cfg, "docker.sock") {
		t.Errorf("sg-otel still reads Docker: %+v\n%s", a.Mounts, cfg)
	}
	for name, b := range before {
		if name == OtelName {
			continue
		}
		if !reflect.DeepEqual(b, after[name]) {
			t.Errorf("%s changed", name)
		}
	}
	kept := telConf
	kept.CollectorSocket = true
	chosen, _, _, err := Platform(kept, "default", "d-1", "box", nets, true)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(containersByName(chosen)[OtelName], before[OtelName]) {
		t.Error("the operator's choice to keep the socket doesn't give sg-otel what it had")
	}
}
