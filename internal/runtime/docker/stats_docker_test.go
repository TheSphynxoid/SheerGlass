//go:build docker

package docker

import (
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// A container limited to half a CPU and kept busy shows 45 to 55 % from the
// counter, an idle one under 5 %; memory and restarts are there, and an
// unmanaged container is absent.
func TestStatsDocker(t *testing.T) {
	e := newEnv(t)
	defer e.cleanup()
	busy := model.Container{Name: e.name("busy"), Image: plainImage, Cmd: []string{"sh", "-c", "while :; do :; done"},
		Env: map[string]string{}, CPUs: 0.5, MemoryMB: 32, Labels: e.labels(resolve.LabelService, "busy")}
	idle := model.Container{Name: e.name("idle"), Image: plainImage, Cmd: []string{"sleep", "3600"},
		Env: map[string]string{}, MemoryMB: 32, Labels: e.labels(resolve.LabelService, "idle")}
	for _, c := range []*model.Container{&busy, &idle} {
		if err := resolve.SetConfigHash(c); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.d.Apply(e.ctx, &model.Assignment{Generation: 1, Containers: []model.Container{busy, idle}}); err != nil {
		t.Fatal(err)
	}
	other := e.unlabeled(e.name("unmanaged"))
	take := func() map[string]runtime.ContainerStats {
		cs, err := e.d.Stats(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]runtime.ContainerStats{}
		for _, c := range cs {
			out[c.Name] = c
		}
		return out
	}
	time.Sleep(3 * time.Second) // the busy loop settles
	first, t0 := take(), time.Now()
	time.Sleep(10 * time.Second)
	second, t1 := take(), time.Now()
	pct := func(name string) float64 {
		return float64(second[name].CPUNanos-first[name].CPUNanos) / float64(t1.Sub(t0).Nanoseconds()) * 100
	}
	if p := pct(busy.Name); p < 45 || p > 55 {
		t.Errorf("busy: %.1f %%", p)
	}
	if p := pct(idle.Name); p > 5 {
		t.Errorf("idle: %.1f %%", p)
	}
	for _, n := range []string{busy.Name, idle.Name} {
		s := second[n]
		if s.MemoryBytes == 0 || s.ID == "" || s.Labels[resolve.LabelService] == "" || s.Image == "" {
			t.Errorf("%s: %+v", n, s)
		}
	}
	for _, s := range second {
		if s.ID == other {
			t.Error("an unmanaged container was measured")
		}
	}
}
