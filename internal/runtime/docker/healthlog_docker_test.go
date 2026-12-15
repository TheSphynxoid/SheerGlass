//go:build docker

package docker

import (
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

// A container with a health check reports the probe's output as the
// engine records it.
func TestHealthLogRealDaemon(t *testing.T) {
	e := newEnv(t)
	if _, err := e.d.ensureImage(e.ctx, plainImage, ""); err != nil {
		t.Fatal(err)
	}
	name := e.name("hc")
	cfg := &container.Config{
		Image: plainImage, Cmd: []string{"sleep", "3600"},
		Labels: e.labels(resolve.LabelService, "hc"),
		Healthcheck: &container.HealthConfig{
			Test: []string{"CMD", "echo", "hi"}, Interval: time.Second, Timeout: 5 * time.Second, Retries: 3,
		},
	}
	r, err := e.d.cli.ContainerCreate(e.ctx, client.ContainerCreateOptions{Name: name, Config: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.d.cli.ContainerStart(e.ctx, r.ID, client.ContainerStartOptions{}); err != nil {
		t.Fatal(err)
	}
	var out string
	testwait.For(t, "a health probe recorded", func() bool {
		obs, err := e.d.Running(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			if o.Name == name && len(o.HealthLog) > 0 {
				out = o.HealthLog[len(o.HealthLog)-1].Output
				return true
			}
		}
		return false
	})
	if out != "hi\n" {
		t.Fatalf("probe output %q, want %q", out, "hi\n")
	}
}
