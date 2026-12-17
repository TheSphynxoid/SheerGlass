package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// No composed container mounts a Docker socket, but sg-otel for an agent
// that doesn't measure its containers. Once the agent says stats=1, sg-otel
// loses it, only sg-otel changes, and the assignment names the metrics
// store's port. An agent rolled back gets the socket back.
func TestNoContainerGetsTheDockerSocket(t *testing.T) {
	f := newFixtureWith(t, time.Second, withTelemetry(telemetryConf))
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	socketHolders := func() (names []string, statsPort int) {
		ans, err := f.node.Poll(ctx, f.nodeID, 0, "")
		if err != nil || ans.Assignment == nil {
			t.Fatal(err)
		}
		a := ans.Assignment
		for _, c := range a.Containers {
			for _, m := range c.Mounts {
				if strings.Contains(m.HostPath, "docker.sock") {
					names = append(names, c.Name)
				}
			}
		}
		if a.Stats != nil {
			statsPort = a.Stats.Port
		}
		return names, statsPort
	}
	b0, _ := f.node.Poll(ctx, f.nodeID, 0, "")
	before := b0.Assignment
	if names, port := socketHolders(); len(names) != 1 || names[0] != telemetry.OtelName || port != 0 {
		t.Fatalf("an old agent: %v, port %d", names, port)
	}
	// The agent says stats=1 on its poll.
	f.node.Stats = true
	if names, port := socketHolders(); len(names) != 0 || port != telemetryConf.VMPort {
		t.Fatalf("an agent that measures: %v, port %d", names, port)
	}
	a0, _ := f.node.Poll(ctx, f.nodeID, 0, "")
	after := a0.Assignment
	defer func() {
		f.node.Stats = false
		if names, port := socketHolders(); len(names) != 1 || port != 0 {
			t.Errorf("an agent rolled back: %v, port %d", names, port)
		}
	}()
	for _, b := range before.Containers {
		a, ok := container(after, b.Name)
		if !ok {
			t.Fatalf("%s is gone", b.Name)
		}
		if (a.ConfigHash != b.ConfigHash) != (b.Name == telemetry.OtelName) {
			t.Errorf("%s: config hash %s to %s", b.Name, b.ConfigHash, a.ConfigHash)
		}
	}
}
