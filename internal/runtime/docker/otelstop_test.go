package docker

import (
	"testing"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
)

// sg-otel, whose only change is that it loses the Docker socket, is recreated
// stop-first: stopped with its grace time (it sends what it holds) and only
// then removed (Driver.remove), never started beside the old one.
func TestCollectorIsStoppedFirst(t *testing.T) {
	conf := config.TelemetryConf{Images: map[string]string{"otel": "otel/opentelemetry-collector-contrib:0.167.0",
		"victoriametrics": "victoriametrics/victoria-metrics:v1", "victorialogs": "victoriametrics/victoria-logs:v1"},
		MetricsRetention: "30d", LogsRetention: "14d", VMPort: 18428, VLPort: 19428}
	get := func(stats bool) (c model.Container) {
		cs, _, _, err := telemetry.Platform(conf, "default", "d-1", "box", nil, stats)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range cs {
			if x.Name == telemetry.OtelName {
				return x
			}
		}
		t.Fatal("no sg-otel")
		return
	}
	old, now := get(false), get(true)
	ex := &container.Summary{ID: "id-1", State: container.StateRunning,
		Labels: map[string]string{resolve.LabelManaged: "true", resolve.LabelConfigHash: old.ConfigHash}}
	if act, why := decide(now, ex, "", false); act != actRecreate {
		t.Fatalf("decide = %v (%s), want a recreate", act, why)
	}
	if startFirst, why := rollMode(now); startFirst {
		t.Errorf("sg-otel would be started beside the old one (%s)", why)
	}
	if stopGrace(now) <= 0 {
		t.Error("no grace time")
	}
}
