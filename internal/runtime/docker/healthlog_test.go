package docker

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// Running reports the engine's last health probes of a running container:
// the last five, newest last, each output cut to 2048 bytes on a rune
// boundary with "…" appended.
func TestHealthLogLastFiveTruncated(t *testing.T) {
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	type probe struct {
		Start, End time.Time
		ExitCode   int
		Output     string
	}
	var log []probe
	for i := range 7 {
		out := fmt.Sprintf("probe %d\n", i)
		if i == 5 {
			out = strings.Repeat("a", 5000)
		}
		if i == 6 {
			// A three-byte rune straddles byte 2048.
			out = strings.Repeat("b", 2047) + "€" + strings.Repeat("c", 100)
		}
		log = append(log, probe{start.Add(time.Duration(i) * time.Minute), start.Add(time.Duration(i)*time.Minute + time.Second), i % 2, out})
	}
	inspect, _ := json.Marshal(map[string]any{
		"Id": "c1",
		"State": map[string]any{
			"Status": "running", "Running": true, "StartedAt": start.Format(time.RFC3339Nano),
			"Health": map[string]any{"Status": "unhealthy", "FailingStreak": 1, "Log": log},
		},
	})
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		switch p {
		case "/containers/json":
			fmt.Fprintf(w, `[{"Id":"c1","Names":["/sg-a-web"],"State":"running","Status":"Up (unhealthy)",`+
				`"Health":{"Status":"unhealthy"},"Labels":{%q:"true"}}]`, resolve.LabelManaged)
		case "/containers/c1/json":
			w.Write(inspect)
		default:
			return false
		}
		return true
	})
	obs, err := newDriver(cli, t.TempDir()).Running(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 1 {
		t.Fatalf("observed %d containers, want 1", len(obs))
	}
	hl := obs[0].HealthLog
	if len(hl) != 5 {
		t.Fatalf("health log has %d probes, want the last 5", len(hl))
	}
	for i, p := range hl {
		want := log[i+2]
		if !p.End.Equal(want.End) || p.ExitCode != want.ExitCode {
			t.Errorf("probe %d = %v exit %d, want %v exit %d", i, p.End, p.ExitCode, want.End, want.ExitCode)
		}
		if len(p.Output) > 2048+len("…") || !utf8.ValidString(p.Output) {
			t.Errorf("probe %d output is %d bytes or not UTF-8", i, len(p.Output))
		}
	}
	if hl[0].Output != "probe 2\n" {
		t.Errorf("oldest kept probe output %q, want %q", hl[0].Output, "probe 2\n")
	}
	if want := strings.Repeat("a", 2048) + "…"; hl[3].Output != want {
		t.Errorf("long output is %d bytes, want 2048 plus …", len(hl[3].Output))
	}
	if want := strings.Repeat("b", 2047) + "…"; hl[4].Output != want {
		t.Errorf("output cut inside a rune: %q", hl[4].Output[2040:])
	}
}
