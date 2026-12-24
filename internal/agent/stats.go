package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// The agent measures its node's managed containers and sends the figures to
// VictoriaMetrics on the node's loopback address, where the assignment's
// Stats names it (the telemetry node only): sg-otel then needs no Docker
// socket, through which it could read every container's environment. It
// sends the three figures the control plane reads, as counters and gauges in
// Prometheus' text format, with the labels sg-otel's docker_stats gave them.
// It runs beside the agent's work and never holds it up.

// statsEvery is how often the containers are measured, as sg-otel did.
const statsEvery = 30 * time.Second

// statsTimeout bounds one round: the measuring and the send.
const statsTimeout = 20 * time.Second

// statsErrorEvery is how often a failure to send is logged.
const statsErrorEvery = time.Hour

// statsLabels are the container labels a figure carries, as sg-otel's did.
var statsLabels = []string{resolve.LabelManaged, resolve.LabelOrg, resolve.LabelApp, resolve.LabelService,
	resolve.LabelResource, resolve.LabelDeployment}

// statsSender is the agent's measuring loop.
type statsSender struct {
	a       *Agent
	clk     clock.Clock
	tclk    clock.Clock // times a round out
	timeout time.Duration
	http    *http.Client
	mu      sync.Mutex
	logged  time.Time // when a failure was last logged
}

// runStats starts the measuring loop when the runtime can measure, and says
// so on the assignment poll (stats=1). It returns the func that stops it.
func (a *Agent) runStats(ctx context.Context) (stop func()) {
	reader, ok := a.Runtime.(runtime.StatsReader)
	if !ok {
		return func() {}
	}
	a.Client.Stats = true
	timeout := a.statsTimeout
	if timeout <= 0 {
		timeout = statsTimeout
	}
	// The round's own timer bounds it (round), on the agent's clock: the
	// client has no deadline of its own.
	s := &statsSender{a: a, clk: a.statsClock, tclk: a.statsTimeoutClock, timeout: timeout, http: &http.Client{}}
	if s.clk == nil {
		s.clk = clock.Real
	}
	if s.tclk == nil {
		s.tclk = s.clk
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			if as := a.heldAssignment(); as != nil && as.Stats != nil {
				s.round(ctx, reader, *as.Stats)
			}
			select {
			case <-ctx.Done():
				return
			case <-s.clk.After(statsEvery):
			}
		}
	}()
	return func() { cancel(); <-done }
}

// round measures and sends once; a failure is logged once an hour.
func (s *statsSender) round(ctx context.Context, r runtime.StatsReader, t model.StatsTarget) {
	rctx, cancel := context.WithCancel(ctx)
	timer := s.tclk.NewTimer(s.timeout)
	ended := make(chan struct{})
	go func() {
		select {
		case <-timer.C():
			cancel()
		case <-ended:
		}
	}()
	defer func() { close(ended); timer.Stop(); cancel() }()
	err := s.send(rctx, r, t)
	if err == nil || ctx.Err() != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := s.clk.Now(); s.logged.IsZero() || now.Sub(s.logged) >= statsErrorEvery {
		s.logged = now
		s.a.logf("sheerglass-agent: sending the containers' figures to the metrics store: %v (said once an hour)", err)
	}
}

func (s *statsSender) send(ctx context.Context, r runtime.StatsReader, t model.StatsTarget) error {
	cs, err := r.Stats(ctx)
	if err != nil {
		return err
	}
	body := statsText(cs, t.Host)
	if len(body) == 0 {
		return nil
	}
	url := "http://127.0.0.1:" + strconv.Itoa(t.Port) + "/api/v1/import/prometheus"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain")
	res, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 4096))
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("the metrics store answered %d", res.StatusCode)
	}
	return nil
}

// statsText is cs in Prometheus' text format: container_cpu_usage_total
// (nanoseconds), container_memory_usage_total (bytes, the inactive file cache
// left out) and container_restarts, each with the labels sg-otel's
// docker_stats gave them (no otel_scope_*). Every label value is escaped, so
// none can add a series.
func statsText(cs []runtime.ContainerStats, host string) []byte {
	var b strings.Builder
	for _, c := range cs {
		labels := map[string]string{
			"container_name": c.Name, "container_id": c.ID, "container_image_name": c.Image,
			"container_hostname": c.Hostname, "container_runtime": "docker", "host_name": host,
		}
		for _, l := range statsLabels {
			if v, ok := c.Labels[l]; ok {
				labels[strings.ReplaceAll(l, ".", "_")] = v
			}
		}
		ls := promLabels(labels)
		fmt.Fprintf(&b, "container_cpu_usage_total%s %d\n", ls, c.CPUNanos)
		fmt.Fprintf(&b, "container_memory_usage_total%s %d\n", ls, c.MemoryBytes)
		fmt.Fprintf(&b, "container_restarts%s %d\n", ls, c.Restarts)
	}
	return []byte(b.String())
}

// promLabels is {k="v",...}, sorted, each value escaped as the text format
// wants (backslash, double quote, newline).
func promLabels(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	esc := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + `="` + esc.Replace(m[k]) + `"`
	}
	return "{" + strings.Join(parts, ",") + "}"
}
