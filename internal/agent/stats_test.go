package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

var statsContainer = runtime.ContainerStats{
	ID: "0123abcd", Name: "sg-shop-web", Image: "ghcr.io/example/shop:1", Hostname: "0123abcd",
	Labels: map[string]string{"sheerglass.managed": "true", "sheerglass.org": "default", "sheerglass.app": "shop",
		"sheerglass.service": "web", "sheerglass.deployment": "d-7", "sheerglass.config-hash": "not sent"},
	CPUNanos: 123456789, MemoryBytes: 4096, Restarts: 2,
}

// The agent's lines carry what sg-otel's docker_stats gave the three series
// query.go reads: the same names and, but for otel_scope_*, the same labels
// (Task 1's recording of collector v0.167.0), so the queries answer alike.
func TestStatsReadLikeBefore(t *testing.T) {
	recorded := []string{"container_hostname", "container_id", "container_image_name", "container_name", "container_runtime",
		"host_name", "sheerglass_app", "sheerglass_deployment", "sheerglass_managed", "sheerglass_org", "sheerglass_service"}
	text := string(statsText([]runtime.ContainerStats{statsContainer}, "box"))
	lines := strings.Split(strings.TrimSpace(text), "\n")
	if len(lines) != 3 {
		t.Fatalf("%d lines:\n%s", len(lines), text)
	}
	for i, name := range []string{"container_cpu_usage_total", "container_memory_usage_total", "container_restarts"} {
		l := lines[i]
		if !strings.HasPrefix(l, name+"{") {
			t.Fatalf("line %d: %s", i, l)
		}
		labels := l[strings.Index(l, "{")+1 : strings.LastIndex(l, "}")]
		var keys []string
		for _, kv := range strings.Split(labels, ",") {
			keys = append(keys, kv[:strings.Index(kv, "=")])
		}
		if strings.Join(keys, ",") != strings.Join(recorded, ",") {
			t.Errorf("%s labels %v, recorded %v", name, keys, recorded)
		}
		if !strings.Contains(l, `container_name="sg-shop-web"`) || !strings.Contains(l, `host_name="box"`) || !strings.Contains(l, `container_runtime="docker"`) {
			t.Errorf("%s", l)
		}
	}
	for _, want := range []string{" 123456789", " 4096", " 2"} {
		if !strings.Contains(text, want+"\n") {
			t.Errorf("no value%s", want)
		}
	}
	if strings.Contains(text, "otel_scope") || strings.Contains(text, "config") {
		t.Error("a label sg-otel's series didn't have")
	}
}

// A label value with a quote, a backslash or a newline can't add a series.
func TestStatsEscapesLabels(t *testing.T) {
	c := statsContainer
	c.Labels = map[string]string{"sheerglass.app": "x\"} 1\nevil_metric{a=\"b", "sheerglass.service": `back\slash`}
	text := string(statsText([]runtime.ContainerStats{c}, "box"))
	if n := strings.Count(text, "\n"); n != 3 {
		t.Fatalf("%d lines:\n%s", n, text)
	}
	if strings.Contains(text, "\nevil_metric") || !strings.Contains(text, `back\\slash`) || !strings.Contains(text, `x\"} 1\nevil_metric`) {
		t.Errorf("not escaped:\n%s", text)
	}
}

// statsRuntime is a fakeRuntime that measures its containers.
type statsRuntime struct {
	*fakeRuntime
	calls atomic.Int32
}

func (s *statsRuntime) Stats(context.Context) ([]runtime.ContainerStats, error) {
	s.calls.Add(1)
	return []runtime.ContainerStats{statsContainer}, nil
}

// A metrics store that answers slowly, or not at all, delays no apply, run or
// backup; the agent sends on its own loop, and a failure is logged once an
// hour. The agent says stats=1 on its polls.
func TestStatsNeverHoldsUpWork(t *testing.T) {
	block := make(chan struct{})
	var got atomic.Int32
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.Add(1)
		<-block // never answers while the test runs
	}))
	t.Cleanup(vm.Close)
	t.Cleanup(func() { close(block) }) // first: Close waits for the handlers
	u, _ := url.Parse(vm.URL)
	port, _ := strconv.Atoi(u.Port())
	first := asg(1, "sg-a-web")
	first.Stats = &model.StatsTarget{Port: port, Host: "box"}
	second := asg(2, "sg-a-web", "sg-a-api")
	second.Stats = first.Stats
	fs := newFakeServer(t, first, second)
	rt := &statsRuntime{fakeRuntime: &fakeRuntime{}}
	dir := t.TempDir()
	a := newTestAgent(t, fs.srv.URL, dir, rt)
	clk, tclk := clock.NewFake(time.Now()), clock.NewFake(time.Now())
	a.statsClock, a.statsTimeoutClock = clk, tclk
	var mu sync.Mutex
	var logs []string
	a.Logf = func(f string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		logs = append(logs, f)
	}
	a.statsTimeout = 50 * time.Millisecond
	logged := func() int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, l := range logs {
			if strings.Contains(l, "metrics store") {
				n++
			}
		}
		return n
	}
	// Rounds that fail, all within the hour: one line. Each poll of the
	// condition moves the clock on by one round's time; 3 rounds' worth (a
	// minute and a half) stays well within the hour.
	// A round's request hangs at the metrics store until its own timer (on
	// tclk) ends it, which the test moves only once the request has arrived:
	// nothing here depends on how fast the machine is.
	advanced, ended := time.Duration(0), int32(0)
	runFor(t, a, func() bool {
		if got.Load() < 3 || count(rt.appliedGens(), 2) < 1 || logged() < 1 {
			if got.Load() > ended && tclk.Waiting() > 0 {
				tclk.Advance(a.statsTimeout)
				ended++
			}
			// Only when the loop waits for its next round, and once the
			// agent holds an assignment: a round before that sends nothing,
			// and must not use up the hour while a slow machine starts.
			if clk.Waiting() > 0 && a.heldAssignment() != nil && advanced < 30*time.Minute {
				clk.Advance(statsEvery)
				advanced += statsEvery
			}
			return false
		}
		return true
	})
	if n := logged(); n != 1 {
		t.Errorf("%d log lines within the hour", n)
	}
	fs.mu.Lock()
	q := strings.Join(fs.queries, "\n")
	fs.mu.Unlock()
	if !strings.Contains(q, "stats=1") {
		t.Errorf("the poll didn't say stats=1: %s", q)
	}
	_ = testwait.For
}
