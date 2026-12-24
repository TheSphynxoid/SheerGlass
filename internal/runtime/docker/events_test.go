package docker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// The events request asks the engine only for managed containers' die,
// start, restart and health_status events, and an event of a run container
// (or one the engine let through unlabelled) does not call changed.
func TestEventsFilter(t *testing.T) {
	var query string
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		if r.Method != http.MethodGet || p != "/events" {
			return false
		}
		query = r.URL.Query().Get("filters")
		w.Header().Set("Content-Type", "application/x-ndjson")
		ev := func(action string, labels map[string]string) {
			b, _ := json.Marshal(map[string]any{"Type": "container", "Action": action,
				"Actor": map[string]any{"ID": "c1", "Attributes": labels}})
			w.Write(append(b, '\n'))
		}
		managed := map[string]string{resolve.LabelManaged: "true", "name": "sg-a-web"}
		run := map[string]string{resolve.LabelManaged: "true", resolve.LabelApp: "a-web", resolve.LabelRun: "rn-1", "name": "sg-a-web_run_1"}
		ev("die", managed)                       // counted
		ev("health_status: unhealthy", managed)  // counted
		ev("die", run)                           // a run container: skipped
		ev("start", map[string]string{"x": "y"}) // not managed: skipped
		ev("exec_start: sh", managed)            // not watched: skipped
		ev("restart", managed)                   // counted
		return true                              // the stream ends
	})
	d := newDriver(cli, t.TempDir())
	var n atomic.Int32
	err := d.Watch(context.Background(), func() { n.Add(1) })
	if err == nil || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Errorf("Watch = %v, want the stream's end as an error", err)
	}
	if got := n.Load(); got != 3 {
		t.Errorf("changed called %d times, want 3 (die, unhealthy, restart of the managed container)", got)
	}
	var f map[string]map[string]bool
	if err := json.Unmarshal([]byte(query), &f); err != nil {
		t.Fatalf("filters %q: %v", query, err)
	}
	keys := func(m map[string]bool) []string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	if got := keys(f["type"]); !slices.Equal(got, []string{"container"}) {
		t.Errorf("type filter %v, want [container]", got)
	}
	if got := keys(f["label"]); !slices.Equal(got, []string{resolve.LabelManaged + "=true"}) {
		t.Errorf("label filter %v, want [%s=true]", got, resolve.LabelManaged)
	}
	if got := keys(f["event"]); !slices.Equal(got, []string{"die", "health_status", "restart", "start"}) {
		t.Errorf("event filter %v", got)
	}
}

// The driver's Selector narrows the stream too, and an event outside it is
// skipped.
func TestEventsFilterSelector(t *testing.T) {
	var query string
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		if p != "/events" {
			return false
		}
		query = r.URL.Query().Get("filters")
		fmt.Fprintf(w, `{"Type":"container","Action":"die","Actor":{"ID":"c1","Attributes":{%q:"true","sheerglass.test":"other"}}}`+"\n",
			resolve.LabelManaged)
		return true
	})
	d := newDriver(cli, t.TempDir())
	d.Selector = map[string]string{"sheerglass.test": "mine"}
	var n atomic.Int32
	d.Watch(context.Background(), func() { n.Add(1) })
	if n.Load() != 0 {
		t.Error("an event outside the selector called changed")
	}
	if !strings.Contains(query, `"sheerglass.test=mine":true`) {
		t.Errorf("filters %s lack the selector", query)
	}
}

// Watch returns ctx's error when ctx ends, not the stream's.
func TestWatchEndsWithContext(t *testing.T) {
	started := make(chan struct{})
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		if p != "/events" {
			return false
		}
		w.(http.Flusher).Flush()
		close(started)
		<-r.Context().Done()
		return true
	})
	d := newDriver(cli, t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Watch(ctx, func() {}) }()
	<-started
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("Watch = %v, want context.Canceled", err)
	}
}

// Running reads a stopped container's exit code, finish time and restart
// count from inspect, and a running one's start time.
func TestRunningReadsExitAndRestarts(t *testing.T) {
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		switch p {
		case "/containers/json":
			fmt.Fprintf(w, `[{"Id":"c1","Names":["/sg-a-web"],"State":"exited","Labels":{%q:"true"}},`+
				`{"Id":"c2","Names":["/sg-a-db"],"State":"running","Labels":{%q:"true"}}]`, resolve.LabelManaged, resolve.LabelManaged)
		case "/containers/c1/json":
			w.Write([]byte(`{"Id":"c1","RestartCount":5,"Config":{"Env":["SECRET=s3cr3t"]},"State":{"Status":"exited","Running":false,` +
				`"ExitCode":137,"StartedAt":"2026-12-15T08:00:00Z","FinishedAt":"2026-12-15T08:59:00.5Z"}}`))
		case "/containers/c2/json":
			w.Write([]byte(`{"Id":"c2","RestartCount":0,"State":{"Status":"running","Running":true,` +
				`"StartedAt":"2026-12-15T07:00:00Z","FinishedAt":"0001-01-01T00:00:00Z"}}`))
		default:
			return false
		}
		return true
	})
	d := newDriver(cli, t.TempDir())
	obs, err := d.Running(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != 2 {
		t.Fatalf("observed %+v", obs)
	}
	web, db := obs[0], obs[1]
	if web.RestartCount != 5 || web.ExitCode != 137 || web.FinishedAt.Format("15:04:05.0") != "08:59:00.5" || !web.StartedAt.IsZero() {
		t.Errorf("stopped container observed as %+v", web)
	}
	if db.RestartCount != 0 || db.ExitCode != 0 || !db.FinishedAt.IsZero() || db.StartedAt.Hour() != 7 {
		t.Errorf("running container observed as %+v", db)
	}
	if strings.Contains(fmt.Sprintf("%+v", obs), "s3cr3t") {
		t.Error("an env value reached the observed state")
	}
}

// A ctx that ends while Running inspects and probes gives an error, never a
// partial listing with unread exit fields or probes judged unhealthy.
func TestRunningPastDeadlineIsUnknown(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-r.Context().Done() // a probe that outlasts the budget
	}))
	t.Cleanup(app.Close)
	u, _ := url.Parse(app.URL)
	port, _ := strconv.Atoi(u.Port())
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		switch p {
		case "/containers/json":
			fmt.Fprintf(w, `[{"Id":"c1","Names":["/sg-a-web"],"State":"running","Labels":{%q:"true"},`+
				`"NetworkSettings":{"Networks":{"n":{"IPAddress":"127.0.0.1"}}}},`+
				`{"Id":"c2","Names":["/sg-a-db"],"State":"exited","Labels":{%q:"true"}}]`, resolve.LabelManaged, resolve.LabelManaged)
		case "/containers/c1/json":
			w.Write([]byte(`{"Id":"c1","RestartCount":2,"State":{"Status":"running","Running":true,"StartedAt":"2026-12-15T07:00:00Z"}}`))
		case "/containers/c2/json":
			<-r.Context().Done() // the engine slows past the budget mid-inspect
		default:
			return false
		}
		return true
	})
	d := newDriver(cli, t.TempDir())
	d.checks["sg-a-web"] = httpCheck{network: "n", path: "/", port: port}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	obs, err := d.Running(ctx)
	if !errors.Is(err, context.DeadlineExceeded) || obs != nil {
		t.Fatalf("Running = %+v, %v; want no listing and the deadline's error", obs, err)
	}
}
