package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// gauge counts requests in flight; each one waits until want are in flight
// together (or a generous fallback passes, which then fails the test's
// "together" check), so parallel work is seen without timing windows.
type gauge struct {
	mu        sync.Mutex
	cur, peak int
	want      int
	reached   chan struct{}
	once      sync.Once
}

func newGauge(want int) *gauge { return &gauge{want: want, reached: make(chan struct{})} }

func (g *gauge) enter() {
	g.mu.Lock()
	g.cur++
	g.peak = max(g.peak, g.cur)
	if g.cur >= g.want {
		g.once.Do(func() { close(g.reached) })
	}
	g.mu.Unlock()
	select {
	case <-g.reached:
	case <-time.After(10 * time.Second):
	}
}

func (g *gauge) leave() {
	g.mu.Lock()
	g.cur--
	g.mu.Unlock()
}

func (g *gauge) max() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.peak
}

func apiDaemon(t *testing.T, h func(w http.ResponseWriter, r *http.Request, p string) bool) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		if p == "/_ping" {
			w.Write([]byte("OK"))
			return
		}
		if !h(w, r, p) {
			t.Errorf("unexpected request %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
			w.Write([]byte(`{"message":"unexpected"}`))
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

// Running inspects and probes containers several at a time, never more
// than ObserveParallel, and still reports each container's own start time
// and health.
func TestRunningObservesInParallel(t *testing.T) {
	const n = 12
	inspects, probes := newGauge(4), newGauge(4)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		probes.enter()
		defer probes.leave()
		if r.URL.Path == "/sick" {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	t.Cleanup(app.Close)
	u, _ := url.Parse(app.URL)
	port, _ := strconv.Atoi(u.Port())
	start := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		switch {
		case p == "/containers/json":
			var items []string
			for i := range n {
				items = append(items, fmt.Sprintf(`{"Id":"c%d","Names":["/sg-a-web-%d"],"State":"running","Labels":{%q:"true"},`+
					`"NetworkSettings":{"Networks":{"n":{"IPAddress":"127.0.0.1"}}}}`, i, i, resolve.LabelManaged))
			}
			w.Write([]byte("[" + strings.Join(items, ",") + "]"))
		case strings.HasPrefix(p, "/containers/c") && strings.HasSuffix(p, "/json"):
			inspects.enter()
			defer inspects.leave()
			i, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(p, "/containers/c"), "/json"))
			fmt.Fprintf(w, `{"Id":"c%d","State":{"Status":"running","Running":true,"StartedAt":%q}}`,
				i, start.Add(time.Duration(i)*time.Minute).Format(time.RFC3339Nano))
		default:
			return false
		}
		return true
	})
	d := newDriver(cli, t.TempDir())
	for i := range n {
		path := "ok"
		if i == 5 {
			path = "sick"
		}
		d.checks[fmt.Sprintf("sg-a-web-%d", i)] = httpCheck{network: "n", path: path, port: port}
	}
	obs, err := d.Running(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(obs) != n {
		t.Fatalf("observed %d containers, want %d", len(obs), n)
	}
	for i, o := range obs {
		if o.Name != fmt.Sprintf("sg-a-web-%d", i) {
			t.Errorf("observed[%d] = %s, out of order", i, o.Name)
		}
		if want := start.Add(time.Duration(i) * time.Minute); !o.StartedAt.Equal(want) {
			t.Errorf("%s started %v, want %v", o.Name, o.StartedAt, want)
		}
		if want := "healthy"; i == 5 {
			if o.Health == want {
				t.Errorf("%s is %q, want unhealthy", o.Name, o.Health)
			}
		} else if o.Health != want {
			t.Errorf("%s is %q, want %q", o.Name, o.Health, want)
		}
	}
	for name, g := range map[string]*gauge{"inspects": inspects, "probes": probes} {
		if m := g.max(); m < 4 || m > ObserveParallel {
			t.Errorf("%s: at most %d at once, want 4 to %d", name, m, ObserveParallel)
		}
	}
}

// An apply pulls missing images several at a time, never more than
// PullParallel, and a failed pull names the first container that runs
// that image.
func TestEnsureImagesPullsInParallel(t *testing.T) {
	pulls := newGauge(PullParallel)
	var mu sync.Mutex
	have := map[string]bool{"present:1": true}
	pulled := map[string]int{}
	cli := apiDaemon(t, func(w http.ResponseWriter, r *http.Request, p string) bool {
		switch {
		case r.Method == http.MethodGet && strings.HasPrefix(p, "/images/") && strings.HasSuffix(p, "/json"):
			ref := strings.TrimSuffix(strings.TrimPrefix(p, "/images/"), "/json")
			mu.Lock()
			ok := have[ref]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				w.Write([]byte(`{"message":"No such image: ` + ref + `"}`))
				return true
			}
			w.Write([]byte(`{"Id":"sha256:` + ref + `"}`))
		case r.Method == http.MethodPost && p == "/images/create":
			ref := strings.TrimPrefix(r.URL.Query().Get("fromImage"), "docker.io/library/") + ":" + r.URL.Query().Get("tag")
			pulls.enter()
			defer pulls.leave()
			mu.Lock()
			pulled[ref]++
			mu.Unlock()
			if strings.HasPrefix(ref, "broken") {
				w.Write([]byte(`{"errorDetail":{"message":"manifest unknown"},"error":"manifest unknown"}` + "\n"))
				return true
			}
			mu.Lock()
			have[ref] = true
			mu.Unlock()
			w.Write([]byte(`{"status":"Downloaded newer image"}` + "\n"))
		default:
			return false
		}
		return true
	})
	d := newDriver(cli, t.TempDir())
	d.AuthFile = t.TempDir() + "/no-such-config.json"

	// Each its own app: an app alone takes at most PullParallel-1 slots.
	cs := []model.Container{
		{Name: "a", Image: "present:1"}, {Name: "b", Image: "one:1"}, {Name: "c", Image: "two:1"},
		{Name: "d", Image: "three:1"}, {Name: "e", Image: "one:1"}, {Name: "f", Image: "four:1"},
	}
	for i := range cs {
		cs[i].Labels = map[string]string{resolve.LabelApp: cs[i].Name}
	}
	images, err := ensureImages(t, d, cs)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cs {
		if images.byRef[c.Image].ID != "sha256:"+c.Image {
			t.Errorf("image of %s = %q", c.Name, images.byRef[c.Image].ID)
		}
	}
	if m := pulls.max(); m != PullParallel {
		t.Errorf("pulled %d at once, want %d", m, PullParallel)
	}
	for ref, k := range pulled {
		if k != 1 {
			t.Errorf("pulled %s %d times", ref, k)
		}
	}
	if pulled["present:1"] != 0 {
		t.Errorf("pulled an image already present")
	}

	// Two organisations running one image take their turns: the second
	// finds the image the first pulled, so it is pulled once.
	org := func(o string) map[string]string { return map[string]string{resolve.LabelOrg: o} }
	if _, err := ensureImages(t, d, []model.Container{
		{Name: "g", Image: "shared:1", Labels: org("o1")}, {Name: "h", Image: "shared:1", Labels: org("o2")},
		{Name: "i", Image: "five:1", Labels: org("o2")},
	}); err != nil {
		t.Fatal(err)
	}
	if pulled["shared:1"] != 1 {
		t.Errorf("pulled shared:1 %d times for two organisations, want once", pulled["shared:1"])
	}

	_, err = ensureImages(t, d, []model.Container{
		{Name: "x", Image: "present:1"}, {Name: "y", Image: "broken:2"}, {Name: "z", Image: "broken:1"},
	})
	var ce *containerErr
	if !errors.As(err, &ce) || ce.name != "y" {
		t.Fatalf("err = %v, want one naming container y", err)
	}
}
