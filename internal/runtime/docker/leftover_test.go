package docker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// leftoverDaemon answers the inspect of container "next" (on sg-edge at
// .5, Docker health nextHealth), its rename, stop and removal, and the
// rename of "old"; it records every request as "METHOD path". Anything
// else fails the test.
func leftoverDaemon(t *testing.T, nextHealth string) (*client.Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		if p == "/_ping" {
			w.Write([]byte("OK"))
			return
		}
		mu.Lock()
		got = append(got, r.Method+" "+p)
		mu.Unlock()
		switch {
		case r.Method == http.MethodGet && p == "/containers/next/json":
			w.Write([]byte(`{"Id":"next","State":{"Status":"running","Running":true,"Health":{"Status":"` + nextHealth + `"}},` +
				`"Config":{"Labels":{}},"NetworkSettings":{"Networks":{"sg-edge":{"IPAddress":"10.254.254.5"}}}}`))
		case r.Method == http.MethodPost && (p == "/containers/next/rename" || p == "/containers/next/stop" ||
			p == "/containers/old/rename"),
			r.Method == http.MethodDelete && p == "/containers/next":
			w.WriteHeader(http.StatusNoContent)
		default:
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
	return cli, func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), got...)
	}
}

// A crash between the connector's two renames leaves sg-cloudflared-old-…
// running at .2 and sg-cloudflared-next-… running at .5, with no
// sg-cloudflared. The connector is Unaddressed, so its new container never
// gained aliases: it is adopted when healthy (so nothing is created at .2,
// which the old one still holds, and stale drains the old one), and when
// it is not, it is removed and the old one takes the name back, to be
// rolled from start-first.
func TestUnaddressedLeftoverIsAdoptedOrTheOldOneRenamedBack(t *testing.T) {
	c := model.Container{
		Name: "sg-cloudflared", Image: "cloudflared", Networks: []string{"sg-edge"},
		IPv4: map[string]string{"sg-edge": "10.254.254.2"}, IPv4Alt: map[string]string{"sg-edge": "10.254.254.5"},
		Health: &model.Health{Cmd: []string{"true"}}, Unaddressed: true,
	}
	managedSet := func() map[string]container.Summary {
		old := on("sg-edge", "10.254.254.2")
		old.ID, old.Names, old.State, old.Created = "old", []string{"/sg-cloudflared-old-abc"}, container.StateRunning, 100
		old.Labels = map[string]string{resolve.LabelManaged: "true", resolve.LabelNextOf: "sg-cloudflared"}
		next := on("sg-edge", "10.254.254.5")
		next.ID, next.Names, next.State, next.Created = "next", []string{"/sg-cloudflared-next-abc"}, container.StateRunning, 200
		next.Labels = map[string]string{resolve.LabelManaged: "true", resolve.LabelNextOf: "sg-cloudflared"}
		return map[string]container.Summary{"sg-cloudflared-old-abc": old, "sg-cloudflared-next-abc": next}
	}
	for _, tc := range []struct {
		health, want string
		requests     []string
		events       int
	}{
		// Inspected once for its networks, once for its health.
		{"healthy", "next", []string{"GET /containers/next/json", "GET /containers/next/json", "POST /containers/next/rename"}, 1},
		{"starting", "old", []string{"GET /containers/next/json", "GET /containers/next/json", "POST /containers/next/stop",
			"DELETE /containers/next", "POST /containers/old/rename"}, 2},
	} {
		t.Run(tc.health, func(t *testing.T) {
			cli, got := leftoverDaemon(t, tc.health)
			d := newDriver(cli, t.TempDir())
			d.HealthWait = 5 * time.Second
			managed := managedSet()
			var events []string
			skip, err := d.recoverLeftovers(context.Background(), []model.Container{c}, managed,
				func(f string, a ...any) { events = append(events, f) })
			if err != nil {
				t.Fatalf("recoverLeftovers: %v (requests %q)", err, got())
			}
			if !slices.Equal(got(), tc.requests) {
				t.Errorf("requests %q, want %q", got(), tc.requests)
			}
			s, ok := managed[c.Name]
			if !ok || s.ID != tc.want || containerName(s) != c.Name {
				t.Fatalf("%s is %+v (present %v), want container %s under that name", c.Name, s, ok, tc.want)
			}
			// sg-cloudflared exists, so it is never created afresh at .2.
			if act, _ := decide(c, &s, "", false); act == actCreate {
				t.Errorf("decide = create")
			}
			if !skip[tc.want] {
				t.Errorf("skip %v lacks %s: stale would remove it", skip, tc.want)
			}
			if tc.want == "next" {
				// The old one is left to stale, which drains it.
				if _, ok := managed["sg-cloudflared-old-abc"]; !ok || skip["old"] {
					t.Errorf("the old container is not left to stale: managed %v, skip %v", managed, skip)
				}
			}
			if len(events) != tc.events {
				t.Errorf("events %q", events)
			}
		})
	}
}

// With sg-a-web absent, only a running sg-a-web-old-… of the web service
// itself is renamed back to sg-a-web. A removed service named web-old-x
// (container sg-a-web-old-x) is not taken for web: it is left to stale.
func TestRenameBackMatchesTheService(t *testing.T) {
	web := model.Container{
		Name: "sg-a-web", Image: "web", Networks: []string{"sg-a-default"},
		Labels: map[string]string{resolve.LabelOrg: "o", resolve.LabelApp: "a", resolve.LabelService: "web"},
	}
	summary := func(id, name, service string) container.Summary {
		s := on("sg-a-default", "10.1.0.3")
		s.ID, s.Names, s.State, s.Created = id, []string{"/" + name}, container.StateRunning, 100
		s.Labels = map[string]string{resolve.LabelManaged: "true", resolve.LabelOrg: "o", resolve.LabelApp: "a", resolve.LabelService: service}
		return s
	}
	for _, tc := range []struct {
		name    string
		service string
		renamed bool
	}{
		{"another service", "web-old-x", false},
		{"the service's old container", "web", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cli, got := leftoverDaemon(t, "healthy")
			d := newDriver(cli, t.TempDir())
			managed := map[string]container.Summary{"sg-a-web-old-x": summary("old", "sg-a-web-old-x", tc.service)}
			skip, err := d.recoverLeftovers(context.Background(), []model.Container{web}, managed, func(string, ...any) {})
			if err != nil {
				t.Fatalf("recoverLeftovers: %v", err)
			}
			s, ok := managed[web.Name]
			if !tc.renamed {
				if ok || len(got()) != 0 || skip["old"] {
					t.Errorf("renamed back: managed %v, requests %q, skip %v", managed, got(), skip)
				}
				if _, ok := managed["sg-a-web-old-x"]; !ok {
					t.Errorf("sg-a-web-old-x is no longer left to stale")
				}
				return
			}
			if !ok || s.ID != "old" || !skip["old"] || !slices.Equal(got(), []string{"POST /containers/old/rename"}) {
				t.Errorf("not renamed back: managed %v, requests %q, skip %v", managed, got(), skip)
			}
		})
	}
}
