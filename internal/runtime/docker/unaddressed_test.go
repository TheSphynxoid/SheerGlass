package docker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// rollDaemon answers what a roll of an Unaddressed container needs (create,
// start, a healthy inspect, renames, stop and remove of the old one) and
// records every request as "METHOD path". Anything else fails the test.
func rollDaemon(t *testing.T) (*client.Client, func() []string) {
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
		case r.Method == http.MethodPost && p == "/containers/create":
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"Id":"new","Warnings":[]}`))
		case r.Method == http.MethodGet && p == "/containers/new/json":
			w.Write([]byte(`{"Id":"new","State":{"Status":"running","Running":true,"Health":{"Status":"healthy"}},` +
				`"Config":{"Labels":{}},"NetworkSettings":{"Networks":{"sg-edge":{"IPAddress":"10.254.254.5"}}}}`))
		case r.Method == http.MethodPost && (p == "/containers/new/start" || p == "/containers/new/rename" ||
			p == "/containers/old/rename" || p == "/containers/old/stop"),
			r.Method == http.MethodDelete && p == "/containers/old":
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

// An Unaddressed container's roll never leaves or rejoins a network: from
// healthy it goes straight to the renames.
func TestRollUnaddressedSkipsTheRejoin(t *testing.T) {
	cli, got := rollDaemon(t)
	d := newDriver(cli, t.TempDir())
	d.HealthWait = 5 * time.Second
	d.beforeReconnect = func(string) { t.Error("an Unaddressed roll reached the rejoin") }
	c := model.Container{
		Name: "sg-cloudflared", Image: "cloudflared", Networks: []string{"sg-edge"},
		IPv4: map[string]string{"sg-edge": "10.254.254.2"}, IPv4Alt: map[string]string{"sg-edge": "10.254.254.5"},
		Health:      &model.Health{Cmd: []string{"true"}},
		StopGrace:   time.Second,
		Unaddressed: true,
	}
	ex := on("sg-edge", "10.254.254.2")
	ex.ID = "old"
	var events []string
	if err := d.roll(context.Background(), c, ex, nil, fileSet{}, func(f string, a ...any) { events = append(events, f) }); err != nil {
		t.Fatalf("roll: %v (requests %q)", err, got())
	}
	var renames []string
	for _, r := range got() {
		if strings.Contains(r, "/networks/") {
			t.Errorf("network request during an Unaddressed roll: %s", r)
		}
		if strings.HasSuffix(r, "/rename") {
			renames = append(renames, r)
		}
	}
	if want := []string{"POST /containers/old/rename", "POST /containers/new/rename"}; strings.Join(renames, ",") != strings.Join(want, ",") {
		t.Errorf("renames %q, want %q", renames, want)
	}
	if len(events) != 1 || !strings.HasPrefix(events[0], "rolled container") {
		t.Errorf("events %q", events)
	}
}
