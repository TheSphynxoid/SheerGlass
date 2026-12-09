package docker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/moby/moby/api/types/container"
	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// connectDaemon answers every network connect with status and message.
func connectDaemon(t *testing.T, status int, message string) *client.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
		case r.Method == http.MethodPost && strings.HasPrefix(p, "/networks/") && strings.HasSuffix(p, "/connect"):
			w.WriteHeader(status)
			if message != "" {
				w.Write([]byte(`{"message":"` + message + `"}`))
			}
		default:
			t.Errorf("unexpected request %s %s", r.Method, p)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	cli, err := client.New(client.WithHost("tcp://"+strings.TrimPrefix(srv.URL, "http://")), client.WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatal(err)
	}
	return cli
}

// A join Docker refuses because the container is on the network already
// (the listed summary was stale) counts as joined; any other refusal fails
// the container.
func TestSyncNetworksTreatsAlreadyJoinedAsJoined(t *testing.T) {
	c := model.Container{Name: "sg-caddy", Networks: []string{"sg-a-default"}}
	ex := container.Summary{ID: "caddy"}
	for _, tc := range []struct {
		status  int
		message string
		ok      bool
	}{
		{http.StatusForbidden, "endpoint with name sg-caddy already exists in network sg-a-default", true},
		{http.StatusInternalServerError, "no such network", false},
	} {
		d := newDriver(connectDaemon(t, tc.status, tc.message), t.TempDir())
		err := d.syncNetworks(context.Background(), c, ex, map[string]bool{}, func(string, ...any) {})
		if tc.ok != (err == nil) {
			t.Errorf("%q: syncNetworks = %v, want ok %v", tc.message, err, tc.ok)
		}
	}
}
