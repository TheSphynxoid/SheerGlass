package docker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// A rolled container rejoins a dual-stack network at both the IPv4 and
// the IPv6 address it had, so connections it opened over either survive.
func TestRollRejoinKeepsIPv6(t *testing.T) {
	connects := rejoinRoll(t, false)
	if len(connects) != 1 {
		t.Fatalf("%d connects, want 1", len(connects))
	}
	if got := rejoinedWith(connects[0]); got["IPv4Address"] != "10.1.0.7" || got["IPv6Address"] != "fd00:1::7" {
		t.Errorf("rejoined with %v, want 10.1.0.7 and fd00:1::7", got)
	}
}

// When Docker refuses the kept IPv6 address (no IPv6 subnet configured on
// the network), the container rejoins at its IPv4 address alone rather
// than unpinned.
func TestRollRejoinRefusedIPv6KeepsIPv4(t *testing.T) {
	connects := rejoinRoll(t, true)
	if len(connects) != 2 {
		t.Fatalf("%d connects, want 2", len(connects))
	}
	if got := rejoinedWith(connects[1]); got["IPv4Address"] != "10.1.0.7" || got["IPv6Address"] != nil && got["IPv6Address"] != "" {
		t.Errorf("retried with %v, want 10.1.0.7 alone", got)
	}
}

func rejoinedWith(body map[string]any) map[string]any {
	es, _ := body["EndpointConfig"].(map[string]any)
	ipam, _ := es["IPAMConfig"].(map[string]any)
	return ipam
}

// rejoinRoll rolls sg-a-web against a fake daemon where the new container
// has 10.1.0.7 and fd00:1::7 on sg-a-default, and returns the bodies of
// its network connects. refuse6: a connect asking for an IPv6 address is
// refused as an invalid argument.
func rejoinRoll(t *testing.T, refuse6 bool) []map[string]any {
	t.Helper()
	var mu sync.Mutex
	var connects []map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
		case r.Method == http.MethodPost && p == "/containers/create":
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"Id":"new","Warnings":[]}`))
		case r.Method == http.MethodGet && p == "/containers/new/json":
			w.Write([]byte(`{"Id":"new","State":{"Status":"running","Running":true,"Health":{"Status":"healthy"}},` +
				`"Config":{"Labels":{}},"NetworkSettings":{"Networks":{"sg-a-default":` +
				`{"IPAddress":"10.1.0.7","GlobalIPv6Address":"fd00:1::7"}}}}`))
		case r.Method == http.MethodPost && p == "/networks/sg-a-default/connect":
			var body map[string]any
			b, _ := io.ReadAll(r.Body)
			json.Unmarshal(b, &body)
			mu.Lock()
			connects = append(connects, body)
			mu.Unlock()
			if v6, _ := rejoinedWith(body)["IPv6Address"].(string); refuse6 && v6 != "" {
				w.WriteHeader(http.StatusBadRequest)
				w.Write([]byte(`{"message":"invalid endpoint settings: no configured subnet contains IP address fd00:1::7"}`))
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && p == "/containers/new/exec":
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"Id":"e1"}`))
		case r.Method == http.MethodPost && p == "/exec/e1/start":
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && p == "/exec/e1/json":
			w.Write([]byte(`{"ID":"e1","Running":false,"ExitCode":0}`))
		case r.Method == http.MethodPost && (p == "/containers/new/start" || p == "/containers/new/rename" ||
			p == "/networks/sg-a-default/disconnect" || p == "/containers/old/rename" || p == "/containers/old/stop"),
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
	d := newDriver(cli, t.TempDir())
	d.HealthWait = 5 * time.Second
	c := model.Container{
		Name: "sg-a-web", Image: "web", Networks: []string{"sg-a-default"}, Aliases: []string{"web"},
		Health: &model.Health{Cmd: []string{"true"}}, StopGrace: time.Second,
	}
	ex := on("sg-a-default", "10.1.0.3")
	ex.ID = "old"
	if err := d.roll(context.Background(), c, ex, nil, fileSet{}, func(string, ...any) {}); err != nil {
		t.Fatalf("roll: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	return connects
}
