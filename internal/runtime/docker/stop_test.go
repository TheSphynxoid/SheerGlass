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
)

// stopDaemon answers container stop and remove on an httptest server and
// records each as "METHOD path?query".
func stopDaemon(t *testing.T) (*client.Client, func() []string) {
	t.Helper()
	var mu sync.Mutex
	var got []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/_ping") {
			w.Write([]byte("OK"))
			return
		}
		mu.Lock()
		got = append(got, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
		mu.Unlock()
		switch {
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/containers/abc/stop"),
			r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/containers/abc"):
			w.WriteHeader(http.StatusNoContent)
		default:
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

func TestRemoveSendsStopGrace(t *testing.T) {
	cli, got := stopDaemon(t)
	d := newDriver(cli, t.TempDir())
	if err := d.remove(context.Background(), "abc", 45*time.Second); err != nil {
		t.Fatal(err)
	}
	reqs := got()
	if len(reqs) != 2 {
		t.Fatalf("requests %q, want a stop then a remove", reqs)
	}
	if !strings.HasPrefix(reqs[0], "POST ") || !strings.Contains(reqs[0], "/containers/abc/stop?") ||
		!hasQuery(reqs[0], "t=45") {
		t.Errorf("stop request %q, want POST …/containers/abc/stop with t=45", reqs[0])
	}
	if !strings.HasPrefix(reqs[1], "DELETE ") || !strings.Contains(reqs[1], "/containers/abc?") ||
		!hasQuery(reqs[1], "force=1") {
		t.Errorf("remove request %q, want DELETE …/containers/abc with force=1", reqs[1])
	}

	cli, got = stopDaemon(t)
	d = newDriver(cli, t.TempDir())
	if err := d.remove(context.Background(), "abc", 0); err != nil {
		t.Fatal(err)
	}
	reqs = got()
	if len(reqs) != 2 || !strings.Contains(reqs[0], "/containers/abc/stop?") {
		t.Fatalf("requests %q, want a stop then a remove", reqs)
	}
	if hasQueryKey(reqs[0], "t") {
		t.Errorf("stop request %q carries t; grace 0 leaves the timeout to Docker", reqs[0])
	}
}

// hasQuery reports whether the recorded request's query holds kv.
func hasQuery(req, kv string) bool {
	_, q, _ := strings.Cut(req, "?")
	for _, p := range strings.Split(q, "&") {
		if p == kv {
			return true
		}
	}
	return false
}

func hasQueryKey(req, key string) bool {
	_, q, _ := strings.Cut(req, "?")
	for _, p := range strings.Split(q, "&") {
		if k, _, _ := strings.Cut(p, "="); k == key {
			return true
		}
	}
	return false
}
