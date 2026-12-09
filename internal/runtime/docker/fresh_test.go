package docker

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/client"

	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// The command a fake daemon's errors quote, as Docker's do.
const quotedCmd = "check-cmd --token=s3cr3t-value"

// execDaemon fakes Docker's exec API for container "new": create answers
// createStatus (an error quoting the command unless 201), start answers
// startStatus likewise, and the exec then exits with exit. The container
// inspect gives it 127.0.0.1 on network "n".
func execDaemon(t *testing.T, createStatus, startStatus, exit int) *client.Client {
	t.Helper()
	fail := func(w http.ResponseWriter, code int) {
		w.WriteHeader(code)
		w.Write([]byte(`{"message":"OCI runtime exec failed: exec: \"` + quotedCmd + `\": executable file not found in $PATH"}`))
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := versioned.ReplaceAllString(r.URL.Path, "")
		w.Header().Set("Api-Version", "1.52")
		w.Header().Set("Content-Type", "application/json")
		switch {
		case p == "/_ping":
			w.Write([]byte("OK"))
		case r.Method == http.MethodPost && p == "/containers/new/exec":
			if createStatus != http.StatusCreated {
				fail(w, createStatus)
				return
			}
			w.WriteHeader(http.StatusCreated)
			w.Write([]byte(`{"Id":"e1"}`))
		case r.Method == http.MethodPost && p == "/exec/e1/start":
			if startStatus != http.StatusOK {
				fail(w, startStatus)
				return
			}
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodGet && p == "/exec/e1/json":
			w.Write([]byte(`{"ID":"e1","Running":false,"ExitCode":` + strconv.Itoa(exit) + `}`))
		case r.Method == http.MethodGet && p == "/containers/new/json":
			w.Write([]byte(`{"Id":"new","State":{"Status":"running","Running":true},` +
				`"NetworkSettings":{"Networks":{"n":{"IPAddress":"127.0.0.1"}}}}`))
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
	return cli
}

// The fresh check run by exec: exit 0 passes, anything else fails with its
// exit code, and a Docker error (which quotes the command, and so anything
// secret in it) never reaches the error.
func TestWaitFreshExecNamesNoDockerText(t *testing.T) {
	h := &model.Health{Cmd: strings.Fields(quotedCmd), Retries: 1, Timeout: 2 * time.Second}
	for _, tc := range []struct {
		name                string
		create, start, exit int
		want                string // "" passes
	}{
		{"passes", http.StatusCreated, http.StatusOK, 0, ""},
		{"exit code", http.StatusCreated, http.StatusOK, 3, "exit code 3"},
		{"create refused", http.StatusInternalServerError, http.StatusOK, 0, "could not be started"},
		{"start refused", http.StatusCreated, http.StatusConflict, 0, "could not be started"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newDriver(execDaemon(t, tc.create, tc.start, tc.exit), t.TempDir())
			d.HealthWait = 5 * time.Second
			err := d.waitFresh(context.Background(), "new", "sg-a-web-next-x", h)
			if tc.want == "" {
				if err != nil {
					t.Fatalf("waitFresh: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("waitFresh = %v, want %q", err, tc.want)
			}
			for _, leak := range []string{"s3cr3t", "check-cmd", "OCI", "PATH"} {
				if strings.Contains(err.Error(), leak) {
					t.Errorf("error %q carries Docker's text (%s)", err, leak)
				}
			}
		})
	}
}

// The fresh check of an HTTP health check: one passing probe by the
// container's address; a failing one fails within the health wait, naming
// no response text.
func TestWaitFreshHTTP(t *testing.T) {
	for _, tc := range []struct {
		status int
		ok     bool
	}{{http.StatusOK, true}, {http.StatusServiceUnavailable, false}} {
		t.Run(strconv.Itoa(tc.status), func(t *testing.T) {
			app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/ready" {
					t.Errorf("probed %s, want /ready", r.URL.Path)
				}
				w.WriteHeader(tc.status)
				w.Write([]byte("app-body-text"))
			}))
			t.Cleanup(app.Close)
			u, _ := url.Parse(app.URL)
			port, _ := strconv.Atoi(u.Port())
			d := newDriver(execDaemon(t, http.StatusCreated, http.StatusOK, 0), t.TempDir())
			d.HealthWait, d.PollEvery = 600*time.Millisecond, 100*time.Millisecond
			d.checks["sg-a-web-next-x"] = httpCheck{network: "n", path: "ready", port: port}
			err := d.waitFresh(context.Background(), "new", "sg-a-web-next-x", &model.Health{HTTPPath: "ready", Port: port})
			if tc.ok != (err == nil) {
				t.Fatalf("waitFresh = %v, want ok %v", err, tc.ok)
			}
			if err != nil && strings.Contains(err.Error(), "app-body-text") {
				t.Errorf("error %q carries the response", err)
			}
		})
	}
}
