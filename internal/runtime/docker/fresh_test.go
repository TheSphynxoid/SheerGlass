package docker

import (
	"context"
	"fmt"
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
// startStatus likewise, and the exec then exits with exit (runs for ever
// when exit is below 0). The container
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
			if exit < 0 {
				w.Write([]byte(`{"ID":"e1","Running":true,"Pid":4343}`))
				return
			}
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

// A check cut short by the apply's cancellation says so; one that runs out
// its own timeout says that.
func TestExecCodeCancelledIsNotATimeout(t *testing.T) {
	d := newDriver(execDaemon(t, http.StatusCreated, http.StatusOK, -1), t.TempDir())
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	if _, err := d.execCode(ctx, "new", []string{"true"}, time.Minute); err == nil || !strings.Contains(err.Error(), "cancelled") {
		t.Errorf("cancelled: %v", err)
	}
	if _, err := d.execCode(context.Background(), "new", []string{"true"}, 300*time.Millisecond); err == nil || !strings.Contains(err.Error(), "did not finish within") {
		t.Errorf("timed out: %v", err)
	}
}

// A check that runs out its time, or whose apply is cancelled, is ended in
// its container, Docker never ending an exec by itself: a check that hangs
// leaves no process behind for each try.
func TestCheckCutShortIsEndedInItsContainer(t *testing.T) {
	d := newDriver(execDaemon(t, http.StatusCreated, http.StatusOK, -1), t.TempDir())
	var ended []string
	d.endProcess = func(pid int, containerID string, progs []string) error {
		ended = append(ended, fmt.Sprintf("%d %s %q", pid, containerID, progs))
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel) // once it runs
	_, _ = d.execCode(ctx, "new", []string{"pg_isready"}, time.Minute)
	_, _ = d.execCode(context.Background(), "new", []string{"pg_isready"}, 10*time.Millisecond)
	if want := `4343 new ["pg_isready"]`; len(ended) != 2 || ended[0] != want || ended[1] != want {
		t.Errorf("ended %q, want the check's process twice", ended)
	}
}

// On a Docker API older than 1.44 the first check runs only after its
// interval, so a roll waits for at least Interval+Timeout+5s; on a newer
// one, and for an HTTP check, the health wait.
func TestFirstCheckWait(t *testing.T) {
	driver := func(version string) *Driver {
		cli, err := client.New(client.WithHost("tcp://127.0.0.1:1"), client.WithVersion(version))
		if err != nil {
			t.Fatal(err)
		}
		d := newDriver(cli, t.TempDir())
		d.HealthWait = 2 * time.Minute
		return d
	}
	long := &model.Health{Cmd: []string{"true"}, Interval: 5 * time.Minute, Timeout: 10 * time.Second}
	for _, tc := range []struct {
		version string
		h       *model.Health
		want    time.Duration
	}{
		{"1.43", long, 5*time.Minute + 15*time.Second},
		{"1.43", &model.Health{Cmd: []string{"true"}}, 2 * time.Minute},
		{"1.43", &model.Health{Cmd: []string{"true"}, Interval: 2 * time.Minute}, 2*time.Minute + 35*time.Second},
		{"1.43", &model.Health{HTTPPath: "/h", Port: 80}, 2 * time.Minute},
		{"1.44", long, 2 * time.Minute},
	} {
		if got := driver(tc.version).firstCheckWait(tc.h); got != tc.want {
			t.Errorf("API %s, %+v: wait %v, want %v", tc.version, tc.h, got, tc.want)
		}
	}
}

// On a Docker API older than 1.44 a service whose first health check
// would come after maxFirstCheckWait is replaced stop-first, with a reason;
// below the ceiling, or on a newer API, it still rolls.
func TestLongIntervalGoesStopFirstOnOldDocker(t *testing.T) {
	driver := func(version string) *Driver {
		cli, err := client.New(client.WithHost("tcp://127.0.0.1:1"), client.WithVersion(version))
		if err != nil {
			t.Fatal(err)
		}
		return newDriver(cli, t.TempDir())
	}
	svc := func(interval time.Duration) model.Container {
		return model.Container{Name: "sg-a-web", Networks: []string{"sg-a-default"},
			Health: &model.Health{Cmd: []string{"true"}, Interval: interval, Timeout: 10 * time.Second}}
	}
	for _, tc := range []struct {
		version  string
		interval time.Duration
		start    bool
		why      string
	}{
		{"1.43", 6 * time.Hour, false, "health interval too long to roll on this Docker"},
		{"1.43", 10 * time.Minute, false, "health interval too long to roll on this Docker"},
		{"1.43", 9 * time.Minute, true, "health check"},
		{"1.44", 6 * time.Hour, true, "health check"},
	} {
		start, why := driver(tc.version).rollMode(svc(tc.interval))
		if start != tc.start || why != tc.why {
			t.Errorf("API %s, interval %v: %v, %q; want %v, %q", tc.version, tc.interval, start, why, tc.start, tc.why)
		}
	}
	// A service that is stop-first anyway keeps its own reason.
	c := svc(6 * time.Hour)
	c.Update = model.UpdateStopFirst
	if start, why := driver("1.43").rollMode(c); start || why != "update: stop-first" {
		t.Errorf("update: stop-first: %v, %q", start, why)
	}
}
