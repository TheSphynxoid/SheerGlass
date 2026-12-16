package cli

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// checkBox serves POST /v1/update/check, and the updates that follow it.
type checkBox struct {
	fakeBox
	asks int
}

func (b *checkBox) install(h *harness, status int, answer any) {
	b.fakeBox.install(h)
	b.posted = []string{"-"} // the script advances from the first look on
	h.mux.HandleFunc("POST /v1/update/check", func(w http.ResponseWriter, r *http.Request) {
		b.mu.Lock()
		defer b.mu.Unlock()
		b.asks++
		w.WriteHeader(status)
		writeJSON(w, answer)
	})
}

func checked(state, msg, latest string) api.UpdateInfo {
	return api.UpdateInfo{Running: "v0.4.0", Latest: latest, Check: &api.UpdateCheck{State: state, Message: msg, EndedAt: t0}}
}

func TestUpgradeCheckFollowsItToItsEnd(t *testing.T) {
	for name, tc := range map[string]struct {
		infos []api.UpdateInfo
		code  int
		out   []string
		err   string
	}{
		"a new release": {infos: []api.UpdateInfo{checked("asked", "", ""), checked("running", "", ""), checked("running", "", ""), checked("done", "", "v0.5.0")},
			out: []string{"asked\n", "running\n", "done", "v0.5.0 is available (running v0.4.0)", "sheerglass upgrade"}},
		"nothing new": {infos: []api.UpdateInfo{checked("done", "", "v0.4.0")}, out: []string{"no newer release", "v0.4.0"}},
		"failed":      {infos: []api.UpdateInfo{checked("running", "", ""), checked("failed", "GitHub gave no usable answer.", "v0.5.0")}, code: 1, err: "GitHub gave no usable answer."},
		"not started": {infos: []api.UpdateInfo{checked("asked", "", ""), checked("not_started", "run this instead", "")}, code: 1, err: "run this instead"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			b := &checkBox{fakeBox: fakeBox{infos: tc.infos}}
			b.failGets = 2 // a server that restarts meanwhile
			b.install(h, http.StatusAccepted, api.UpdateCheck{State: "asked"})
			code := h.run("upgrade", "--check")
			if code != tc.code || b.asks != 1 || len(b.posted) != 1 {
				t.Fatalf("exit %d, asks %d, posted %v: %s %s", code, b.asks, b.posted, h.stdout, h.stderr)
			}
			for _, want := range tc.out {
				if !strings.Contains(h.stdout.String(), want) {
					t.Errorf("no %q in:\n%s", want, h.stdout)
				}
			}
			if strings.Count(h.stdout.String(), "running\n") > 1 {
				t.Errorf("a state repeated:\n%s", h.stdout)
			}
			if tc.code != 0 && (strings.Contains(h.stdout.String(), "done") || strings.Contains(h.stdout.String(), "available")) {
				t.Errorf("a failure reads as done:\n%s", h.stdout)
			}
			if !strings.Contains(h.stderr.String(), tc.err) {
				t.Errorf("no %q in: %s", tc.err, h.stderr)
			}
		})
	}
}

func TestUpgradeCheckRefusals(t *testing.T) {
	for _, tc := range []struct {
		status int
		answer map[string]string
		want   string
	}{
		{http.StatusTooManyRequests, map[string]string{"error": "Ask again in 30 seconds."}, "Ask again in 30 seconds."},
		{http.StatusConflict, map[string]string{"error": "its unit is missing"}, "its unit is missing"},
		// A server without the route.
		{http.StatusNotFound, map[string]string{"error": "not found"}, "sudo systemctl start sheerglass-update-check.service"},
	} {
		h := newHarness(t)
		b := &checkBox{fakeBox: fakeBox{infos: []api.UpdateInfo{checked("done", "", "v0.5.0")}}}
		b.install(h, tc.status, tc.answer)
		if code := h.run("upgrade", "--check"); code == 0 || !strings.Contains(h.stderr.String(), tc.want) || b.gets != 0 {
			t.Errorf("%d: exit %d, gets %d: %s", tc.status, code, b.gets, h.stderr)
		}
	}
	for _, args := range [][]string{{"--to", "v0.5.0"}, {"--yes"}, {"--ssh", "a@b"}, {"--from", "x"}, {"--server-only"}} {
		h := newHarness(t)
		b := &checkBox{}
		b.install(h, http.StatusAccepted, nil)
		if code := h.run(append([]string{"upgrade", "--check"}, args...)...); code != 2 || b.asks != 0 {
			t.Errorf("%v: exit %d, asks %d", args, code, b.asks)
		}
	}
}

func TestUpgradeCheckNoWait(t *testing.T) {
	h := newHarness(t)
	b := &checkBox{fakeBox: fakeBox{infos: []api.UpdateInfo{checked("done", "", "v0.5.0")}}}
	b.install(h, http.StatusAccepted, api.UpdateCheck{State: "running", StartedAt: t0.Add(time.Minute)})
	if code := h.run("upgrade", "--check", "--no-wait"); code != 0 || b.gets != 0 || !strings.Contains(h.stdout.String(), "already") {
		t.Fatalf("exit %d, gets %d: %s %s", code, b.gets, h.stdout, h.stderr)
	}
}
