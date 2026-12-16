package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/startup"
)

// requestHold is how long a request waits for a server that is starting. Most
// starts are over by then, and nobody notices one. It is under the 15 seconds
// an agent gives its report, so that whoever waits longer is answered. Tests
// shorten it.
var requestHold = 10 * time.Second

// startGate is what a listener serves from the moment the process runs. Until
// the server is ready a request waits for requestHold and is then refused, with
// a reason: a start that brings the database up to date can take minutes.
// Left in the socket instead, it would hang until its sender gives up, and be
// carried out later all the same.
type startGate struct {
	clk clock.Clock
	// now is how far the start is, for who asks; nil tells nothing (the public
	// listener).
	now func() startup.Progress
	// plainOff reports whether plain HTTP is refused. A connection taken
	// before the settings could be read is held to it once they are. nil: no.
	plainOff func() bool

	once   sync.Once
	over   chan struct{} // closed by open, fail and drop
	h      http.Handler  // set before over is closed; nil: the start failed
	unused bool          // the listener isn't to run
}

func newStartGate(clk clock.Clock, now func() startup.Progress) *startGate {
	return &startGate{clk: clk, now: now, over: make(chan struct{})}
}

// open has every request, those that wait included, served by h.
func (g *startGate) open(h http.Handler) {
	g.once.Do(func() { g.h = h; close(g.over) })
}

// fail answers every request that the server didn't start.
func (g *startGate) fail() { g.once.Do(func() { close(g.over) }) }

// drop is fail for a listener that isn't to run at all.
func (g *startGate) drop() { g.once.Do(func() { g.unused = true; close(g.over) }) }

func (g *startGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	select {
	case <-g.over:
	default:
		t := g.clk.NewTimer(requestHold)
		defer t.Stop()
		// What is served after the wait may have come in under rules that
		// weren't known yet: the connection ends with it.
		w.Header().Set("Connection", "close")
		select {
		case <-g.over:
		case <-r.Context().Done():
			return
		case <-t.C():
			g.refuse(w, r, "SheerGlass is starting"+g.progress()+"; try again in a moment")
			return
		}
		if r.Context().Err() != nil {
			return // nobody waits for it any more: it isn't carried out
		}
	}
	if g.h == nil {
		g.refuse(w, r, "SheerGlass could not start; its log on the server says why")
		return
	}
	if r.TLS == nil && g.plainOff != nil && g.plainOff() {
		w.Header().Set("Connection", "close")
		w.Header().Set("Upgrade", "TLS/1.2")
		http.Error(w, "this server answers over TLS only", http.StatusUpgradeRequired)
		return
	}
	g.h.ServeHTTP(w, r)
}

// progress is how far the start is, for a person.
func (g *startGate) progress() string {
	if g.now == nil {
		return ""
	}
	p := g.now()
	what := map[string]string{
		startup.Migrating: "encrypting its database",
		startup.Checking:  "checking its encrypted database",
		startup.Scrubbing: "removing old plain text from its database",
	}[p.Phase]
	if what == "" {
		return ""
	}
	if p.Total > 0 {
		return fmt.Sprintf(" (%s: %d%%)", what, min(p.Done, p.Total)*100/p.Total)
	}
	return " (" + what + ")"
}

// refuse answers 503 with msg, in the API's form under /v1/. A browser asks
// again by itself.
func (g *startGate) refuse(w http.ResponseWriter, r *http.Request, msg string) {
	h := w.Header()
	h.Set("Connection", "close")
	h.Set("Retry-After", "5")
	h.Set("Cache-Control", "no-store")
	if strings.HasPrefix(r.URL.Path, "/v1/") {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusServiceUnavailable)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg, "code": "starting"})
		return
	}
	h.Set("Refresh", "5")
	http.Error(w, msg, http.StatusServiceUnavailable)
}
