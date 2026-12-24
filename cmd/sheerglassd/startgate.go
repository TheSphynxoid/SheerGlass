package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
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
//
// Its body is read before it waits: only then does the connection tell that the
// sender has gone. held bounds what all that takes.
type startGate struct {
	clk  clock.Clock
	held *heldLimit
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
	ending bool          // told to stop while it started
}

func newStartGate(clk clock.Clock, now func() startup.Progress) *startGate {
	g := &startGate{clk: clk, now: now, over: make(chan struct{}), held: &heldLimit{requests: 200, bytes: 4 << 20}}
	if now != nil {
		g.held = &heldLimit{requests: 1000, bytes: 32 << 20}
	}
	return g
}

// heldLimit is how many requests may still begin to wait, and how many bytes of
// their bodies may still be kept. The public listener's are few: nobody there
// has signed in yet.
type heldLimit struct {
	mu       sync.Mutex
	requests int
	bytes    int64
}

// take takes that many off, or nothing.
func (l *heldLimit) take(requests int, bytes int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if requests > l.requests || bytes > l.bytes {
		return false
	}
	l.requests -= requests
	l.bytes -= bytes
	return true
}

func (l *heldLimit) give(requests int, bytes int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.requests += requests
	l.bytes += bytes
}

// keepBody reads r's body into memory and puts it back into r. give returns
// what it took of the limit. ok is false for a body that is larger than the API
// takes, or than there is room for, or that doesn't come in time.
func (g *startGate) keepBody(w http.ResponseWriter, r *http.Request) (give func(), ok bool) {
	var took int64
	give = func() { g.held.give(0, took) }
	if r.Body == nil || r.Body == http.NoBody {
		return give, true
	}
	if r.ContentLength > api.MaxBody || r.ContentLength > 0 && !g.held.take(0, r.ContentLength) {
		return give, false
	}
	took = max(r.ContentLength, 0)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(requestHold)) // a test's recorder has none
	defer rc.SetReadDeadline(time.Time{})
	body := make([]byte, 0, took)
	piece := make([]byte, 32<<10)
	for {
		n, err := r.Body.Read(piece)
		if more := int64(len(body)+n) - took; more > 0 { // its length wasn't told
			if took+more > api.MaxBody || !g.held.take(0, more) {
				return give, false
			}
			took += more
		}
		body = append(body, piece[:n]...)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return give, false
		}
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	return give, true
}

// open has every request, those that wait included, served by h.
func (g *startGate) open(h http.Handler) {
	g.once.Do(func() { g.h = h; close(g.over) })
}

// fail answers every request that the server didn't start.
func (g *startGate) fail() { g.once.Do(func() { close(g.over) }) }

// stopped is fail for a server that was told to stop while it started.
func (g *startGate) stopped() { g.once.Do(func() { g.ending = true; close(g.over) }) }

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
		starting := func() { g.refuse(w, r, g.name()+" is starting"+g.progress()+"; try again in a moment") }
		if !g.held.take(1, 0) {
			starting()
			return
		}
		defer g.held.give(1, 0)
		give, ok := g.keepBody(w, r)
		defer give()
		if !ok {
			starting()
			return
		}
		select {
		case <-g.over:
		case <-r.Context().Done():
			return
		case <-t.C():
			starting()
			return
		}
		if r.Context().Err() != nil {
			return // nobody waits for it any more: it isn't carried out
		}
	}
	if g.h == nil {
		g.refuse(w, r, g.failure())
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

// name is what starts: the public listener names no product to whoever reaches
// it, as it doesn't at other times.
func (g *startGate) name() string {
	if g.now == nil {
		return "The server"
	}
	return "SheerGlass"
}

// failure is what a request is told once the start has failed.
func (g *startGate) failure() string {
	if g.ending {
		return g.name() + " was stopped; try again in a moment"
	}
	if g.now == nil {
		return "The server could not start"
	}
	return "SheerGlass could not start; its log on the server says why"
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
