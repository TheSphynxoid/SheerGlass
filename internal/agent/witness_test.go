package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
	"github.com/TheSphynxoid/sheerglass/internal/testwait"
)

const witnessTestOrg = "o1"

// witnessLog is a real audit log, as a server has it.
type witnessLog struct {
	dir string
	st  *store.Store
	l   *audit.Log
}

func newWitnessLog(t *testing.T) *witnessLog {
	t.Helper()
	w := openWitnessLog(t, t.TempDir())
	if err := w.l.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return w
}

func openWitnessLog(t *testing.T, dir string) *witnessLog {
	t.Helper()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &witnessLog{dir, st, audit.New(st, audit.WithSigner(audit.FileSigner(dir, storetest.Master)))}
}

func (w *witnessLog) add(t *testing.T, actor string, n int) {
	t.Helper()
	for range n {
		if _, err := w.l.Append(context.Background(), audit.Entry{OrgID: witnessTestOrg, Actor: actor, Action: "spec.put", Target: "galerie"}); err != nil {
			t.Fatal(err)
		}
	}
}

// copied is a copy of w's database and keys: a log that goes its own way from
// here.
func (w *witnessLog) copied(t *testing.T) *witnessLog {
	t.Helper()
	dir := t.TempDir()
	if err := w.st.Backup(context.Background(), filepath.Join(dir, "state.db")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{audit.KeyFile, audit.NextKeyFile, audit.HeadsFile, audit.NextHeadsFile} {
		b, err := os.ReadFile(filepath.Join(w.dir, name))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(dir, name), b, 0o600)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return openWitnessLog(t, dir)
}

// witnessServer answers the node's request from a log, and lies as it is told.
// It answers 404 with gone, as a server older than v0.20.0.
type witnessServer struct {
	mu        sync.Mutex
	log       *witnessLog
	lie       func(p *api.AuditProof)
	gone      bool
	asked     []api.AuditWitnessRequest
	srv       *httptest.Server
	requested atomic.Int32
}

func serveWitness(t *testing.T, w *witnessLog) *witnessServer {
	s := &witnessServer{log: w}
	s.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/audit-witness") {
			http.NotFound(rw, r)
			return
		}
		s.requested.Add(1)
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.gone {
			http.NotFound(rw, r)
			return
		}
		var in api.AuditWitnessRequest
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
			http.Error(rw, err.Error(), 400)
			return
		}
		s.asked = append(s.asked, in)
		after := int64(0)
		for _, k := range in.Known {
			if k.Org == witnessTestOrg {
				after = k.Seq
			}
		}
		p, err := s.log.l.Proof(r.Context(), s.log.st.For(store.NewScope(witnessTestOrg, store.AppSet{All: true})), after, 1000, false)
		if err != nil {
			http.Error(rw, err.Error(), 500)
			return
		}
		out := api.AuditProof{LogID: p.LogID, Org: p.Org, After: p.After, Start: p.Start, Links: []api.AuditLink{}, Seq: p.Seq, Hash: p.Hash}
		for _, k := range p.Links {
			out.Links = append(out.Links, api.AuditLink{Seq: k.Seq, Content: k.Content})
		}
		if s.lie != nil {
			s.lie(&out)
		}
		rw.Header().Set("Content-Type", "application/json")
		json.NewEncoder(rw).Encode(api.AuditWitnessResponse{LogID: out.LogID, Logs: []api.AuditProof{out}})
	}))
	t.Cleanup(s.srv.Close)
	return s
}

// linksOnly is lie for an answer with links; one without is left as it is.
func linksOnly(lie func(p *api.AuditProof)) func(p *api.AuditProof) {
	return func(p *api.AuditProof) {
		if len(p.Links) > 0 {
			lie(p)
		}
	}
}

func (s *witnessServer) set(f func(s *witnessServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *witnessServer) lastAsked() api.AuditWitnessRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.asked[len(s.asked)-1]
}

// witnessAgent is an agent of the server, with its journal.
type witnessAgent struct {
	*Agent
	mu   sync.Mutex
	logs []string
}

func newWitnessAgent(t *testing.T, url string) *witnessAgent {
	w := &witnessAgent{Agent: newTestAgent(t, url, t.TempDir(), &fakeRuntime{})}
	w.Logf = func(f string, args ...any) {
		w.mu.Lock()
		defer w.mu.Unlock()
		w.logs = append(w.logs, fmt.Sprintf(f, args...))
	}
	return w
}

func (w *witnessAgent) journal() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return strings.Join(w.logs, "\n")
}

func (w *witnessAgent) file(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(w.StateDir, HeadsFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (w *witnessAgent) round(t *testing.T) {
	t.Helper()
	if err := w.witnessRound(context.Background(), time.Now()); err != nil {
		t.Fatal(err)
	}
}

// headOf is the file's head line of o1, without its time.
func headOf(t *testing.T, file string) string {
	t.Helper()
	for _, l := range strings.Split(file, "\n") {
		if strings.HasPrefix(l, "sheerglass-audit-head ") {
			f := strings.Fields(l)
			return strings.Join(f[:6], " ")
		}
	}
	return ""
}

// The node finds each attack of Task 36 on the log it saw: it writes an error to
// its journal, keeps the head it had and the one the server showed, and tells
// the server at its next round.
func TestNodeFindsARewrittenLog(t *testing.T) {
	type logs struct{ a, early, other, fresh *witnessLog }
	for name, attack := range map[string]func(s *witnessServer, l logs){
		"another history, grown past the old number": func(s *witnessServer, l logs) { s.log = l.other },
		"an older database":                          func(s *witnessServer, l logs) { s.log = l.early },
		"another log id":                             func(s *witnessServer, l logs) { s.log = l.fresh },
		"a missing link":                             func(s *witnessServer, _ logs) { s.lie = linksOnly(func(p *api.AuditProof) { p.Links = p.Links[1:] }) },
		"a repeated link": func(s *witnessServer, _ logs) {
			s.lie = linksOnly(func(p *api.AuditProof) { p.Links = append(p.Links[:1], p.Links...) })
		},
		"an extra link": func(s *witnessServer, _ logs) {
			s.lie = func(p *api.AuditProof) {
				p.Links = append(p.Links, api.AuditLink{Seq: p.Seq + 1, Content: strings.Repeat("ab", 32)})
			}
		},
		"a changed link": func(s *witnessServer, _ logs) {
			s.lie = linksOnly(func(p *api.AuditProof) { p.Links[0].Content = strings.Repeat("cd", 32) })
		},
		"no links":           func(s *witnessServer, _ logs) { s.lie = func(p *api.AuditProof) { p.Links = nil } },
		"the old hash again": func(s *witnessServer, _ logs) { s.lie = func(p *api.AuditProof) { p.Start = strings.Repeat("ef", 32) } },
	} {
		t.Run(name, func(t *testing.T) {
			a := newWitnessLog(t)
			a.add(t, "owner", 3)
			l := logs{a: a, early: a.copied(t), other: a.copied(t), fresh: newWitnessLog(t)}
			a.add(t, "owner", 2)
			l.other.add(t, "mallory", 4)
			l.fresh.add(t, "owner", 9)
			s := serveWitness(t, a)
			w := newWitnessAgent(t, s.srv.URL)
			w.round(t)
			had := headOf(t, w.file(t))
			if had == "" {
				t.Fatalf("nothing kept: %s", w.file(t))
			}
			a.add(t, "owner", 2) // the log grows meanwhile
			s.set(func(s *witnessServer) { attack(s, l) })
			w.round(t)
			if !strings.Contains(w.journal(), "ERROR: audit") {
				t.Errorf("no error in the journal: %s", w.journal())
			}
			file := w.file(t)
			if !strings.Contains(file, conflictHad+had) {
				t.Errorf("the head it had isn't kept as a conflict:\n%s", file)
			}
			w.round(t)
			asked := s.lastAsked()
			f := strings.Fields(had)
			if len(asked.Conflicts) != 1 || asked.Conflicts[0].Org != witnessTestOrg || asked.Conflicts[0].Hash != f[5] {
				t.Errorf("the server isn't told: %+v", asked.Conflicts)
			}
			for _, k := range asked.Known {
				if strings.Contains(k.Org, f[5]) {
					t.Error("a hash is sent with what the node knows")
				}
			}
		})
	}
}

// A log that only grows is followed, a page at a time, and nothing is said.
func TestNodeFollowsAGrowingLog(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	w := newWitnessAgent(t, s.srv.URL)
	w.round(t)
	a.add(t, "owner", 5)
	s.set(func(s *witnessServer) {
		s.lie = linksOnly(func(p *api.AuditProof) { p.Links = p.Links[:min(2, len(p.Links))] }) // a page of two
	})
	w.round(t)
	s.set(func(s *witnessServer) { s.lie = nil })
	w.round(t)
	w.round(t)
	want, _ := a.l.Proof(context.Background(), a.st.For(store.NewScope(witnessTestOrg, store.AppSet{All: true})), 0, 0, false)
	if got := headOf(t, w.file(t)); !strings.HasSuffix(got, " "+want.Hash) {
		t.Errorf("head %q, want hash %s", got, want.Hash)
	}
	if strings.Contains(w.file(t), conflictHad) || w.journal() != "" {
		t.Errorf("a growing log is a conflict:\n%s\n%s", w.file(t), w.journal())
	}
	if len(s.lastAsked().Conflicts) != 0 {
		t.Error("conflicts sent")
	}
}

// After a conflict the node follows the new log, but the first conflicting head
// stays in the file; at its size limit the file drops the newest conflicts, not
// the oldest. A grant that went away leaves the node's last line.
func TestNodeNeverForgets(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	w := newWitnessAgent(t, s.srv.URL)
	w.round(t)
	first := headOf(t, w.file(t))
	logs := []*witnessLog{}
	for i := range maxHeadConflicts + 3 {
		other := newWitnessLog(t)
		other.add(t, "owner", 4+i)
		logs = append(logs, other)
		s.set(func(s *witnessServer) { s.log = other })
		w.round(t)
	}
	file := w.file(t)
	if n := strings.Count(file, conflictHad); n != maxHeadConflicts {
		t.Errorf("%d conflicts kept, want %d", n, maxHeadConflicts)
	}
	if !strings.Contains(file, conflictHad+first) {
		t.Errorf("the first conflicting head is gone:\n%s", file)
	}
	last := logs[len(logs)-1]
	lp, _ := last.l.Proof(context.Background(), last.st.For(store.NewScope(witnessTestOrg, store.AppSet{All: true})), 0, 0, false)
	if got := headOf(t, file); !strings.HasSuffix(got, " "+lp.Hash) {
		t.Errorf("it doesn't follow the newest log: %s", got)
	}
	if !strings.Contains(w.journal(), "this one is not kept") {
		t.Errorf("a full file isn't said: %s", w.journal())
	}
	m, err := readHeadsFile(filepath.Join(w.StateDir, HeadsFile))
	if err != nil {
		t.Fatal(err)
	}
	newest := m.conflicts[len(m.conflicts)-1].had
	if got := s.lastAsked().Conflicts; len(got) != maxSentConflicts || got[0].Hash != strings.Fields(first)[5] ||
		got[len(got)-1].Hash != newest.Hash {
		t.Errorf("sent %d conflicts, the first %+v, not the first and the newest", len(got), got)
	}
	// A revoked grant: the server leaves the log out, and the line stays.
	s.set(func(s *witnessServer) {
		s.lie = func(p *api.AuditProof) { p.Org = "other-org" } // the answer names another log only
	})
	before := headOf(t, w.file(t))
	w.round(t)
	if got := headOf(t, w.file(t)); got != before {
		t.Errorf("the last line of a log left out changed: %s, was %s", got, before)
	}
	if n := strings.Count(w.journal(), "no longer shows the log of organisation o1"); n != 1 {
		t.Errorf("a log no longer shown is said %d times: %s", n, w.journal())
	}
	w.round(t)
	if n := strings.Count(w.journal(), "no longer shows the log of organisation o1"); n != 1 {
		t.Errorf("said again: %d", n)
	}
	// The line for --head.
	line, err := HeadLine(w.StateDir, witnessTestOrg)
	if err != nil || !strings.HasPrefix(line, before) {
		t.Errorf("HeadLine %q, %v", line, err)
	}
}

// A v0.18 server answers 404: the agent goes on as before, and says nothing. The
// round comes on the agent's clock, every quarter of an hour, apart from polls.
func TestWitnessWithOldServerOrAgent(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	s.set(func(s *witnessServer) { s.gone = true })
	w := newWitnessAgent(t, s.srv.URL)
	// The rounds' timeout has a clock of its own that stays put: the waits
	// below move the loop's clock a minute at a time, and on the loop's clock
	// that would also give up a round still under way.
	clk := clock.NewFake(time.Now())
	w.witnessClock, w.witnessTimeoutClock = clk, clock.NewFake(time.Now())
	w.witnessRand = func(time.Duration) time.Duration { return 0 }
	ctx, cancel := context.WithCancel(context.Background())
	stop := w.runWitness(ctx)
	defer func() { cancel(); stop() }()
	// Two rounds: the loop is one at a time, so the first one has ended.
	testwait.For(t, "two rounds", func() bool { clk.Advance(time.Minute); return s.requested.Load() >= 2 })
	if _, err := os.Stat(filepath.Join(w.StateDir, HeadsFile)); err == nil {
		t.Error("a file without an answer")
	}
	if j := w.journal(); j != "" {
		t.Errorf("a 404 is logged: %s", j)
	}
	s.set(func(s *witnessServer) { s.gone = false })
	testwait.For(t, "a later round", func() bool {
		clk.Advance(time.Minute)
		_, err := os.Stat(filepath.Join(w.StateDir, HeadsFile))
		return err == nil
	})
}

// A request that hangs is given up on the agent's clock, and the next round
// comes all the same.
func TestWitnessRoundTimesOut(t *testing.T) {
	block := make(chan struct{})
	var got atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		got.Add(1)
		select {
		case <-block:
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(block) })
	w := newWitnessAgent(t, srv.URL)
	clk, tclk := clock.NewFake(time.Now()), clock.NewFake(time.Now())
	w.witnessClock, w.witnessTimeoutClock = clk, tclk
	w.witnessRand = func(time.Duration) time.Duration { return 0 }
	ctx, cancel := context.WithCancel(context.Background())
	stop := w.runWitness(ctx)
	defer func() { cancel(); stop() }()
	testwait.For(t, "the first round", func() bool { clk.Advance(time.Second); return got.Load() >= 1 })
	testwait.For(t, "the round given up, and another", func() bool {
		tclk.Advance(witnessTimeout)
		clk.Advance(witnessEvery)
		return got.Load() >= 2
	})
}

// An answer that can't be compared with a head the node holds (an empty or
// malformed hash, a malformed log id, a negative number) is a conflict, as the
// CLI takes it. A log that isn't signed yet (no log id) is
// TestNotSignedYetIsWaitedFor's.
func TestUncomparableAnswerIsAConflict(t *testing.T) {
	for name, lie := range map[string]func(p *api.AuditProof){
		"an empty hash":      func(p *api.AuditProof) { p.Hash = "" },
		"a malformed hash":   func(p *api.AuditProof) { p.Hash = "zz" },
		"a malformed log id": func(p *api.AuditProof) { p.LogID = "x" },
		"a negative number":  func(p *api.AuditProof) { p.Seq = -1 },
	} {
		t.Run(name, func(t *testing.T) {
			a := newWitnessLog(t)
			a.add(t, "owner", 3)
			s := serveWitness(t, a)
			w := newWitnessAgent(t, s.srv.URL)
			w.round(t)
			had := headOf(t, w.file(t))
			a.add(t, "owner", 2)
			s.set(func(s *witnessServer) { s.lie = lie })
			w.round(t)
			if !strings.Contains(w.journal(), "ERROR: audit") {
				t.Errorf("no error: %s", w.journal())
			}
			if !strings.Contains(w.file(t), conflictHad+had) {
				t.Errorf("not kept:\n%s", w.file(t))
			}
			w.round(t)
			if c := s.lastAsked().Conflicts; len(c) != 1 || c[0].Hash != strings.Fields(had)[5] {
				t.Errorf("sent %+v", c)
			}
			if n := strings.Count(w.journal(), "ERROR: audit"); n != 1 {
				t.Errorf("the same conflict is said %d times", n)
			}
		})
	}
	// A log the node holds nothing of, not signed yet: nothing kept, nothing said.
	a := newWitnessLog(t)
	s := serveWitness(t, a)
	s.set(func(s *witnessServer) { s.lie = func(p *api.AuditProof) { p.LogID = "" } })
	w := newWitnessAgent(t, s.srv.URL)
	w.round(t)
	if _, err := os.Stat(filepath.Join(w.StateDir, HeadsFile)); err == nil || w.journal() != "" {
		t.Errorf("a log not signed yet: %v, %s", err, w.journal())
	}
}

// What the server, or a proxy in front of it, answers never reaches the journal
// as it is; after a day of failures while heads are held, an ERROR says so.
func TestFailingServerIsSaidPlainly(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	ws := serveWitness(t, a)
	failing := atomic.Bool{}
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if failing.Load() {
			rw.Header().Set("Content-Type", "application/json")
			rw.WriteHeader(502)
			rw.Write([]byte(`{"error":"\u001b[31mhostile proxy text\nERROR: forged line"}`))
			return
		}
		ws.srv.Config.Handler.ServeHTTP(rw, r)
	}))
	t.Cleanup(srv.Close)
	w := newWitnessAgent(t, srv.URL)
	w.round(t)
	failing.Store(true)
	// A timeout clock that stays put, as in TestWitnessWithOldServerOrAgent.
	clk := clock.NewFake(time.Now())
	w.witnessClock, w.witnessTimeoutClock = clk, clock.NewFake(time.Now())
	w.witnessRand = func(time.Duration) time.Duration { return 0 }
	ctx, cancel := context.WithCancel(context.Background())
	stop := w.runWitness(ctx)
	defer func() { cancel(); stop() }()
	testwait.For(t, "an error after a day", func() bool {
		clk.Advance(witnessEvery)
		return strings.Contains(w.journal(), "ERROR: audit")
	})
	j := w.journal()
	if strings.Contains(j, "hostile") || strings.Contains(j, "forged") || strings.Contains(j, "\x1b") {
		t.Errorf("the server's text reached the journal: %s", j)
	}
	if !strings.Contains(j, "502") {
		t.Errorf("the status isn't said: %s", j)
	}
}

// A heads file that is too large or can't be read is set aside once, with an
// ERROR, and kept as evidence; the node keeps heads again in a fresh file. A
// head line that can't be read is said, before its log is taken as new.
func TestDamagedHeadsFileIsSetAside(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	w := newWitnessAgent(t, s.srv.URL)
	path := filepath.Join(w.StateDir, HeadsFile)
	big := bytes.Repeat([]byte("x"), maxHeadsFile+1)
	if err := os.WriteFile(path, big, 0o600); err != nil {
		t.Fatal(err)
	}
	w.round(t)
	if !strings.Contains(w.journal(), "ERROR: audit") {
		t.Errorf("no error: %s", w.journal())
	}
	aside, _ := filepath.Glob(path + ".unreadable-*")
	if len(aside) != 1 {
		t.Fatalf("set aside: %v", aside)
	}
	if b, _ := os.ReadFile(aside[0]); !bytes.Equal(b, big) {
		t.Error("the evidence was changed")
	}
	if headOf(t, w.file(t)) == "" {
		t.Error("no fresh file")
	}
	// A damaged head line.
	file := strings.Replace(w.file(t), "sheerglass-audit-head 1 ", "sheerglass-audit-head 1 zz", 1)
	if err := os.WriteFile(path, []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	w.round(t)
	if !strings.Contains(w.journal(), "can't be read") {
		t.Errorf("a damaged head line isn't said: %s", w.journal())
	}
}

// A log that the server says isn't signed yet (no log id: a start after a
// rollback or a restore) is no conflict while the server may still be making
// its first key: the node says so once, plainly, keeps its head and compares it
// once the log is signed. A log that stays unsigned past witnessUnsignedFor is a
// conflict, as any other answer that can't be compared.
func TestNotSignedYetIsWaitedFor(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	w := newWitnessAgent(t, s.srv.URL)
	w.round(t)
	had := headOf(t, w.file(t))
	a.add(t, "owner", 2)
	s.set(func(s *witnessServer) { s.lie = func(p *api.AuditProof) { p.LogID = "" } })
	start := time.Now()
	for _, after := range []time.Duration{0, time.Minute, witnessUnsignedFor - time.Minute} {
		if err := w.witnessRound(context.Background(), start.Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	j := w.journal()
	if strings.Contains(j, "ERROR") || strings.Contains(j, "can't be compared") || strings.Count(j, "isn't signed yet") != 1 {
		t.Errorf("not signed yet, said as an error or more than once:\n%s", j)
	}
	if strings.Contains(w.file(t), conflictHad) || headOf(t, w.file(t)) != had {
		t.Errorf("the head changed:\n%s", w.file(t))
	}
	// Signed again, and continuing: nothing more to say.
	s.set(func(s *witnessServer) { s.lie = nil })
	if err := w.witnessRound(context.Background(), start.Add(witnessUnsignedFor)); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(w.journal(), "ERROR") || headOf(t, w.file(t)) == had {
		t.Errorf("signed: %s\n%s", w.journal(), w.file(t))
	}
	// Unsigned for longer than the wait: a conflict.
	now := headOf(t, w.file(t))
	s.set(func(s *witnessServer) { s.lie = func(p *api.AuditProof) { p.LogID = "" } })
	later := start.Add(2 * witnessUnsignedFor)
	for _, after := range []time.Duration{0, witnessUnsignedFor + time.Minute} {
		if err := w.witnessRound(context.Background(), later.Add(after)); err != nil {
			t.Fatal(err)
		}
	}
	if !strings.Contains(w.journal(), "ERROR: audit") || !strings.Contains(w.journal(), "still isn't signed") || !strings.Contains(w.file(t), conflictHad+now) {
		t.Errorf("unsigned for long: %s\n%s", w.journal(), w.file(t))
	}
}

// The hour a log may stay unsigned is counted from when the node first saw
// it so, also across a restart of the agent: the time is kept in the heads
// file. A log that is then signed with another log id is a WARNING: nothing
// outside the server pinned the entries since.
func TestNotSignedYetSurvivesARestart(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	w := newWitnessAgent(t, s.srv.URL)
	w.round(t)
	had := headOf(t, w.file(t))
	s.set(func(s *witnessServer) { s.lie = func(p *api.AuditProof) { p.LogID = "" } })
	start := time.Now()
	if err := w.witnessRound(context.Background(), start); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(w.file(t), unsignedMark) {
		t.Fatalf("since when isn't kept:\n%s", w.file(t))
	}
	restarted := func() *witnessAgent {
		r := &witnessAgent{Agent: newTestAgent(t, s.srv.URL, w.StateDir, &fakeRuntime{})}
		r.Logf = func(f string, args ...any) {
			r.mu.Lock()
			defer r.mu.Unlock()
			r.logs = append(r.logs, fmt.Sprintf(f, args...))
		}
		return r
	}
	r := restarted()
	if err := r.witnessRound(context.Background(), start.Add(witnessUnsignedFor+time.Minute)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.journal(), "still isn't signed") || !strings.Contains(r.file(t), conflictHad+had) {
		t.Errorf("a restart started the hour again:\n%s\n%s", r.journal(), r.file(t))
	}
	// Signed again under another log id, continuing the head: a warning, and
	// the mark goes.
	other := strings.Repeat("ab", 32)
	s.set(func(s *witnessServer) { s.lie = func(p *api.AuditProof) { p.LogID = other } })
	r = restarted()
	if err := r.witnessRound(context.Background(), start.Add(2*witnessUnsignedFor)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(r.journal(), "WARNING: audit") || strings.Contains(r.file(t), unsignedMark) {
		t.Errorf("signed again:\n%s\n%s", r.journal(), r.file(t))
	}
}

// The hour a log may stay unsigned ends also when the heads file can't be
// written (a full disk): the agent keeps the first time it saw the log so in
// memory, and the earlier of that and the file's counts.
func TestNotSignedYetEndsWhenTheFileCantBeWritten(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	w := newWitnessAgent(t, s.srv.URL)
	w.round(t)
	s.set(func(s *witnessServer) { s.lie = func(p *api.AuditProof) { p.LogID = "" } })
	w.writeHeads = func(string, []byte) error { return errors.New("no space left on device") }
	start := time.Now()
	for _, after := range []time.Duration{0, 30 * time.Minute, witnessUnsignedFor + time.Minute} {
		_ = w.witnessRound(context.Background(), start.Add(after)) // the write fails each time
	}
	if !strings.Contains(w.journal(), "still isn't signed") {
		t.Errorf("the hour never ends while the file can't be written:\n%s", w.journal())
	}
}

// A mark of a log not signed yet goes once the log is no longer shown unsigned
// with a head held: a log that drops out of the answers and comes back unsigned
// much later starts its hour again, and raises no conflict at once.
func TestStaleUnsignedMarkIsCleared(t *testing.T) {
	var notes witnessNotes
	logf := func(string, ...any) {}
	head := audit.Head{LogID: strings.Repeat("cd", 32), Org: "o1", Seq: 3, Hash: strings.Repeat("ef", 32)}
	start := time.Now().UTC().Truncate(time.Second)
	m := &headsMemory{heads: []heldHead{{head, start}}}
	unsigned := &api.AuditWitnessResponse{Logs: []api.AuditProof{{Org: "o1"}}}
	if !m.take(unsigned, start, logf, &notes) || m.unsigned["o1"].IsZero() {
		t.Fatalf("not marked: %+v", m.unsigned)
	}
	// Not shown at all.
	if !m.take(&api.AuditWitnessResponse{}, start.Add(time.Minute), logf, &notes) {
		t.Error("no change")
	}
	if _, ok := m.unsigned["o1"]; ok {
		t.Fatalf("the mark stays while the log isn't shown: %+v", m.unsigned)
	}
	m.take(unsigned, start.Add(3*witnessUnsignedFor), logf, &notes)
	if len(m.conflicts) != 0 {
		t.Errorf("a stale mark raised a conflict: %+v", m.conflicts)
	}
}

// A link whose entry text the server holds back (withheld, as a proof with
// entries marks one) links the chain by its hash: the node follows and pins
// the log through it, and a withheld link with another hash is a conflict.
func TestWitnessFollowsWithheldLinks(t *testing.T) {
	a := newWitnessLog(t)
	a.add(t, "owner", 3)
	s := serveWitness(t, a)
	withhold := func(p *api.AuditProof) {
		for i := range p.Links {
			p.Links[i].Withheld = true
		}
	}
	s.set(func(s *witnessServer) { s.lie = withhold })
	w := newWitnessAgent(t, s.srv.URL)
	w.round(t)
	a.add(t, "owner", 2)
	w.round(t)
	want, _ := a.l.Proof(context.Background(), a.st.For(store.NewScope(witnessTestOrg, store.AppSet{All: true})), 0, 0, false)
	had := headOf(t, w.file(t))
	if !strings.HasSuffix(had, " "+want.Hash) || strings.Contains(w.file(t), conflictHad) || w.journal() != "" {
		t.Fatalf("withheld links are not followed: head %q, want %s\n%s\n%s", had, want.Hash, w.file(t), w.journal())
	}
	a.add(t, "owner", 2)
	s.set(func(s *witnessServer) {
		s.lie = linksOnly(func(p *api.AuditProof) { withhold(p); p.Links[0].Content = strings.Repeat("cd", 32) })
	})
	w.round(t)
	if !strings.Contains(w.file(t), conflictHad+had) {
		t.Errorf("a withheld link with another hash passed:\n%s", w.file(t))
	}
}
