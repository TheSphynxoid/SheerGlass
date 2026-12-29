package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// proofLog is a real audit log, as a server has it.
type proofLog struct {
	dir string
	st  *store.Store
	l   *audit.Log
	org string
}

const proofOrg = "o1"

func newProofLog(t *testing.T) *proofLog {
	t.Helper()
	p := openProofLog(t, t.TempDir())
	if err := p.l.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	return p
}

func openProofLog(t *testing.T, dir string) *proofLog {
	t.Helper()
	st, err := storetest.Open(t, filepath.Join(dir, "state.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	return &proofLog{dir, st, audit.New(st, audit.WithSigner(audit.FileSigner(dir, storetest.Master))), proofOrg}
}

// add writes n entries by actor.
func (p *proofLog) add(t *testing.T, actor string, n int) {
	t.Helper()
	for range n {
		if _, err := p.l.Append(context.Background(), audit.Entry{OrgID: p.org, Actor: actor, Action: "spec.put", Target: "galerie"}); err != nil {
			t.Fatal(err)
		}
	}
}

// copied is the same log in another folder: an attacker's copy, with every key.
func (p *proofLog) copied(t *testing.T) *proofLog {
	t.Helper()
	dir := t.TempDir()
	if err := p.st.Backup(context.Background(), filepath.Join(dir, "state.db")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{audit.KeyFile, audit.NextKeyFile, audit.HeadsFile, audit.NextHeadsFile} {
		b, err := os.ReadFile(filepath.Join(p.dir, name))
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
	c := openProofLog(t, dir)
	c.org = p.org
	return c
}

// proofServer serves a log's proof and the server's own verdict, and lies as
// it is told.
type proofServer struct {
	mu  sync.Mutex
	log *proofLog
	lie func(entries bool, p *api.AuditProof)
	// lieAll changes every answer, also the one without links.
	lieAll func(p *api.AuditProof)
	gone   bool // answers 404, as an older release does
	deny   bool // answers 403, as for a token without the right
	// code and text are any other answer than a proof.
	code int
	text string
}

func (s *proofServer) set(fn func(s *proofServer)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s)
}

func serveProof(t *testing.T, h *harness, p *proofLog) *proofServer {
	s := &proofServer{log: p}
	h.mux.HandleFunc("GET /v1/audit/proof", func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		defer s.mu.Unlock()
		switch {
		case s.gone:
			w.WriteHeader(http.StatusNotFound)
			writeJSON(w, api.ErrorBody{Error: "not found"})
			return
		case s.deny:
			w.WriteHeader(http.StatusForbidden)
			writeJSON(w, api.ErrorBody{Error: "forbidden"})
			return
		case s.code != 0:
			w.WriteHeader(s.code)
			writeJSON(w, api.ErrorBody{Error: s.text})
			return
		}
		after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
		entries := r.URL.Query().Get("entries") == "1"
		limit := 5000
		if entries {
			limit = 500
		}
		sc := s.log.st.For(store.NewScope(s.log.org, store.AppSet{All: true}))
		got, err := s.log.l.Proof(r.Context(), sc, after, limit, entries)
		if err != nil {
			t.Error(err)
			return
		}
		out := api.AuditProof{LogID: got.LogID, Org: got.Org, After: got.After, Start: got.Start, Links: []api.AuditLink{}, Seq: got.Seq, Hash: got.Hash}
		for _, k := range got.Links {
			out.Links = append(out.Links, api.AuditLink{Seq: k.Seq, Content: k.Content, Salt: k.Salt, Entry: k.Entry})
		}
		if s.lie != nil && len(out.Links) > 0 { // a lie about entries
			s.lie(entries, &out)
		}
		if s.lieAll != nil {
			s.lieAll(&out)
		}
		writeJSON(w, out)
	})
	h.mux.HandleFunc("GET /v1/audit/verify", answerBody(`{"verified":true,"state":"intact"}`))
	return s
}

// memory is the CLI's memory file.
func (h *harness) memory(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(filepath.Dir(h.cli.ConfigPath), auditMemoryFile))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// remembered is the head the memory has for the harness's server, "" for none.
func (h *harness) remembered(t *testing.T) string {
	t.Helper()
	for _, line := range strings.Split(h.memory(t), "\n") {
		if f := strings.Fields(line); len(f) == 8 && f[0] == h.url {
			return f[5] + " " + f[6] // seq and hash
		}
	}
	return ""
}

func (h *harness) reset() { h.stdout.Reset(); h.stderr.Reset() }

// A server that is the attacker's, with every key, can't make the CLI believe
// that its log only grew.
func TestCLIFindsEachAttack(t *testing.T) {
	// Each case has its own logs: a, the one the CLI sees, at entry 5 and then
	// 7; early, its database at entry 3; other, another history from entry 4
	// on, up to 7; fresh, another log with 9 entries.
	type logs struct{ a, early, other, fresh *proofLog }
	for name, attack := range map[string]func(s *proofServer, l logs){
		"another history, grown past the old number": func(s *proofServer, l logs) { s.log = l.other },
		"an older database":                          func(s *proofServer, l logs) { s.log = l.early },
		"another log id":                             func(s *proofServer, l logs) { s.log = l.fresh },
		"a missing link": func(s *proofServer, _ logs) {
			s.lie = func(_ bool, p *api.AuditProof) { p.Links = p.Links[1:] }
		},
		"a repeated link": func(s *proofServer, _ logs) {
			s.lie = func(_ bool, p *api.AuditProof) { p.Links = append(p.Links[:1], p.Links...) }
		},
		"an extra link": func(s *proofServer, _ logs) {
			s.lie = func(_ bool, p *api.AuditProof) {
				p.Links = append(p.Links, api.AuditLink{Seq: p.Seq + 1, Content: strings.Repeat("ab", 32)})
			}
		},
		"a changed link": func(s *proofServer, _ logs) {
			s.lie = func(_ bool, p *api.AuditProof) { p.Links[0].Content = strings.Repeat("cd", 32) }
		},
		"no links": func(s *proofServer, _ logs) {
			s.lie = func(_ bool, p *api.AuditProof) { p.Links = nil }
		},
	} {
		t.Run(name, func(t *testing.T) {
			a := newProofLog(t)
			a.add(t, "owner", 3)
			l := logs{a: a, early: a.copied(t), other: a.copied(t), fresh: newProofLog(t)}
			a.add(t, "owner", 2)
			l.other.add(t, "mallory", 4)
			l.fresh.add(t, "owner", 9)
			h := newHarness(t)
			s := serveProof(t, h, a)
			if code := h.run("audit", "verify"); code != 0 {
				t.Fatalf("the first look: exit %d: %s%s", code, h.stdout, h.stderr)
			}
			was := h.remembered(t)
			a.add(t, "owner", 2) // the log grows meanwhile
			s.set(func(s *proofServer) { attack(s, l) })
			h.reset()
			if code := h.run("audit", "verify"); code != exitOther {
				t.Errorf("exit %d: %s%s", code, h.stdout, h.stderr)
			}
			if !strings.Contains(h.stderr.String(), "this computer") {
				t.Errorf("it doesn't say what it saw: %s", h.stderr)
			}
			if now := h.remembered(t); now != was {
				t.Errorf("the memory was overwritten: %q, was %q", now, was)
			}
		})
	}
}

// The CLI checks each entry against its hash itself: the server's verdict is
// only a second opinion.
func TestCLIChecksEntriesItself(t *testing.T) {
	a := newProofLog(t)
	a.add(t, "owner", 3)
	h := newHarness(t)
	s := serveProof(t, h, a)
	if code := h.run("audit", "verify"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	a.add(t, "owner", 2)
	s.set(func(s *proofServer) {
		s.lie = func(entries bool, p *api.AuditProof) {
			if entries && len(p.Links) > 0 {
				p.Links[0].Entry = strings.Replace(p.Links[0].Entry, "owner", "eve", 1)
			}
		}
	})
	h.reset()
	if code := h.run("audit", "verify"); code != exitOther || !strings.Contains(h.stderr.String(), "entry 4") {
		t.Errorf("exit %d: %s", code, h.stderr)
	}
	if !strings.Contains(h.stdout.String(), "audit chain intact") {
		t.Errorf("the server's own verdict isn't shown: %s", h.stdout)
	}
}

// An entry whose text the server holds back from the reader (withheld: a spec
// digest the list hides too) links the chain by its hash alone: the CLI
// accepts it and still checks the chain, so a changed hash is still found.
func TestWithheldEntryStillChecksTheChain(t *testing.T) {
	a := newProofLog(t)
	a.add(t, "owner", 3)
	h := newHarness(t)
	s := serveProof(t, h, a)
	withhold := func(entries bool, p *api.AuditProof) {
		if entries {
			p.Links[1].Entry, p.Links[1].Salt, p.Links[1].Withheld = "", "", true
		}
	}
	s.set(func(s *proofServer) { s.lie = withhold })
	if code := h.run("audit", "verify"); code != 0 || h.remembered(t) == "" {
		t.Fatalf("exit %d, remembered %q: %s", code, h.remembered(t), h.stderr)
	}
	// How many were checked by their hash alone is said: a server may hold
	// back any of them.
	if !strings.Contains(h.stdout.String(), "1 entry of this log is held back") {
		t.Errorf("the withheld link isn't counted: %s", h.stdout)
	}
	a.add(t, "owner", 2)
	s.set(func(s *proofServer) {
		s.lie = func(entries bool, p *api.AuditProof) {
			withhold(entries, p)
			p.Links[1].Content = strings.Repeat("0", 64)
		}
	})
	h.reset()
	if code := h.run("audit", "verify"); code == 0 {
		t.Errorf("a withheld entry with another hash passed: %s", h.stdout)
	}
}

// A server can't make the remembered hash its starting point over another log.
func TestLyingServerCannotReplayTheOldHash(t *testing.T) {
	a := newProofLog(t)
	a.add(t, "owner", 3)
	other := a.copied(t)
	a.add(t, "owner", 2)
	other.add(t, "mallory", 4)
	h := newHarness(t)
	s := serveProof(t, h, a)
	if code := h.run("audit", "verify"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	seq, hash, _ := strings.Cut(h.remembered(t), " ")
	n, _ := strconv.ParseInt(seq, 10, 64)
	s.set(func(s *proofServer) {
		s.log = other
		s.lie = func(_ bool, p *api.AuditProof) {
			if p.After < n {
				p.Links = p.Links[n-p.After:]
			}
			p.After, p.Start = n, hash
		}
	})
	h.reset()
	if code := h.run("audit", "verify"); code != exitOther {
		t.Errorf("exit %d: %s%s", code, h.stdout, h.stderr)
	}
}

// A server that gave proofs before and now gives none is reported. One that
// never gave any is an older release, and nothing to worry about.
func TestServerWithoutProof(t *testing.T) {
	a := newProofLog(t)
	a.add(t, "owner", 3)
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
	s := serveProof(t, h, a)
	s.set(func(s *proofServer) { s.gone = true })
	if code := h.run("audit", "verify"); code != 0 || strings.Contains(h.stderr.String(), "!") {
		t.Errorf("never seen: exit %d: %s", code, h.stderr)
	}
	h.reset()
	if code := h.run("status"); code != 0 || h.stderr.Len() > 0 {
		t.Errorf("status, never seen: exit %d: %s", code, h.stderr)
	}
	s.set(func(s *proofServer) { s.gone = false })
	h.reset()
	if code := h.run("audit", "verify"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	s.set(func(s *proofServer) { s.gone = true })
	h.reset()
	if code := h.run("audit", "verify"); code != exitOther || !strings.Contains(h.stderr.String(), "no proof") {
		t.Errorf("seen before: exit %d: %s", code, h.stderr)
	}
	h.reset()
	if code := h.run("status"); code != 0 || !strings.Contains(h.stderr.String(), "no proof") {
		t.Errorf("status, seen before: exit %d: %s", code, h.stderr)
	}
}

// A conflict is never accepted by itself. With --accept-restart the new log is
// remembered, and the old line stays. Other servers' lines are never touched,
// and two CLIs at once leave a sound file.
func TestMemoryKeepsConflicts(t *testing.T) {
	a := newProofLog(t)
	a.add(t, "owner", 3)
	h := newHarness(t)
	s := serveProof(t, h, a)
	path := filepath.Join(filepath.Dir(h.cli.ConfigPath), auditMemoryFile)
	elsewhere := "https://other.example.net:7700 sheerglass-audit-head 1 " + strings.Repeat("1", 64) + " o1 5 " + strings.Repeat("2", 64) + " 2026-12-01T00:00:00Z"
	if err := os.WriteFile(path, []byte(elsewhere+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("audit", "verify"); code != 0 {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	first := h.stdout.String() + h.stderr.String()
	if !strings.Contains(first, "first time") || strings.Contains(first, "!") {
		t.Errorf("the first look reads as a warning: %s", first)
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("the memory file: %v, %v", info, err)
	}
	was := h.remembered(t)

	fresh := newProofLog(t)
	fresh.add(t, "owner", 2)
	s.set(func(s *proofServer) { s.log = fresh })
	for range 2 {
		h.reset()
		if code := h.run("audit", "verify"); code != exitOther || !strings.Contains(h.stderr.String(), "--accept-restart") {
			t.Errorf("another log id: exit %d: %s", code, h.stderr)
		}
	}
	if h.remembered(t) != was || strings.Count(h.memory(t), " refused ") != 1 {
		t.Errorf("after the conflict:\n%s", h.memory(t))
	}
	h.reset()
	if code := h.run("audit", "verify", "--accept-restart", "--reason", "the server was installed anew"); code != 0 {
		t.Fatalf("--accept-restart: exit %d: %s", code, h.stderr)
	}
	mem := h.memory(t)
	if h.remembered(t) == was || !strings.Contains(mem, " replaced ") || !strings.Contains(mem, elsewhere) {
		t.Errorf("after --accept-restart:\n%s", mem)
	}

	// Two at once.
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cli := &CLI{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Runner: h.runner, ConfigPath: h.cli.ConfigPath}
			for range 3 {
				fresh.add(t, "owner", 1)
				if code := cli.Run(context.Background(), []string{"audit", "verify"}); code != 0 {
					t.Errorf("at once: exit %d: %s", code, cli.Stderr)
				}
			}
		}()
	}
	wg.Wait()
	m, err := readAuditMemory(path)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, l := range m.lines {
		if l.raw != "" {
			t.Errorf("a damaged line: %q", l.raw)
		}
		if l.server == h.url && l.mark == "" && l.kind == "" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d current lines for the server:\n%s", n, h.memory(t))
	}
	if got := h.remembered(t); !strings.HasPrefix(got, "14 ") {
		t.Errorf("remembered %q, want entry 14", got)
	}

	// A memory that can't be read is said, and not written over.
	h2 := newHarness(t)
	serveProof(t, h2, a)
	if err := os.Mkdir(filepath.Join(filepath.Dir(h2.cli.ConfigPath), auditMemoryFile), 0o700); err != nil {
		t.Fatal(err)
	}
	if code := h2.run("audit", "verify"); code != 0 || !strings.Contains(h2.stderr.String(), auditMemoryFile) {
		t.Errorf("an unreadable memory: exit %d: %s", code, h2.stderr)
	}
}

// Two computers that were shown different histories find it when they compare
// what they saw.
func TestHeadFilesCompare(t *testing.T) {
	a := newProofLog(t)
	a.add(t, "owner", 3)
	other := a.copied(t)
	a.add(t, "owner", 2)
	other.add(t, "mallory", 2)

	one := newHarness(t)
	serveProof(t, one, a)
	head := filepath.Join(t.TempDir(), "head.txt")
	if code := one.run("audit", "head", "--out", head); code != 0 {
		t.Fatalf("audit head: exit %d: %s", code, one.stderr)
	}
	b, err := os.ReadFile(head)
	if err != nil || !strings.HasPrefix(string(b), "sheerglass-audit-head 1 ") {
		t.Fatalf("head file %q, %v", b, err)
	}
	two := newHarness(t)
	serveProof(t, two, other)
	if code := two.run("audit", "verify", "--head", head); code != exitOther {
		t.Errorf("another history: exit %d: %s", code, two.stderr)
	}
	a.add(t, "owner", 3)
	three := newHarness(t)
	serveProof(t, three, a)
	if code := three.run("audit", "verify", "--head", head); code != 0 {
		t.Errorf("the same history, grown: exit %d: %s", code, three.stderr)
	}
}

// Without the right to read the whole log, status says nothing about it.
func TestQuietWithoutRights(t *testing.T) {
	a := newProofLog(t)
	a.add(t, "owner", 3)
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
	s := serveProof(t, h, a)
	s.set(func(s *proofServer) { s.deny = true })
	if code := h.run("status"); code != 0 || h.stderr.Len() > 0 || strings.Contains(h.stdout.String(), "audit") {
		t.Errorf("exit %d: %s%s", code, h.stdout, h.stderr)
	}
	// With it, status remembers quietly, and a later status compares.
	s.set(func(s *proofServer) { s.deny = false })
	h.reset()
	if code := h.run("status"); code != 0 || strings.Contains(h.stderr.String(), "!") {
		t.Errorf("exit %d: %s", code, h.stderr)
	}
	if h.remembered(t) == "" {
		t.Error("status remembered nothing")
	}
	s.set(func(s *proofServer) { s.log = newProofLog(t); s.log.add(t, "owner", 1) })
	h.reset()
	if code := h.run("status"); code != 0 || !strings.Contains(h.stderr.String(), "audit verify") {
		t.Errorf("another log: exit %d: %s", code, h.stderr)
	}
}

// verified is a harness whose CLI has seen entry 5 of a's log.
func verified(t *testing.T) (*harness, *proofServer, *proofLog) {
	t.Helper()
	a := newProofLog(t)
	a.add(t, "owner", 5)
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
	s := serveProof(t, h, a)
	if code := h.run("audit", "verify"); code != 0 {
		t.Fatalf("the first look: exit %d: %s", code, h.stderr)
	}
	h.reset()
	return h, s, a
}

// K1: the log is the one of the organisation that this computer signed in to,
// whatever the server says.
func TestAnotherOrgIsNoFirstLook(t *testing.T) {
	h, s, _ := verified(t)
	was := h.memory(t)
	other := newProofLog(t)
	other.org = "o1-new"
	other.add(t, "owner", 1)
	s.set(func(s *proofServer) { s.log = other })
	if code := h.run("audit", "verify"); code != exitOther || !strings.Contains(h.stderr.String(), "another organisation") {
		t.Errorf("verify: exit %d: %s%s", code, h.stdout, h.stderr)
	}
	h.reset()
	if code := h.run("status"); code != 0 || !strings.Contains(h.stderr.String(), "! audit log") {
		t.Errorf("status: exit %d: %s", code, h.stderr)
	}
	if strings.Contains(h.memory(t), "o1-new") && !strings.Contains(h.memory(t), " refused ") || strings.Count(h.memory(t), "\n") < strings.Count(was, "\n") {
		t.Errorf("the memory:\n%s", h.memory(t))
	}
	// Signing in to it doesn't change that (TestSignInToAnotherOrgIsAConflict);
	// the person's word with a reason does.
	h.reset()
	if code := h.run("audit", "verify", "--accept-restart", "--reason", "the organisation was made anew"); code != 0 {
		t.Errorf("with a reason: exit %d: %s", code, h.stderr)
	}
}

// K2: what a server answers is a head, or nothing that is ever written.
func TestBadAnswerNeverWritten(t *testing.T) {
	for name, lie := range map[string]func(p *api.AuditProof){
		"a long org":           func(p *api.AuditProof) { p.Org = strings.Repeat("x", 2<<20) },
		"a line break in org":  func(p *api.AuditProof) { p.Org = "o1\nhttps://other.example.net:7700 sheerglass-audit-head 1" },
		"a short hash":         func(p *api.AuditProof) { p.Hash = "abc" },
		"a log id with spaces": func(p *api.AuditProof) { p.LogID = strings.Repeat("a ", 32) },
	} {
		t.Run(name, func(t *testing.T) {
			h, s, a := verified(t)
			was := h.memory(t)
			a.add(t, "owner", 1)
			s.set(func(s *proofServer) { s.lieAll = lie })
			if code := h.run("audit", "verify"); code != exitOther {
				t.Errorf("exit %d: %s", code, h.stderr)
			}
			if now := h.memory(t); now != was {
				t.Errorf("written:\n%.500s", now)
			}
		})
	}
	// A bad line in the memory is passed over, and said.
	h, _, _ := verified(t)
	path := filepath.Join(filepath.Dir(h.cli.ConfigPath), auditMemoryFile)
	if err := os.WriteFile(path, []byte(strings.Repeat("y", 2<<20)+"\n"+h.memory(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := h.run("audit", "verify"); code != 0 || !strings.Contains(h.stdout.String(), "only grew") && !strings.Contains(h.stdout.String(), "is as this computer saw") ||
		!strings.Contains(h.stderr.String(), "line") {
		t.Errorf("a bad line: exit %d: %s%s", code, h.stdout, h.stderr)
	}
}

// K3: a server whose log was seen here can't go quiet.
func TestSeenServerThatStopsAnswering(t *testing.T) {
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusInternalServerError, http.StatusBadGateway} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			h, s, _ := verified(t)
			s.set(func(s *proofServer) { s.code, s.text = code, "no" })
			if got := h.run("audit", "verify"); got != exitOther || !strings.Contains(h.stderr.String(), "can't be compared") {
				t.Errorf("verify: exit %d: %s", got, h.stderr)
			}
			h.reset()
			if got := h.run("status"); got != 0 || !strings.Contains(h.stderr.String(), "! audit log") {
				t.Errorf("status: exit %d: %s", got, h.stderr)
			}
		})
	}
}

// S2: nothing from a server or a head file acts on the terminal.
func TestTerminalGetsNoControlCodes(t *testing.T) {
	h, s, _ := verified(t)
	head := filepath.Join(t.TempDir(), "head.txt")
	line := "sheerglass-audit-head 1 " + strings.Repeat("1", 64) + " o\x1b[2Jx 5 " + strings.Repeat("2", 64) + " 2026-12-01T00:00:00Z\n"
	if err := os.WriteFile(head, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	h.run("audit", "verify", "--head", head)
	s.set(func(s *proofServer) { s.code, s.text = http.StatusInternalServerError, "bad \x1b[31m red \u009b2J" })
	h.run("audit", "verify")
	h.run("status")
	for what, out := range map[string]string{"stdout": h.stdout.String(), "stderr": h.stderr.String()} {
		if strings.ContainsAny(out, "\x1b\u009b") {
			t.Errorf("%s has a control code: %q", what, out)
		}
	}
	if !strings.Contains(h.stderr.String(), "red") {
		t.Errorf("the server's text isn't shown at all: %s", h.stderr)
	}
}

// S3: a new log id is taken on its own only when the old head is still in it.
func TestAcceptRestartChecksTheOldHead(t *testing.T) {
	h, s, a := verified(t)
	// An accepted break over the whole log keeps every entry.
	if _, err := store.Unscoped(a.st, "a change").ExecContext(context.Background(), `CREATE VIEW v AS SELECT 1`); err != nil {
		t.Fatal(err)
	}
	r, err := a.l.CheckAll(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.l.Accept(context.Background(), audit.Acceptance{By: "vera", Reason: "a restore", Seen: r.Fingerprint()}); err != nil {
		t.Fatal(err)
	}
	a.add(t, "owner", 2)
	if code := h.run("audit", "verify", "--accept-restart"); code != 0 || !strings.Contains(h.stdout.String(), "still in it") {
		t.Errorf("a break over the whole log: exit %d: %s%s", code, h.stdout, h.stderr)
	}
	// A log without it: a reinstalled server, or a cut before the break.
	fresh := newProofLog(t)
	fresh.add(t, "owner", 3)
	s.set(func(s *proofServer) { s.log = fresh })
	h.reset()
	if code := h.run("audit", "verify"); code != exitOther || !strings.Contains(h.stderr.String(), "installed anew") {
		t.Errorf("another log id: exit %d: %s", code, h.stderr)
	}
	was := h.remembered(t)
	h.reset()
	if code := h.run("audit", "verify", "--accept-restart"); code != exitOther || !strings.Contains(h.stderr.String(), "--reason") || h.remembered(t) != was {
		t.Errorf("not proven: exit %d: %s", code, h.stderr)
	}
	h.reset()
	if code := h.run("audit", "verify", "--accept-restart", "--reason", "the server was installed anew"); code != 0 || h.remembered(t) == was ||
		!strings.Contains(h.memory(t), "the server was installed anew") {
		t.Errorf("with a reason: exit %d: %s\n%s", code, h.stderr, h.memory(t))
	}
}

// The lock: nothing is read and written while another command holds it.
func TestMemoryLockHolds(t *testing.T) {
	h, _, a := verified(t)
	a.add(t, "owner", 2)
	fake := clock.NewFake(time.Now())
	h.cli.clk = fake
	path := filepath.Join(filepath.Dir(h.cli.ConfigPath), auditMemoryFile)
	unlock, err := lockTokenFile(context.Background(), path, clock.Real)
	if err != nil {
		t.Fatal(err)
	}
	read := make(chan struct{}, 1)
	afterMemoryRead = func() {
		select {
		case read <- struct{}{}:
		default:
		}
	}
	defer func() { afterMemoryRead = func() {} }()
	done := make(chan int, 1)
	go func() { done <- h.run("audit", "verify") }()
	waiting := make(chan struct{})
	go func() { fake.BlockUntil(1); close(waiting) }()
	select {
	case <-read:
		t.Error("the memory was read and written under another command's lock")
	case <-waiting:
	}
	unlock()
	for {
		select {
		case code := <-done:
			if code != 0 || !strings.HasPrefix(h.remembered(t), "7 ") {
				t.Errorf("exit %d: %s, remembered %q", code, h.stderr, h.remembered(t))
			}
			return
		default:
			fake.Advance(lockStep)
			time.Sleep(time.Millisecond)
		}
	}
}

// status refuses links beyond the newest entry too, and remembers nothing then.
func TestStatusRefusesLinksBeyondTheNewest(t *testing.T) {
	h, s, a := verified(t)
	was := h.remembered(t)
	a.add(t, "owner", 2)
	s.set(func(s *proofServer) {
		s.lie = func(_ bool, p *api.AuditProof) {
			p.Links = append(p.Links, api.AuditLink{Seq: p.Seq + 1, Content: strings.Repeat("ab", 32)})
		}
	})
	if code := h.run("status"); code != 0 || !strings.Contains(h.stderr.String(), "! audit log") || h.remembered(t) != was {
		t.Errorf("exit %d: %s, remembered %q", code, h.stderr, h.remembered(t))
	}
}

// signIn is what `sheerglass login` keeps after a sign-in to the organisation
// id under slug, with the CLI cli.
func signIn(t *testing.T, cli *CLI, id, slug string) {
	t.Helper()
	cfg, err := cli.config(cli.newFlags("x", "x"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cli.signedIn(api.SignInResponse{Token: ownerToken, Account: "ada", Org: api.OrgView{ID: id, Slug: slug}}, cfg); err != nil {
		t.Fatal(err)
	}
}

// secondSignIn is another sign-in at h's server, with a token file of its own,
// beside the first one: the memory is shared.
func secondSignIn(t *testing.T, h *harness) *CLI {
	t.Helper()
	dir := filepath.Dir(h.cli.ConfigPath)
	tok := filepath.Join(dir, "second.token")
	if err := os.WriteFile(tok, []byte(ownerToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := filepath.Join(dir, "cli2.yaml")
	if err := os.WriteFile(cfg, []byte("server: "+h.url+"\ntoken_file: "+tok+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return &CLI{Stdin: strings.NewReader(""), Stdout: &bytes.Buffer{}, Stderr: &bytes.Buffer{}, Runner: h.runner, ConfigPath: cfg, PollInterval: time.Millisecond}
}

// P1: a sign-in that never saw a log here hears nothing about it.
func TestNoAlarmForPeopleWhoDidNothingWrong(t *testing.T) {
	quiet := func(t *testing.T, cli *CLI) {
		t.Helper()
		for range 2 {
			if code := cli.Run(context.Background(), []string{"status"}); code != 0 || strings.Contains(cli.Stderr.(*bytes.Buffer).String(), "!") {
				t.Errorf("exit %d: %s", code, cli.Stderr)
			}
		}
	}
	t.Run("a server before v0.20.0", func(t *testing.T) {
		h := newHarness(t)
		h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
		s := serveProof(t, h, newProofLog(t))
		s.set(func(s *proofServer) { s.gone = true })
		signIn(t, h.cli, "o1", "acme")
		quiet(t, h.cli)
	})
	t.Run("a member without audit.read", func(t *testing.T) {
		h := newHarness(t)
		h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
		s := serveProof(t, h, newProofLog(t))
		s.set(func(s *proofServer) { s.deny = true })
		signIn(t, h.cli, "o1", "acme")
		quiet(t, h.cli)
	})
	t.Run("a second sign-in that can't read the log", func(t *testing.T) {
		h, s, _ := verified(t)
		two := secondSignIn(t, h)
		signIn(t, two, proofOrg, "acme")
		s.set(func(s *proofServer) { s.deny = true })
		quiet(t, two)
	})
}

// P2: signing in again can't turn a known organisation into another one unseen.
func TestSignInToAnotherOrgIsAConflict(t *testing.T) {
	h, s, _ := verified(t)
	signIn(t, h.cli, proofOrg, "acme") // the token ran out: smooth
	if strings.Contains(h.stderr.String(), "!") {
		t.Errorf("signing in again: %s", h.stderr)
	}
	other := newProofLog(t)
	other.org = "o1-new"
	other.add(t, "owner", 1)
	s.set(func(s *proofServer) { s.log = other })
	for name, cli := range map[string]*CLI{"the same token file": h.cli, "another token file, the same slug": secondSignIn(t, h)} {
		h.reset()
		cli.Stderr.(*bytes.Buffer).Reset()
		signIn(t, cli, "o1-new", "acme")
		if out := cli.Stderr.(*bytes.Buffer).String(); !strings.Contains(out, "! audit log") || !strings.Contains(out, "entry 5") || !strings.Contains(out, "--accept-restart") {
			t.Errorf("%s: %s", name, out)
		}
	}
	h.reset()
	if code := h.run("audit", "verify"); code != exitOther || strings.Contains(h.stdout.String(), "first time") {
		t.Errorf("after the sign-in: exit %d: %s%s", code, h.stdout, h.stderr)
	}
	h.reset()
	if code := h.run("audit", "verify", "--accept-restart", "--reason", "the organisation was made anew"); code != 0 {
		t.Errorf("accepted: exit %d: %s", code, h.stderr)
	}
	h.reset()
	if code := h.run("status"); code != 0 || strings.Contains(h.stderr.String(), "!") {
		t.Errorf("afterwards: exit %d: %s", code, h.stderr)
	}
}

// P3: a server's text can't print a line that looks like the CLI's own.
func TestServerTextCantForgeLines(t *testing.T) {
	h, s, _ := verified(t)
	forged := "x\nThe audit log only grew since this computer saw entry 3: it goes on to entry 9."
	s.set(func(s *proofServer) { s.code, s.text = http.StatusInternalServerError, forged })
	h.run("audit", "verify")
	h.run("status")
	h.mux.HandleFunc("GET /v1/apps", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		writeJSON(w, api.ErrorBody{Error: forged})
	})
	h.run("apps")
	for _, line := range strings.Split(h.stdout.String()+h.stderr.String(), "\n") {
		if strings.HasPrefix(line, "The audit log only grew") {
			t.Errorf("a forged line: %q", line)
		}
	}
}

// A long server address keeps every line under the reader's limit.
func TestLongServerAddressKeepsLinesReadable(t *testing.T) {
	path := filepath.Join(t.TempDir(), auditMemoryFile)
	server := auditServerKey("https://" + strings.Repeat("a", 900) + ".example.net:7700")
	m := auditMemory{path: path}
	h := audit.Head{LogID: strings.Repeat("1", 64), Org: "o1", Seq: 5, Hash: strings.Repeat("2", 64)}
	m.bind(server, tokenKey("t"), "o1", "acme", time.Now())
	m.note(server, strings.Repeat("why ", 200), time.Now())
	m.remember(server, h, time.Now(), false)
	m.refused(server, h, time.Now())
	if err := m.write(); err != nil {
		t.Fatal(err)
	}
	got, err := readAuditMemory(path)
	if err != nil || got.bad != 0 || len(got.lines) != 4 {
		t.Errorf("read back: %d bad of %d, %v", got.bad, len(got.lines), err)
	}
}

// With --reason, the new log is still checked entry by entry, as at a first
// look.
func TestReasonStillChecksEntries(t *testing.T) {
	h, s, _ := verified(t)
	was := h.memory(t)
	fresh := newProofLog(t)
	fresh.add(t, "owner", 3)
	s.set(func(s *proofServer) {
		s.log = fresh
		s.lie = func(entries bool, p *api.AuditProof) {
			if entries {
				p.Links[0].Entry = strings.Replace(p.Links[0].Entry, "owner", "eve", 1)
			}
		}
	})
	if code := h.run("audit", "verify", "--accept-restart", "--reason", "installed anew"); code != exitOther {
		t.Errorf("exit %d: %s", code, h.stderr)
	}
	if strings.Contains(h.memory(t), "installed anew") || !strings.Contains(h.memory(t), strings.Split(was, "\n")[3]) {
		t.Errorf("the memory changed:\n%s", h.memory(t))
	}
}

// Q1: a person who switches between their own organisations hears nothing, and
// each organisation's log is still compared after switching back.
func TestSwitchingOrganisations(t *testing.T) {
	acme := newProofLog(t)
	acme.add(t, "owner", 4)
	early := acme.copied(t)
	acme.add(t, "owner", 2)
	def := newProofLog(t)
	def.org = "o2"
	def.add(t, "owner", 3)
	defEarly := def.copied(t)
	def.add(t, "owner", 2)
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
	s := serveProof(t, h, acme)
	use := func(slug string) {
		t.Helper()
		id, log := proofOrg, acme
		if slug == "default" {
			id, log = "o2", def
		}
		h.reset()
		signIn(t, h.cli, id, slug)
		s.set(func(s *proofServer) { s.log = log })
		if strings.Contains(h.stderr.String(), "!") {
			t.Errorf("org use %s: %s", slug, h.stderr)
		}
	}
	status := func(want bool) {
		t.Helper()
		h.reset()
		if code := h.run("status"); code != 0 || strings.Contains(h.stderr.String(), "!") != want {
			t.Errorf("status (an alarm: %v): exit %d: %s", want, code, h.stderr)
		}
	}
	use("acme")
	status(false)
	for range 2 {
		use("default")
		status(false)
		use("acme")
		status(false)
	}
	for _, l := range strings.Split(h.memory(t), "\n") {
		if strings.Contains(l, " default ") && strings.Contains(l, " "+proofOrg+" ") {
			t.Errorf("the slug default on acme's id: %q", l)
		}
	}
	// A cut is still caught in either, after switching back.
	s.set(func(s *proofServer) { s.log = early })
	status(true)
	use("default")
	s.set(func(s *proofServer) { s.log = defEarly })
	status(true)
}

// Q2: a sign-in whose right to read the log was taken away can forget the head,
// on purpose.
func TestAuditForget(t *testing.T) {
	h, s, _ := verified(t)
	s.set(func(s *proofServer) { s.deny = true })
	if code := h.run("status"); code != 0 || !strings.Contains(h.stderr.String(), "! audit log") {
		t.Fatalf("exit %d: %s", code, h.stderr)
	}
	was := h.memory(t)
	h.reset()
	if code := h.run("audit", "forget"); code == 0 || !strings.Contains(h.stderr.String(), "--yes") || h.memory(t) != was {
		t.Errorf("without --yes: exit %d: %s", code, h.stderr)
	}
	h.reset()
	if code := h.run("audit", "forget", "--yes"); code != 0 || !strings.Contains(h.stdout.String(), "entry 5") {
		t.Errorf("--yes: exit %d: %s%s", code, h.stdout, h.stderr)
	}
	h.reset()
	if code := h.run("status"); code != 0 || strings.Contains(h.stderr.String(), "!") {
		t.Errorf("afterwards: exit %d: %s", code, h.stderr)
	}
}

// T1: once the person took the new organisation with a reason, signing in to
// it again under its name is quiet, and so is every status after it.
func TestSignInAfterAcceptedOrgIsQuiet(t *testing.T) {
	h, s, _ := verified(t)
	signIn(t, h.cli, proofOrg, "acme")
	other := newProofLog(t)
	other.org = "o1-new"
	other.add(t, "owner", 1)
	s.set(func(s *proofServer) { s.log = other })
	signIn(t, h.cli, "o1-new", "acme") // the conflict, rightly
	h.reset()
	if code := h.run("audit", "verify", "--accept-restart", "--reason", "the organisation was made anew"); code != 0 {
		t.Fatalf("accepted: exit %d: %s", code, h.stderr)
	}
	for range 2 {
		h.reset()
		signIn(t, h.cli, "o1-new", "acme")
		if strings.Contains(h.stderr.String(), "!") {
			t.Errorf("signing in again: %s", h.stderr)
		}
		h.reset()
		if code := h.run("status"); code != 0 || strings.Contains(h.stderr.String(), "!") {
			t.Errorf("status: exit %d: %s", code, h.stderr)
		}
	}
}

// After a rollback, the CLI reports the entries it saw that are gone, and says
// whether the server's record of the rollback explains them: one more missing
// than it took away is said not to fit. Either way it stays a conflict.
func TestRollbackAndAgainSaidByTheCLI(t *testing.T) {
	for name, c := range map[string]struct {
		lost []api.AuditRange
		says string
	}{
		"the rollback took them": {lost: []api.AuditRange{{From: 4, To: 5}}, says: "that fits what is missing"},
		"one more than it took":  {lost: []api.AuditRange{{From: 4, To: 4}}, says: "which doesn't explain entry 5"},
		"no record":              {says: "Ask an operator of this server"},
	} {
		t.Run(name, func(t *testing.T) {
			a := newProofLog(t)
			a.add(t, "owner", 3)
			early := a.copied(t)
			a.add(t, "owner", 2)
			h := newHarness(t)
			s := serveProof(t, h, a)
			if code := h.run("audit", "verify"); code != 0 {
				t.Fatalf("the first look: exit %d: %s%s", code, h.stdout, h.stderr)
			}
			s.set(func(s *proofServer) {
				s.log = early
				if c.lost != nil {
					s.lieAll = func(p *api.AuditProof) {
						p.WentBack = &api.AuditWentBack{At: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC), Cause: "rollback", Lost: c.lost}
					}
				}
			})
			h.reset()
			if code := h.run("audit", "verify"); code != exitOther {
				t.Errorf("exit %d: %s%s", code, h.stdout, h.stderr)
			}
			if !strings.Contains(h.stderr.String(), "ends at entry 3") || !strings.Contains(h.stderr.String(), c.says) {
				t.Errorf("it says: %s", h.stderr)
			}
		})
	}
}

// A log with entries that isn't signed yet (the first quarter of an hour after
// the upgrade to v0.20.0, or after a start that follows a rollback) is said as
// that: never as malformed, and with no alarm for a computer that saw nothing of
// it. One that this computer saw signed is a conflict still, said plainly.
func TestNotSignedYetIsSaidAsThat(t *testing.T) {
	signsAt := time.Date(2026, 12, 17, 17, 50, 0, 0, time.UTC)
	t.Run("never seen", func(t *testing.T) {
		a := openProofLog(t, t.TempDir()) // no key yet
		a.add(t, "owner", 4)
		h := newHarness(t)
		h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
		s := serveProof(t, h, a)
		s.set(func(s *proofServer) { s.lieAll = func(p *api.AuditProof) { p.SignsAt = signsAt } })
		code := h.run("audit", "verify")
		if code != 0 || strings.Contains(h.stderr.String(), "malformed") || !strings.Contains(h.stdout.String(), "isn't signed yet") ||
			!strings.Contains(h.stdout.String(), "2026-12-17T17:50Z") {
			t.Errorf("verify: exit %d: %s%s", code, h.stdout, h.stderr)
		}
		h.reset()
		if code := h.run("status"); code != 0 || strings.Contains(h.stderr.String(), "!") {
			t.Errorf("status: exit %d: %s", code, h.stderr)
		}
	})
	t.Run("seen signed before", func(t *testing.T) {
		h, s, _ := verified(t)
		s.set(func(s *proofServer) {
			s.lieAll = func(p *api.AuditProof) { p.LogID, p.SignsAt = "", signsAt }
		})
		code := h.run("audit", "verify")
		if code != exitOther || strings.Contains(h.stderr.String(), "malformed") || !strings.Contains(h.stderr.String(), "isn't signed yet") {
			t.Errorf("verify: exit %d: %s", code, h.stderr)
		}
		h.reset()
		if code := h.run("status"); code != 0 || !strings.Contains(h.stderr.String(), "isn't signed yet") {
			t.Errorf("status: exit %d: %s", code, h.stderr)
		}
	})
}

// org use that switches the sign-in on the server (POST /v1/account/org, no
// sign-in asked) moves this computer's memory of the sign-in's organisation
// with it: the next status is quiet, and audit verify agrees with itself; a
// cut log is still caught after switching back.
func TestOrgUseSwitchIsQuiet(t *testing.T) {
	acme := newProofLog(t)
	acme.add(t, "owner", 4)
	early := acme.copied(t)
	acme.add(t, "owner", 2)
	def := newProofLog(t)
	def.org = "o2"
	def.add(t, "owner", 3)
	h := newHarness(t)
	h.mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, api.Status{}) })
	s := serveProof(t, h, def)
	var on string
	h.mux.HandleFunc("POST /v1/account/org", func(w http.ResponseWriter, r *http.Request) {
		var b api.SwitchOrgBody
		_ = json.NewDecoder(r.Body).Decode(&b)
		if b.Org == on {
			w.WriteHeader(http.StatusConflict)
			writeJSON(w, api.ErrorBody{Error: "already"})
			return
		}
		on = b.Org
		id, log := "o2", def
		if b.Org == "acme" {
			id, log = proofOrg, acme
		}
		s.set(func(s *proofServer) { s.log = log })
		writeJSON(w, api.SignInResponse{Token: ownerToken, Account: "ada", Org: api.OrgView{ID: id, Slug: b.Org}, ExpiresAt: time.Now().Add(time.Hour)})
	})
	quiet := func(args ...string) {
		t.Helper()
		h.reset()
		if code := h.run(args...); code != 0 || strings.Contains(h.stderr.String(), "!") {
			t.Errorf("%v: exit %d: %s", args, code, h.stderr)
		}
	}
	signIn(t, h.cli, "o2", "default")
	on = "default"
	quiet("status")
	for range 2 {
		quiet("org", "use", "acme")
		quiet("status")
		quiet("audit", "verify")
		quiet("org", "use", "default")
		quiet("status")
	}
	quiet("org", "use", "acme")
	s.set(func(s *proofServer) { s.log = early })
	h.reset()
	if code := h.run("status"); code != 0 || !strings.Contains(h.stderr.String(), "! audit log") {
		t.Errorf("a cut log after switching back: exit %d: %s", code, h.stderr)
	}
}
