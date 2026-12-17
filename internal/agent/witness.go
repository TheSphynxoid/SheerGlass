package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
)

// Nodes remember too. The agent keeps the newest head it saw of each audit log
// it may see, in HeadsFile, and checks every quarter of an hour that the log only
// grew since: it sends the numbers it knows, never the hashes, so that the server
// can't shape its answer to them, and computes the rest itself. A head that the
// log doesn't continue is written to the journal and kept in the file for good,
// with what the server showed instead; the server is told of it at every round.
// The loop runs beside poll and report, on its own clock, so that a failure here
// holds up neither.

// HeadsFile is the node's memory of the audit logs, in its state folder. It holds
// nothing secret. `sheerglass-agent audit-heads` prints it.
const HeadsFile = "audit-heads"

const (
	// witnessEvery is how often the agent asks, plus a random delay of up to
	// witnessSpread; the first round comes after a random part of witnessEvery.
	witnessEvery  = 15 * time.Minute
	witnessSpread = 3 * time.Minute
	// witnessTimeout bounds one round.
	witnessTimeout = time.Minute
	// witnessErrorEvery is how often a failing round is logged.
	witnessErrorEvery = time.Hour
	// maxHeadConflicts is how many conflicts the file keeps: the first ones.
	// maxHeads bounds the heads, one for each log; maxSentConflicts what one
	// request carries; maxHeadsFile what is read of the file.
	maxHeadConflicts = 64
	maxHeads         = 1024
	maxSentConflicts = 16
	maxHeadsFile     = 4 << 20
)

// The marks of the lines of a conflict: the head the node had, and the newest
// one the server showed then, which doesn't continue it.
const (
	conflictHad     = "conflict had "
	conflictRefused = "conflict refused "
)

const headsHeader = "# The newest audit log entry that this node saw of each log it may see, and the heads\n" +
	"# that a later log didn't continue (\"conflict\"). Keep this file; it holds nothing secret.\n" +
	"# `sheerglass audit verify --head FILE` compares a log with a head line of it.\n"

// witnessOrg is the form of an organisation id that the file keeps.
var witnessOrg = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// heldHead is a head and when the node saw it.
type heldHead struct {
	audit.Head
	at time.Time
}

func (h heldHead) line() string { return h.Head.Line(h.at) }

// headConflict is a head the node had, and the server's newest head then, if it
// showed one.
type headConflict struct {
	had     heldHead
	refused *heldHead
}

// headsMemory is HeadsFile, read.
type headsMemory struct {
	heads     []heldHead // one for each organisation's log
	conflicts []headConflict
	other     []string // lines it can't read, kept as they are
}

func readHeadsFile(path string) (*headsMemory, error) {
	m := &headsMemory{}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxHeadsFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxHeadsFile {
		return nil, fmt.Errorf("%s is larger than %d bytes; it is left as it is", path, maxHeadsFile)
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 4096), maxHeadsFile)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		mark, rest := "", line
		for _, p := range []string{conflictHad, conflictRefused} {
			if r, ok := strings.CutPrefix(line, p); ok {
				mark, rest = p, r
			}
		}
		h, at, err := audit.ParseHead(rest)
		if err != nil || !witnessOrg.MatchString(h.Org) {
			m.other = append(m.other, line)
			continue
		}
		held := heldHead{h, at}
		switch {
		case mark == conflictHad:
			m.conflicts = append(m.conflicts, headConflict{had: held})
		case mark == conflictRefused && len(m.conflicts) > 0 && m.conflicts[len(m.conflicts)-1].refused == nil:
			m.conflicts[len(m.conflicts)-1].refused = &held
		case mark == conflictRefused:
			m.other = append(m.other, line)
		default:
			if i := m.find(h.Org); i >= 0 {
				m.heads[i] = held // the later line wins
			} else {
				m.heads = append(m.heads, held)
			}
		}
	}
	return m, sc.Err()
}

func (m *headsMemory) find(org string) int {
	for i, h := range m.heads {
		if h.Org == org {
			return i
		}
	}
	return -1
}

func (m *headsMemory) bytes() []byte {
	var b strings.Builder
	b.WriteString(headsHeader)
	for _, h := range m.heads {
		b.WriteString(h.line() + "\n")
	}
	for _, c := range m.conflicts {
		b.WriteString(conflictHad + c.had.line() + "\n")
		if c.refused != nil {
			b.WriteString(conflictRefused + c.refused.line() + "\n")
		}
	}
	for _, l := range m.other {
		b.WriteString(l + "\n")
	}
	return []byte(b.String())
}

// request is what the node sends: the numbers it knows, and its first
// conflicts.
func (m *headsMemory) request() api.AuditWitnessRequest {
	r := api.AuditWitnessRequest{Known: []api.AuditWitnessKnown{}, Conflicts: []api.AuditWitnessConflict{}}
	for _, h := range m.heads {
		r.Known = append(r.Known, api.AuditWitnessKnown{Org: h.Org, Seq: h.Seq})
	}
	for _, c := range m.conflicts[:min(len(m.conflicts), maxSentConflicts)] {
		r.Conflicts = append(r.Conflicts, api.AuditWitnessConflict{Org: c.had.Org, Seq: c.had.Seq, Hash: c.had.Hash})
	}
	return r
}

// take checks each log of an answer against the head the node had, and keeps
// what follows; a log that doesn't continue it is a conflict. It reports whether
// the memory changed.
func (m *headsMemory) take(r *api.AuditWitnessResponse, now time.Time, logf func(string, ...any)) bool {
	changed := false
	for _, p := range r.Logs {
		if !witnessOrg.MatchString(p.Org) || p.LogID == "" || !audit.IsHash(p.LogID) || p.Seq < 0 || p.Seq > 0 && !audit.IsHash(p.Hash) {
			continue // not signed yet, or no answer of a server: nothing to keep
		}
		newest := heldHead{audit.Head{LogID: p.LogID, Org: p.Org, Seq: p.Seq, Hash: p.Hash}, now}
		i := m.find(p.Org)
		if i < 0 {
			if p.Seq > 0 && len(m.heads) < maxHeads {
				m.heads = append(m.heads, newest)
				changed = true
			}
			continue
		}
		had := m.heads[i]
		got, err := continued(had.Head, p)
		if err == nil {
			if got.Seq != had.Seq || got.LogID != had.LogID {
				if got.LogID != had.LogID {
					logf("sheerglass-agent: audit: the log of organisation %s has another log id since entry %d (an operator accepted a break); it still continues what this node saw", p.Org, had.Seq)
				}
				m.heads[i] = heldHead{got, now}
				changed = true
			}
			continue
		}
		logf("sheerglass-agent: ERROR: audit: the log of organisation %s doesn't continue entry %d that this node saw: %v. "+
			"Both heads are kept in %s, and the server is told", p.Org, had.Seq, err, HeadsFile)
		c := headConflict{had: had}
		if p.Seq > 0 {
			c.refused = &newest
		}
		if !m.hasConflict(had.Head) {
			if len(m.conflicts) < maxHeadConflicts {
				m.conflicts = append(m.conflicts, c)
			} else {
				logf("sheerglass-agent: audit: %s holds %d conflicts already, the first ones; this one is not kept", HeadsFile, maxHeadConflicts)
			}
		}
		// The node follows the log as it is now, and remembers what it was.
		if p.Seq > 0 {
			m.heads[i] = newest
		} else {
			m.heads = append(m.heads[:i], m.heads[i+1:]...)
		}
		changed = true
	}
	return changed
}

func (m *headsMemory) hasConflict(h audit.Head) bool {
	for _, c := range m.conflicts {
		if c.had.Org == h.Org && c.had.Seq == h.Seq && c.had.Hash == h.Hash {
			return true
		}
	}
	return false
}

// continued is the head that p's links lead to from had, if they continue it:
// the newest one, or as far as one page goes.
func continued(had audit.Head, p api.AuditProof) (audit.Head, error) {
	switch {
	case p.Seq < had.Seq:
		return audit.Head{}, fmt.Errorf("%w: the log ends at entry %d", audit.ErrConflict, p.Seq)
	case p.After != had.Seq:
		return audit.Head{}, fmt.Errorf("%w: what is shown begins after entry %d", audit.ErrConflict, p.After)
	case p.Start != had.Hash:
		return audit.Head{}, fmt.Errorf("%w: entry %d has another hash", audit.ErrConflict, had.Seq)
	}
	links := make([]audit.Link, 0, len(p.Links))
	for _, k := range p.Links {
		links = append(links, audit.Link{Seq: k.Seq, Content: k.Content})
	}
	got, err := audit.Continues(had, links)
	if err != nil {
		return audit.Head{}, err
	}
	switch {
	case got.Seq > p.Seq:
		return audit.Head{}, fmt.Errorf("%w: the entries go past the newest one, %d", audit.ErrConflict, p.Seq)
	case got.Seq == p.Seq && got.Hash != p.Hash:
		return audit.Head{}, fmt.Errorf("%w: the entries lead to another hash of entry %d", audit.ErrConflict, p.Seq)
	case got.Seq < p.Seq && len(links) == 0:
		return audit.Head{}, fmt.Errorf("%w: entries %d to %d are not shown", audit.ErrConflict, had.Seq+1, p.Seq)
	}
	got.LogID = p.LogID
	return got, nil
}

// HeadLine is the line of org's head in the heads file of stateDir, for
// `sheerglass audit verify --head`.
func HeadLine(stateDir, org string) (string, error) {
	m, err := readHeadsFile(filepath.Join(stateDir, HeadsFile))
	if err != nil {
		return "", err
	}
	if i := m.find(org); i >= 0 {
		return m.heads[i].line(), nil
	}
	return "", fmt.Errorf("this node keeps no head of the log of organisation %q", org)
}

// witness is the agent's loop that keeps the heads.
type witness struct {
	a        *Agent
	clk      clock.Clock
	tclk     clock.Clock // times a round out
	mu       sync.Mutex
	loggedAt time.Time // when a failure was last logged
}

// runWitness starts the loop, and returns the func that stops it.
func (a *Agent) runWitness(ctx context.Context) (stop func()) {
	w := &witness{a: a, clk: a.witnessClock, tclk: a.witnessTimeoutClock}
	if w.clk == nil {
		w.clk = clock.Real
	}
	if w.tclk == nil {
		w.tclk = w.clk
	}
	spread := a.witnessRand
	if spread == nil {
		spread = func(d time.Duration) time.Duration { return rand.N(d) }
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		wait := spread(witnessEvery)
		for {
			select {
			case <-ctx.Done():
				return
			case <-w.clk.After(wait):
			}
			w.round(ctx)
			wait = witnessEvery + spread(witnessSpread)
		}
	}()
	return func() { cancel(); <-done }
}

// round asks once, timed out on the agent's clock; a failure is logged once an
// hour, and a server that doesn't know the route (older than v0.20.0) not at all.
func (w *witness) round(ctx context.Context) {
	rctx, cancel := context.WithCancel(ctx)
	timer := w.tclk.NewTimer(witnessTimeout)
	ended := make(chan struct{})
	go func() {
		select {
		case <-timer.C():
			cancel()
		case <-ended:
		}
	}()
	defer func() { close(ended); timer.Stop(); cancel() }()
	err := w.a.witnessRound(rctx, w.clk.Now())
	var ae *api.Error
	if err == nil || ctx.Err() != nil || errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if now := w.clk.Now(); w.loggedAt.IsZero() || now.Sub(w.loggedAt) >= witnessErrorEvery {
		w.loggedAt = now
		w.a.logf("sheerglass-agent: audit: keeping the heads of the audit logs: %v (said once an hour)", err)
	}
}

// witnessRound is one round: read the file, ask, check, write what changed.
func (a *Agent) witnessRound(ctx context.Context, now time.Time) error {
	path := filepath.Join(a.StateDir, HeadsFile)
	m, err := readHeadsFile(path)
	if err != nil {
		return err
	}
	r, err := a.Client.AuditWitness(ctx, a.NodeID, m.request())
	if err != nil {
		return err
	}
	if !m.take(r, now, a.logf) {
		return nil
	}
	return WriteFileAtomic(path, m.bytes())
}
