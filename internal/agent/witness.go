package agent

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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
	// witnessUnsignedFor is how long a log that the node holds a head of may
	// be shown as not signed yet (no log id) before that is a conflict: a
	// server makes its first key a quarter of an hour after a start that found
	// none, and tries again every quarter of an hour.
	witnessUnsignedFor = time.Hour
)

// The marks of the lines of a conflict: the head the node had, and the newest
// one the server showed then, which doesn't continue it.
const (
	conflictHad     = "conflict had "
	conflictRefused = "conflict refused "
)

// unsignedMark starts the line that says since when a log the node holds a
// head of has been shown as not signed yet: "unsigned-since <org> <time>". It
// is kept in the file so that a restart of the agent doesn't start the hour
// again. An agent older than it keeps the line as it is.
const unsignedMark = "unsigned-since "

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
	// unsigned is since when each log the node holds a head of has been
	// shown as not signed yet, by organisation.
	unsigned map[string]time.Time
	other    []string // lines it can't read, kept as they are
	damaged  int      // of them, lines of a head or a conflict
}

// errHeadsUnreadable is a heads file that can't be used as it is: it is set
// aside, and kept.
var errHeadsUnreadable = errors.New("the heads file can't be read")

func readHeadsFile(path string) (*headsMemory, error) {
	m := &headsMemory{}
	f, err := openHeads(path)
	if errors.Is(err, os.ErrNotExist) {
		return m, nil
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errHeadsUnreadable, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: it is no regular file", errHeadsUnreadable)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxHeadsFile+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errHeadsUnreadable, err)
	}
	if len(b) > maxHeadsFile {
		return nil, fmt.Errorf("%w: it is larger than %d bytes", errHeadsUnreadable, maxHeadsFile)
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 4096), maxHeadsFile)
	for sc.Scan() {
		line := sc.Text()
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rest, ok := strings.CutPrefix(line, unsignedMark); ok {
			org, at, _ := strings.Cut(rest, " ")
			t, err := time.Parse(time.RFC3339, at)
			if err != nil || !witnessOrg.MatchString(org) {
				m.other = append(m.other, line)
				m.damaged++
				continue
			}
			if m.unsigned == nil {
				m.unsigned = map[string]time.Time{}
			}
			m.unsigned[org] = t.UTC()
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
			if mark != "" || strings.HasPrefix(line, "sheerglass-audit-head") {
				m.damaged++
			}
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
	for _, org := range slices.Sorted(maps.Keys(m.unsigned)) {
		b.WriteString(unsignedMark + org + " " + m.unsigned[org].UTC().Format(time.RFC3339) + "\n")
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
	// The first ones and the newest ones: a new conflict is told, however many
	// harmless ones came before.
	sent := m.conflicts
	if half := maxSentConflicts / 2; len(sent) > maxSentConflicts {
		sent = append(slices.Clone(sent[:half]), sent[len(sent)-half:]...)
	}
	for _, c := range sent {
		r.Conflicts = append(r.Conflicts, api.AuditWitnessConflict{Org: c.had.Org, Seq: c.had.Seq, Hash: c.had.Hash})
	}
	return r
}

// take checks each log of an answer against the head the node had, and keeps
// what follows; a log that doesn't continue it is a conflict. It reports whether
// the memory changed.
func (m *headsMemory) take(r *api.AuditWitnessResponse, now time.Time, logf func(string, ...any), notes *witnessNotes) bool {
	changed := false
	stillUnsigned := map[string]bool{}
	for _, p := range r.Logs {
		if !witnessOrg.MatchString(p.Org) {
			continue // not a log the file can name
		}
		i := m.find(p.Org)
		if i >= 0 && p.LogID == "" {
			// Not signed yet: a start after a rollback or a restore. The head
			// is kept, and compared once the log is signed; only a log that
			// stays unsigned is a conflict. Since when is kept in the file, so
			// that a restart of the agent doesn't start the hour again.
			since, first := m.unsignedSince(p.Org, now)
			changed = changed || first
			// The earlier of the file's time and the one this process
			// kept: a file that can't be written ends the hour too.
			since = notes.unsignedStart(p.Org, since, now)
			stillUnsigned[p.Org] = true
			had := m.heads[i]
			switch {
			case now.Sub(since) < witnessUnsignedFor:
				if notes.once("unsigned/" + p.Org) {
					logf("sheerglass-agent: audit: the server says that the log of organisation %s isn't signed yet (a start after a rollback or a restore does that); "+
						"this node keeps its head of entry %d and compares it once the log is signed", p.Org, had.Seq)
				}
			case !m.hasConflict(had.Head):
				logf("sheerglass-agent: ERROR: audit: the log of organisation %s still isn't signed, %s after the server first said so; it can't be compared with entry %d that this node saw. "+
					"The head is kept in %s, and the server is told", p.Org, now.Sub(since).Round(time.Minute), had.Seq, HeadsFile)
				changed = m.addConflict(headConflict{had: had}, logf) || changed
			}
			continue
		}
		_, wasUnsigned := m.unsigned[p.Org]
		notes.forgetUnsigned(p.Org)
		if wasUnsigned {
			delete(m.unsigned, p.Org)
			notes.forget("unsigned/" + p.Org)
			changed = true
		}
		uncomparable := p.LogID == "" || !audit.IsHash(p.LogID) || p.Seq < 0 || p.Seq > 0 && !audit.IsHash(p.Hash)
		if i < 0 {
			if !uncomparable && p.Seq > 0 && len(m.heads) < maxHeads {
				// The first sight: taken as it is.
				m.heads = append(m.heads, heldHead{audit.Head{LogID: p.LogID, Org: p.Org, Seq: p.Seq, Hash: p.Hash}, now})
				changed = true
			}
			continue // nothing held: not signed yet, or nothing to keep
		}
		had := m.heads[i]
		if uncomparable {
			// With a head held, an answer that can't be compared with it is
			// as good as one that doesn't continue it.
			if !m.hasConflict(had.Head) {
				logf("sheerglass-agent: ERROR: audit: the log of organisation %s is shown in a form that can't be compared with entry %d that this node saw. "+
					"The head is kept in %s, and the server is told", p.Org, had.Seq, HeadsFile)
				changed = m.addConflict(headConflict{had: had}, logf) || changed
			}
			continue
		}
		newest := heldHead{audit.Head{LogID: p.LogID, Org: p.Org, Seq: p.Seq, Hash: p.Hash}, now}
		got, err := continued(had.Head, p)
		if err == nil {
			if got.Seq != had.Seq || got.LogID != had.LogID {
				switch {
				case got.LogID != had.LogID && wasUnsigned:
					// The entries since the node's head were pinned by
					// no node while the log was unsigned: worth a look.
					logf("sheerglass-agent: WARNING: audit: the log of organisation %s is signed again, with another log id, after it wasn't signed for a while; "+
						"it continues entry %d that this node saw, but nothing outside the server vouches for the entries since. A restore or a rollback does that; "+
						"if none was made, check the log (`sheerglass audit verify`)", p.Org, had.Seq)
				case got.LogID != had.LogID:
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
			m.addConflict(c, logf)
		}
		// The node follows the log as it is now, and remembers what it was.
		if p.Seq > 0 {
			m.heads[i] = newest
		} else {
			m.heads = append(m.heads[:i], m.heads[i+1:]...)
		}
		changed = true
	}
	// A mark of a log that this answer doesn't show unsigned with a head
	// held goes: one that comes back unsigned later starts its hour again.
	for _, org := range slices.Sorted(maps.Keys(m.unsigned)) {
		if !stillUnsigned[org] {
			delete(m.unsigned, org)
			notes.forgetUnsigned(org)
			notes.forget("unsigned/" + org)
			changed = true
		}
	}
	return changed
}

// addConflict keeps c, unless the file holds as many as it keeps: the first
// ones stay. It reports whether c was kept.
func (m *headsMemory) addConflict(c headConflict, logf func(string, ...any)) bool {
	if len(m.conflicts) >= maxHeadConflicts {
		logf("sheerglass-agent: audit: %s holds %d conflicts already, the first ones; this one is not kept", HeadsFile, maxHeadConflicts)
		return false
	}
	m.conflicts = append(m.conflicts, c)
	return true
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
	// failingSince is when the rounds began to fail ("" while they work), and
	// escalated whether that was said as an ERROR.
	failingSince time.Time
	escalated    bool
}

// witnessFailingFor is how long rounds may fail, while the node holds heads,
// before an ERROR says that it can't tell whether the logs were changed.
const witnessFailingFor = 24 * time.Hour

// witnessNotes is what the agent said once about its heads, in memory.
type witnessNotes struct {
	mu   sync.Mutex
	said map[string]bool
	// unsigned is since when this process has seen each log unsigned: the
	// bound of the hour when the heads file can't be written.
	unsigned map[string]time.Time
}

// unsignedStart is the earlier of since (the file's) and the time this
// process first saw org's log unsigned, which it keeps. A kept time after now
// (the clock was set back) counts as since.
func (n *witnessNotes) unsignedStart(org string, since, now time.Time) time.Time {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.unsigned == nil {
		n.unsigned = map[string]time.Time{}
	}
	kept, ok := n.unsigned[org]
	if !ok || kept.After(now) || since.Before(kept) {
		n.unsigned[org] = since
		return since
	}
	return kept
}

// forgetUnsigned drops what unsignedStart kept of org.
func (n *witnessNotes) forgetUnsigned(org string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.unsigned, org)
}

// unsignedSince is when org's log was first shown as not signed yet, since it
// was last shown signed; first is true when that is now. A time after now (the
// clock was set back) counts as now.
func (m *headsMemory) unsignedSince(org string, now time.Time) (since time.Time, first bool) {
	if t, ok := m.unsigned[org]; ok && !t.After(now) {
		return t, false
	}
	if m.unsigned == nil {
		m.unsigned = map[string]time.Time{}
	}
	m.unsigned[org] = now.UTC().Truncate(time.Second)
	return m.unsigned[org], true
}

// once reports whether key wasn't said yet, and marks it said.
func (n *witnessNotes) once(key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.said[key] {
		return false
	}
	if n.said == nil {
		n.said = map[string]bool{}
	}
	n.said[key] = true
	return true
}

func (n *witnessNotes) forget(key string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.said, key)
}

// witnessErrText is a failed round for the journal: never the text that the
// server, or a proxy in front of it, answered.
func witnessErrText(err error) string {
	var ae *api.Error
	switch {
	case errors.As(err, &ae):
		return fmt.Sprintf("the server answered %d", ae.Status)
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	}
	s := err.Error()
	return strconv.Quote(s[:min(len(s), 300)])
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
	w.mu.Lock()
	defer w.mu.Unlock()
	if err == nil || ctx.Err() != nil {
		w.failingSince, w.escalated = time.Time{}, false
		return
	}
	held := false
	if m, rerr := readHeadsFile(filepath.Join(w.a.StateDir, HeadsFile)); rerr == nil {
		held = len(m.heads) > 0
	}
	var ae *api.Error
	if !held && errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		return // a server older than v0.20.0, and nothing to compare yet
	}
	now := w.clk.Now()
	if w.failingSince.IsZero() {
		w.failingSince = now
	}
	if held && !w.escalated && now.Sub(w.failingSince) >= witnessFailingFor {
		w.escalated, w.loggedAt = true, now
		w.a.logf("sheerglass-agent: ERROR: audit: the heads of the audit logs could not be compared for a day (%s): "+
			"this node can't tell whether the logs it saw were changed since", witnessErrText(err))
		return
	}
	if w.loggedAt.IsZero() || now.Sub(w.loggedAt) >= witnessErrorEvery {
		w.loggedAt = now
		w.a.logf("sheerglass-agent: audit: keeping the heads of the audit logs: %s (said once an hour)", witnessErrText(err))
	}
}

// witnessRound is one round: read the file, ask, check, write what changed.
func (a *Agent) witnessRound(ctx context.Context, now time.Time) error {
	path := filepath.Join(a.StateDir, HeadsFile)
	m, err := readHeadsFile(path)
	if errors.Is(err, errHeadsUnreadable) {
		// Kept as evidence; the node keeps heads again from here on.
		aside := path + ".unreadable-" + now.UTC().Format("20060102T150405Z")
		if rerr := os.Rename(path, aside); rerr != nil {
			return fmt.Errorf("%w; setting it aside: %w", err, rerr)
		}
		syncDir(a.StateDir)
		a.logf("sheerglass-agent: ERROR: audit: %v; it is set aside as %s and kept, and this node keeps heads again from now on: "+
			"what it held before is in that file", err, filepath.Base(aside))
		m = &headsMemory{}
	} else if err != nil {
		return err
	}
	if m.damaged > 0 && a.witnessNotes.once("damaged") {
		a.logf("sheerglass-agent: audit: %d line(s) of a head, a conflict or a log not signed yet in %s can't be read; they are kept as they are, "+
			"and a log whose head line can't be read is taken as new from the next answer", m.damaged, HeadsFile)
	}
	r, err := a.Client.AuditWitness(ctx, a.NodeID, m.request())
	if err != nil {
		return err
	}
	changed := m.take(r, now, a.logf, &a.witnessNotes)
	shown := map[string]bool{}
	for _, p := range r.Logs {
		shown[p.Org] = true
	}
	for _, h := range m.heads {
		if shown[h.Org] {
			a.witnessNotes.forget("unshown/" + h.Org)
		} else if a.witnessNotes.once("unshown/" + h.Org) {
			a.logf("sheerglass-agent: audit: the server no longer shows the log of organisation %s to this node; it keeps its last head of it (entry %d)", h.Org, h.Seq)
		}
	}
	if !changed {
		return nil
	}
	if a.writeHeads != nil {
		return a.writeHeads(path, m.bytes())
	}
	return WriteFileAtomic(path, m.bytes())
}
