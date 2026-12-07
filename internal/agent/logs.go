package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Log reads. The control plane hands out reads with the node's runs. For
// each one the agent checks that every named container is a managed,
// non-run container of the read's app and service (from the engine's own
// labels, never from the read), reads each from Since, rewrites each line
// to "<time> <service> <message>", merges the containers by time and keeps
// the newest whole lines within Max. The answer is held in memory (at most
// Max bytes per container while reading, Max bytes when merged) and sent in
// one upload. The agent's log and its refusals name reads, apps and
// containers only, never log content.

// maxActiveLogReads is how many log reads a node serves at once; more are
// refused (the owner may try again).
const maxActiveLogReads = 4

const (
	// maxLogMessage is the longest message of one line sent; the rest of a
	// longer line is dropped.
	maxLogMessage = 64 << 10
	// maxLogRaw bounds what is held of one raw line from the engine: the
	// message plus room for the engine's timestamp.
	maxLogRaw = maxLogMessage + 64
	// logCutMarker starts an answer from which older lines were dropped.
	logCutMarker = "# older lines were cut at the size limit\n"
)

// startLogReads starts a goroutine for each read not already in progress.
// It runs on the poll loop's goroutine; each goroutine ends when its read
// is answered or ctx ends, and logWG waits for them.
func (a *Agent) startLogReads(ctx context.Context, rs []api.NodeLogs) {
	for _, r := range rs {
		a.logMu.Lock()
		if a.logging == nil {
			a.logging = map[string]bool{}
		}
		if a.logging[r.ID] {
			a.logMu.Unlock()
			continue
		}
		busy := len(a.logging) >= maxActiveLogReads
		a.logging[r.ID] = true
		a.logMu.Unlock()
		a.logWG.Add(1)
		go func() {
			defer a.logWG.Done()
			defer func() {
				a.logMu.Lock()
				delete(a.logging, r.ID)
				a.logMu.Unlock()
			}()
			var refusal error
			if busy {
				refusal = fmt.Errorf("the node is already serving %d log reads; try again shortly", maxActiveLogReads)
			}
			a.answerLogs(ctx, r, refusal)
		}()
	}
}

// ownedBy reports whether o is a managed, non-run container of app's
// service.
func ownedBy(o runtime.Observed, app, service string) bool {
	if app == "" || app == resolve.PlatformApp || service == "" {
		return false
	}
	l := o.Labels
	if l[resolve.LabelManaged] != "true" || l[resolve.LabelApp] != app || l[resolve.LabelService] != service {
		return false
	}
	_, isRun := l[resolve.LabelRun]
	return !isRun
}

// answerLogs answers read r, or refuses it with refusal when that is set.
func (a *Agent) answerLogs(ctx context.Context, r api.NodeLogs, refusal error) {
	what := fmt.Sprintf("log read %s (%s)", r.ID, r.App)
	refuse := func(why error) {
		a.logf("sheerglass-agent: %s: refused: %v", what, why)
		if err := a.Client.RefuseLogs(ctx, a.NodeID, r.ID, why.Error()); err != nil && ctx.Err() == nil {
			a.logf("sheerglass-agent: %s: answer: %v", what, err)
		}
	}
	if refusal != nil {
		refuse(refusal)
		return
	}
	if r.Max <= 0 {
		refuse(errors.New("the read has no max"))
		return
	}
	obs, err := a.Runtime.Running(ctx)
	if err != nil {
		refuse(errors.New("the node could not list its containers"))
		return
	}
	byName := make(map[string]runtime.Observed, len(obs))
	for _, o := range obs {
		byName[o.Name] = o
	}
	// Check every container before reading any.
	var present []api.NodeLogsContainer
	for _, c := range r.Containers {
		o, ok := byName[c.Name]
		if !ok {
			continue // gone: skipped
		}
		if !ownedBy(o, r.App, c.Service) {
			refuse(fmt.Errorf("container %s is not one of %s's", c.Name, r.App))
			return
		}
		present = append(present, c)
	}
	// The server is trusted no further than the most one read may carry.
	// (A Max of 0 or less was refused above.)
	max := min(r.Max, api.MaxLogsRead)
	var all []logLine
	cut := false
	for _, c := range present {
		s := newLogSink(c.Service, r.Since, max)
		err := a.Runtime.ContainerLogs(ctx, c.Name, r.Since, s)
		s.flush()
		if errors.Is(err, runtime.ErrNoContainer) {
			continue // gone since it was listed
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			refuse(fmt.Errorf("the node could not read the logs of container %s", c.Name))
			return
		}
		var dropped bool
		all, dropped = mergeTrim(all, s.q, max)
		cut = cut || s.dropped || dropped
	}
	var body bytes.Buffer
	if cut {
		body.WriteString(logCutMarker)
	}
	for _, l := range all {
		body.WriteString(l.text)
	}
	n := body.Len()
	if err := a.Client.AnswerLogs(ctx, a.NodeID, r.ID, &body); err != nil {
		if ctx.Err() == nil {
			a.logf("sheerglass-agent: %s: not sent: %v", what, err)
		}
		return
	}
	a.logf("sheerglass-agent: %s: sent (%d bytes)", what, n)
}

// mergeTrim merges add into acc by time and keeps the newest lines within
// max bytes, so a read holds about two containers' worth whatever their
// number. The sort is stable: equal times keep acc's lines first, then
// add's, and a line without a time (which took the time of the line before
// it) stays after that line. dropped reports lines cut from the front.
func mergeTrim(acc, add []logLine, max int64) (merged []logLine, dropped bool) {
	merged = append(acc, add...)
	sort.SliceStable(merged, func(i, j int) bool { return merged[i].t.Before(merged[j].t) })
	var size int64
	for _, l := range merged {
		size += int64(len(l.text))
	}
	drop := 0
	for size > max && drop < len(merged) {
		size -= int64(len(merged[drop].text))
		drop++
	}
	return merged[drop:], drop > 0
}

// logLine is one rewritten line, newline included, and its time.
type logLine struct {
	t    time.Time
	text string
}

// logSink is the writer ContainerLogs writes one container's lines to. It
// rewrites each line and keeps the newest lines within max bytes.
type logSink struct {
	service string
	since   time.Time
	max     int64

	q       []logLine
	size    int64
	dropped bool // a line was dropped for size

	pend []byte // the line being read
	over bool   // pend reached maxLogRaw; the rest of the line is ignored

	lastT  time.Time // time of the last line with one
	lastTS string
}

func newLogSink(service string, since time.Time, max int64) *logSink {
	service = strings.Map(func(r rune) rune {
		if r <= ' ' || r == 0x7f {
			return '_'
		}
		return r
	}, service)
	return &logSink{service: service, since: since, max: max, lastTS: time.Time{}.Format(time.RFC3339Nano)}
}

// Write takes the engine's lines; it never fails.
func (s *logSink) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !s.over {
			room := maxLogRaw - len(s.pend)
			if len(chunk) > room {
				chunk, s.over = chunk[:room], true
			}
			s.pend = append(s.pend, chunk...)
		}
		if i < 0 {
			break
		}
		s.flush()
		p = p[i+1:]
	}
	return n, nil
}

// flush ends the line being read, if any.
func (s *logSink) flush() {
	raw := bytes.TrimSuffix(s.pend, []byte("\r"))
	s.over = false
	defer func() { s.pend = s.pend[:0] }()
	if len(raw) == 0 {
		return
	}
	field, msg, _ := strings.Cut(string(raw), " ")
	t, err := time.Parse(time.RFC3339Nano, field)
	ts := field
	if err != nil {
		// No time: the line stays after the one before it, whole.
		t, ts, msg = s.lastT, s.lastTS, string(raw)
	} else {
		if !s.since.IsZero() && t.Before(s.since) {
			return // the engine counts Since in whole seconds
		}
		s.lastT, s.lastTS = t, field
	}
	msg = strings.ToValidUTF8(msg, "�")
	if len(msg) > maxLogMessage {
		msg = msg[:maxLogMessage]
		for len(msg) > 0 && !utf8.ValidString(msg) {
			msg = msg[:len(msg)-1]
		}
	}
	text := ts + " " + s.service + " " + msg + "\n"
	if int64(len(text)) > s.max {
		s.dropped = true // a line over the max is not sent
		return
	}
	s.q = append(s.q, logLine{t: t, text: text})
	s.size += int64(len(text))
	for s.size > s.max {
		s.size -= int64(len(s.q[0].text))
		s.q = s.q[1:]
		s.dropped = true
	}
}
