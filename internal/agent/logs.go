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
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Log reads. The control plane hands out reads with the node's runs (a
// follow, Follow set, is served by logfollow.go). For each one the agent
// checks that every named container is one the assignment it holds gives
// the read's organisation, app and service, or one of the app's resources
// when the read names no service (from the held entry's labels, never from
// the read nor from the running container's: on a node several
// organisations share, the assignment says whose a container is), and that
// the container running under that name is a managed, non-run one. A name
// the held assignment does not give the read's organisation and app (one
// it does not hold, another organisation's, another app's) is refused with
// the one text, whether or not such a container runs. It then reads each
// from Since (and before Until when set), rewrites each line to
// "<time> <service> <message>" (a resource's container name in place of the
// service), merges the containers by time and keeps the newest whole lines
// within the read's max, clamped to api.MaxLogsRead. The answer is held in
// memory, roughly two to three times that clamped max per read (the merged
// lines, the container being read, and their merge), and sent in one
// upload. The listing and the reading must end within the read timeout;
// the upload need not. The agent's log and its refusals name reads, apps
// and containers only, never log content.

// maxActiveLogReads is how many log reads a node serves at once; more are
// refused (the owner may try again).
const maxActiveLogReads = 4

// defaultLogReadTimeout bounds a read's engine calls (listing, then reading
// every container). The server waits a minute for an answer to start
// (defaultLogsWait, which is defaultCopyWait, in internal/api) and the
// agent starts its answer only once everything is read and merged, so this
// stays a little under that. The upload has no such short bound.
const defaultLogReadTimeout = 50 * time.Second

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
		if r.Follow {
			a.startLogFollow(ctx, r)
			continue
		}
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

// heldEntry is held's container that name is (its Name, or its PriorName
// while a rename is pending or was held back), nil when held has none or
// more than one entry claims the name (then no read may reach it).
func heldEntry(held *model.Assignment, name string) *model.Container {
	if held == nil || name == "" {
		return nil
	}
	var found *model.Container
	for i := range held.Containers {
		c := &held.Containers[i]
		if c.Name != name && c.PriorName != name {
			continue
		}
		if found != nil {
			return nil
		}
		found = c
	}
	return found
}

// heldOwns reports whether held gives container name to org's app: a
// managed, non-run entry labelled with org and app and with service, or,
// when service is "", with a resource and no service. The platform's
// containers, and a read naming no organisation or app, are owned by none.
func heldOwns(held *model.Assignment, name, org, app, service string) bool {
	if org == "" || app == "" || app == resolve.PlatformApp {
		return false
	}
	e := heldEntry(held, name)
	if e == nil {
		return false
	}
	l := e.Labels
	if l[resolve.LabelManaged] != "true" || l[resolve.LabelOrg] != org || l[resolve.LabelApp] != app {
		return false
	}
	if _, isRun := l[resolve.LabelRun]; isRun {
		return false
	}
	if service == "" {
		_, hasService := l[resolve.LabelService]
		return l[resolve.LabelResource] != "" && !hasService
	}
	return l[resolve.LabelService] == service
}

// ownedBy reports whether running container o is org's app's service's
// (or, when service is "", one of the app's resources'): held gives its
// name to them (heldOwns), and o is a managed container, not a run. Its
// own organisation, app and service labels are not read: the assignment
// decides.
func ownedBy(o runtime.Observed, held *model.Assignment, org, app, service string) bool {
	if o.Labels[resolve.LabelManaged] != "true" {
		return false
	}
	if _, isRun := o.Labels[resolve.LabelRun]; isRun {
		return false
	}
	return heldOwns(held, o.Name, org, app, service)
}

// notOwned is the refusal of a read naming container name that is not
// app's: the same whether the node holds no such container, holds it for
// another organisation or app, or runs something else under the name.
func notOwned(name, app string) error {
	return fmt.Errorf("container %s is not one of %s's", name, app)
}

// answerLogs answers read r, or refuses it with refusal when that is set.
func (a *Agent) answerLogs(ctx context.Context, r api.NodeLogs, refusal error) {
	what := fmt.Sprintf("log read %s (%s)", r.ID, r.App)
	refuse := func(why error) { a.refuseLogs(ctx, what, r.ID, why) }
	if refusal != nil {
		refuse(refusal)
		return
	}
	if r.Org == "" {
		refuse(errors.New("the read names no organisation"))
		return
	}
	if r.Max <= 0 {
		refuse(errors.New("the read has no max"))
		return
	}
	all, cut, err := a.readLogs(ctx, r)
	if err != nil {
		if ctx.Err() == nil {
			refuse(err)
		}
		return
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

// refuseLogs refuses read (or follow) id, named what in the agent's log,
// with why: a short reason naming containers only.
func (a *Agent) refuseLogs(ctx context.Context, what, id string, why error) {
	a.logf("sheerglass-agent: %s: refused: %v", what, why)
	if err := a.Client.RefuseLogs(ctx, a.NodeID, id, why.Error()); err != nil && ctx.Err() == nil {
		a.logf("sheerglass-agent: %s: answer: %v", what, err)
	}
}

// errLogReadTooLong refuses a read whose engine calls outlast the read
// timeout.
var errLogReadTooLong = errors.New("the read took too long")

// readLogs checks and reads r's containers within the read timeout and
// returns their merged lines and whether any were cut. Its errors are
// refusals naming containers only; when ctx ends the error is ctx's.
func (a *Agent) readLogs(ctx context.Context, r api.NodeLogs) (all []logLine, cut bool, err error) {
	timeout := a.logReadTimeout
	if timeout <= 0 {
		timeout = defaultLogReadTimeout
	}
	rctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	// tooLong turns an error caused by the timeout into the fixed refusal.
	tooLong := func(e error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if rctx.Err() != nil {
			return errLogReadTooLong
		}
		return e
	}
	obs, err := a.Runtime.Running(rctx)
	if err != nil {
		return nil, false, tooLong(errors.New("the node could not list its containers"))
	}
	byName := make(map[string]runtime.Observed, len(obs))
	for _, o := range obs {
		byName[o.Name] = o
	}
	// Check every container before reading any: first against the held
	// assignment, so a name the node does not give the read is refused the
	// same whether or not something runs under it.
	held := a.heldAssignment()
	var present []api.NodeLogsContainer
	for _, c := range r.Containers {
		if !heldOwns(held, c.Name, r.Org, r.App, c.Service) {
			return nil, false, notOwned(c.Name, r.App)
		}
		o, ok := byName[c.Name]
		if !ok {
			continue // held but gone: skipped
		}
		if !ownedBy(o, held, r.Org, r.App, c.Service) {
			return nil, false, notOwned(c.Name, r.App)
		}
		present = append(present, c)
	}
	// The server is trusted no further than the most one read may carry.
	// (A Max of 0 or less was refused before.)
	max := min(r.Max, api.MaxLogsRead)
	for _, c := range present {
		s := newLogSink(logLabel(c), r.Since, max)
		s.until = r.Until
		err := a.Runtime.ContainerLogs(rctx, c.Name, r.Since, s)
		s.flush()
		if errors.Is(err, runtime.ErrNoContainer) {
			continue // gone since it was listed
		}
		if err != nil {
			return nil, false, tooLong(fmt.Errorf("the node could not read the logs of container %s", c.Name))
		}
		if rctx.Err() != nil {
			return nil, false, tooLong(errLogReadTooLong)
		}
		var dropped bool
		all, dropped = mergeTrim(all, s.q, max)
		cut = cut || s.dropped || dropped
	}
	return all, cut, nil
}

// logLabel is the field c's lines carry in place of a service: its service,
// or for a resource its container name, as the store's lines do when a
// line has no service. It is never empty.
func logLabel(c api.NodeLogsContainer) string {
	if c.Service == "" {
		return c.Name
	}
	return c.Service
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
	clear(merged[:drop]) // let the dropped strings go with the backing array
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
	until   time.Time // when set, lines at or after it are dropped
	max     int64
	// out, when set, takes each line as it is read instead of the queue
	// (a follow's); max does not apply.
	out func(logLine)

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
	if !s.until.IsZero() && !t.Before(s.until) {
		return // the follow sends it; a line without a time goes with the one before it
	}
	msg = strings.ToValidUTF8(msg, "�")
	if len(msg) > maxLogMessage {
		msg = msg[:maxLogMessage]
		for len(msg) > 0 && !utf8.ValidString(msg) {
			msg = msg[:len(msg)-1]
		}
	}
	text := ts + " " + s.service + " " + msg + "\n"
	if s.out != nil {
		s.out(logLine{t: t, text: text})
		return
	}
	if int64(len(text)) > s.max {
		s.dropped = true // a line over the max is not sent
		return
	}
	s.q = append(s.q, logLine{t: t, text: text})
	s.size += int64(len(text))
	for s.size > s.max {
		s.size -= int64(len(s.q[0].text))
		s.q[0] = logLine{} // let the dropped string go with the backing array
		s.q = s.q[1:]
		s.dropped = true
	}
}
