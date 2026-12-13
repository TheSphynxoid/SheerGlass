package agent

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Log follows. A follow (api.NodeLogs with Follow set) is answered with
// one upload the agent writes as it goes: api.LogFollowHello first, then
// each line of the followed containers as it is read, rewritten as a past
// read's lines are ("<time> <service> <message>", cut at 64 KiB) and
// written whole, one at a time, from whichever container has one. The
// containers are those of the read, checked against the held assignment
// as a past read's are, the organisation included (a failing one refuses
// the whole follow); every relist interval the agent lists its containers
// again and follows any new one the read's selector admits under the
// assignment it holds then ("# following
// <name>"). A container whose stream ends is "# <name> stopped"; once it
// runs again under the same name it is followed from just after its last
// line sent (one listed but not running is followed once, then left until
// it runs). A follow with no container left stays open, writing only
// keep-alives (api.LogKeepAlive, after the keep-alive interval with nothing
// written): the server decides when it ends. It ends when the upload ends
// (the server answers or closes it) or ctx does, and ending it ends every
// engine stream of it. The agent's log and refusals name the read, the app
// and containers only, never log content.

// maxActiveLogFollows is how many log follows a node serves at once, apart
// from its past reads; more are refused.
const maxActiveLogFollows = 8

const (
	// defaultLogKeepAlive is how long a follow writes nothing before a
	// keep-alive, well under the server's 2-minute idle cut.
	defaultLogKeepAlive = 30 * time.Second
	// defaultLogRelist is how often a follow looks for new containers.
	defaultLogRelist = 10 * time.Second
)

// errFollowEnded ends a follow's writes once its upload has ended.
var errFollowEnded = errors.New("the follow ended")

// startLogFollow starts a goroutine for follow r unless it is already in
// progress. The goroutine ends when the follow does; logWG waits for it.
func (a *Agent) startLogFollow(ctx context.Context, r api.NodeLogs) {
	a.logMu.Lock()
	if a.following == nil {
		a.following = map[string]bool{}
	}
	if a.following[r.ID] {
		a.logMu.Unlock()
		return
	}
	busy := len(a.following) >= maxActiveLogFollows
	a.following[r.ID] = true
	a.logMu.Unlock()
	a.logWG.Add(1)
	go func() {
		defer a.logWG.Done()
		defer func() {
			a.logMu.Lock()
			delete(a.following, r.ID)
			a.logMu.Unlock()
		}()
		if busy {
			a.refuseLogs(ctx, followWhat(r), r.ID, fmt.Errorf("the node is already following %d log streams", maxActiveLogFollows))
			return
		}
		a.followLogs(ctx, r)
	}()
}

func followWhat(r api.NodeLogs) string { return fmt.Sprintf("log follow %s (%s)", r.ID, r.App) }

// followLogs serves follow r until its upload or ctx ends.
func (a *Agent) followLogs(ctx context.Context, r api.NodeLogs) {
	what := followWhat(r)
	if r.Org == "" {
		a.refuseLogs(ctx, what, r.ID, errors.New("the follow names no organisation"))
		return
	}
	first, err := a.followFirst(ctx, r)
	if err != nil {
		if ctx.Err() == nil {
			a.refuseLogs(ctx, what, r.ID, err)
		}
		return
	}

	fctx, cancel := context.WithCancel(ctx)
	defer cancel()
	pr, pw := io.Pipe()
	f := &logFollow{a: a, r: r, what: what, w: pw, last: time.Now(), followed: map[string]*followedContainer{}}
	uploaded := make(chan error, 1)
	go func() {
		err := a.Client.AnswerLogs(fctx, a.NodeID, r.ID, pr)
		cancel()
		pr.CloseWithError(errFollowEnded) // unblocks a write in progress
		uploaded <- err
	}()

	var wg sync.WaitGroup
	f.write(api.LogFollowHello)
	names := make([]string, 0, len(first))
	for _, o := range first {
		names = append(names, o.Name)
	}
	if len(names) == 0 {
		a.logf("sheerglass-agent: %s: following no container yet", what)
	} else {
		a.logf("sheerglass-agent: %s: following %s", what, strings.Join(names, ", "))
	}
	for _, o := range first {
		f.follow(fctx, &wg, o, false)
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		f.keepAlive(fctx)
	}()
	f.relist(fctx, &wg)
	wg.Wait()
	pw.Close()
	// A 410 is the server closing the follow because its reader left: the
	// follow's normal end.
	var gone *api.Error
	if err := <-uploaded; err != nil && ctx.Err() == nil && !(errors.As(err, &gone) && gone.Status == http.StatusGone) {
		a.logf("sheerglass-agent: %s: ended: %v", what, err)
		return
	}
	a.logf("sheerglass-agent: %s: ended", what)
}

// followFirst lists the node's containers and checks r's: each one present
// must be of r's organisation, app and service (or resource) and admitted by
// r's selector. It returns those present, in r's order. Its errors are
// refusals naming containers only; when ctx ends the error is ctx's.
func (a *Agent) followFirst(ctx context.Context, r api.NodeLogs) ([]runtime.Observed, error) {
	obs, err := a.listForLogs(ctx)
	if err != nil {
		return nil, err
	}
	byName := make(map[string]runtime.Observed, len(obs))
	for _, o := range obs {
		byName[o.Name] = o
	}
	held := a.heldAssignment()
	var present []runtime.Observed
	for _, c := range r.Containers {
		if !heldOwns(held, c.Name, r.Org, r.App, c.Service) {
			return nil, notOwned(c.Name, r.App)
		}
		o, ok := byName[c.Name]
		if !ok {
			continue // held but gone: picked up again if it comes back
		}
		if !ownedBy(o, held, r.Org, r.App, c.Service) || !followAdmits(r, held, o) {
			return nil, notOwned(c.Name, r.App)
		}
		present = append(present, o)
	}
	return present, nil
}

// listForLogs lists the node's running containers within the read timeout.
func (a *Agent) listForLogs(ctx context.Context) ([]runtime.Observed, error) {
	timeout := a.logReadTimeout
	if timeout <= 0 {
		timeout = defaultLogReadTimeout
	}
	lctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	obs, err := a.Runtime.Running(lctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errors.New("the node could not list its containers")
	}
	return obs, nil
}

// followAdmits reports whether follow r's selector admits o under the
// held assignment: a managed, non-run container held for r's organisation
// and app (ownedBy), and of r's service, or resource, or when both are
// empty of any of the app's services and resources. The service and
// resource are the held entry's, never o's own labels.
func followAdmits(r api.NodeLogs, held *model.Assignment, o runtime.Observed) bool {
	e := heldEntry(held, o.Name)
	if e == nil {
		return false
	}
	switch {
	case r.Service != "":
		return ownedBy(o, held, r.Org, r.App, r.Service)
	case r.Resource != "":
		return ownedBy(o, held, r.Org, r.App, "") && e.Labels[resolve.LabelResource] == r.Resource
	default:
		return ownedBy(o, held, r.Org, r.App, e.Labels[resolve.LabelService])
	}
}

// logFollow is one follow in progress.
type logFollow struct {
	a    *Agent
	r    api.NodeLogs
	what string

	wmu  sync.Mutex
	w    io.Writer // the upload
	werr error     // the upload's first write error; nothing is written after it
	last time.Time // last write

	mu       sync.Mutex
	followed map[string]*followedContainer // by container name
}

// followedContainer is a container a follow followed.
type followedContainer struct {
	active bool      // its engine stream is open
	last   time.Time // time of its last line sent
}

// write writes s, whole lines, to the upload.
func (f *logFollow) write(s string) {
	f.wmu.Lock()
	defer f.wmu.Unlock()
	if f.werr != nil {
		return
	}
	_, f.werr = io.WriteString(f.w, s)
	f.last = time.Now()
}

// follow starts following o unless its stream is open, from just after
// its last line sent when it was followed before. notice announces it.
func (f *logFollow) follow(ctx context.Context, wg *sync.WaitGroup, o runtime.Observed, notice bool) {
	f.mu.Lock()
	c := f.followed[o.Name]
	if c == nil {
		c = &followedContainer{}
		f.followed[o.Name] = c
	}
	if c.active {
		f.mu.Unlock()
		return
	}
	c.active = true
	since := f.r.Since
	if !c.last.IsZero() && !c.last.Before(since) {
		since = c.last.Add(time.Nanosecond)
	}
	f.mu.Unlock()

	if notice {
		f.a.logf("sheerglass-agent: %s: following %s", f.what, o.Name)
		f.write("# following " + o.Name + "\n")
	}
	label := logLabel(api.NodeLogsContainer{Name: o.Name, Service: o.Labels[resolve.LabelService]})
	wg.Add(1)
	go func() {
		defer wg.Done()
		s := newLogSink(label, since, 0)
		s.out = func(l logLine) { f.write(l.text) }
		err := f.a.Runtime.FollowLogs(ctx, o.Name, since, s)
		s.flush()
		if ctx.Err() != nil {
			return // the follow ended
		}
		if err != nil && !errors.Is(err, runtime.ErrNoContainer) {
			f.a.logf("sheerglass-agent: %s: could not follow container %s", f.what, o.Name)
		} else {
			f.a.logf("sheerglass-agent: %s: %s stopped", f.what, o.Name)
		}
		// The notice comes before the container may be followed again.
		f.write("# " + o.Name + " stopped\n")
		f.mu.Lock()
		if s.lastT.After(c.last) {
			c.last = s.lastT
		}
		c.active = false
		f.mu.Unlock()
	}()
}

// relist follows each new container the selector admits, every relist
// interval, until ctx ends.
func (f *logFollow) relist(ctx context.Context, wg *sync.WaitGroup) {
	every := f.a.logRelist
	if every <= 0 {
		every = defaultLogRelist
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		obs, err := f.a.listForLogs(ctx)
		if err != nil {
			continue // tried again at the next relist
		}
		slices.SortFunc(obs, func(x, y runtime.Observed) int { return strings.Compare(x.Name, y.Name) })
		for _, o := range obs {
			if !followAdmits(f.r, f.a.heldAssignment(), o) {
				continue
			}
			// The list holds containers that are not running too (exited,
			// created, between restarts), whose engine stream ends at once:
			// one followed before is followed again only once it runs, so
			// its notices do not repeat at every relist.
			if o.State != runtime.StateRunning && f.seen(o.Name) {
				continue
			}
			f.follow(ctx, wg, o, true)
		}
	}
}

// seen reports whether the follow has followed container name.
func (f *logFollow) seen(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.followed[name] != nil
}

// keepAlive writes a keep-alive whenever nothing was written for the
// keep-alive interval, until ctx ends.
func (f *logFollow) keepAlive(ctx context.Context) {
	every := f.a.logKeepAlive
	if every <= 0 {
		every = defaultLogKeepAlive
	}
	t := time.NewTimer(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		f.wmu.Lock()
		wait := every - time.Since(f.last)
		f.wmu.Unlock()
		if wait <= 0 {
			f.write(api.LogKeepAlive)
			wait = every
		}
		t.Reset(wait)
	}
}
