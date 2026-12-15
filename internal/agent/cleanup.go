package agent

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// Image cleanup: the cleaner removes the images SheerGlass left on this
// node. It decides in planCleanup, which has no side effect; everything it
// is unsure of it keeps. It only untags refs of SheerGlass's own, one by
// one, never by force (Runtime.UntagImage).
//
// A run fetches what it needs from the control plane first, then takes the
// work lock exclusively (only ever by trying: worklock.go), and under it
// makes local engine calls alone, each with its own timeout. A deploy, run
// or backup that starts meanwhile waits for the call under way at most: the
// pass stops before its next removal.
// The record is saved and the run reported after the lock is released.

const (
	// cleanupEvery is how often the cleaner asks for its orders, and so
	// how soon it tries again while the node is busy.
	cleanupEvery = 5 * time.Minute
	// cleanupAgain is how long after a timed run the next may start.
	cleanupAgain = time.Hour
	// cleanupBusyMax is how long a node may stay too busy to clean before
	// that is logged and a timed run is put off by cleanupAgain.
	cleanupBusyMax = time.Hour
	// cleanupWindow is how long an image stays after its last use. The
	// record moves LastUsed in steps of imageTouchStep, so that is added.
	cleanupWindow = 7*24*time.Hour + imageTouchStep
	// cleanupPassMax is how long one pass goes on starting removals under
	// the exclusive hold; what is left waits for the next run.
	cleanupPassMax = 20 * time.Second
	// cleanupLastReport bounds the report of a run the agent's stop cut
	// short.
	cleanupLastReport = 5 * time.Second
	// cleanupKeepDefault stands in for a policy without a usable keep.
	cleanupKeepDefault = 3
)

// Why a run kept an image: the keys of CleanupResult.Kept.
const (
	keptInUse        = "in_use"            // a container uses it, running or stopped
	keptNoAssignment = "no_assignment"     // the node holds no assignment to check against
	keptAssigned     = "assigned"          // the current assignment names it
	keptNotOurs      = "not_ours"          // SheerGlass neither pulled it nor deployed it here
	keptIncomplete   = "incomplete"        // an app whose history misses images used it
	keptRecent       = "recent_deployment" // one of a service's newest deployments
	keptResource     = "resource"          // a managed resource's
	keptUsed         = "used_recently"     // used within cleanupWindow
	keptUnknown      = "unknown_use"       // the record does not yet say whether it was used within cleanupWindow
	keptNoRef        = "no_own_ref"        // no tag or digest of SheerGlass's to remove
	keptRefused      = "refused"           // the engine, or the last check before the removal
	keptNextRun      = "next_run"          // the pass ended first: its time was up, or work waited
)

// cleanupInput is what planCleanup decides by.
type cleanupInput struct {
	Images  []runtime.Image // what the engine lists now
	Book    []imageRecord   // the image record
	Covered bool            // the record holds every use within cleanupWindow
	History model.CleanupPlanInput
	Current *model.Assignment // what the node holds; nil keeps everything
	Keep    int               // deployments kept per service
	Now     time.Time
}

// cleanupItem is one ref to untag, spelled as the engine lists it.
type cleanupItem struct {
	ID, Ref string
	Size    int64
}

// appKey names an app as the containers' labels did.
type appKey struct{ org, app string }

// planCleanup says which refs to untag, and counts the images it keeps by
// reason. An image goes only when it is SheerGlass's and nothing below
// keeps it; each rule stands alone, so one that misses does not open
// another's.
//
// Images are matched by ID, and refs by ParseImageRef's forms. The
// history is matched by ref alone, across every app on the node: an app's
// name in the record may be its old one. What the record knows of newest
// deployments only ever keeps more.
func planCleanup(in cleanupInput) (items []cleanupItem, kept map[string]int) {
	kept = map[string]int{}
	if in.Current == nil {
		if len(in.Images) > 0 {
			kept[keptNoAssignment] = len(in.Images)
		}
		return nil, kept
	}
	keep := in.Keep
	if keep < 1 {
		keep = cleanupKeepDefault
	}
	book := map[string]imageRecord{}
	tagOn := map[string]string{} // a tag's form -> the image the record has it on
	repos := map[string]bool{}   // every repository SheerGlass named here
	for _, r := range in.Book {
		book[r.ID] = r
		for _, ref := range r.Refs {
			p := runtime.ParseImageRef(ref)
			repos[p.Repo] = true
			if p.Tag != "" {
				tagOn[p.Tag] = r.ID
			}
		}
	}

	// Refs that keep an image, each with its reason.
	keepRefs := map[string]string{}
	keepRef := func(ref, why string) {
		p := runtime.ParseImageRef(ref)
		for _, form := range []string{p.Tag, p.Digest} {
			if form != "" && keepRefs[form] == "" {
				keepRefs[form] = why
			}
		}
	}
	for _, c := range in.Current.Containers {
		keepRef(c.Image, keptAssigned)
	}
	incomplete := map[appKey]bool{}
	for _, a := range in.History.Incomplete {
		incomplete[appKey{a.Org, a.App}] = true
	}
	named := map[string]bool{} // what the history's deployments name
	listed := map[appKey]bool{}
	for _, h := range in.History.History {
		app := appKey{h.Org, h.App}
		listed[app] = true
		for i, ref := range h.Refs {
			p := runtime.ParseImageRef(ref)
			repos[p.Repo] = true
			if p.Digest != "" {
				named[p.Digest] = true // a digest says more than the tag beside it
			} else {
				named[p.Tag] = true
			}
			switch {
			case incomplete[app]:
				keepRef(ref, keptIncomplete)
			case strings.HasPrefix(h.Service, "resource:"):
				keepRef(ref, keptResource)
			case i < keep:
				keepRef(ref, keptRecent)
			}
		}
		for _, ref := range h.Running {
			repos[runtime.ParseImageRef(ref).Repo] = true
			keepRef(ref, keptRecent)
		}
	}
	delete(repos, "")
	delete(named, "")
	newest := newestUses(in.Book, keep)

	for _, im := range in.Images {
		rec, recorded := book[im.ID]
		why := ""
		var own []string // im's refs that are SheerGlass's
		switch {
		case im.InUse:
			why = keptInUse
		case im.ID == "" || slices.ContainsFunc(in.Current.Containers, func(c model.Container) bool { return c.Image == im.ID }):
			why = keptAssigned
		default:
			why = keptBy(im, rec, keepRefs)
		}
		if why == "" {
			pulled := recorded && rec.Pulled
			byHistory := false
			recTags := map[string]bool{}
			for _, ref := range rec.Refs {
				recTags[runtime.ParseImageRef(ref).Tag] = true
			}
			delete(recTags, "") // a digest ref's
			for _, tag := range im.Tags {
				form := runtime.ParseImageRef(tag).Tag
				// A tag the record has on another image was moved here by
				// someone else.
				on := tagOn[form]
				deployed := named[form] && (on == "" || on == im.ID)
				byHistory = byHistory || deployed
				if deployed || (pulled && recTags[form]) {
					own = append(own, tag)
				}
			}
			for _, d := range im.Digests {
				p := runtime.ParseImageRef(d)
				deployed := p.Digest != "" && named[p.Digest]
				byHistory = byHistory || deployed
				// A digest only when no tag is left: see UntagImage. One
				// that the record alone knows must be of a repository
				// SheerGlass named: the engine lists other tools' too.
				if len(im.Tags) == 0 && (deployed || (pulled && slices.Contains(rec.Digests, d) && repos[p.Repo])) {
					own = append(own, d)
				}
			}
			switch {
			case !pulled && !byHistory:
				why = keptNotOurs
			case usedByIncomplete(rec, incomplete, listed):
				why = keptIncomplete
			case newest[im.ID]:
				why = keptRecent
			case recorded && (rec.LastUsed.IsZero() || in.Now.Sub(rec.LastUsed) < cleanupWindow):
				why = keptUsed
			case !in.Covered || (!recorded && len(incomplete) > 0):
				// Until the record has covered the window, a use may be
				// missing, of an image it has too (its LastUsed is then too
				// old). And which app used an image it does not have is not
				// known while one's history misses images.
				why = keptUnknown
			case len(own) == 0:
				why = keptNoRef
			}
		}
		if why != "" {
			kept[why]++
			continue
		}
		for _, ref := range own {
			items = append(items, cleanupItem{ID: im.ID, Ref: ref, Size: im.Size})
		}
	}
	return items, kept
}

// keptBy is the reason one of im's refs, the engine's or the record's, is
// among keepRefs ("" when none is).
func keptBy(im runtime.Image, rec imageRecord, keepRefs map[string]string) string {
	for _, ref := range slices.Concat(im.Tags, im.Digests, rec.Refs, rec.Digests) {
		p := runtime.ParseImageRef(ref)
		for _, form := range []string{p.Tag, p.Digest} {
			if form != "" && keepRefs[form] != "" {
				return keepRefs[form]
			}
		}
	}
	return ""
}

// usedByIncomplete says whether an app whose history misses images used the
// image rec records. While any app is incomplete, a use by an app the
// history does not list counts too: it may be that app's old name.
func usedByIncomplete(rec imageRecord, incomplete, listed map[appKey]bool) bool {
	if len(incomplete) == 0 {
		return false
	}
	return slices.ContainsFunc(rec.Uses, func(u imageUse) bool {
		app := appKey{u.Org, u.App}
		return incomplete[app] || !listed[app]
	})
}

// newestUses is the images of the newest keep deployments the record has
// for each (organisation, app, service), by when each was last applied. It
// covers what the history's refs cannot say: which image a tag that moved
// named then. A use without a deployment counts as one of its own; a run's
// counts for nothing (the window keeps its image).
func newestUses(book []imageRecord, keep int) map[string]bool {
	type group struct{ org, app, service string }
	last := map[group]map[string]time.Time{} // deployment -> its last use
	deployment := func(id string, u imageUse) string {
		if u.Deployment == "" {
			return "image " + id
		}
		return u.Deployment
	}
	each := func(f func(id string, g group, u imageUse)) {
		for _, r := range book {
			for _, u := range r.Uses {
				if u.Service != runUseService {
					f(r.ID, group{u.Org, u.App, u.Service}, u)
				}
			}
		}
	}
	each(func(id string, g group, u imageUse) {
		if last[g] == nil {
			last[g] = map[string]time.Time{}
		}
		if d := deployment(id, u); u.At.After(last[g][d]) || last[g][d].IsZero() {
			last[g][d] = u.At
		}
	})
	newest := map[group]map[string]bool{}
	for g, ds := range last {
		names := slices.SortedFunc(maps.Keys(ds), func(a, b string) int {
			if c := ds[b].Compare(ds[a]); c != 0 {
				return c
			}
			return strings.Compare(a, b)
		})
		newest[g] = map[string]bool{}
		for i, d := range names {
			// Equal times at the edge are all kept: their order is unknown.
			if i < keep || ds[d].Equal(ds[names[keep-1]]) {
				newest[g][d] = true
			}
		}
	}
	out := map[string]bool{}
	each(func(id string, g group, u imageUse) {
		if newest[g][deployment(id, u)] {
			out[id] = true
		}
	})
	return out
}

// runUseService is the Service of a run's use of an image
// (runtime.RunSpec.OnImage).
const runUseService = "run:run"

// runCleanup starts the cleaner; the returned func stops it and waits.
func (a *Agent) runCleanup(ctx context.Context) func() {
	ctx, cancel := context.WithCancel(ctx)
	clk := a.cleanupClock
	if clk == nil {
		clk = clock.Real
	}
	c := &cleaner{a: a, clk: clk, prev: clk.Now(), logged: map[string]string{}}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for c.clk.Sleep(ctx, cleanupEvery) == nil {
			c.check(ctx)
		}
	}()
	return func() { cancel(); <-done }
}

// cleaner decides when to clean up and does it, all in one goroutine. It
// never takes a.mu, a run's or the scheduler's locks, nor a shared hold.
type cleaner struct {
	a   *Agent
	clk clock.Clock
	// prev is when the orders were last read (the start, before that):
	// a cleanup time between it and now is due.
	prev time.Time
	// slot is the policy's time next was worked out from; next is when a
	// timed run is due (zero: the time is unusable).
	slot string
	next time.Time
	// busySince is when the node was first found busy, zero when the last
	// try got the lock.
	busySince time.Time
	unsent    *model.CleanupResult // a run the server has not heard of
	logged    map[string]string    // the last message logged, by subject
}

// logOnce logs msg unless it is the last thing logged about subject; ""
// forgets it.
func (c *cleaner) logOnce(subject, msg string) {
	if msg != "" && c.logged[subject] != msg {
		c.a.logf("sheerglass-agent: cleanup: %s", msg)
	}
	c.logged[subject] = msg
}

// call runs f with a context of the agent's report timeout.
func (c *cleaner) call(ctx context.Context, f func(ctx context.Context) error) error {
	if c.a.ReportTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.a.ReportTimeout)
		defer cancel()
	}
	return f(ctx)
}

// fetched logs a failed fetch of what, once until it changes, and says
// whether it worked. A server without the routes (404) means no cleanup.
func (c *cleaner) fetched(ctx context.Context, what string, err error) bool {
	if err == nil {
		c.logOnce(what, "")
		return true
	}
	c.busySince = time.Time{} // whether the node is busy is not being tried
	if ctx.Err() != nil {
		return false
	}
	var ae *api.Error
	if errors.As(err, &ae) && ae.Status == http.StatusNotFound {
		c.logOnce(what, "the server has no image cleanup for this node: nothing is cleaned up")
	} else {
		c.logOnce(what, fmt.Sprintf("read %s: %v (nothing is cleaned up; trying again in %s)", what, err, cleanupEvery))
	}
	return false
}

// check reads the orders and does what is due: a run for each pending
// "clean up now" request, or the timed run when its time has come and the
// Docker disk is over the threshold. A panic is logged, never the agent's
// end.
func (c *cleaner) check(ctx context.Context) {
	defer func() {
		if p := recover(); p != nil {
			c.logOnce("panic", fmt.Sprintf("recovered from a panic: %v", p))
		}
	}()
	// Also where nothing is applied for days: the file says the record was
	// being kept, and a save that failed is tried again.
	c.a.imageSaved(c.a.imageRecordBook().save())
	// The last run's report goes first: until the server has it, its
	// request is still pending and would run again.
	if !c.send(ctx) {
		return
	}
	now := c.clk.Now()
	var orders model.CleanupOrders
	err := c.call(ctx, func(ctx context.Context) (err error) {
		orders, err = c.a.Client.CleanupOrders(ctx, c.a.NodeID)
		return err
	})
	if !c.fetched(ctx, "the orders", err) {
		return
	}
	p := orders.Policy
	if c.next.IsZero() || p.Time != c.slot {
		c.slot, c.next = p.Time, nextSlot(c.prev, p.Time)
		if c.next.IsZero() {
			c.logOnce("time", "the cleanup time is not HH:MM: no timed cleanup")
		} else {
			c.logOnce("time", "")
		}
	}
	c.prev = now

	for _, id := range orders.Requests {
		if c.run(ctx, id, p.Keep) != ranCleanup || !c.send(ctx) {
			return
		}
	}
	if c.next.IsZero() || now.Before(c.next) {
		c.busySince = time.Time{}
		return
	}
	over, known := c.overThreshold(ctx, p.Threshold)
	if !known {
		return // still due: measured again at the next check
	}
	if !over {
		c.next, c.busySince = nextSlot(now, p.Time), time.Time{}
		return
	}
	switch c.run(ctx, "", p.Keep) {
	case ranCleanup:
		c.send(ctx)
	case gaveUpBusy:
		c.next = now.Add(cleanupAgain)
	}
}

// nextSlot is the first time after t that the clock shows hhmm in t's
// location; zero when hhmm is not HH:MM.
func nextSlot(t time.Time, hhmm string) time.Time {
	at, err := time.Parse("15:04", hhmm)
	if err != nil {
		return time.Time{}
	}
	s := time.Date(t.Year(), t.Month(), t.Day(), at.Hour(), at.Minute(), 0, 0, t.Location())
	if !s.After(t) {
		s = time.Date(t.Year(), t.Month(), t.Day()+1, at.Hour(), at.Minute(), 0, 0, t.Location())
	}
	return s
}

// overThreshold measures the Docker disk and says whether it is fuller than
// threshold percent. known is false when that cannot be told: then no timed
// run.
func (c *cleaner) overThreshold(ctx context.Context, threshold int) (over, known bool) {
	if threshold < 1 || threshold > 99 {
		c.logOnce("disk", "the cleanup threshold is not a percentage: no timed cleanup")
		return false, false
	}
	dctx, cancel := context.WithTimeout(ctx, disksTimeout)
	defer cancel()
	disks, err := c.a.Runtime.Disks(dctx)
	for _, d := range disks {
		if d.Name == "docker" && d.TotalBytes > 0 {
			c.logOnce("disk", "")
			return float64(d.UsedBytes)*100 > float64(threshold)*float64(d.TotalBytes), true
		}
	}
	if ctx.Err() == nil {
		msg := "the Docker disk cannot be measured: no timed cleanup"
		if err != nil {
			msg += ": " + err.Error()
		}
		c.logOnce("disk", msg)
	}
	return false, false
}

// What became of a run.
type cleanupOutcome int

const (
	skipped    cleanupOutcome = iota // nothing done: the history could not be read, or the agent stops
	busy                             // work holds the lock
	gaveUpBusy                       // the same, for cleanupBusyMax
	ranCleanup                       // done (well or not); its report is in unsent
)

// run does one cleanup, for request ("" for a timed one).
func (c *cleaner) run(ctx context.Context, request string, keep int) cleanupOutcome {
	a := c.a
	var hist model.CleanupPlanInput
	err := c.call(ctx, func(ctx context.Context) (err error) {
		hist, err = a.Client.CleanupImages(ctx, a.NodeID)
		return err
	})
	if !c.fetched(ctx, "the deployment history", err) {
		return skipped
	}
	// Loaded, and read again if it could not be, before the lock: no file
	// is touched under it.
	book := a.imageRecordBook()
	a.imageSaved(book.save())

	started := c.clk.Now()
	release, ok := a.work.tryExclusive()
	if !ok {
		return c.foundBusy(started)
	}
	c.busySince = time.Time{}
	res := c.pass(ctx, book, hist, keep, release)
	a.imageSaved(book.save())

	finished := c.clk.Now()
	res.RunID, res.RequestID, res.OK = newCleanupRunID(), request, res.Error == ""
	res.Started, res.Finished = started.UTC(), finished.UTC()
	c.logRun(res)
	if ctx.Err() != nil {
		// The agent stops. What was removed is still reported, once and
		// briefly, as a run of its own: a request stays pending.
		if len(res.Removed) > 0 {
			res.RequestID, res.OK, res.Error = "", true, ""
			c.unsent = &res
			sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cleanupLastReport)
			defer cancel()
			c.send(sctx)
		}
		return skipped
	}
	if !finished.Before(c.next) && !c.next.IsZero() {
		c.next = finished.Add(cleanupAgain) // a request's run counts as the timed one due
	}
	c.unsent = &res
	return ranCleanup
}

// foundBusy notes that work held the lock, and logs it each time that has
// lasted cleanupBusyMax.
func (c *cleaner) foundBusy(now time.Time) cleanupOutcome {
	if c.busySince.IsZero() {
		c.busySince = now
	}
	if now.Sub(c.busySince) < cleanupBusyMax {
		return busy
	}
	c.a.logf("sheerglass-agent: cleanup: the node has been too busy to clean up since %s (deploys, runs or backups hold it)", c.busySince.Format(time.RFC3339))
	c.busySince = time.Time{}
	return gaveUpBusy
}

// pass lists, plans and untags under the exclusive hold, and releases it on
// every path. Under the hold it makes local engine calls only, each within
// its own timeout, and stops at the first that fails: an engine in trouble
// is left alone. Before each removal it also stops if work waits for the
// lock, or if the node holds another assignment than the one planned with
// (a deploy or a rollback just came, and may name the next image). Of the
// record it takes the memory lock only.
func (c *cleaner) pass(ctx context.Context, book *imageBook, hist model.CleanupPlanInput, keep int, release func()) (res model.CleanupResult) {
	defer release()
	res.Removed, res.Kept = []model.RemovedImage{}, map[string]int{}
	defer func() {
		if p := recover(); p != nil {
			res.Error = fmt.Sprintf("recovered from a panic: %v", p)
		}
	}()
	if !book.complete() {
		res.Error = ImagesFile + " cannot be read: nothing is removed without the image record"
		return res
	}
	begun := c.clk.Now()
	images, err := c.images(ctx)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	// Never changed in place (heldAssignment): the same pointer is the same
	// assignment, and the plan checked every ref it names.
	current := c.a.heldAssignment()
	items, kept := planCleanup(cleanupInput{Images: images, Book: book.records(), Covered: book.covers(cleanupWindow), History: hist,
		Current: current, Keep: keep, Now: begun})
	res.Kept = kept
	listed := map[string]bool{}
	for _, im := range images {
		listed[im.ID] = true
	}
	// The record forgets what is gone, what this pass deletes too: if
	// another tool pulls it later, it is not SheerGlass's.
	defer func() { book.prune(listed) }()
	refused := map[string]bool{}
	defer func() {
		if len(refused) > 0 {
			res.Kept[keptRefused] = len(refused)
		}
	}()
	for i, it := range items {
		if c.clk.Now().Sub(begun) >= cleanupPassMax || c.a.work.awaited() || c.a.heldAssignment() != current {
			left := map[string]bool{}
			for _, it := range items[i:] {
				left[it.ID] = true
			}
			res.Kept[keptNextRun] = len(left)
			break
		}
		deleted, err := c.untag(ctx, it)
		if errors.Is(err, runtime.ErrImageKept) {
			refused[it.ID] = true
			continue
		}
		if err != nil {
			res.Error = err.Error()
			return res
		}
		res.Removed = append(res.Removed, model.RemovedImage{Ref: it.Ref, ID: it.ID, SizeBytes: it.Size})
		if deleted {
			res.FreedBytes += it.Size
			delete(listed, it.ID)
		}
	}
	return res
}

func (c *cleaner) images(ctx context.Context) ([]runtime.Image, error) {
	ctx, cancel := context.WithTimeout(ctx, c.a.engineWait())
	defer cancel()
	return c.a.Runtime.Images(ctx)
}

func (c *cleaner) untag(ctx context.Context, it cleanupItem) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, c.a.engineWait())
	defer cancel()
	return c.a.Runtime.UntagImage(ctx, it.ID, it.Ref)
}

// logRun logs what a run did in one line.
func (c *cleaner) logRun(r model.CleanupResult) {
	var why []string
	for _, k := range slices.Sorted(maps.Keys(r.Kept)) {
		why = append(why, fmt.Sprintf("%s %d", k, r.Kept[k]))
	}
	msg := fmt.Sprintf("removed %d image refs, freed at most %d bytes; kept: %s", len(r.Removed), r.FreedBytes, strings.Join(why, ", "))
	if r.Error != "" {
		msg += "; failed: " + r.Error
	}
	c.a.logf("sheerglass-agent: cleanup %s: %s", r.RunID, msg)
}

// send reports the last run, if the server has not heard of it, and says
// whether nothing is left to report. One the server refuses for good is
// dropped (it is in the log); any other failure is tried again at the next
// check, before anything else runs.
func (c *cleaner) send(ctx context.Context) bool {
	if c.unsent == nil {
		return true
	}
	err := c.call(ctx, func(ctx context.Context) error {
		return c.a.Client.ReportCleanup(ctx, c.a.NodeID, *c.unsent)
	})
	if err != nil && ctx.Err() != nil {
		return false
	}
	var ae *api.Error
	switch {
	case err == nil:
		c.logOnce("report", "")
	case errors.As(err, &ae) && ae.Status >= 400 && ae.Status < 500 &&
		ae.Status != http.StatusRequestTimeout && ae.Status != http.StatusTooManyRequests:
		c.logOnce("report", fmt.Sprintf("the server refused a run's report: %v", err))
	default:
		c.logOnce("report", fmt.Sprintf("report a run: %v (trying again in %s)", err, cleanupEvery))
		return false
	}
	c.unsent = nil
	return err == nil
}

func newCleanupRunID() string {
	b := make([]byte, 8)
	rand.Read(b) // never fails (crypto/rand ends the program instead)
	return "cu-" + hex.EncodeToString(b)
}
