package docker

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// An apply never waits for a registry. It takes, for each organisation's
// use of an image, what the node knows now (imageReady): the image is on
// the node and the organisation may use it (it owns the node's login, or
// its access was shown), or it is not yet. What is not yet is a job, made
// beside the apply (imageJobs): a pull, or a check of the organisation's
// access to an image the node has, with that organisation's own login.
// Meanwhile the app waits, held back as it was (heldApps.wait), and its
// deploy stays open. When a job ends, Wake fires and the agent applies
// again: the app is applied, or fails with the job's reason.
//
// Every organisation's use is checked for that organisation, whatever
// another's came to: a container is held unless its own organisation's use
// passed. A job takes the organisations of one image in turn; one given up
// (no answer in time) ends the job, and the others get a job of their own.
//
// Jobs share PullParallel slots (dispatch): an organisation at most its
// share of them while others wait, an app never all of them, and one alone
// while another app's job waits; a job counts for whichever of those that
// asked for its image may start it. So one app's images that never come
// never hold another's for longer than one pull. A job that
// failed is not made again for the same deployments until jobRetry has
// passed, nor, given up, until its app's back-off ends (pullmemo.go).

// PullParallel is how many jobs (pulls, access checks) run at once.
const PullParallel = 3

// jobRetry is how long a job that failed (not given up) answers for the
// same deployments before it is made again.
const jobRetry = pullBackoffMin

// waitingImage is the reason of a container whose image is being had.
const waitingImage = "the image %s is being pulled"

// imageJobs is the jobs of the driver.
type imageJobs struct {
	mu      sync.Mutex
	byRef   map[string]*imageJob // queued or running, by ref
	queue   []*imageJob
	running map[string]int // running jobs, by the organisation they count for
	// runningApp is the running jobs by the app they count for (pullKey).
	runningApp map[string]int
	nrun       int
	// ended is how each use's last job failed, for a while (jobEnd).
	ended map[imageOrg]jobEnd
	// pulled is the image each ref's job pulled, until an apply reports
	// it: an apply marks Pulled only the image of that id.
	pulled map[string]pulledImage
	// wakeTime is when Wake fires next for a wait that ends (wakeAt), and
	// wakeStop ends its timer.
	wakeTime time.Time
	wakeStop chan struct{}
	wake     chan struct{}
}

// imageJob is one image's job, for its organisations in turn.
type imageJob struct {
	ref     string
	owner   string // whose slots it takes, once started (dispatch)
	app     string // the app of owner's it counts for
	orgs    []string
	apps    map[string][]string        // by organisation: the apps it is for (pullKey)
	deploys map[string]map[string]bool // by organisation: their deployments
	started bool
}

// pulledImage is an image a job pulled, and when.
type pulledImage struct {
	id string
	at time.Time
}

// jobEnd is a use's job that failed: why, for which deployments, until
// when it answers.
type jobEnd struct {
	err     error
	deploys map[string]bool
	until   time.Time
	span    time.Duration // until, from when it ended
}

// jobs is d's jobs, made on first use.
func (d *Driver) jobs() *imageJobs {
	d.jobsOnce.Do(func() {
		d.imageJobs = &imageJobs{byRef: map[string]*imageJob{}, running: map[string]int{}, runningApp: map[string]int{},
			ended: map[imageOrg]jobEnd{}, pulled: map[string]pulledImage{}, wake: make(chan struct{}, 1)}
	})
	return d.imageJobs
}

// Wake fires once a job (a pull, an access check) has ended since it last
// fired: an apply then gets what the job had, or its reason.
func (d *Driver) Wake() <-chan struct{} { return d.jobs().wake }

// imageReady is ref's image for a container of org ("" for the box's own),
// when the node has it and org may use it now: it owns the node's login
// (PullLogin, which asks the control plane, never a registry), or its
// access was shown. ready is false when a job must have it first.
func (d *Driver) imageReady(ctx context.Context, ref, org string) (f imageFound, ready bool, err error) {
	r, err := d.cli.ImageInspect(ctx, ref)
	if cerrdefs.IsNotFound(err) {
		return imageFound{}, false, nil
	}
	if err != nil {
		return imageFound{}, false, fmt.Errorf("inspect image %s: %w", ref, err)
	}
	if org == "" || d.PullLogin == nil || d.knownOwn(org) || d.wasChecked(org, ref) {
		return foundFrom(r, false), true, nil
	}
	if _, own, lerr := d.PullLogin(ctx, ref, org); lerr == nil {
		d.noteOwn(org, own)
		if own {
			return foundFrom(r, false), true, nil
		}
	}
	return imageFound{}, false, nil
}

// imagesFor is what the node has for cs now, by ref, with the uses that
// passed (ensuredImages); every container whose use failed, by name, with
// why; and every container whose use waits for a job, by name, with its
// reason. It starts the jobs that are needed and never waits for one.
func (d *Driver) imagesFor(ctx context.Context, cs []model.Container) (ensuredImages, map[string]error, map[string]string) {
	type use = imageOrg
	var uses []use
	seen := map[use]bool{}
	apps := map[use][]string{}
	deploys := map[use]map[string]bool{}
	for _, c := range cs {
		u := use{c.Image, c.Labels[resolve.LabelOrg]}
		if !seen[u] {
			seen[u] = true
			uses = append(uses, u)
			deploys[u] = map[string]bool{}
		}
		if k := pullKey(c); !slices.Contains(apps[u], k) {
			apps[u] = append(apps[u], k)
		}
		deploys[u][c.Labels[resolve.LabelDeployment]] = true
	}
	images := ensuredImages{byRef: map[string]imageFound{}, ok: map[imageOrg]bool{}}
	failed := map[use]error{}
	waiting := map[use]bool{}
	var need []use
	j := d.jobs()
	for _, u := range uses {
		// A use whose job is under way waits for its end, though the
		// image may be there already: the job says what it had.
		j.mu.Lock()
		job := j.byRef[u.ref]
		busy := job != nil && slices.Contains(job.orgs, u.org)
		j.mu.Unlock()
		if busy {
			need = append(need, u)
			continue
		}
		f, ready, err := d.imageReady(ctx, u.ref, u.org)
		switch {
		case err != nil:
			failed[u] = err
		case ready:
			j.mu.Lock()
			p, ok := j.pulled[u.ref]
			f.Pulled = (ok && p.id == f.ID) || images.byRef[u.ref].Pulled
			delete(j.pulled, u.ref)
			j.mu.Unlock()
			images.byRef[u.ref] = f
			images.ok[u] = true
		default:
			need = append(need, u)
		}
	}
	_, _, clk := d.pullDeadlines()
	now := clk.Now()
	j.mu.Lock()
	for _, u := range need {
		if job := j.byRef[u.ref]; job != nil && slices.Contains(job.orgs, u.org) {
			waiting[u] = true
			continue
		}
		if e, ok := j.ended[u]; ok {
			if lim := now.Add(e.span); e.until.After(lim) {
				e.until = lim // a clock set back: never further than its span
				j.ended[u] = e
			}
			if now.Before(e.until) && subset(deploys[u], e.deploys) {
				failed[u] = e.err
				d.wakeAt(j, clk, e.until) // the job may be made again then
				continue
			}
			delete(j.ended, u)
		}
		if until, err := d.pullHeldUntil(apps[u], now); err != nil {
			failed[u] = fmt.Errorf("pull image %s: %w", u.ref, err)
			d.wakeAt(j, clk, until) // its back-off ends then
			continue
		}
		job := j.byRef[u.ref]
		if job != nil && job.started {
			// Running for others: this use gets its own job once it ends.
			waiting[u] = true
			continue
		}
		if job == nil {
			job = &imageJob{ref: u.ref, owner: u.org, apps: map[string][]string{}, deploys: map[string]map[string]bool{}}
			j.byRef[u.ref] = job
			j.queue = append(j.queue, job)
		}
		job.orgs = append(job.orgs, u.org)
		job.apps[u.org] = apps[u]
		job.deploys[u.org] = deploys[u]
		waiting[u] = true
	}
	d.dispatch(j)
	j.mu.Unlock()

	byName := map[string]error{}
	waits := map[string]string{}
	for _, c := range cs {
		u := use{c.Image, c.Labels[resolve.LabelOrg]}
		switch {
		case images.ok[u]:
		case failed[u] != nil:
			byName[c.Name] = failed[u]
		case waiting[u]:
			waits[c.Name] = fmt.Sprintf(waitingImage, u.ref)
		default:
			// Never so; but a use that did not pass is never run.
			byName[c.Name] = fmt.Errorf("image %s: not checked for this organisation", u.ref)
		}
	}
	return images, byName, waits
}

// wakeAt fires Wake at t by clk, holding j.mu: once, at the earliest time
// asked for since it last fired. The agent then applies again, and a use
// whose back-off, or failed job's wait, ended gets its job.
func (d *Driver) wakeAt(j *imageJobs, clk clock.Clock, t time.Time) {
	if !j.wakeTime.IsZero() && !t.Before(j.wakeTime) {
		return
	}
	if j.wakeStop != nil {
		close(j.wakeStop)
	}
	stop := make(chan struct{})
	j.wakeTime, j.wakeStop = t, stop
	timer := clk.NewTimer(max(t.Sub(clk.Now()), 0))
	go func() {
		defer timer.Stop()
		select {
		case <-timer.C():
		case <-stop:
			return
		}
		j.mu.Lock()
		if j.wakeStop == stop {
			j.wakeTime, j.wakeStop = time.Time{}, nil
		}
		j.mu.Unlock()
		select {
		case j.wake <- struct{}{}:
		default:
		}
	}()
}

// subset reports whether every key of a is in b.
func subset(a, b map[string]bool) bool {
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// dispatch starts the queued jobs the slots allow: at most PullParallel.
// A job is charged to one of those who asked for its image (an
// organisation and its app): the first, in the order they asked, that is
// within its share. An organisation takes at most its share of the slots
// while another's job runs or waits; an app takes at most PullParallel-1
// of them, so that another app's image always finds one, and one alone
// while another app's job waits. So an image another organisation asked
// for too never waits behind the first asker's queue: it is started on
// the share of whoever may. The caller holds j.mu.
func (d *Driver) dispatch(j *imageJobs) {
	orgs := map[string]bool{}
	for _, job := range j.queue {
		for _, o := range job.orgs {
			orgs[o] = true
		}
	}
	for o, n := range j.running {
		if n > 0 {
			orgs[o] = true
		}
	}
	share := PullParallel
	if len(orgs) > 1 {
		share = max(1, min(PullParallel-1, (PullParallel+len(orgs)-1)/len(orgs)))
	}
	// othersWait reports whether a queued job but job is asked for by an
	// app other than app.
	othersWait := func(job *imageJob, app string) bool {
		for _, q := range j.queue {
			if q == job {
				continue
			}
			for _, o := range q.orgs {
				if slices.ContainsFunc(q.apps[o], func(a string) bool { return a != app }) {
					return true
				}
			}
		}
		return false
	}
	for i := 0; i < len(j.queue) && j.nrun < PullParallel; {
		job := j.queue[i]
		org, app, ok := "", "", false
		for _, o := range job.orgs {
			if j.running[o] >= share {
				continue
			}
			apps := job.apps[o]
			if len(apps) == 0 {
				apps = []string{"org:" + o}
			}
			for _, a := range apps {
				appShare := PullParallel - 1
				if othersWait(job, a) {
					appShare = 1
				}
				if j.runningApp[a] < max(1, appShare) {
					org, app, ok = o, a, true
					break
				}
			}
			if ok {
				break
			}
		}
		if !ok {
			i++
			continue
		}
		j.queue = slices.Delete(j.queue, i, i+1)
		job.started = true
		job.owner, job.app = org, app
		j.running[org]++
		j.runningApp[app]++
		j.nrun++
		go d.runJob(job)
		i = 0 // the shares changed: look again from the first
	}
}

// runJob has job's image for each of its organisations in turn, notes how
// each ended, frees its slot and fires Wake. Its pulls are bounded by their
// own deadlines (pull.go), never by an apply. A failure is kept in
// SheerGlass's own words alone (jobWords). One organisation's use given up
// (no answer in time) ends the job and puts that organisation's apps alone
// in back-off: the organisations after it are not tried, and get a job of
// their own at the next apply.
func (d *Driver) runJob(job *imageJob) {
	ctx := context.Background()
	_, _, clk := d.pullDeadlines()
	var gaveUp string // the organisation whose use was given up
	var pulledID string
	type end struct {
		org string
		err error
	}
	var ends []end
	for _, org := range job.orgs {
		f, err := d.ensureImage(ctx, job.ref, org)
		if f.Pulled {
			pulledID = f.ID
		}
		ends = append(ends, end{org, jobWords(job.ref, err)})
		if givenUp(err) {
			gaveUp = org
			break
		}
	}
	now := clk.Now()
	var backoffEnd time.Time
	if gaveUp != "" {
		backoffEnd = d.pullGaveUp(job.apps[gaveUp], now)
	}
	j := d.jobs()
	j.mu.Lock()
	for _, e := range ends {
		u := imageOrg{job.ref, e.org}
		if e.err == nil {
			delete(j.ended, u)
			continue
		}
		until := now.Add(jobRetry)
		if givenUp(e.err) {
			until = backoffEnd
		}
		j.ended[u] = jobEnd{err: e.err, deploys: maps.Clone(job.deploys[e.org]), until: until, span: until.Sub(now)}
	}
	for ref, p := range j.pulled {
		if now.Sub(p.at) >= pullBackoffMax {
			delete(j.pulled, ref) // never reported: no apply names it
		}
	}
	if pulledID != "" {
		j.pulled[job.ref] = pulledImage{pulledID, now}
	}
	if j.byRef[job.ref] == job {
		delete(j.byRef, job.ref)
	}
	j.running[job.owner]--
	j.runningApp[job.app]--
	j.nrun--
	d.dispatch(j)
	j.mu.Unlock()
	select {
	case j.wake <- struct{}{}:
	default:
	}
}

// errNoAccess and errCannotCheck are an organisation's access to an image
// on the node not shown: words of SheerGlass's own, which the control
// plane knows.
var (
	errNoAccess    = errors.New("this organisation's registry login gives no access to it")
	errCannotCheck = errors.New("cannot check this organisation's access to it")
)

// jobWords is err, a job's failure for ref, as it is kept and reported:
// what is SheerGlass's own stays (a pull given up, a send refused, access
// not shown); anything else, Docker's or a registry's text, which may quote
// a login, is put in SheerGlass's words at once (api.PullWords) and
// dropped. A job's failure is reported for as long as its app is held,
// long after the login it used is forgotten: so nothing of it is kept.
func jobWords(ref string, err error) error {
	switch {
	case err == nil, givenUp(err), errors.Is(err, errPullBackoff), errors.Is(err, errSendRefused), errors.Is(err, errNoAccess):
		return err
	case errors.Is(err, errCannotCheck):
		return fmt.Errorf("image %s: %w", ref, errCannotCheck)
	}
	return errors.New(api.PullWords(err.Error(), ref))
}

// pullUnderWay reports, holding j.mu, whether an image of ref's repository
// is being had, or was had and not yet reported: cleanup keeps it. The
// repositories are compared normalised (runtime.ParseImageRef: nginx:1.26
// is docker.io/library/nginx), and one that does not parse, on either
// side, keeps.
func (j *imageJobs) pullUnderWay(ref string) bool {
	repo := repoOf(ref)
	if repo == "" {
		return true
	}
	for _, refs := range []map[string]bool{keysOf(j.byRef), keysOf(j.pulled)} {
		for r := range refs {
			if rr := repoOf(r); rr == "" || rr == repo {
				return true
			}
		}
	}
	return false
}

func keysOf[V any](m map[string]V) map[string]bool {
	out := make(map[string]bool, len(m))
	for k := range m {
		out[k] = true
	}
	return out
}

// repoOf is ref's repository, normalised; "" when ref does not parse.
func repoOf(ref string) string { return runtime.ParseImageRef(ref).Repo }
