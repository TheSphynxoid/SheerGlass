package docker

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"sync"
	"time"

	cerrdefs "github.com/containerd/errdefs"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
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
// (no answer in time) ends the job, and the others are given up with it.
//
// Jobs share PullParallel slots, an organisation's (the first that asked
// for an image) at most its share of them while others wait, so one
// organisation's images that never come never hold another's. A job that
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
	nrun    int
	// ended is how each use's last job failed, for a while (jobEnd).
	ended map[imageOrg]jobEnd
	// pulled is the refs a job pulled, until an apply reports them.
	pulled map[string]bool
	wake   chan struct{}
}

// imageJob is one image's job, for its organisations in turn.
type imageJob struct {
	ref     string
	owner   string // whose slots it takes
	orgs    []string
	apps    map[string][]string        // by organisation: the apps it is for (pullKey)
	deploys map[string]map[string]bool // by organisation: their deployments
	started bool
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
		d.imageJobs = &imageJobs{byRef: map[string]*imageJob{}, running: map[string]int{},
			ended: map[imageOrg]jobEnd{}, pulled: map[string]bool{}, wake: make(chan struct{}, 1)}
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
		f, ready, err := d.imageReady(ctx, u.ref, u.org)
		switch {
		case err != nil:
			failed[u] = err
		case ready:
			j.mu.Lock()
			f.Pulled = j.pulled[u.ref] || images.byRef[u.ref].Pulled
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
				continue
			}
			delete(j.ended, u)
		}
		if err := d.pullHeld(apps[u], now); err != nil {
			failed[u] = fmt.Errorf("pull image %s: %w", u.ref, err)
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

// subset reports whether every key of a is in b.
func subset(a, b map[string]bool) bool {
	for k := range a {
		if !b[k] {
			return false
		}
	}
	return true
}

// dispatch starts the queued jobs the slots allow: at most PullParallel,
// and an organisation at most its share while another's job runs or
// waits. The caller holds j.mu.
func (d *Driver) dispatch(j *imageJobs) {
	orgs := map[string]bool{}
	for _, job := range j.queue {
		orgs[job.owner] = true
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
	for i := 0; i < len(j.queue) && j.nrun < PullParallel; {
		job := j.queue[i]
		if j.running[job.owner] >= share {
			i++
			continue
		}
		j.queue = slices.Delete(j.queue, i, i+1)
		job.started = true
		j.running[job.owner]++
		j.nrun++
		go d.runJob(job)
	}
}

// runJob has job's image for each of its organisations in turn, notes how
// each ended, frees its slot and fires Wake. Its pulls are bounded by their
// own deadlines (pull.go), never by an apply.
func (d *Driver) runJob(job *imageJob) {
	ctx := context.Background()
	_, _, clk := d.pullDeadlines()
	var gaveUp error
	var pulled bool
	type end struct {
		org string
		err error
	}
	var ends []end
	for _, org := range job.orgs {
		err := gaveUp
		if err == nil {
			var f imageFound
			f, err = d.ensureImage(ctx, job.ref, org)
			pulled = pulled || f.Pulled
			if givenUp(err) {
				gaveUp = err
			}
		}
		ends = append(ends, end{org, err})
	}
	now := clk.Now()
	var backoffEnd time.Time
	if gaveUp != nil {
		var apps []string
		for _, org := range job.orgs {
			for _, k := range job.apps[org] {
				if !slices.Contains(apps, k) {
					apps = append(apps, k)
				}
			}
		}
		backoffEnd = d.pullGaveUp(apps, now)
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
	if pulled {
		j.pulled[job.ref] = true
	}
	if j.byRef[job.ref] == job {
		delete(j.byRef, job.ref)
	}
	j.running[job.owner]--
	j.nrun--
	d.dispatch(j)
	j.mu.Unlock()
	select {
	case j.wake <- struct{}{}:
	default:
	}
}
