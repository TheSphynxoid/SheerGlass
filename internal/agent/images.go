package agent

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/runtime"
)

// The image record: every image SheerGlass pulled or found on this node for
// a container of its own (an apply's, a run's), by the image ID the engine
// gave, with the refs and repo digests it was known by and the deployments
// that used it. Image cleanup (Task 16) reads it to know which images are
// SheerGlass's and which a rollback needs. Nothing else is recorded: an
// image no SheerGlass container named is never in it.
//
// It lives in <state dir>/images.json, written whole through
// WriteFileAtomic (a temp file renamed over it), so a crash leaves the old
// file or the new one. A file that does not parse is set aside as
// images.json.corrupt and the record starts empty: it is rebuilt from the
// next applies, and an image missing from it is one cleanup leaves alone.
// It holds image refs, IDs and digests and the labels of the containers
// that used them: never a registry credential or an env value.

// ImagesFile is the image record inside the state dir.
const ImagesFile = "images.json"

// ImagesWholeFile, beside the record, says the record's file holds every use
// the agent noted. It is removed when a save fails or the record cannot be
// read (a removal works on a full disk too) and made again by the next save
// that works, so a start that does not find it knows uses may be missing.
const ImagesWholeFile = "images.whole"

// clockJump is how far the clock may move ahead of the uptime before it
// counts as having been set.
const clockJump = 5 * time.Minute

// imageUsesKept is how many uses an image keeps per (organisation, app,
// service): the newest.
const imageUsesKept = 10

// imageTouchStep is how far a use must move LastUsed (or a use's At)
// forward before it is changed: a reconcile every 30 seconds then rewrites
// the file at most hourly, and a 7-day retention needs no finer time.
const imageTouchStep = time.Hour

// imageBookVersion is the file's format.
const imageBookVersion = 1

// imageUse is one deployment's use of an image (Deployment "" for a run's
// or an unlabelled container's), last seen at At.
type imageUse struct {
	Org        string    `json:"org"`
	App        string    `json:"app"`
	Service    string    `json:"service"`
	Deployment string    `json:"deployment,omitempty"`
	At         time.Time `json:"at"`
}

// imageRecord is one image, by the engine's image ID. Refs are the
// references containers named it by (a tag moves: a ref is kept only on the
// image it last named here), Digests its repo digests from the engine's
// inspect. Pulled: the agent pulled it (rather than found it present).
// LastUsed: the last time a container of SheerGlass's used it. Uses: the
// newest imageUsesKept per (Org, App, Service), oldest first.
type imageRecord struct {
	ID       string     `json:"id"`
	Refs     []string   `json:"refs"`
	Digests  []string   `json:"digests"`
	Pulled   bool       `json:"pulled"`
	LastUsed time.Time  `json:"last_used"`
	Uses     []imageUse `json:"uses"`
}

// clone is a deep copy of r.
func (r *imageRecord) clone() imageRecord {
	c := *r
	c.Refs = slices.Clone(r.Refs)
	c.Digests = slices.Clone(r.Digests)
	c.Uses = slices.Clone(r.Uses)
	return c
}

// imageBookFile is images.json's content.
type imageBookFile struct {
	Version int `json:"version"`
	// Since is when the record began: every image SheerGlass used from then
	// on is in it.
	Since time.Time `json:"since,omitzero"`
	// Alive is when the file was last written, at least every
	// imageTouchStep while an agent that records runs; Agent is that
	// agent's version and Clock its clock then.
	Alive  time.Time     `json:"alive,omitzero"`
	Agent  string        `json:"agent,omitempty"`
	Clock  clockMark     `json:"clock,omitzero"`
	Images []imageRecord `json:"images"`
}

// clockMark is the clock and the uptime of one moment.
type clockMark struct {
	Boot string        `json:"boot,omitempty"` // uptime's boot id
	Up   time.Duration `json:"up,omitempty"`
	Wall time.Time     `json:"wall,omitzero"`
}

// jumped says whether the clock was set forward between m and later. Over a
// reboot that cannot be told, and it says no.
func (m clockMark) jumped(later clockMark) bool {
	return m.Boot != "" && m.Boot == later.Boot && later.Wall.Sub(m.Wall)-(later.Up-m.Up) > clockJump
}

// imageBook is the image record in memory.
//
// Locks: mu guards byID, dirty and unread; saveMu orders the reads and
// writes of the file (saveMu before mu). Both are leaves: their holders
// take no other lock and make no engine or network call, mu's only for
// in-memory work and a look at the clock and the uptime. So they may be taken under any other lock (a.mu, the
// work lock's shared hold, a run's locks), and image cleanup may take mu
// under the work lock's exclusive hold: mu's holders never wait for
// anything.
type imageBook struct {
	path   string // "" keeps it in memory only
	saveMu sync.Mutex
	mu     sync.Mutex
	byID   map[string]*imageRecord
	dirty  bool // changed since the last write
	// since is when the record began (begin), zero until that is known: an
	// image without a record was not used by SheerGlass since then, and
	// before it nothing is known.
	since time.Time
	// alive is the file's Alive, as last written; mark the clock when it
	// was last looked at (tick).
	alive time.Time
	mark  clockMark
	// agent is the running agent's version. now is the clock (time.Now when
	// nil) and up the uptime (nil: jumps of the clock are not looked for).
	agent string
	now   func() time.Time
	up    func() (boot string, up time.Duration)
	whole bool // ImagesWholeFile is there
	// unread: the file is there but could not be read (not a parse
	// failure: an I/O or permission error). Nothing is written over it
	// until a read succeeds; each save tries the read again first.
	unread bool
	// write replaces the file (WriteFileAtomic when nil; tests fail it).
	write func(path string, data []byte) error
	// logf, when set, is told once that a file save read again (unread)
	// was corrupt and set aside.
	logf func(format string, args ...any)
}

// errImageFileUnread wraps a read of the record that failed for a reason
// other than its absence or its content.
type errImageFileUnread struct{ err error }

func (e errImageFileUnread) Error() string { return e.err.Error() }
func (e errImageFileUnread) Unwrap() error { return e.err }

// readImageFile reads the records at path: none when there is no file. A
// file that does not parse, or of another version, is moved aside to
// <path>.corrupt and gives no records, with an error saying so. An unknown
// version is set aside on purpose: it is a newer agent's file after a
// downgrade, which this agent cannot read safely; the record is rebuilt
// from the next applies (and an image missing from it is one cleanup
// leaves alone). A read that fails otherwise returns errImageFileUnread
// and leaves the file where it is. No error carries the file's content.
func readImageFile(path string) (f imageBookFile, err error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return f, nil
	}
	if err != nil {
		return f, errImageFileUnread{fmt.Errorf("read %s: %w", filepath.Base(path), err)}
	}
	if err := json.Unmarshal(data, &f); err != nil || f.Version != imageBookVersion {
		aside := path + ".corrupt"
		if rerr := os.Rename(path, aside); rerr != nil {
			return imageBookFile{}, fmt.Errorf("%s is corrupt or of another version and could not be set aside (%v); starting an empty image record", filepath.Base(path), rerr)
		}
		syncDir(filepath.Dir(path))
		return imageBookFile{}, fmt.Errorf("%s is corrupt or of another version; set aside as %s, starting an empty image record", filepath.Base(path), filepath.Base(aside))
	}
	return f, nil
}

// loadImageBook reads the record at path. A missing file is an empty
// record. Otherwise it always gives a usable record, never nil, with an
// error the caller logs: a corrupt file starts an empty record
// (readImageFile), and a file that cannot be read keeps the record in
// memory only until a read succeeds (unread), so it is never written over.
func loadImageBook(path string) (*imageBook, error) {
	b := &imageBook{path: path, byID: map[string]*imageRecord{}}
	if path == "" {
		return b, nil
	}
	f, err := readImageFile(path)
	var unread errImageFileUnread
	if errors.As(err, &unread) {
		b.unread = true
		return b, fmt.Errorf("%w; keeping the image record in memory until it can be read", err)
	}
	b.merge(f.Images)
	b.since, b.alive, b.mark, b.agent = f.Since, f.Alive, f.Clock, f.Agent
	return b, err
}

// begin starts the record for this run of the agent, version agent. The
// coverage the file claims goes on only when every sign says nothing was
// missed since it was written: the file has the times, ImagesWholeFile is
// there, and last-report, which every agent writes when it reached the
// server (before it takes on new work), is of the agent that wrote the file
// and no later than imageTouchStep after it. Any other is an agent that does
// not record (v0.17, after a rollback) at work in between. A node that was
// only switched off keeps its coverage. Otherwise the record begins now.
//
// last is last-report as it was before this agent wrote it; lastErr says it
// could not be read.
func (b *imageBook) begin(agent string, last LastReport, lastErr error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	wrote := b.agent
	b.agent = agent
	b.whole = false
	if b.path != "" {
		_, err := os.Stat(b.wholePath())
		b.whole = err == nil
	}
	goesOn := !b.unread && b.whole && !b.since.IsZero() && !b.alive.IsZero() &&
		lastErr == nil && !last.At.IsZero() && last.Version == wrote && !last.At.After(b.alive.Add(imageTouchStep))
	now := b.tick()
	if !goesOn {
		// Not before the latest time known to have been: with the clock
		// behind it, now is wrong.
		b.startOver(now)
		b.startOver(b.alive)
		b.startOver(last.At)
	}
	b.dirty = true
}

// startOver moves the record's beginning to at, never back. The caller
// holds mu.
func (b *imageBook) startOver(at time.Time) {
	if at.After(b.since) {
		b.since = at.Round(0).UTC()
		b.dirty = true
	}
}

// tick looks at the clock. When it was set forward since the last look, or
// since the file was written in this boot, the times noted before are too
// early, so the record begins now. The caller holds mu.
func (b *imageBook) tick() time.Time {
	now := time.Now()
	if b.now != nil {
		now = b.now()
	}
	now = now.Round(0).UTC() // the clock's time alone: Sub must see it being set
	m := clockMark{Wall: now}
	if b.up != nil {
		m.Boot, m.Up = b.up()
	}
	if b.mark.jumped(m) {
		b.startOver(now)
	}
	b.mark = m
	return now
}

// covers says whether the record holds every use of the last window. It is
// false while a time it holds is ahead of the clock: which of the two is
// wrong is not known.
func (b *imageBook) covers(window time.Duration) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.tick()
	return !b.unread && !b.since.IsZero() && !now.Before(b.alive) && now.Sub(b.since) >= window
}

// wholePath is ImagesWholeFile beside the record.
func (b *imageBook) wholePath() string { return filepath.Join(filepath.Dir(b.path), ImagesWholeFile) }

// setWhole makes or removes ImagesWholeFile. The caller holds saveMu.
func (b *imageBook) setWhole(whole bool) {
	b.mu.Lock()
	same := b.whole == whole
	b.mu.Unlock()
	var err error
	switch {
	case whole && !same:
		err = WriteFileAtomic(b.wholePath(), nil)
	case !whole: // also when not known to be there
		if err = os.Remove(b.wholePath()); errors.Is(err, os.ErrNotExist) {
			err = nil
		} else if err == nil {
			syncDir(filepath.Dir(b.path))
		}
	}
	if err == nil {
		b.mu.Lock()
		b.whole = whole
		b.mu.Unlock()
	}
}

// merge adds recs, read from the file, to the record, restoring what note
// keeps: no empty ID, one record per ID, a ref on one record only and at
// most imageUsesKept uses per (Org, App, Service). A ref recs put on two
// images is dropped from both (which one it names is unknown; the next
// use restores it), and a ref the record already gives another image stays
// there (what is in memory is newer). The caller holds mu, or is the only
// one to know b.
func (b *imageBook) merge(recs []imageRecord) {
	owner := map[string]string{} // ref -> the one ID recs give it, "" when several
	for _, r := range recs {
		for _, ref := range r.Refs {
			if id, ok := owner[ref]; ok && id != r.ID {
				owner[ref] = ""
			} else if !ok {
				owner[ref] = r.ID
			}
		}
	}
	held := map[string]string{} // ref -> the ID holding it in b
	for id, r := range b.byID {
		for _, ref := range r.Refs {
			held[ref] = id
		}
	}
	for i := range recs {
		in := recs[i].clone()
		if in.ID == "" {
			continue
		}
		var refs []string
		for _, ref := range in.Refs {
			if owner[ref] != in.ID {
				continue
			}
			if id, ok := held[ref]; ok && id != in.ID {
				continue
			}
			refs = append(refs, ref)
		}
		r, ok := b.byID[in.ID]
		if !ok {
			r = &imageRecord{ID: in.ID}
			b.byID[in.ID] = r
		}
		r.Refs = union(r.Refs, refs)
		r.Digests = union(r.Digests, in.Digests)
		r.Pulled = r.Pulled || in.Pulled
		if in.LastUsed.After(r.LastUsed) {
			r.LastUsed = in.LastUsed
		}
		r.Uses = append(r.Uses, in.Uses...)
		r.trimUses()
	}
}

// note records u at time at: its image's ID, ref and digests, whether it
// was pulled, and its deployment's use. A use without an ID records
// nothing.
func (b *imageBook) note(u runtime.ImageUse, at time.Time) {
	if u.ID == "" {
		return
	}
	at = at.Round(0).UTC() // the clock's time alone, as the file has it
	b.mu.Lock()
	defer b.mu.Unlock()
	r, ok := b.byID[u.ID]
	if !ok {
		r = &imageRecord{ID: u.ID}
		b.byID[u.ID] = r
		b.dirty = true
	}
	if u.Ref != "" && !slices.Contains(r.Refs, u.Ref) {
		// A ref names one image at a time: a tag that moved leaves the
		// image it named before.
		for _, o := range b.byID {
			if i := slices.Index(o.Refs, u.Ref); i >= 0 {
				o.Refs = slices.Delete(o.Refs, i, i+1)
			}
		}
		r.Refs = union(r.Refs, []string{u.Ref})
		b.dirty = true
	}
	if d := union(r.Digests, u.Digests); len(d) != len(r.Digests) {
		r.Digests = d
		b.dirty = true
	}
	if u.Pulled && !r.Pulled {
		r.Pulled = true
		b.dirty = true
	}
	if r.LastUsed.IsZero() || at.Sub(r.LastUsed) >= imageTouchStep {
		r.LastUsed = at
		b.dirty = true
	}
	if r.addUse(imageUse{Org: u.Org, App: u.App, Service: u.Service, Deployment: u.Deployment, At: at}) {
		b.dirty = true
	}
}

// addUse records u: a use already there has its At moved forward (by
// imageTouchStep at least), a new one is added, and the uses of u's
// (Org, App, Service) are cut to the newest imageUsesKept. It reports
// whether r changed.
func (r *imageRecord) addUse(u imageUse) bool {
	if i := slices.IndexFunc(r.Uses, func(o imageUse) bool { return o.key() == u.key() }); i >= 0 {
		if u.At.Sub(r.Uses[i].At) < imageTouchStep {
			return false
		}
		r.Uses[i].At = u.At
	} else {
		r.Uses = append(r.Uses, u)
	}
	r.trimUses()
	return true
}

// key is the deployment's use u stands for.
func (u imageUse) key() [4]string { return [4]string{u.Org, u.App, u.Service, u.Deployment} }

// trimUses orders r's uses oldest first (equal times keep their order),
// keeps one per deployment (the newest) and the newest imageUsesKept per
// (Org, App, Service).
func (r *imageRecord) trimUses() {
	slices.SortStableFunc(r.Uses, func(x, y imageUse) int { return x.At.Compare(y.At) })
	seen := map[[4]string]bool{}
	per := map[[3]string]int{}
	var kept []imageUse
	for i := len(r.Uses) - 1; i >= 0; i-- {
		u := r.Uses[i]
		g := [3]string{u.Org, u.App, u.Service}
		if seen[u.key()] || per[g] >= imageUsesKept {
			continue
		}
		seen[u.key()] = true
		per[g]++
		kept = append(kept, u)
	}
	slices.Reverse(kept)
	r.Uses = kept
}

// union is a with b's values it lacks, sorted, without "" or duplicates.
func union(a, b []string) []string {
	out := slices.Clone(a)
	for _, v := range b {
		if v != "" {
			out = append(out, v)
		}
	}
	out = slices.DeleteFunc(out, func(v string) bool { return v == "" })
	slices.Sort(out)
	return slices.Compact(out)
}

// records is a deep copy of every record, by ID.
func (b *imageBook) records() []imageRecord {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]imageRecord, 0, len(b.byID))
	for _, r := range b.byID {
		out = append(out, r.clone())
	}
	slices.SortFunc(out, func(x, y imageRecord) int { return cmp.Compare(x.ID, y.ID) })
	return out
}

// complete says whether the record holds what its file does: false while
// the file could not be read. It takes mu only.
func (b *imageBook) complete() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return !b.unread
}

// prune drops the records of images not in listed, the IDs the engine
// lists now. It does nothing while the file is unread: the next read's
// merge would bring the dropped ones back. The caller holds the work lock
// exclusively, so no image is noted between the listing and this; it takes
// mu only and writes nothing (save does, later).
func (b *imageBook) prune(listed map[string]bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.unread {
		return
	}
	for id := range b.byID {
		if !listed[id] {
			delete(b.byID, id)
			b.dirty = true
		}
	}
}

// save writes the record when it changed since the last write, or when the
// file's Alive is about to be older than imageTouchStep: the cleaner calls
// it every cleanupEvery. Only a write that worked moves Alive. While the
// file could not be read (unread) it writes nothing, and returns nil,
// until a read of it succeeds: what was read is merged in first. Writes
// are ordered (saveMu), each of what the record holds at its turn, so the
// last one written is the newest. A failed write keeps the change for the
// next save.
func (b *imageBook) save() error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.Lock()
	unread := b.unread
	b.mu.Unlock()
	if unread && b.path != "" {
		// The file could not be read: read it again before anything is
		// written over it. Still unreadable: stay in memory (quietly; the
		// load logged it).
		f, err := readImageFile(b.path)
		var still errImageFileUnread
		if errors.As(err, &still) {
			b.setWhole(false)
			return nil
		}
		if err != nil && b.logf != nil {
			// Once: the file is not read again after this.
			b.logf("sheerglass-agent: image record: %v", err)
		}
		b.mu.Lock()
		b.merge(f.Images) // not its times: the record begins at the load
		b.unread = false
		b.dirty = true
		b.mu.Unlock()
	}
	b.mu.Lock()
	now := b.tick()
	if b.path == "" || (!b.dirty && now.Add(cleanupEvery).Sub(b.alive) < imageTouchStep) {
		b.mu.Unlock()
		return nil
	}
	alive := b.alive // never back
	if now.After(alive) {
		alive = now
	}
	f := imageBookFile{Version: imageBookVersion, Since: b.since, Alive: alive, Agent: b.agent, Clock: b.mark, Images: make([]imageRecord, 0, len(b.byID))}
	for _, r := range b.byID {
		f.Images = append(f.Images, r.clone())
	}
	b.dirty = false
	b.mu.Unlock()
	slices.SortFunc(f.Images, func(x, y imageRecord) int { return cmp.Compare(x.ID, y.ID) })
	data, err := json.Marshal(f)
	if err == nil {
		write := b.write
		if write == nil {
			write = WriteFileAtomic
		}
		err = write(b.path, data)
	}
	if err != nil {
		b.mu.Lock()
		b.dirty = true
		b.mu.Unlock()
		b.setWhole(false)
		return fmt.Errorf("write %s: %w", filepath.Base(b.path), err)
	}
	b.mu.Lock()
	b.alive = alive
	b.mu.Unlock()
	b.setWhole(true)
	return nil
}

// imageRecordBook is the agent's image record, loaded from the state dir
// on first use (Run's, before anything writes last-report: begin); a record
// that could not be loaded is logged and starts empty.
func (a *Agent) imageRecordBook() *imageBook {
	a.imagesOnce.Do(func() {
		path := ""
		if a.StateDir != "" {
			path = filepath.Join(a.StateDir, ImagesFile)
		}
		b, err := loadImageBook(path)
		if err != nil {
			a.logf("sheerglass-agent: image record: %v", err)
		}
		b.logf = a.logf
		b.now, b.up = a.imageClk().Now, a.imageUptime
		if b.up == nil && a.imageClock == nil {
			b.up = uptime
		}
		last, err := ReadLastReport(filepath.Join(a.StateDir, LastReportFile))
		if last == nil {
			last = &LastReport{}
		}
		b.begin(a.Version, *last, err)
		a.images = b
	})
	return a.images
}

// imageClk is the image record's clock: clock.Real unless a test set one.
func (a *Agent) imageClk() clock.Clock {
	if a.imageClock != nil {
		return a.imageClock
	}
	return clock.Real
}

// noteImages records uses in the image record and saves it. It never
// fails the work that found the images: a failure (a panic included) is
// logged and the next save tries again.
func (a *Agent) noteImages(uses []runtime.ImageUse) {
	if len(uses) == 0 {
		return
	}
	defer func() {
		if p := recover(); p != nil {
			a.logf("sheerglass-agent: image record: recovered from a panic: %v", p)
		}
	}()
	b := a.imageRecordBook()
	now := a.imageClk().Now()
	for _, u := range uses {
		b.note(u, now)
	}
	a.imageSaved(b.save())
}

// imageSaved logs a failed save of the image record once per kind of
// failure (its innermost error: "no space left on device"), not on every
// apply that retries it, and once when saving works again.
func (a *Agent) imageSaved(err error) {
	a.imageErrMu.Lock()
	defer a.imageErrMu.Unlock()
	if err == nil {
		if a.imageErrKind != "" {
			a.logf("sheerglass-agent: image record: saved again")
			a.imageErrKind = ""
		}
		return
	}
	inner := err
	for u := errors.Unwrap(inner); u != nil; u = errors.Unwrap(inner) {
		inner = u
	}
	if kind := inner.Error(); kind != a.imageErrKind {
		a.imageErrKind = kind
		a.logf("sheerglass-agent: image record: %v (logged once until it changes or a save works)", err)
	}
}
