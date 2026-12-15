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
	Version int           `json:"version"`
	Images  []imageRecord `json:"images"`
}

// imageBook is the image record in memory.
//
// Locks: mu guards byID and dirty; saveMu orders the writes of the file
// (saveMu before mu). Both are leaves: their holders take no other lock and
// make no engine or network call, mu's only for in-memory work. So they may
// be taken under any other lock (a.mu, the work lock's shared hold, a run's
// locks), and image cleanup may take mu under the work lock's exclusive
// hold: mu's holders never wait for anything.
type imageBook struct {
	path   string // "" keeps it in memory only
	saveMu sync.Mutex
	mu     sync.Mutex
	byID   map[string]*imageRecord
	dirty  bool // changed since the last write
}

// loadImageBook reads the record at path. A missing file is an empty
// record. A file that cannot be read or parsed also gives an empty record,
// never nil, with an error saying so (the caller logs it): a corrupt file
// is moved aside to <path>.corrupt first, so the next save starts afresh.
// The error carries no content of the file.
func loadImageBook(path string) (*imageBook, error) {
	b := &imageBook{path: path, byID: map[string]*imageRecord{}}
	if path == "" {
		return b, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return b, fmt.Errorf("read %s: %w; starting an empty image record", filepath.Base(path), err)
	}
	var f imageBookFile
	if err := json.Unmarshal(data, &f); err != nil || f.Version != imageBookVersion {
		aside := path + ".corrupt"
		if rerr := os.Rename(path, aside); rerr != nil {
			return b, fmt.Errorf("%s is corrupt and could not be set aside (%v); starting an empty image record", filepath.Base(path), rerr)
		}
		syncDir(filepath.Dir(path))
		return b, fmt.Errorf("%s is corrupt; set aside as %s, starting an empty image record", filepath.Base(path), filepath.Base(aside))
	}
	for i := range f.Images {
		r := f.Images[i].clone()
		if r.ID == "" {
			continue
		}
		if old, ok := b.byID[r.ID]; ok { // a duplicate: merged
			for _, u := range r.Uses {
				old.addUse(u)
			}
			old.Refs = union(old.Refs, r.Refs)
			old.Digests = union(old.Digests, r.Digests)
			old.Pulled = old.Pulled || r.Pulled
			if r.LastUsed.After(old.LastUsed) {
				old.LastUsed = r.LastUsed
			}
			continue
		}
		r.Refs = union(nil, r.Refs)
		r.Digests = union(nil, r.Digests)
		b.byID[r.ID] = &r
	}
	return b, nil
}

// note records u at time at: its image's ID, ref and digests, whether it
// was pulled, and its deployment's use. A use without an ID records
// nothing.
func (b *imageBook) note(u runtime.ImageUse, at time.Time) {
	if u.ID == "" {
		return
	}
	at = at.UTC()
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
	same := func(o imageUse) bool {
		return o.Org == u.Org && o.App == u.App && o.Service == u.Service && o.Deployment == u.Deployment
	}
	if i := slices.IndexFunc(r.Uses, same); i >= 0 {
		if u.At.Sub(r.Uses[i].At) < imageTouchStep {
			return false
		}
		r.Uses[i].At = u.At
	} else {
		r.Uses = append(r.Uses, u)
	}
	// Oldest first; equal times keep their order.
	slices.SortStableFunc(r.Uses, func(x, y imageUse) int { return x.At.Compare(y.At) })
	n := 0
	for _, o := range r.Uses {
		if o.Org == u.Org && o.App == u.App && o.Service == u.Service {
			n++
		}
	}
	for i := 0; n > imageUsesKept; i++ {
		if o := r.Uses[i]; o.Org == u.Org && o.App == u.App && o.Service == u.Service {
			r.Uses = slices.Delete(r.Uses, i, i+1)
			i--
			n--
		}
	}
	return true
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

// save writes the record when it changed since the last write. Writes
// are ordered (saveMu), each of what the record holds at its turn, so the
// last one written is the newest. A failed write keeps the change for the
// next save.
func (b *imageBook) save() error {
	b.saveMu.Lock()
	defer b.saveMu.Unlock()
	b.mu.Lock()
	if !b.dirty || b.path == "" {
		b.mu.Unlock()
		return nil
	}
	f := imageBookFile{Version: imageBookVersion, Images: make([]imageRecord, 0, len(b.byID))}
	for _, r := range b.byID {
		f.Images = append(f.Images, r.clone())
	}
	b.dirty = false
	b.mu.Unlock()
	slices.SortFunc(f.Images, func(x, y imageRecord) int { return cmp.Compare(x.ID, y.ID) })
	data, err := json.Marshal(f)
	if err == nil {
		err = WriteFileAtomic(b.path, data)
	}
	if err != nil {
		b.mu.Lock()
		b.dirty = true
		b.mu.Unlock()
		return fmt.Errorf("write %s: %w", filepath.Base(b.path), err)
	}
	return nil
}

// imageRecordBook is the agent's image record, loaded from the state dir
// on first use; a record that could not be loaded is logged and starts
// empty.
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
	if err := b.save(); err != nil {
		a.logf("sheerglass-agent: image record: %v", err)
	}
}
