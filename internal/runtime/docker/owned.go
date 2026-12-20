package docker

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// What SheerGlass made. A container's labels can come from its image, so
// they never say on their own that a container is SheerGlass's. The driver
// keeps its own record (ownRecord, in RecordFile): the id of every container
// it created, and the name of every container an assignment named, with the
// organisation and app the control plane gave it there. A container that
// says sheerglass.managed=true is SheerGlass's when that record knows its id
// or its name (or it is a roll's -next-/-old- copy of a name it knows). One
// it knows neither, made before the record was kept, is SheerGlass's only
// when its image has no sheerglass.managed label of its own, which its
// labels could have come from. When that can't be told (the image can't be
// read), it is left alone: not SheerGlass's to remove, rename or adopt, and
// nothing it holds stops an apply, since an assignment never names it.

// appIdentity is an app as the control plane gave it in an assignment.
type appIdentity struct {
	Org string `json:"org"`
	App string `json:"app"`
}

// ownRecord is what the driver made and was told: Created, the ids of the
// containers it created; Names, each container name an assignment named,
// with its app's identity in the newest assignment that named it.
type ownRecord struct {
	Created map[string]bool        `json:"created"`
	Names   map[string]appIdentity `json:"names"`
}

// recordState is the driver's ownRecord, loaded from RecordFile on first
// use, under its own lock.
type recordState struct {
	mu     sync.Mutex
	loaded bool
	rec    ownRecord
}

// record returns the driver's record, loading it once; the caller holds
// d.own.mu. A file that can't be read starts an empty record: what it knew
// is then judged by the assignments it is given and the images.
func (d *Driver) record() *ownRecord {
	if !d.own.loaded {
		d.own.loaded = true
		d.own.rec = ownRecord{Created: map[string]bool{}, Names: map[string]appIdentity{}}
		if d.RecordFile != "" {
			if b, err := os.ReadFile(d.RecordFile); err == nil {
				var r ownRecord
				if json.Unmarshal(b, &r) == nil {
					if r.Created != nil {
						d.own.rec.Created = r.Created
					}
					if r.Names != nil {
						d.own.rec.Names = r.Names
					}
				}
			} else if !errors.Is(err, fs.ErrNotExist) {
				d.logRecord("read", err)
			}
		}
	}
	return &d.own.rec
}

// saveRecord writes the record to RecordFile (none: memory only), whole or
// not at all; the caller holds d.own.mu.
func (d *Driver) saveRecord() {
	if d.RecordFile == "" {
		return
	}
	b, err := json.Marshal(d.own.rec)
	if err == nil {
		_, err = writeFileAtomic(d.RecordFile, b, 0o600)
	}
	if err != nil {
		d.logRecord("write", err)
	}
}

// logRecord reports a failure to read or write the record. It changes no
// decision: what the record misses is judged by the assignment and the
// image.
func (d *Driver) logRecord(what string, err error) {
	if d.Logf != nil {
		d.Logf("sheerglass-agent: %s %s: %v", what, filepath.Base(d.RecordFile), err)
	}
}

// identityOf is c's app as the control plane gave it.
func identityOf(c model.Container) appIdentity {
	return appIdentity{Org: c.Labels[resolve.LabelOrg], App: c.Labels[resolve.LabelApp]}
}

// noteAssignment records the names cs, an assignment's containers, give,
// with their apps (their PriorNames too). A name the record knew under
// another identity is of an app renamed or moved since: every name of
// that identity takes the new one, as the control plane's records did.
func (d *Driver) noteAssignment(cs []model.Container) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	for _, c := range cs {
		id := identityOf(c)
		for _, n := range []string{c.Name, c.PriorName} {
			if n == "" {
				continue
			}
			if was, ok := r.Names[n]; ok && was != id {
				for k, v := range r.Names {
					if v == was {
						r.Names[k] = id
					}
				}
			}
			r.Names[n] = id
		}
	}
	d.saveRecord()
}

// noteCreated records that the driver created container id.
func (d *Driver) noteCreated(id string) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	d.record().Created[id] = true
	d.saveRecord()
}

// pruneRecord forgets what the record holds of containers that are no
// longer there: all, a listing of every container (All: true), keeping the
// names cs, the assignment being applied, gives (their containers may not
// exist yet).
func (d *Driver) pruneRecord(all []container.Summary, cs []model.Container) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	ids, names := map[string]bool{}, map[string]bool{}
	for _, c := range all {
		ids[c.ID] = true
		names[containerName(c)] = true
	}
	for _, c := range cs {
		names[c.Name] = true
		if c.PriorName != "" {
			names[c.PriorName] = true
		}
	}
	before := len(r.Created) + len(r.Names)
	maps.DeleteFunc(r.Created, func(id string, _ bool) bool { return !ids[id] })
	maps.DeleteFunc(r.Names, func(n string, _ appIdentity) bool { return !names[n] })
	if len(r.Created)+len(r.Names) != before {
		d.saveRecord()
	}
}

// recordedApp is the app the record gives the container name: the one
// the newest assignment that named it gave, or, for a roll's copy
// (<name>-next-..., <name>-old-...), its name's. ok is false when the
// record knows neither.
func (d *Driver) recordedApp(name string) (appIdentity, bool) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	if id, ok := r.Names[name]; ok {
		return id, true
	}
	for n, id := range r.Names {
		if strings.HasPrefix(name, n+"-next-") || strings.HasPrefix(name, n+"-old-") {
			return id, true
		}
	}
	return appIdentity{}, false
}

// created reports whether the driver created container id.
func (d *Driver) created(id string) bool {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	return d.record().Created[id]
}

// owns reports whether the container id, named name, of image (an id or a
// reference), whose engine labels are raw, is SheerGlass's: it says
// sheerglass.managed=true, and the record knows its id or its name, or it
// is known to neither and its image carries no sheerglass.managed label.
// When the image can't be read, it is not.
func (d *Driver) owns(ctx context.Context, id, name, image string, raw map[string]string) bool {
	if raw[resolve.LabelManaged] != "true" {
		return false
	}
	if d.created(id) {
		return true
	}
	if _, ok := d.recordedApp(name); ok {
		return true
	}
	img, err := d.imageLabelsOf(ctx, image)
	if err != nil {
		return false // can't be told: left alone
	}
	_, fromImage := img[resolve.LabelManaged]
	return !fromImage
}

// ownLabels is raw, a container's engine labels, as SheerGlass reads them:
// cleanLabels' of them when the container is SheerGlass's (owns), else raw
// without its sheerglass.* labels.
func (d *Driver) ownLabels(ctx context.Context, id, name, image string, raw map[string]string) map[string]string {
	if raw[resolve.LabelManaged] == "true" && !d.owns(ctx, id, name, image, raw) {
		l := maps.Clone(raw)
		maps.DeleteFunc(l, func(k, _ string) bool { return strings.HasPrefix(k, "sheerglass.") })
		return l
	}
	return cleanLabels(name, raw)
}
