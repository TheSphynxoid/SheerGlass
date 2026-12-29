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
	"time"

	"github.com/moby/moby/api/types/container"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
)

// What SheerGlass made. A container's labels can come from its image, so
// they never say on their own that a container is SheerGlass's. The driver
// keeps its own record (ownRecord, in RecordFile): the id of every container
// it created, and the name of every container an assignment named, with the
// app the control plane gave it there (its id, which a rename or a move
// keeps). A container that says sheerglass.managed=true is SheerGlass's when
// that record knows its id or its name (or it is a roll's copy of a name it
// knows: <name>-next-<suffix> or <name>-old-<suffix>). One it knows neither
// (made before the record was kept, or while it could not be written) is
// SheerGlass's when its labels are not all its image's: its image has no
// sheerglass.managed label of its own, or one of the labels SheerGlass sets
// at create has a value its image does not give. One made from an image
// with every label it carries is not. When that can't be told (the image
// can't be read), it is left alone: not SheerGlass's to remove, rename or
// adopt, and nothing it holds stops an apply, since an assignment never
// names it.

// appIdentity is an app as the control plane gave it in an assignment: its
// id (ID) or, from a control plane that sent none, its organisation and
// name. Part sets apart a part of the platform held on its own
// (partNamespace).
type appIdentity struct {
	ID   string `json:"id,omitempty"`
	Org  string `json:"org,omitempty"`
	App  string `json:"app,omitempty"`
	Part string `json:"part,omitempty"`
}

// partNamespace is the part of the platform that holds a network namespace
// of its own on a gateway network, with what shares it (the tailnet pair,
// sg-tailnet and sg-caddytailnet): its waits, failures and their memory
// hold it alone, never Caddy, cloudflared, the verifier or an app.
const partNamespace = "netns"

// ownRecord is what the driver made and was told: Created, the ids of the
// containers it created; Names, each container name an assignment named,
// with its app's identity in the newest assignment that named it.
type ownRecord struct {
	Created map[string]bool        `json:"created"`
	Names   map[string]appIdentity `json:"names"`
	// Pulls are the image refs whose pulls were given up (pullmemo.go).
	Pulls map[string]*givenUpPull `json:"given_up_pulls,omitempty"`
	// Aside is each stop-first update under way, by the container's name
	// (setaside.go): written before the old container stops.
	Aside map[string]*asideRecord `json:"set_aside,omitempty"`
	// RouteBlocked is, by name, each holder of a network namespace whose
	// default route left its gateway network, and what it is remembered by
	// (gatewayPrint, netns.go): kept off until either changes, an agent
	// restart included.
	RouteBlocked map[string]string `json:"route_blocked,omitempty"`
}

// recordState is the driver's ownRecord, loaded from RecordFile on first
// use, under its own lock. kept is set when the file could not be read and
// is still in place: it is never written over.
type recordState struct {
	mu     sync.Mutex
	loaded bool
	kept   bool
	rec    ownRecord
}

// record returns the driver's record, loading it once; the caller holds
// d.own.mu. A file that can't be read or parsed is reported and never
// written over: one that does not parse is set aside
// (<file>.bad-<time>) and the record starts empty; one that can't be read
// stays, and nothing is saved over it while the agent runs. What the
// record misses is then judged by the assignments and the labels (owns).
func (d *Driver) record() *ownRecord {
	if d.own.loaded {
		return &d.own.rec
	}
	d.own.loaded = true
	d.own.rec = ownRecord{Created: map[string]bool{}, Names: map[string]appIdentity{}}
	if d.RecordFile == "" {
		return &d.own.rec
	}
	b, err := os.ReadFile(d.RecordFile)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return &d.own.rec
	case err != nil:
		d.logRecord("read", err)
		d.own.kept = true
		return &d.own.rec
	}
	var r ownRecord
	if err := json.Unmarshal(b, &r); err != nil {
		d.logRecord("parse", errors.New("not a record of containers"))
		aside := d.RecordFile + ".bad-" + time.Now().UTC().Format("20060102T150405Z")
		if err := os.Rename(d.RecordFile, aside); err != nil {
			d.logRecord("set aside", err)
			d.own.kept = true
		}
		return &d.own.rec
	}
	if r.Created != nil {
		d.own.rec.Created = r.Created
	}
	if r.Names != nil {
		d.own.rec.Names = r.Names
	}
	d.own.rec.Pulls = r.Pulls
	d.own.rec.Aside = r.Aside
	d.own.rec.RouteBlocked = r.RouteBlocked
	return &d.own.rec
}

// saveRecord writes the record to RecordFile (none: memory only), whole or
// not at all; the caller holds d.own.mu.
func (d *Driver) saveRecord() {
	if d.RecordFile == "" || d.own.kept {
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

// identityOf is c's app as the control plane gave it: its id, or, from a
// control plane that sends none, its organisation and name.
func identityOf(c model.Container) appIdentity {
	if c.AppID != "" {
		return appIdentity{ID: c.AppID}
	}
	id := appIdentity{Org: c.Labels[resolve.LabelOrg], App: c.Labels[resolve.LabelApp]}
	if isNamespacePart(c) {
		id.Part = partNamespace
	}
	return id
}

// isNamespacePart reports whether c is of the platform's partNamespace: a
// platform container with a gateway network (the namespace's holder) or in
// another's namespace.
func isNamespacePart(c model.Container) bool {
	return c.AppID == "" && isPlatform(c) && (c.GatewayNetwork != "" || c.NetworkOf != "")
}

// noteAssignment records the names cs, an assignment's containers, give,
// with their apps (their PriorNames too).
func (d *Driver) noteAssignment(cs []model.Container) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	for _, c := range cs {
		id := identityOf(c)
		for _, n := range []string{c.Name, c.PriorName} {
			if n != "" {
				r.Names[n] = id
			}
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
// the newest assignment that named it gave, or, for a roll's copy of a name
// it knows (rollCopyOf), that name's. ok is false when the record knows
// neither.
func (d *Driver) recordedApp(name string) (appIdentity, bool) {
	d.own.mu.Lock()
	defer d.own.mu.Unlock()
	r := d.record()
	if id, ok := r.Names[name]; ok {
		return id, true
	}
	if base, ok := rollCopyOf(name); ok {
		id, ok := r.Names[base]
		return id, ok
	}
	return appIdentity{}, false
}

// rollCopyOf is the name a roll's copy name is of: <name>-next-<suffix> or
// <name>-old-<suffix>, the suffix rollSuffix's 8 lower-case hex digits.
func rollCopyOf(name string) (string, bool) {
	const n = 8
	if len(name) <= n+1 || name[len(name)-n-1] != '-' {
		return "", false
	}
	suffix := name[len(name)-n:]
	for _, r := range suffix {
		if !('0' <= r && r <= '9' || 'a' <= r && r <= 'f') {
			return "", false
		}
	}
	rest := name[:len(name)-n-1]
	for _, kind := range []string{"-next", "-old"} {
		if base, ok := strings.CutSuffix(rest, kind); ok && base != "" {
			return base, true
		}
	}
	return "", false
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
// is known to neither and its labels are not all its image's
// (setAtCreate). When the image can't be read, it is not.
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
	return setAtCreate(raw, img)
}

// setAtCreate reports whether raw, a container's sheerglass.managed=true
// labels, are not all img's, its image's: the image has no
// sheerglass.managed, or one of the labels SheerGlass sets at create
// (resolve.ContainerLabels) has a value the image does not give it.
func setAtCreate(raw, img map[string]string) bool {
	if _, ok := img[resolve.LabelManaged]; !ok {
		return true
	}
	for _, k := range resolve.ContainerLabels {
		if v, ok := raw[k]; ok {
			if iv, ok := img[k]; !ok || iv != v {
				return true
			}
		}
	}
	return false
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
