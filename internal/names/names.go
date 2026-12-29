// Package names names the Docker objects SheerGlass makes. A new object is
// named sg-<prefix>-<data>-<rest>, where prefix is its organisation's and
// data the app's data name (its name, for an app never renamed or moved,
// unless another app of the organisation held that name's data); an
// object that exists keeps the name it was recorded under, read through a
// Table, and is never named again by rebuilding it. Nothing else in
// SheerGlass builds an object's name.
package names

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
)

// Kind is the kind of a Docker object.
type Kind string

// The kinds of object an app has.
const (
	Container Kind = "container"
	Volume    Kind = "volume"
	Network   Kind = "network"
)

// Object is the name of an app's object: "sg-<prefix>-<app>-<rest>". An
// empty prefix gives the legacy form "sg-<app>-<rest>", the name of an
// object made before organisations had prefixes (tests and fallbacks
// only).
func Object(prefix, app, rest string) string {
	if prefix == "" {
		return "sg-" + app + "-" + rest
	}
	return "sg-" + prefix + "-" + app + "-" + rest
}

// LegacyRef is the ref of name in app's legacy form (sg-<app>-<ref>), and
// whether name is in that form.
func LegacyRef(app, name string) (string, bool) {
	ref, ok := strings.CutPrefix(name, "sg-"+app+"-")
	return ref, ok && ref != ""
}

// Run is the name of a run's container: "sg-<prefix>-<app>_run_<hex>",
// hex being the run id without its "rn-". A service name cannot hold "_",
// so it never clashes with a service's container. An empty prefix gives
// the legacy "sg-<app>_run_<hex>".
func Run(prefix, app, runID string) string {
	hex := strings.TrimPrefix(runID, "rn-")
	if prefix == "" {
		return "sg-" + app + "_run_" + hex
	}
	return "sg-" + prefix + "-" + app + "_run_" + hex
}

// DBReader is the name of the role a postgres resource's read-only queries
// run as (db.read): "sg_read_<data>_<hash>", data being the app's data name
// with its hyphens as underscores (cut to fit postgres's 63 bytes) and hash
// a short digest of the data identity (dataOrg, dataName). It is read from
// the data identity, never the app's name, so a rename or a move keeps the
// role; it can't be the owner's role, which is the data name itself.
func DBReader(dataOrg, dataName string) string {
	sum := sha256.Sum256([]byte(dataOrg + "\x00" + dataName))
	data := strings.ReplaceAll(dataName, "-", "_")
	const fixed = len("sg_read_") + 1 + 16
	if len(data) > 63-fixed {
		data = data[:63-fixed]
	}
	return "sg_read_" + data + "_" + hex.EncodeToString(sum[:8])
}

// Recorded is one object's recorded name. Ref is the name the app's spec
// knows it by (a service, a resource, a network, or a resource's part
// such as "db-pgdata"); NextName is a pending rename's target, "" when
// none.
type Recorded struct {
	Kind                Kind
	Ref, Name, NextName string
}

type key struct {
	kind Kind
	ref  string
}

// Table names one app's objects: the recorded ones by their records, the
// others by Object. It remembers the names it made, for the caller to
// record. A Table is not safe for concurrent use.
type Table struct {
	prefix, app string
	// stem is what a new object's name is built on: the app's data name
	// (NewDataTable), else its name.
	stem     string
	legacy   bool
	recorded map[key]Recorded
	made     map[key]string
}

// NewTable returns the table of app, of the organisation whose prefix is
// prefix, over its recorded names. An empty prefix is an error: a new
// object's name needs one.
func NewTable(prefix, app string, recorded []Recorded) (*Table, error) {
	if prefix == "" {
		return nil, errors.New("names: an organisation prefix is needed to name new objects")
	}
	return newTable(prefix, app, false, recorded), nil
}

// NewDataTable returns the table of app whose data name is dataName, of
// the organisation whose prefix is prefix, over its recorded names: a new
// object is named sg-<prefix>-<dataName>-<rest>. The data name is unique
// in the organisation and never changes, so a renamed or moved app's new
// objects never take the names a new app given its old name makes, nor
// the other way round. For an app never renamed or moved whose data name
// is its name, it names as NewTable does. A run's container is still
// named after the app (Run). An empty prefix or data name is an error.
func NewDataTable(prefix, app, dataName string, recorded []Recorded) (*Table, error) {
	if dataName == "" {
		return nil, errors.New("names: a data name is needed to name new objects")
	}
	t, err := NewTable(prefix, app, recorded)
	if err != nil {
		return nil, err
	}
	t.stem = dataName
	return t, nil
}

// NewLegacyTable returns the table of an app that keeps the legacy form:
// one whose names lost a clash with another app's when they were first
// recorded, so it has no records of its own. Its unrecorded objects are
// named Object("", app, ref) and are not remembered as made: recording a
// name another app holds would fail.
func NewLegacyTable(app string, recorded []Recorded) *Table {
	return newTable("", app, true, recorded)
}

func newTable(prefix, app string, legacy bool, recorded []Recorded) *Table {
	t := &Table{prefix: prefix, app: app, stem: app, legacy: legacy, recorded: map[key]Recorded{}, made: map[key]string{}}
	for _, r := range recorded {
		t.recorded[key{r.Kind, r.Ref}] = r
	}
	return t
}

// App is the app the table names.
func (t *Table) App() string { return t.app }

// Name is the name of the app's object k called ref: its pending rename's
// target, else its recorded name, else a new name (remembered as made).
func (t *Table) Name(k Kind, ref string) string {
	if r, ok := t.recorded[key{k, ref}]; ok {
		if r.NextName != "" {
			return r.NextName
		}
		return r.Name
	}
	n := Object(t.prefix, t.stem, ref)
	if !t.legacy {
		t.made[key{k, ref}] = n
	}
	return n
}

// Prior is the name the object has now while a rename is pending (its
// recorded Name when NextName is set), else "".
func (t *Table) Prior(k Kind, ref string) string {
	if r, ok := t.recorded[key{k, ref}]; ok && r.NextName != "" {
		return r.Name
	}
	return ""
}

// Run is the name of the app's run runID's container.
func (t *Table) Run(runID string) string { return Run(t.prefix, t.app, runID) }

// Made lists the names Name made that were not recorded, sorted by kind,
// then ref.
func (t *Table) Made() []Recorded {
	out := make([]Recorded, 0, len(t.made))
	for k, n := range t.made {
		out = append(out, Recorded{Kind: k.kind, Ref: k.ref, Name: n})
	}
	slices.SortFunc(out, func(a, b Recorded) int {
		if c := strings.Compare(string(a.Kind), string(b.Kind)); c != 0 {
			return c
		}
		return strings.Compare(a.Ref, b.Ref)
	})
	return out
}

// tailnetStatePrefix begins the name of the tailnet pair's state volume.
const tailnetStatePrefix = "sg-tailnetstate-"

// TailnetState is the name of the tailnet pair's state volume for the
// control server whose hash is server (16 lowercase hex, ingress's
// TailnetServer): "sg-tailnetstate-<server>". A new control server is a
// new volume, so its device starts with no state of the old server's.
func TailnetState(server string) string { return tailnetStatePrefix + server }

// IsTailnetState reports whether name is a TailnetState name: the one kind
// of volume a node removes when the server asks (Assignment.DropVolumes).
func IsTailnetState(name string) bool {
	h, ok := strings.CutPrefix(name, tailnetStatePrefix)
	if !ok || len(h) != 16 {
		return false
	}
	for _, c := range h {
		if !('0' <= c && c <= '9' || 'a' <= c && c <= 'f') {
			return false
		}
	}
	return true
}
