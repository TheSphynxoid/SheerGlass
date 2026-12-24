package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Every Docker object an app has is known by a recorded name (the objects
// table): an object that exists is named from its record, never rebuilt;
// a new one is named sg-<prefix>-<data>-<rest>, after the app's data name
// (its name, for an app never renamed or moved, unless another app of the
// organisation held that name's data), and recorded by the deploy that
// makes it. A renamed app's new objects keep its data name, so a new app
// given its old name never takes them.

// recordedNames are app's names as sc reads them: its recorded objects
// (a pending rename's target only once the rename is sent) and, for an
// app with legacy names, every legacy name its stored
// fragments hold that is not recorded for it (the name it lost to another
// app's record at migration 0021, which is still what runs). noRecords
// reports a legacy app with no record at all: its names keep the legacy
// form (names.NewLegacyTable).
func recordedNames(ctx context.Context, st *store.Store, sc *store.Scoped, app string) (rec []names.Recorded, noRecords bool, err error) {
	objs, err := sc.Objects(ctx, app)
	if err != nil {
		return nil, false, err
	}
	mode, err := sc.AppNames(ctx, app)
	if err != nil {
		return nil, false, err
	}
	type key struct {
		kind names.Kind
		ref  string
	}
	have := map[key]bool{}
	for _, o := range objs {
		rec = append(rec, names.Recorded{Kind: names.Kind(o.Kind), Ref: o.Ref, Name: o.Name, NextName: o.NextName})
		have[key{names.Kind(o.Kind), o.Ref}] = true
	}
	if mode != store.NamesLegacy {
		return rec, false, nil
	}
	frags, err := appFragmentRows(ctx, sc, app)
	if err == nil {
		// A damaged one's names are those the node runs.
		frags, err = undamaged(carryRows(ctx, st, sc, frags))
	}
	if err != nil {
		return nil, false, err
	}
	// A rename's target becomes a name only once the rename pass sends it
	// (its fragments hold the new name, rename.go): until then the
	// container keeps its name, for a deploy too, and its route its new
	// name's fallback.
	sent := map[string]bool{}
	for _, fr := range frags {
		var f model.Assignment
		if err := json.Unmarshal([]byte(fr.fragment), &f); err != nil {
			return nil, false, fmt.Errorf("fragment %s on %s: %w", app, fr.node, err)
		}
		for _, c := range f.Containers {
			sent[c.Name] = true
		}
	}
	for i := range rec {
		if rec[i].Kind == names.Container && rec[i].NextName != "" && !sent[rec[i].NextName] {
			rec[i].NextName = ""
		}
	}
	pin := func(k names.Kind, name string) {
		ref, ok := names.LegacyRef(app, name)
		if !ok || have[key{k, ref}] {
			return
		}
		have[key{k, ref}] = true
		rec = append(rec, names.Recorded{Kind: k, Ref: ref, Name: name})
	}
	for _, fr := range frags {
		var f model.Assignment
		if err := json.Unmarshal([]byte(fr.fragment), &f); err != nil {
			return nil, false, fmt.Errorf("fragment %s on %s: %w", app, fr.node, err)
		}
		for _, c := range f.Containers {
			pin(names.Container, c.Name)
		}
		for _, v := range f.Volumes {
			pin(names.Volume, v.Name)
		}
		for _, n := range f.Networks {
			pin(names.Network, n.Name)
		}
	}
	return rec, len(objs) == 0, nil
}

// appNames is app's names table, read through sc (see recordedNames); a
// new object is named with the prefix of sc's organisation and the app's
// data name (its name while it has no apps row).
func (s *Service) appNames(ctx context.Context, sc *store.Scoped, app string) (*names.Table, error) {
	t, _, err := s.appNamesRead(ctx, sc, app)
	return t, err
}

// appNamesRead is appNames and the recorded names it was built from
// (recordedNames), for a deploy to compare in its transaction
// (sameRecorded).
func (s *Service) appNamesRead(ctx context.Context, sc *store.Scoped, app string) (*names.Table, []names.Recorded, error) {
	rec, noRecords, err := recordedNames(ctx, s.st, sc, app)
	if err != nil {
		return nil, nil, err
	}
	read := slices.Clone(rec)
	if noRecords {
		return names.NewLegacyTable(app, rec), read, nil
	}
	o, err := s.st.Org(ctx, sc.Org())
	if err != nil {
		return nil, nil, fmt.Errorf("names of %s: %w", app, err)
	}
	stem := app
	switch d, err := sc.AppData(ctx, app); {
	case err == nil && d.Name != "":
		stem = d.Name
	case err != nil && !errors.Is(err, store.ErrNotFound):
		return nil, nil, fmt.Errorf("names of %s: %w", app, err)
	}
	t, err := names.NewDataTable(o.Prefix, app, stem, rec)
	if err != nil {
		return nil, nil, fmt.Errorf("names of %s: %w", app, err)
	}
	return t, read, nil
}

// sameRecorded reports whether a and b (recordedNames of one app) hold
// the same names, in any order.
func sameRecorded(a, b []names.Recorded) bool {
	if len(a) != len(b) {
		return false
	}
	cmp := func(x, y names.Recorded) int {
		return strings.Compare(string(x.Kind)+"\x00"+x.Ref+"\x00"+x.Name+"\x00"+x.NextName,
			string(y.Kind)+"\x00"+y.Ref+"\x00"+y.Name+"\x00"+y.NextName)
	}
	a, b = slices.Clone(a), slices.Clone(b)
	slices.SortFunc(a, cmp)
	slices.SortFunc(b, cmp)
	return slices.Equal(a, b)
}

// findRecorded is the name of app's object k called ref among rec, and
// whether there is one: a lookup that makes no name.
func findRecorded(rec []names.Recorded, k names.Kind, ref string) (string, bool) {
	i := slices.IndexFunc(rec, func(r names.Recorded) bool { return r.Kind == k && r.Ref == ref })
	if i < 0 {
		return "", false
	}
	if rec[i].NextName != "" {
		return rec[i].NextName, true
	}
	return rec[i].Name, true
}

// recordMade records the names t made, as app's objects, through sc (the
// deploy's handle, bound to its transaction). A name another app holds is
// errDeployInvalid, naming only this app's object.
func recordMade(ctx context.Context, sc *store.Scoped, app string, t *names.Table) error {
	var objs []store.Object
	for _, m := range t.Made() {
		objs = append(objs, store.Object{App: app, Kind: string(m.Kind), Ref: m.Ref, Name: m.Name})
	}
	err := sc.RecordObjects(ctx, app, objs)
	if taken := (*store.NameTakenError)(nil); errors.As(err, &taken) {
		return errDeployInvalid{fmt.Sprintf("the Docker name of app %s's %s %q is already another app's: rename %q in the spec",
			app, taken.Kind, taken.Ref, taken.Ref)}
	}
	return err
}

// labelled is the index of the container of f labelled key=value (a
// service's or a resource's), -1 when there is none.
func labelled(f *model.Assignment, key, value string) int {
	if f == nil {
		return -1
	}
	return slices.IndexFunc(f.Containers, func(c model.Container) bool {
		return c.Labels[key] == value && c.Labels[resolve.LabelRun] == ""
	})
}
