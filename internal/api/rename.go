package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The one-time prefix rename (A2b). An app that ran before organisations
// had prefixes keeps its containers' legacy names (sg-<app>-<rest>) until
// each is renamed, live, to its organisation's (sg-<prefix>-<app>-<rest>):
// Docker's rename of the running container, nothing stopped, created or
// removed. A container is renamed only when all of these hold:
//
//   - the default organisation's audit log holds upgrade.completed whose
//     to is the running version (renameGate);
//   - every node holding the app has an agent that renames (rename=1);
//   - no Env value (nor command argument) of the app's stored fragments
//     contains its name: in practice after the app's first deploy on
//     v0.16.0, which moves postgres consumers to the alias db; a
//     hand-written value naming it keeps it waiting (audited, names only);
//   - it carries no files (its files directory is named after it) and
//     mounts nothing (no volume, no host directory): v0.16.0 renames only
//     containers that hold no data. A container that holds a volume keeps
//     its legacy name (audited as kept): an assignment that names it back
//     without PriorName (a rollback, an older agent, a raced deploy) would
//     make an agent create its twin on the same volume before removing the
//     renamed one, which for postgres is two servers on one data directory;
//   - for an exposed one, the ingress node has applied a Caddy config that
//     dials it under both names.
//
// The send (step 2) checks the values, the files, the mounts and the
// nodes' rename flag again in its own transaction.
//
// The pass runs in steps, per app, each step a later pass:
//
//  1. Routes: the containers' new names are recorded as their pending
//     rename's target (objects.next_name); the ingress node is recomposed,
//     its routes to them dialling the new name, then the old one
//     (Route.Fallback); apps.rename_gen is that node's generation. An app
//     with nothing exposed goes on to step 2 at once.
//  2. Renames: once the ingress node reported that generation applied
//     (the report marks rename_gen negative) and renameSettle has passed,
//     the app's fragments name each container by its new name with its
//     old one as PriorName, and the app's nodes are recomposed: the agent
//     renames.
//  3. Retry: a rename not confirmed renameRetry later has its nodes'
//     assignments stored again (generation raised, body unchanged).
//
// Only what a node reports observing is recorded (confirmRenames): until
// then every reader (backup jobs, log reads, Caddy's fallback) keeps the
// old name. Once no rename of the app is pending, the fragments lose their
// PriorName, Caddy its fallback, and app.names is audited; once every
// container has the prefix, the app's names are prefixed.

// renameSettle is how long after the ingress node's report of the
// two-upstream Caddy config the renames wait: Caddy reads its config file
// about once a second.
const renameSettle = 10 * time.Second

// renameRetry is how long a step sent and not confirmed waits before it is
// sent again.
const renameRetry = 30 * time.Minute

// renameStuck is how long after its renames were sent an app with some
// still not confirmed is audited as stuck (app.names, stuck): its Caddy
// fallbacks stay, and its retries go on, until they are confirmed.
const renameStuck = 6 * time.Hour

// renameState serialises the rename pass and the reports' confirmations,
// and remembers when each app's last step was sent (org/app -> time; lost
// at a restart, which then sends again at once).
type renameState struct {
	mu    sync.Mutex
	sent  map[string]time.Time
	since map[string]time.Time // org/app -> when its renames were sent
	noted map[string]bool      // log lines written once
}

// once reports whether key is new to it (and remembers it).
func (r *renameState) once(key string) bool {
	if r.noted[key] {
		return false
	}
	if r.noted == nil {
		r.noted = map[string]bool{}
	}
	r.noted[key] = true
	return true
}

// wakeRenames asks the rename loop for a pass (Options.RenameWake); a wake
// already waiting covers this one.
func (s *Service) wakeRenames() {
	if s.renameWake == nil {
		return
	}
	select {
	case s.renameWake <- struct{}{}:
	default:
	}
}

// renameGate reports whether the box's upgrade to this version is
// complete: the default organisation's audit log holds upgrade.completed
// whose to is the running version, recorded when it happened. One
// recorded late (recorded_late: a later upgrade or rollback sent it) is
// not taken: after a rollback it stands for an upgrade the box no longer
// runs, and would open the gate before the next upgrade to this version
// completes. A server with no version never opens it.
func (s *Service) renameGate(ctx context.Context) (bool, error) {
	if s.version == "" {
		return false, nil
	}
	es, err := s.log.List(ctx, s.systemScope(s.settings.DefaultOrg()), audit.Filter{Action: "upgrade.completed"})
	if err != nil {
		return false, err
	}
	for _, e := range es {
		if late, _ := e.Data["recorded_late"].(bool); late {
			continue
		}
		// A record sent late by an upgrader of before recorded_late says so in its error.
		if why, _ := e.Data["error"].(string); strings.HasPrefix(why, audit.UpgradeLateNote) {
			continue
		}
		if to, _ := e.Data["to"].(string); to == s.version {
			return true, nil
		}
	}
	return false, nil
}

// renamable is the refs of app's recorded containers (objs) that may be
// renamed now: no rename pending, held by one of frags (the app's stored
// fragments) under their recorded name, with no files and no mounts, and
// whose name no value of the app's containers contains
// (renameCandidates).
func renamable(frags []*model.Assignment, app string, objs []store.Object) []string {
	ok, _, _ := renameCandidates(frags, app, objs)
	return ok
}

// keptName reports whether c keeps its name for good in v0.16.0: it
// carries files (its files directory is named after it) or mounts
// anything (a volume or a host directory: it holds data, and a twin
// created under its old name would share it; see the top of this file).
func keptName(c model.Container) bool {
	return len(c.Files) > 0 || len(c.Mounts) > 0
}

// renameCandidates is renamable's refs; the names of the containers that
// would be renamable but for a value of the app's containers, or of any
// container of others (the organisation's other fragments on the app's
// nodes), naming them (nameTexts): they wait, re-checked at every pass;
// and the names of those kept for good (keptName: files or mounts).
func renameCandidates(frags []*model.Assignment, app string, objs []store.Object, others ...*model.Assignment) (ok, waiting, kept []string) {
	held := map[string]model.Container{}
	for _, f := range frags {
		for _, c := range f.Containers {
			if c.Labels[resolve.LabelApp] == app && c.Labels[resolve.LabelRun] == "" {
				held[c.Name] = c
			}
		}
	}
	texts := nameTexts(app, frags, others)
	for _, o := range objs {
		if o.Kind != string(names.Container) || o.NextName != "" {
			continue
		}
		c, found := held[o.Name]
		if !found || c.PriorName != "" {
			continue
		}
		if keptName(c) {
			kept = append(kept, o.Name)
			continue
		}
		if namedIn(texts, o.Name) {
			waiting = append(waiting, o.Name)
			continue
		}
		ok = append(ok, o.Ref)
	}
	slices.Sort(ok)
	slices.Sort(waiting)
	slices.Sort(kept)
	return ok, waiting, kept
}

// nameTexts is every value that may name a container by its name: the Env
// values, command arguments, health check commands and file contents of
// app's containers in frags and of every container of others.
func nameTexts(app string, frags, others []*model.Assignment) []string {
	var texts []string
	add := func(c model.Container) {
		for _, v := range c.Env {
			texts = append(texts, v)
		}
		texts = append(texts, c.Cmd...)
		if c.Health != nil {
			texts = append(texts, c.Health.Cmd...)
		}
		for _, f := range c.Files {
			texts = append(texts, string(f.Content))
		}
	}
	for _, f := range others {
		for _, c := range f.Containers {
			add(c)
		}
	}
	for _, f := range frags {
		for _, c := range f.Containers {
			if c.Labels[resolve.LabelApp] == app && c.Labels[resolve.LabelRun] == "" {
				add(c)
			}
		}
	}
	return texts
}

// namedIn reports whether any of texts contains name.
func namedIn(texts []string, name string) bool {
	return slices.ContainsFunc(texts, func(t string) bool { return strings.Contains(t, name) })
}

// otherFrags is the fragments of all's organisation's apps but app on
// nodeIDs, read through all. A damaged one is an error: what its env names
// can't be told (a part carried over is sealed), so the rename waits.
func otherFrags(ctx context.Context, all *store.Scoped, app string, nodeIDs []string) ([]*model.Assignment, error) {
	var others []*model.Assignment
	for _, n := range nodeIDs {
		rows, err := nodeFragments(ctx, all, n)
		if err != nil {
			return nil, err
		}
		for _, r := range rows {
			if r.app == app {
				continue
			}
			var f model.Assignment
			if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
				return nil, fmt.Errorf("fragment %s on %s: %w", r.app, r.node, err)
			}
			others = append(others, &f)
		}
	}
	return others, nil
}

// pendingRenames is app's pending renames, read through sc: each
// container's recorded name to its target. None for an app with none.
func pendingRenames(ctx context.Context, sc *store.Scoped, app string) (map[string]string, error) {
	objs, err := sc.Objects(ctx, app)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, o := range objs {
		if o.Kind == string(names.Container) && o.NextName != "" {
			out[o.Name] = o.NextName
		}
	}
	return out, nil
}

// keepUnconfirmedNames renames, in f (one of app's fragments), each
// container whose rename is sent but not confirmed (its name a pending
// target of pending, as pendingRenames reads it) back to its PriorName:
// the name it runs under until the node reports the rename.
func keepUnconfirmedNames(f *model.Assignment, pending map[string]string) {
	targets := map[string]bool{}
	for _, n := range pending {
		targets[n] = true
	}
	for i := range f.Containers {
		if c := &f.Containers[i]; c.PriorName != "" && targets[c.Name] {
			c.Name = c.PriorName
		}
	}
}

// runningName is the name c (of a fragment) runs under now: its PriorName
// while its rename is sent and not confirmed (rec, the app's recorded
// names, holds c's name as a pending target), else its name.
func runningName(c model.Container, rec []names.Recorded) string {
	if c.PriorName == "" {
		return c.Name
	}
	if slices.ContainsFunc(rec, func(r names.Recorded) bool { return r.Kind == names.Container && r.NextName == c.Name }) {
		return c.PriorName
	}
	return c.Name
}

// RenamePrefixes is the box's rename pass (see the top of this file): for
// each organisation's legacy app, once the gate is open, it sets the next
// renames, sends those whose Caddy step is applied, and sends again those
// not confirmed. now is the pass's time. One app's failure is logged and
// returned with the others'; the other apps go on.
func (s *Service) RenamePrefixes(ctx context.Context, now time.Time) error {
	open, err := s.renameGate(ctx)
	if err != nil || !open {
		return err
	}
	s.renames.mu.Lock()
	defer s.renames.mu.Unlock()
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	ingID, err := s.ingressNode(ctx)
	if err != nil {
		return err
	}
	var errs []error
	for _, o := range orgs {
		all := s.systemScope(o.ID)
		apps, err := all.LegacyApps(ctx)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, app := range apps {
			if err := s.renameApp(ctx, all, o.Prefix, ingID, app, now); err != nil {
				errs = append(errs, fmt.Errorf("rename of %s/%s: %w", o.ID, app, err))
			}
		}
	}
	return errors.Join(errs...)
}

// ingressNode is the id of the box's ingress node, "" when none is set or
// registered.
func (s *Service) ingressNode(ctx context.Context) (string, error) {
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil {
		return "", err
	}
	nodes, err := s.boxNodes(ctx)
	if err != nil {
		return "", err
	}
	return ingressNodeID(snap, nodes), nil
}

// appFrags is app's stored fragments, read through all, by node.
func appFrags(ctx context.Context, all *store.Scoped, app string) (map[string]*model.Assignment, error) {
	rows, err := appFragments(ctx, all, app)
	if err != nil {
		return nil, err
	}
	out := map[string]*model.Assignment{}
	for _, r := range rows {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", app, r.node, err)
		}
		out[r.node] = &f
	}
	return out, nil
}

// renameApp is the pass for org's legacy app (see RenamePrefixes).
func (s *Service) renameApp(ctx context.Context, all *store.Scoped, prefix, ingID, app string, now time.Time) error {
	if prefix == "" {
		return nil
	}
	org := all.Org()
	// An app being renamed or moved is left alone: its names are final
	// once it settles. The targets (step 1) and the send (step 2) check
	// again in their transactions.
	if state, _, err := all.AppState(ctx, app); err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	} else if state != store.AppStateNone {
		return nil
	}
	appID, err := readAppID(ctx, all, app)
	if err != nil || appID == "" {
		return err
	}
	objs, err := all.Objects(ctx, app)
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(objs, func(o store.Object) bool { return o.Kind == string(names.Container) }) {
		return nil // no records: it keeps its legacy names
	}
	frags, err := appFrags(ctx, all, app)
	if err != nil || len(frags) == 0 {
		return err
	}
	nodeIDs := slices.Sorted(maps.Keys(frags))
	for _, n := range nodeIDs {
		on, err := s.st.NodeRenames(ctx, n)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if !on {
			return nil // a node holding it cannot rename yet
		}
	}
	key := org + "/" + app
	fragList := slices.Collect(maps.Values(frags))
	held := map[string]bool{}
	for _, f := range fragList {
		for _, c := range f.Containers {
			held[c.Name] = true
		}
	}

	// A pending rename whose container no fragment holds any more (its
	// service gone) is dropped.
	stale := map[string]string{}
	for _, o := range objs {
		if o.Kind == string(names.Container) && o.NextName != "" && !held[o.Name] && !held[o.NextName] {
			stale[o.Ref] = ""
		}
	}
	if len(stale) > 0 {
		if err := all.SetNextNames(ctx, app, stale); err != nil {
			return err
		}
		if objs, err = all.Objects(ctx, app); err != nil {
			return err
		}
	}

	pfx := names.Object(prefix, app, "")
	// The organisation's other apps on these nodes: a value of theirs
	// naming one of app's containers keeps it waiting too.
	others, err := otherFrags(ctx, all, app, nodeIDs)
	if err != nil {
		return err
	}
	texts := nameTexts(app, fragList, others)
	// A target chosen but not yet sent whose old name a value now names
	// (an env set or a deploy since) is dropped: it waits like any other.
	// Its route loses its fallback at the next compose of the ingress
	// node, below.
	dropped := map[string]string{}
	for _, o := range objs {
		if o.Kind == string(names.Container) && o.NextName != "" && !held[o.NextName] && namedIn(texts, o.Name) {
			dropped[o.Ref] = ""
		}
	}
	if len(dropped) > 0 {
		if err := all.SetNextNames(ctx, app, dropped); err != nil {
			return err
		}
		if objs, err = all.Objects(ctx, app); err != nil {
			return err
		}
	}
	prefixed := func(n string) bool { return strings.HasPrefix(n, pfx) }
	ok, waiting, kept := renameCandidates(fragList, app, objs, others...)
	ok = slices.DeleteFunc(ok, func(ref string) bool {
		i := slices.IndexFunc(objs, func(o store.Object) bool { return o.Kind == string(names.Container) && o.Ref == ref })
		return prefixed(objs[i].Name)
	})
	// Names only: never the env key or value that names them. Each is
	// audited when its set changes, not at every pass; a container that
	// already has the prefix is neither.
	if err := s.auditNamesState(ctx, all, app, "waiting", slices.DeleteFunc(waiting, prefixed)); err != nil {
		return err
	}
	if err := s.auditNamesState(ctx, all, app, "kept", slices.DeleteFunc(kept, prefixed)); err != nil {
		return err
	}
	pending := slices.ContainsFunc(objs, func(o store.Object) bool { return o.Kind == string(names.Container) && o.NextName != "" })
	if !pending && len(ok) > 0 {
		// Step 1: the targets. One taken (another object holds it) keeps
		// its container's name; the others go on. In one transaction that
		// sees a rename or move of the app committed since the pass looked.
		var taken []string
		err := s.st.Tx(ctx, func(tx *store.Store) error {
			own := all.In(tx)
			if err := s.refuseChanging(ctx, own, app, appID); err != nil {
				return err
			}
			taken = nil
			for _, ref := range ok {
				err := own.SetNextNames(ctx, app, map[string]string{ref: names.Object(prefix, app, ref)})
				if errors.Is(err, store.ErrNameTaken) {
					taken = append(taken, ref)
					continue
				}
				if err != nil {
					return err
				}
			}
			return own.SetRenameGen(ctx, app, 0)
		})
		if err != nil {
			return err
		}
		for _, ref := range taken {
			if s.renames.once(key + "/taken/" + ref) {
				log.Printf("sheerglassd: rename: %s/%s: the new name of container %s is taken; it keeps its name", org, app, ref)
			}
		}
		if objs, err = all.Objects(ctx, app); err != nil {
			return err
		}
	}

	// The pending renames: sent (the fragments hold the new name) or not.
	var unsent, sent []string
	for _, o := range objs {
		if o.Kind != string(names.Container) || o.NextName == "" {
			continue
		}
		if held[o.NextName] {
			sent = append(sent, o.Ref)
		} else {
			unsent = append(unsent, o.Ref)
		}
	}
	if len(dropped) > 0 && len(unsent) == 0 {
		// Nothing left to send: the dropped ones' fallbacks go now.
		if err := all.SetRenameGen(ctx, app, 0); err != nil {
			return err
		}
		if ingID != "" {
			if err := s.resendAssignments(ctx, []string{ingID}); err != nil {
				return err
			}
		}
	}
	if len(unsent) == 0 && len(sent) == 0 {
		return s.finishRenames(ctx, all, prefix, ingID, app)
	}
	if len(unsent) > 0 {
		exposed, err := s.exposedOn(ctx, all, app, ingID, frags)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(unsent, func(ref string) bool { return exposed[ref] }) {
			gen, err := all.RenameGen(ctx, app)
			if err != nil {
				return err
			}
			switch {
			case gen == 0:
				// Caddy first: dial the new name, then the old.
				return s.routeRenames(ctx, all, app, ingID, now)
			case gen > 0:
				// Not yet reported applied: sent again after a while.
				if now.Sub(s.renameSent(key)) < renameRetry {
					return nil
				}
				return s.routeRenames(ctx, all, app, ingID, now)
			}
			// Measured from the ingress node's latest report, not the one
			// that reached rename_gen: reports are event-driven (apply,
			// events), so a later one only delays this. Were reports ever
			// periodic and under renameSettle apart, this would starve:
			// store the time rename_gen was marked applied instead.
			_, at, err := s.st.NodeReportOf(ctx, ingID)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if err != nil || now.Sub(at) < renameSettle {
				return nil
			}
		}
		// Step 2.
		if err := s.sendRenames(ctx, all, app, ingID, nodeIDs, unsent); err != nil {
			return err
		}
		s.markRenameSent(key, now)
		if s.renames.since == nil {
			s.renames.since = map[string]time.Time{}
		}
		s.renames.since[key] = now
		return nil
	}
	// Step 3: sent and not confirmed. Past renameStuck since the send,
	// the containers are audited as stuck (once); the retries go on. A
	// send this server did not see (made before a restart) counts from
	// the first pass that finds it.
	if s.renames.since[key].IsZero() {
		if s.renames.since == nil {
			s.renames.since = map[string]time.Time{}
		}
		s.renames.since[key] = now
	}
	if first := s.renames.since[key]; now.Sub(first) >= renameStuck {
		var stuck []string
		for _, o := range objs {
			if o.Kind == string(names.Container) && slices.Contains(sent, o.Ref) {
				stuck = append(stuck, o.Name)
			}
		}
		slices.Sort(stuck)
		if err := s.auditNamesState(ctx, all, app, "stuck", stuck); err != nil {
			return err
		}
	}
	if now.Sub(s.renameSent(key)) < renameRetry {
		return nil
	}
	if err := s.resendAssignments(ctx, nodeIDs); err != nil {
		return err
	}
	s.markRenameSent(key, now)
	return nil
}

func (s *Service) renameSent(key string) time.Time {
	return s.renames.sent[key]
}

func (s *Service) markRenameSent(key string, at time.Time) {
	if s.renames.sent == nil {
		s.renames.sent = map[string]time.Time{}
	}
	s.renames.sent[key] = at
}

// exposedOn is the refs of app's services exposed on the ingress node
// ingID (their container in the app's fragment there), from its latest
// spec: none when there is no ingress node or no fragment on it.
func (s *Service) exposedOn(ctx context.Context, all *store.Scoped, app, ingID string, frags map[string]*model.Assignment) (map[string]bool, error) {
	out := map[string]bool{}
	f := frags[ingID]
	if ingID == "" || f == nil {
		return out, nil
	}
	raw, _, err := all.LatestSpec(ctx, app)
	if errors.Is(err, store.ErrNotFound) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	a, err := listsAside(effectiveSpec(ctx, all, app, raw))
	if err != nil {
		return nil, fmt.Errorf("spec of %s: %w", app, err)
	}
	for _, e := range ingress.ExposedDomains(a) {
		if e.HostRoute == "" && labelled(f, resolve.LabelService, e.Service) >= 0 {
			out[e.Service] = true
		}
	}
	return out, nil
}

// routeRenames is step 1's Caddy part: the ingress node is recomposed (its
// routes to app's containers with a pending rename dial the new name, then
// the old), its assignment stored again when the compose changed nothing
// (so a new generation is applied and reported), and app's rename_gen set
// to that generation.
func (s *Service) routeRenames(ctx context.Context, all *store.Scoped, app, ingID string, now time.Time) error {
	if err := s.resendAssignments(ctx, []string{ingID}); err != nil {
		return err
	}
	g, err := s.st.AssignmentGeneration(ctx, ingID)
	if err != nil {
		return err
	}
	if err := all.SetRenameGen(ctx, app, g); err != nil {
		return err
	}
	s.markRenameSent(all.Org()+"/"+app, now)
	return nil
}

// resendAssignments recomposes nodeIDs and stores again, generation
// raised and body unchanged, the assignment of each that the compose did
// not change, then wakes them all: each applies its assignment again.
func (s *Service) resendAssignments(ctx context.Context, nodeIDs []string) error {
	in, nodeNames, err := s.renameInputs(ctx, nodeIDs)
	if err != nil {
		return err
	}
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		_, woken, err := s.recomposeIn(ctx, tx, nodeIDs, nodeNames, in)
		if err != nil {
			return err
		}
		for _, id := range nodeIDs {
			if slices.Contains(woken, id) {
				continue
			}
			body, _, err := tx.Assignment(ctx, id)
			if errors.Is(err, store.ErrNotFound) {
				continue
			}
			if err != nil {
				return err
			}
			if _, err := tx.PutAssignment(ctx, id, body); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, id := range nodeIDs {
		s.wakeNode(id)
	}
	return nil
}

// renameInputs is what composing nodeIDs needs (nodeInputs) and the box's
// node names by id.
func (s *Service) renameInputs(ctx context.Context, nodeIDs []string) (*nodeInputs, map[string]string, error) {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, nil, err
	}
	nodeNames := map[string]string{}
	for _, n := range nodes {
		nodeNames[n.ID] = n.Name
	}
	in, err := s.nodeInputs(ctx, nodeIDs, nil)
	if err != nil {
		return nil, nil, err
	}
	return in, nodeNames, nil
}

// sendRenames is step 2: in one transaction, app's fragments name each
// container of refs by its pending rename's target, its current name as
// its PriorName (DependsOn mapped, config hash taken again), and the app's
// nodes and the ingress node are recomposed; then they are woken. What the
// pass checked is checked again in the transaction, against the
// fragments as they are now: a container a value names, or that carries
// files or mounts, is not renamed (its target cleared), and nothing is
// sent while a node holding the app has no agent that renames.
func (s *Service) sendRenames(ctx context.Context, all *store.Scoped, app, ingID string, nodeIDs, refs []string) error {
	ids := slices.Clone(nodeIDs)
	if ingID != "" && !slices.Contains(ids, ingID) {
		ids = append(ids, ingID)
	}
	in, nodeNames, err := s.renameInputs(ctx, ids)
	if err != nil {
		return err
	}
	appID, err := readAppID(ctx, all, app)
	if err != nil {
		return err
	}
	if appID == "" {
		return nil
	}
	var woken []string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		own := all.In(tx)
		if err := s.refuseChanging(ctx, own, app, appID); err != nil {
			return err
		}
		objs, err := own.Objects(ctx, app)
		if err != nil {
			return err
		}
		// The values as they are now, in this transaction: a container a
		// value names since its target was chosen is not renamed; its
		// target is cleared, so it waits, and its route loses its
		// fallback in the compose below.
		frags, err := appFrags(ctx, own, app)
		if err != nil {
			return err
		}
		// A deploy since the pass read the app may have placed it on a
		// node whose agent does not rename: nothing is sent, the targets
		// stay, and a later pass decides again.
		for _, n := range slices.Sorted(maps.Keys(frags)) {
			on, err := tx.NodeRenames(ctx, n)
			if err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			if !on {
				return nil
			}
		}
		others, err := otherFrags(ctx, own, app, slices.Sorted(maps.Keys(frags)))
		if err != nil {
			return err
		}
		texts := nameTexts(app, slices.Collect(maps.Values(frags)), others)
		held := map[string]model.Container{}
		for _, f := range frags {
			for _, c := range f.Containers {
				if c.Labels[resolve.LabelApp] == app && c.Labels[resolve.LabelRun] == "" {
					held[c.Name] = c
				}
			}
		}
		targets := map[string]string{}
		drop := map[string]string{}
		for _, o := range objs {
			if o.Kind != string(names.Container) || o.NextName == "" || !slices.Contains(refs, o.Ref) {
				continue
			}
			if c, ok := held[o.Name]; (ok && keptName(c)) || namedIn(texts, o.Name) {
				drop[o.Ref] = ""
				continue
			}
			targets[o.Name] = o.NextName
		}
		if len(drop) > 0 {
			if err := own.SetNextNames(ctx, app, drop); err != nil {
				return err
			}
		}
		if err := rewriteFragments(ctx, own, app, func(f *model.Assignment) (bool, error) {
			return renameContainers(f, targets)
		}); err != nil {
			return err
		}
		if err := own.SetRenameGen(ctx, app, 0); err != nil {
			return err
		}
		_, woken, err = s.recomposeIn(ctx, tx, ids, nodeNames, in)
		return err
	})
	if err != nil {
		return err
	}
	for _, id := range woken {
		s.wakeNode(id)
	}
	return nil
}

// rewriteFragments applies change to each of app's stored fragments,
// through all (bound to the caller's transaction), and stores those it
// changed; nothing else of the fragment row (its deployment, generation,
// settled state) moves.
func rewriteFragments(ctx context.Context, all *store.Scoped, app string, change func(*model.Assignment) (bool, error)) error {
	return rewriteFragmentsOn(ctx, all, app, func(_ string, f *model.Assignment) (bool, error) { return change(f) })
}

// rewriteFragmentsOn is rewriteFragments, telling change the node of each.
func rewriteFragmentsOn(ctx context.Context, all *store.Scoped, app string, change func(node string, f *model.Assignment) (bool, error)) error {
	rows, err := appFragments(ctx, all, app)
	if err != nil {
		return err
	}
	for _, r := range rows {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			return fmt.Errorf("fragment %s on %s: %w", app, r.node, err)
		}
		changed, err := change(r.node, &f)
		if err != nil {
			return fmt.Errorf("fragment %s on %s: %w", app, r.node, err)
		}
		if !changed {
			continue
		}
		b, err := json.Marshal(&f)
		if err != nil {
			return err
		}
		sealed, err := sealFragment(ctx, all, app, r.node, b)
		if err != nil {
			return err
		}
		if _, err := all.Q().ExecContext(ctx, `UPDATE app_fragments SET fragment_enc=@fragment
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND node_id=@node`,
			sql.Named("fragment", sealed), sql.Named("app", app), sql.Named("node", r.node)); err != nil {
			return err
		}
	}
	return nil
}

// relabelFragments sets, in each of app's stored fragments (through all,
// bound to the caller's transaction), the sheerglass.org and
// sheerglass.app label values of every container and network that carries
// an app label to org and name: what a rename or a move of the app
// changes in them. Nothing else of a fragment changes: no name, env,
// mount, network, file or hash (the deploy hash a later compose takes
// leaves sheerglass.* labels out; a non-rolling node is sent the stored
// config hash as it is), so the agent keeps every container.
func relabelFragments(ctx context.Context, all *store.Scoped, app, org, name string) error {
	return rewriteFragments(ctx, all, app, func(f *model.Assignment) (bool, error) {
		changed := false
		set := func(l map[string]string) map[string]string {
			if _, ok := l[resolve.LabelApp]; !ok || (l[resolve.LabelOrg] == org && l[resolve.LabelApp] == name) {
				return l
			}
			l = maps.Clone(l)
			l[resolve.LabelOrg], l[resolve.LabelApp], changed = org, name, true
			return l
		}
		for i := range f.Containers {
			f.Containers[i].Labels = set(f.Containers[i].Labels)
		}
		for i := range f.Networks {
			f.Networks[i].Labels = set(f.Networks[i].Labels)
		}
		return changed, nil
	})
}

// renameContainers names each container of f whose name targets maps by
// its target, with its old name as PriorName, maps every DependsOn
// through targets, and takes again the config hash of each container so
// changed (over the names it has now, as a deploy would). It reports
// whether f changed.
func renameContainers(f *model.Assignment, targets map[string]string) (bool, error) {
	changed := false
	for i := range f.Containers {
		c := &f.Containers[i]
		moved := false
		if next, ok := targets[c.Name]; ok && c.PriorName == "" {
			c.PriorName, c.Name, moved = c.Name, next, true
		}
		for j, d := range c.DependsOn {
			if next, ok := targets[d]; ok {
				if !moved {
					c.DependsOn = slices.Clone(c.DependsOn)
				}
				c.DependsOn[j], moved = next, true
			}
		}
		if !moved {
			continue
		}
		c.Labels = maps.Clone(c.Labels)
		if err := resolve.SetConfigHash(c); err != nil {
			return false, err
		}
		changed = true
	}
	return changed, nil
}

// finishRenames ends org's app's renames once none is pending: its
// fragments lose their PriorNames (the routes their fallbacks), its
// rename_gen is cleared, the renames are audited (app.names, names only),
// and once every one of its containers has the prefix and every object of
// its fragments is recorded its names are prefixed; then its nodes and the
// ingress node are recomposed. With a rename still pending it does
// nothing.
func (s *Service) finishRenames(ctx context.Context, all *store.Scoped, prefix, ingID, app string) error {
	org := all.Org()
	objs, err := all.Objects(ctx, app)
	if err != nil {
		return err
	}
	if slices.ContainsFunc(objs, func(o store.Object) bool { return o.Kind == string(names.Container) && o.NextName != "" }) {
		return nil
	}
	frags, err := appFrags(ctx, all, app)
	if err != nil {
		return err
	}
	recorded := map[string]bool{}
	for _, o := range objs {
		recorded[o.Kind+"/"+o.Name] = true
	}
	pfx := names.Object(prefix, app, "")
	var renamed []map[string]string
	prefixed := prefix != ""
	for _, n := range slices.Sorted(maps.Keys(frags)) {
		f := frags[n]
		for _, c := range f.Containers {
			if c.PriorName != "" {
				renamed = append(renamed, map[string]string{"from": c.PriorName, "to": c.Name})
			}
			if !strings.HasPrefix(c.Name, pfx) || !recorded[string(names.Container)+"/"+c.Name] {
				prefixed = false
			}
		}
		for _, v := range f.Volumes {
			prefixed = prefixed && recorded[string(names.Volume)+"/"+v.Name]
		}
		for _, nw := range f.Networks {
			prefixed = prefixed && recorded[string(names.Network)+"/"+nw.Name]
		}
	}
	mode, err := all.AppNames(ctx, app)
	if err != nil {
		return err
	}
	prefixed = prefixed && mode == store.NamesLegacy
	if len(renamed) == 0 && !prefixed {
		// Nothing to finish (no rename left, or none sent): a stuck note,
		// if any, is closed all the same.
		return s.closeStuck(ctx, all, app)
	}
	ids := slices.Sorted(maps.Keys(frags))
	if ingID != "" && !slices.Contains(ids, ingID) {
		ids = append(ids, ingID)
	}
	in, nodeNames, err := s.renameInputs(ctx, ids)
	if err != nil {
		return err
	}
	var woken []string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		own := all.In(tx)
		if err := rewriteFragments(ctx, own, app, func(f *model.Assignment) (bool, error) {
			changed := false
			for i := range f.Containers {
				if f.Containers[i].PriorName != "" {
					// The config hash is over neither: it stays.
					f.Containers[i].PriorName, changed = "", true
				}
			}
			return changed, nil
		}); err != nil {
			return err
		}
		if err := own.SetRenameGen(ctx, app, 0); err != nil {
			return err
		}
		data := map[string]any{}
		if len(renamed) > 0 {
			data["renamed"] = renamed
		}
		if prefixed {
			if err := own.SetAppNames(ctx, app, store.NamesPrefixed); err != nil {
				return err
			}
			data["names"] = store.NamesPrefixed
		}
		if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: ActorSystem, Action: "app.names", Target: app, App: app, Data: data}); err != nil {
			return err
		}
		_, woken, err = s.recomposeIn(ctx, tx, ids, nodeNames, in)
		return err
	})
	if err != nil {
		return err
	}
	for _, id := range woken {
		s.wakeNode(id)
	}
	// None pending: a stuck note, if any, is closed.
	return s.closeStuck(ctx, all, app)
}

// closeStuck forgets when all's app's renames were sent and closes its
// stuck note (an empty app.names stuck entry), if it has an open one.
func (s *Service) closeStuck(ctx context.Context, all *store.Scoped, app string) error {
	delete(s.renames.since, all.Org()+"/"+app)
	return s.auditNamesState(ctx, all, app, "stuck", nil)
}

// confirmedRenames follows a confirmation of some of app's renames: with
// none pending any more they are finished (finishRenames); with some
// still pending, the app's nodes are recomposed, so what reaches a
// container by name (its backup job) reaches the confirmed ones by their
// new names.
func (s *Service) confirmedRenames(ctx context.Context, all *store.Scoped, prefix, ingID, app string) error {
	pending, err := pendingRenames(ctx, all, app)
	if err != nil {
		return err
	}
	if len(pending) == 0 {
		return s.finishRenames(ctx, all, prefix, ingID, app)
	}
	frags, err := appFrags(ctx, all, app)
	if err != nil {
		return err
	}
	ids := slices.Sorted(maps.Keys(frags))
	in, nodeNames, err := s.renameInputs(ctx, ids)
	if err != nil {
		return err
	}
	var woken []string
	if err := s.st.Tx(ctx, func(tx *store.Store) error {
		_, woken, err = s.recomposeIn(ctx, tx, ids, nodeNames, in)
		return err
	}); err != nil {
		return err
	}
	for _, id := range woken {
		s.wakeNode(id)
	}
	return nil
}

// auditNamesState audits app's containers in state (waiting, kept or
// stuck) as app.names {state: names} when names differs from the set the
// app's last entry carrying state named (none: empty), read from the
// audit log by the app's id so a restart does not write it again. An
// empty set after a non-empty one is written too. Names only, never a
// value naming them.
func (s *Service) auditNamesState(ctx context.Context, all *store.Scoped, app, state string, names []string) error {
	// The app's own entries, by its id: never another app's that held its
	// name. An app with no record has none.
	var es []audit.Entry
	id, err := all.AppIDByName(ctx, app)
	switch {
	case err == nil:
		if es, err = s.log.List(ctx, all, audit.Filter{Action: "app.names", AppID: id, Newest: true}); err != nil {
			return err
		}
	case !errors.Is(err, store.ErrNotFound):
		return err
	}
	var last []string
	for _, e := range es {
		if v, ok := e.Data[state]; ok {
			last = anyNames(v)
			break
		}
	}
	slices.Sort(last)
	if slices.Equal(last, names) || (len(last) == 0 && len(names) == 0) {
		return nil
	}
	if names == nil {
		names = []string{}
	}
	_, err = s.log.Append(ctx, audit.Entry{OrgID: all.Org(), Actor: ActorSystem, Action: "app.names", Target: app, App: app,
		Data: map[string]any{state: names}})
	return err
}

// anyNames is v (a []string, or the []any it reads back as) as strings.
func anyNames(v any) []string {
	switch xs := v.(type) {
	case []string:
		return slices.Clone(xs)
	case []any:
		out := make([]string, 0, len(xs))
		for _, x := range xs {
			if n, ok := x.(string); ok {
				out = append(out, n)
			}
		}
		return out
	}
	return nil
}

// noteRenameReport is what a node's report (rep, stored) does to the
// renames: the renames of the apps placed on the node that it shows made
// (a container observed under its target: ContainersUnknown and entries
// with no state are no observation) are recorded, and an app none of whose
// renames is pending any more is finished (finishRenames). From the
// ingress node, a clean report of an app's rename_gen or later (no failed
// or refused apply among its events, sg-caddy running without an error)
// marks it applied (negative) and wakes the pass, as does any report while
// an app waits so.
func (s *Service) noteRenameReport(ctx context.Context, nodeID string, rep Report) error {
	if rep.ContainersUnknown {
		return nil
	}
	s.renames.mu.Lock()
	defer s.renames.mu.Unlock()
	var present []string
	for _, c := range rep.Containers {
		if c.State != "" {
			present = append(present, c.Name)
		}
	}
	orgs, err := s.st.NodeGrants(ctx, nodeID)
	if err != nil {
		return err
	}
	ingID, err := s.ingressNode(ctx)
	if err != nil {
		return err
	}
	clean := cleanApply(rep)
	wake := false
	for _, org := range orgs {
		all := s.systemScope(org)
		apps, err := all.LegacyApps(ctx)
		if err != nil || len(apps) == 0 {
			if err != nil {
				return err
			}
			continue
		}
		rows, err := nodeFragmentRows(ctx, all, nodeID) // their apps only
		if err != nil {
			return err
		}
		here := map[string]bool{}
		for _, r := range rows {
			here[r.app] = true
		}
		o, err := s.st.Org(ctx, org)
		if err != nil {
			return err
		}
		for _, app := range apps {
			if here[app] {
				err := s.confirmReported(ctx, all, o.Prefix, ingID, app, present)
				if err != nil && !unreadable(err) {
					return err
				}
				// What can't be read of one app waits for its deploy; the
				// renames of the others are recorded.
				if err != nil {
					if _, seen := s.damagedSeen.LoadOrStore("rename/"+org+"/"+app, true); !seen {
						log.Printf("sheerglassd: the renames of app %s (organisation %s) wait until it is deployed again: what is stored of it can't be read", app, org)
					}
				}
			}
			if nodeID != ingID {
				continue
			}
			g, err := all.RenameGen(ctx, app)
			if err != nil {
				return err
			}
			switch {
			case g > 0 && rep.Generation >= g && clean:
				if err := all.SetRenameGen(ctx, app, -g); err != nil {
					return err
				}
				wake = true
			case g < 0:
				wake = true
			}
		}
	}
	if wake {
		s.wakeRenames()
	}
	return nil
}

// confirmReported records app's pending renames that present (a node's
// observed containers) shows made, and follows them (confirmedRenames).
// Most reports find nothing pending: no write then.
func (s *Service) confirmReported(ctx context.Context, all *store.Scoped, prefix, ingID, app string, present []string) error {
	pending, err := pendingRenames(ctx, all, app)
	if err != nil || len(pending) == 0 {
		return err
	}
	confirmed, err := all.ConfirmNames(ctx, app, present)
	if err != nil || len(confirmed) == 0 {
		return err
	}
	return s.confirmedRenames(ctx, all, prefix, ingID, app)
}

// cleanApply reports whether rep shows its generation applied in full: no
// failed or refused apply among its events, and the box's Caddy running
// without an error (its config is a file the apply writes).
func cleanApply(rep Report) bool {
	for _, e := range rep.Events {
		if e.Kind == "apply.failed" || e.Kind == "assignment.rejected" {
			return false
		}
	}
	return slices.ContainsFunc(rep.Containers, func(c ContainerState) bool {
		return c.Name == ingress.CaddyName && c.State == StateRunning && c.Error == ""
	})
}
