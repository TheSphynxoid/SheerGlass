package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Recompose: a saved Ingress or Telemetry setting changes the platform
// containers, so the nodes that hold them (before or after the save) get
// their assignments composed again from their stored fragments and the
// current settings. Only nodes whose assignment changed get a new
// generation. Recompose never calls Cloudflare: tunnel routes and DNS
// follow at the next deploy.

// NodeEffect is what a recompose does to one node: its containers, by
// name, in assignment order, and the other parts of its assignment that
// change without changing a container ("backup jobs", "networks",
// "volumes").
type NodeEffect struct {
	Node                        string
	Recreated, Started, Removed []string
	Updated                     []string
	// raised: the recompose stored a new assignment (its generation
	// raised).
	raised bool
	// others is the recreated and removed containers of apps (never the
	// box's platform), by the organisation their sheerglass.org label
	// names: a settings save tells each organisation but its own.
	others map[string][]string
}

// Text describes e in one line: "Recreates sg-caddy on box.", "Starts
// sg-otel on box.", "Removes sg-otel on box.", "Updates backup jobs on
// box." (joined by a space when several apply), or "No containers change
// on box.". The networks and volumes that come and go with a started or
// removed container are not named again; backup jobs always are.
func (e NodeEffect) Text() string {
	updated := e.Updated
	if len(e.Started) > 0 || len(e.Removed) > 0 {
		updated = slices.DeleteFunc(slices.Clone(updated), func(w string) bool { return w == "networks" || w == "volumes" })
	}
	var parts []string
	for _, p := range []struct {
		verb  string
		names []string
	}{{"Recreates", e.Recreated}, {"Starts", e.Started}, {"Removes", e.Removed}, {"Updates", updated}} {
		if len(p.names) > 0 {
			parts = append(parts, fmt.Sprintf("%s %s on %s.", p.verb, joinAnd(p.names), e.Node))
		}
	}
	if len(parts) == 0 {
		return fmt.Sprintf("No containers change on %s.", e.Node)
	}
	return strings.Join(parts, " ")
}

// noteOther adds c to e.others under its organisation, unless it is one of
// the box's platform containers or names none.
func (e *NodeEffect) noteOther(c model.Container) {
	o := c.Labels[resolve.LabelOrg]
	if o == "" || c.Labels[resolve.LabelApp] == resolve.PlatformApp {
		return
	}
	if e.others == nil {
		e.others = map[string][]string{}
	}
	e.others[o] = append(e.others[o], c.Name)
}

// joinAnd joins words as "a, b and c".
func joinAnd(ws []string) string {
	if len(ws) <= 1 {
		return strings.Join(ws, "")
	}
	return strings.Join(ws[:len(ws)-1], ", ") + " and " + ws[len(ws)-1]
}

// errDryRun rolls back a dry run's transaction.
var errDryRun = errors.New("dry run")

// recompose composes nodeIDs' assignments again (compose: every granted
// organisation's apps, the box's platform under the default organisation's
// settings) and stores those whose body changed (raising their
// generation), then wakes them. override replaces an organisation's
// current settings (a dry run's of a save). A dry run computes the same
// effects and rolls back. Unknown node ids are skipped.
func (s *Service) recompose(ctx context.Context, nodeIDs []string, override map[string]*settings.Snapshot, dryRun bool) ([]NodeEffect, error) {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, n := range nodes {
		names[n.ID] = n.Name
	}
	// Vault reads happen before the transaction (the vault reads and
	// writes through the store, not the transaction). A recompose never
	// makes a password: it only rebuilds jobs deploys made.
	in, err := s.nodeInputs(ctx, nodeIDs, override)
	if err != nil {
		return nil, err
	}

	var effects []NodeEffect
	var woken []string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		var err error
		if effects, woken, err = s.recomposeIn(ctx, tx, nodeIDs, names, in); err != nil {
			return err
		}
		if dryRun {
			return errDryRun
		}
		return nil
	})
	if err != nil && !(dryRun && errors.Is(err, errDryRun)) {
		return nil, err
	}
	if !dryRun {
		for _, id := range woken {
			s.wakeNode(id)
		}
	}
	return effects, nil
}

// recomposeIn is recompose's work inside its transaction tx: each of
// nodeIDs named in names (node id -> name; others are skipped) is
// composed with in and stored when its body changed. It returns every
// node's effect and the nodes whose assignment was stored, for the caller
// to wake once tx commits.
func (s *Service) recomposeIn(ctx context.Context, tx *store.Store, nodeIDs []string, names map[string]string, in *nodeInputs) ([]NodeEffect, []string, error) {
	var effects []NodeEffect
	var woken []string
	for _, id := range nodeIDs {
		name, ok := names[id]
		if !ok {
			continue
		}
		old := &model.Assignment{}
		body, _, err := tx.Assignment(ctx, id)
		stored := true
		switch {
		case errors.Is(err, store.ErrNotFound):
			stored = false
		case err != nil:
			return nil, nil, err
		default:
			if err := json.Unmarshal(body, old); err != nil {
				return nil, nil, fmt.Errorf("assignment of %s: %w", name, err)
			}
		}
		node := tx.ForNode(id)
		a, kept, err := s.compose(ctx, tx, id, in)
		if err != nil {
			return nil, nil, err
		}
		// Config hashes are set (of plaintext); now seal.
		if _, err := sealAssignment(ctx, tx, node, a, kept); err != nil {
			return nil, nil, err
		}
		keepDeployments(old, a)
		confirmPlatformRemoval(old, a)
		e, err := diffAssignments(name, old, a)
		if err != nil {
			return nil, nil, err
		}
		same, err := sameAssignment(old, a)
		if err != nil {
			return nil, nil, err
		}
		// A node with no assignment that gets nothing keeps none.
		if same || (!stored && emptyAssignment(a)) {
			effects = append(effects, e)
			continue
		}
		e.raised = true
		effects = append(effects, e)
		b, err := json.Marshal(a)
		if err != nil {
			return nil, nil, err
		}
		if _, err := node.PutAssignment(ctx, b); err != nil {
			return nil, nil, err
		}
		woken = append(woken, id)
	}
	return effects, woken, nil
}

// wakeNode wakes nodeID's assignment poll: a node polls as itself,
// whichever organisations it serves.
func (s *Service) wakeNode(nodeID string) {
	s.wake.notify(nodeKey(nodeID))
}

// keepDeployments gives each container and network of a that old also
// has old's deployment label: a recompose is no deployment, and the label
// is left out of the config hash.
func keepDeployments(old, a *model.Assignment) {
	keep := func(labels, oldLabels map[string]string) {
		if d, ok := oldLabels[resolve.LabelDeployment]; ok && labels != nil {
			labels[resolve.LabelDeployment] = d
		}
	}
	for i := range a.Containers {
		c := &a.Containers[i]
		j := slices.IndexFunc(old.Containers, func(o model.Container) bool { return o.Name == c.Name })
		if j < 0 && c.PriorName != "" {
			// Being renamed: the container is the one stored under its
			// prior name.
			j = slices.IndexFunc(old.Containers, func(o model.Container) bool { return o.Name == c.PriorName })
		}
		if j < 0 {
			// A rename taken back (keepOldNames): the container is the
			// one stored while being renamed from its name.
			j = renamedFromIndex(old.Containers, c.Name)
		}
		if j >= 0 {
			keep(c.Labels, old.Containers[j].Labels)
		}
	}
	for i := range a.Networks {
		n := &a.Networks[i]
		if j := slices.IndexFunc(old.Networks, func(o model.NetworkSpec) bool { return o.Name == n.Name }); j >= 0 {
			keep(n.Labels, old.Networks[j].Labels)
		}
	}
}

// confirmPlatformRemoval sets a.ConfirmRemoveAll when a, the recomposed
// assignment, runs no container and every container old ran is a platform
// one (sg-caddy, sg-cloudflared, telemetry): removing those is what the
// settings change asked for, so the agent's guard against an assignment
// that empties a node must not refuse it. An app container that would go
// keeps the guard.
func confirmPlatformRemoval(old, a *model.Assignment) {
	if len(a.Containers) > 0 || len(old.Containers) == 0 {
		return
	}
	for _, c := range old.Containers {
		if c.Labels[resolve.LabelApp] != resolve.PlatformApp {
			return
		}
	}
	a.ConfirmRemoveAll = true
}

// diffAssignments compares old and a, the composed assignment of node:
// containers by name and config hash, and the backup jobs, networks and
// volumes as wholes. A container being renamed is compared with the one
// stored under its PriorName, and one whose rename was taken back with the
// one stored while being renamed from its name: a rename alone, or its
// undoing, is no change.
func diffAssignments(node string, old, a *model.Assignment) (NodeEffect, error) {
	e := NodeEffect{Node: node}
	po, pa := plainView(old), plainView(a)
	oldHash := map[string]string{}
	for _, c := range old.Containers {
		oldHash[c.Name] = c.ConfigHash
	}
	seen := map[string]bool{}
	for _, c := range a.Containers {
		seen[c.Name] = true
		h, ok := oldHash[c.Name]
		if !ok && c.PriorName != "" {
			if h, ok = oldHash[c.PriorName]; ok {
				seen[c.PriorName] = true
			}
		}
		if j := renamedFromIndex(old.Containers, c.Name); !ok && j >= 0 {
			// A rename taken back (keepOldNames): compared with the
			// container stored while being renamed from c's name.
			n := old.Containers[j].Name
			h, ok = oldHash[n]
			seen[n] = true
		}
		switch {
		case !ok:
			e.Started = append(e.Started, c.Name)
		case h != c.ConfigHash:
			e.Recreated = append(e.Recreated, c.Name)
			e.noteOther(c)
		}
	}
	for _, c := range old.Containers {
		if !seen[c.Name] {
			e.Removed = append(e.Removed, c.Name)
			e.noteOther(c)
		}
	}
	for _, p := range []struct {
		what     string
		old, new any
	}{{"backup jobs", po.Backups, pa.Backups}, {"networks", old.Networks, a.Networks}, {"volumes", old.Volumes, a.Volumes}} {
		same, err := sameJSON(p.old, p.new)
		if err != nil {
			return NodeEffect{}, err
		}
		if !same {
			e.Updated = append(e.Updated, p.what)
		}
	}
	return e, nil
}

// sameJSON reports whether a and b encode the same, nil and empty slices
// alike.
func sameJSON(a, b any) (bool, error) {
	ab, err := json.Marshal(a)
	if err != nil {
		return false, err
	}
	bb, err := json.Marshal(b)
	if err != nil {
		return false, err
	}
	norm := func(b []byte) []byte {
		if string(b) == "null" {
			return []byte("[]")
		}
		return b
	}
	return bytes.Equal(norm(ab), norm(bb)), nil
}

// sameAssignment reports whether a has old's body: the same JSON once
// both are encoded the same way (generation aside, and the containers' app
// ids: an assignment stored before they were sent is not made again for
// them; the node knows those containers' apps by their labels until the
// next change).
func sameAssignment(old, a *model.Assignment) (bool, error) {
	o, n := plainView(old), plainView(a)
	o.Generation, n.Generation = 0, 0
	for _, cs := range [][]model.Container{o.Containers, n.Containers} {
		for i := range cs {
			cs[i].AppID = ""
		}
	}
	ob, err := json.Marshal(o)
	if err != nil {
		return false, err
	}
	nb, err := json.Marshal(n)
	if err != nil {
		return false, err
	}
	return bytes.Equal(ob, nb), nil
}

// emptyAssignment reports whether a holds nothing to run or back up.
func emptyAssignment(a *model.Assignment) bool {
	return len(a.Containers) == 0 && len(a.Networks) == 0 && len(a.Volumes) == 0 && len(a.Backups) == 0
}

// RecomposeStale recomposes, once, each node of the box whose stored
// assignment differs from a fresh compose under the current settings, and
// returns what changed on those nodes. sheerglassd runs it at start (for
// the default organisation, org), so a recompose lost to a crash between a
// settings save and its apply is made then, not lost; an unchanged start
// changes nothing. Each node is recomposed on its own: a node that fails
// leaves the others recomposed, and their changes are returned with the
// failure. A failure is returned and kept as org's setting-apply
// warning in Status (with no key: the group whose apply was lost is not
// known) until a later RecomposeStale succeeds, at the next start. A
// settings save does not clear it: it may recompose other nodes, or none.
func (s *Service) RecomposeStale(ctx context.Context, org string) ([]NodeEffect, error) {
	es, err := s.recomposeAll(ctx)
	if err != nil {
		s.setStartFailure(org, startFailure)
	} else {
		s.setStartFailure(org, "")
	}
	var changed []NodeEffect
	for _, e := range es {
		if e.raised {
			changed = append(changed, e)
		}
	}
	return changed, err
}

// recomposeAll recomposes every node of the box, each on its own: one
// node that fails to compose keeps no other from its assignment. It
// returns the effects of the nodes recomposed and every node's failure,
// each naming its node.
func (s *Service) recomposeAll(ctx context.Context) ([]NodeEffect, error) {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, err
	}
	var effects []NodeEffect
	var errs []error
	for _, n := range nodes {
		// A change due on the node (MarkRecomposeDue) before this
		// recompose is composed by it.
		due, err := s.st.RecomposeDue(ctx, n.ID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			errs = append(errs, fmt.Errorf("node %s: %w", n.Name, err))
			continue
		}
		es, err := s.recompose(ctx, []string{n.ID}, nil, false)
		if errors.Is(err, store.ErrKeyHeld) {
			continue // its key awaits an approval; Status says so, and the approval recomposes it
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("node %s: %w", n.Name, err))
			continue
		}
		if due > 0 {
			if err := s.st.ClearRecomposeDue(ctx, n.ID, due); err != nil {
				errs = append(errs, fmt.Errorf("node %s: %w", n.Name, err))
			}
		}
		effects = append(effects, es...)
	}
	return effects, errors.Join(errs...)
}
