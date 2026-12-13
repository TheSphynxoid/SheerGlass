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

// joinAnd joins words as "a, b and c".
func joinAnd(ws []string) string {
	if len(ws) <= 1 {
		return strings.Join(ws, "")
	}
	return strings.Join(ws[:len(ws)-1], ", ") + " and " + ws[len(ws)-1]
}

// errDryRun rolls back a dry run's transaction.
var errDryRun = errors.New("dry run")

// recompose composes nodeIDs' assignments again with the platform parts
// of org's current settings and stores those whose body changed (raising
// their generation), then wakes them. A dry run computes the same effects
// and rolls back. Unknown node ids are skipped.
func (s *Service) recompose(ctx context.Context, org string, nodeIDs []string, dryRun bool) ([]NodeEffect, error) {
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	return s.recomposeWith(ctx, org, snap, nodeIDs, dryRun)
}

// recomposeWith is recompose under the settings snap: the current ones,
// or for a dry run of a save, the ones it would make.
func (s *Service) recomposeWith(ctx context.Context, org string, snap *settings.Snapshot, nodeIDs []string, dryRun bool) ([]NodeEffect, error) {
	nodes, err := s.st.Nodes(ctx, org)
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
	targets, err := s.backupTargets(ctx, org, snap, false)
	if err != nil {
		return nil, err
	}
	token, err := s.tunnelToken(ctx, org)
	if err != nil {
		return nil, err
	}
	ingNode := ingressNodeID(snap, nodes)
	direct, err := s.directEntry(ctx, org, snap, ingNode)
	if err != nil {
		return nil, err
	}
	pub, direct, err := s.gatePublic(ctx, org, ingNode, s.publicEntry(org, snap), direct)
	if err != nil {
		return nil, err
	}
	plat := &platform{conf: snap.Ingress, nodeID: ingNode, token: token,
		telemetry: telemetryNode(snap, nodes), public: pub, direct: direct}

	var effects []NodeEffect
	var woken []string
	err = s.st.Tx(ctx, func(tx *store.Store) error {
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
				return err
			default:
				if err := json.Unmarshal(body, old); err != nil {
					return fmt.Errorf("assignment of %s: %w", name, err)
				}
			}
			all := s.systemScope(org).In(tx)
			node := tx.ForNode(id)
			a, err := compose(ctx, all, node, plat, targets)
			if err != nil {
				return err
			}
			// Config hashes are set (of plaintext); now seal.
			if _, err := sealAssignment(ctx, node, a); err != nil {
				return err
			}
			keepDeployments(old, a)
			confirmPlatformRemoval(old, a)
			e, err := diffAssignments(name, old, a)
			if err != nil {
				return err
			}
			same, err := sameAssignment(old, a)
			if err != nil {
				return err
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
				return err
			}
			if _, err := tx.PutAssignment(ctx, id, b); err != nil {
				return err
			}
			woken = append(woken, id)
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
			s.wake.notify(nodeKey(org, id))
		}
	}
	return effects, nil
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
			j = slices.IndexFunc(old.Containers, func(o model.Container) bool { return o.PriorName == c.Name })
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
	renamedFrom := map[string]string{} // prior name -> stored name
	for _, c := range old.Containers {
		oldHash[c.Name] = c.ConfigHash
		if c.PriorName != "" {
			renamedFrom[c.PriorName] = c.Name
		}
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
		if n, back := renamedFrom[c.Name]; !ok && back {
			// A rename taken back (keepOldNames): compared with the
			// container stored while being renamed from c's name.
			h, ok = oldHash[n]
			seen[n] = true
		}
		switch {
		case !ok:
			e.Started = append(e.Started, c.Name)
		case h != c.ConfigHash:
			e.Recreated = append(e.Recreated, c.Name)
		}
	}
	for _, c := range old.Containers {
		if !seen[c.Name] {
			e.Removed = append(e.Removed, c.Name)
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
// both are encoded the same way (generation aside).
func sameAssignment(old, a *model.Assignment) (bool, error) {
	o, n := plainView(old), plainView(a)
	o.Generation, n.Generation = 0, 0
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

// RecomposeStale recomposes, once, each of org's nodes whose stored
// assignment differs from a fresh compose under org's current settings,
// and returns what changed on those nodes. sheerglassd runs it at start,
// so a recompose lost to a crash between a settings save and its apply is
// made then, not lost; an unchanged start changes nothing. A failure is
// returned and kept as a setting-apply warning in Status (with no key: the
// group whose apply was lost is not known) until a later RecomposeStale
// succeeds, at the next start. A settings save does not clear it: it may
// recompose other nodes, or none.
func (s *Service) RecomposeStale(ctx context.Context, org string) ([]NodeEffect, error) {
	es, err := s.recomposeAll(ctx, org)
	if err != nil {
		s.setStartFailure(org, startFailure)
		return nil, err
	}
	s.setStartFailure(org, "")
	var changed []NodeEffect
	for _, e := range es {
		if e.raised {
			changed = append(changed, e)
		}
	}
	return changed, nil
}

// recomposeAll recomposes every node of org.
func (s *Service) recomposeAll(ctx context.Context, org string) ([]NodeEffect, error) {
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
	}
	return s.recompose(ctx, org, ids, false)
}
