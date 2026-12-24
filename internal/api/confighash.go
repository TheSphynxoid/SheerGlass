package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"reflect"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The config hash of a container covers its secret values, so it is keyed
// (atrest.Key.Hash). But it is also a label of the running container, which
// the agent compares as text: a container made before v0.20.0 has the unkeyed
// hash for a label, and is sent that same text for as long as its config stays
// the same. Every text sent for a config is of that config, so a container is
// never kept that should be made again. What is taken care of here is the
// other mistake: making one again because its text changed and nothing else.

// hashConfig is what a container's keyed config hash is of. It is bound to no
// place, as a rename or a move must leave it as it is. The database has it only
// inside encrypted columns, and who reads a container's labels reads its env.
const hashConfig = "container-config"

// sameConfig reports whether stored, a hash text of a stored assignment or of
// the applied record, is of the config that computed was just taken of. It is
// the only place that takes an unkeyed stored hash for an answer.
func sameConfig(ks atrest.HashKeys, stored string, computed atrest.OldHash) bool {
	return ks.MatchesOldOrKeyed(hashConfig, stored, computed)
}

// nodeHashes is what the server knows of the hash texts a node's containers
// may have.
type nodeHashes struct {
	// key is every hash key: a container keeps the hash a key that a rotation
	// of the master key replaced made, as long as its config stays the same.
	key atrest.HashKeys
	// stored is the containers of the node's stored assignment, by name: nil
	// when it has none, or one that can't be opened (lost).
	stored map[string]*model.Container
	lost   bool
	// applied is the applied record as containers, with their names, hashes,
	// build and deployment label alone.
	applied map[string]*model.Container
	unsure  map[string]bool // by the names of applied
	// reported reports whether the node may be running a container of one of
	// those names.
	reported func(names ...string) bool
}

// readNodeHashes reads what is known of nodeID's containers. With repair a
// stored assignment that can't be opened is gone without, when there is an
// applied record to take its place.
func readNodeHashes(ctx context.Context, tx *store.Store, nodeID string, repair bool) (*nodeHashes, error) {
	k, err := tx.HashKeys(ctx)
	if err != nil {
		return nil, err
	}
	h := &nodeHashes{key: k, applied: map[string]*model.Container{}, unsure: map[string]bool{}}
	body, _, err := tx.Assignment(ctx, nodeID)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case unreadable(err) && repair:
		h.lost = true
	case err != nil:
		return nil, err
	default:
		var prev model.Assignment
		if err := json.Unmarshal(body, &prev); err != nil {
			return nil, fmt.Errorf("assignment of %s: %w", nodeID, err)
		}
		h.stored = map[string]*model.Container{}
		for i := range prev.Containers {
			h.stored[prev.Containers[i].Name] = &prev.Containers[i]
		}
	}
	rec, err := tx.AppliedHashes(ctx, nodeID)
	if err != nil && (h.lost || !unreadable(err)) {
		return nil, err
	}
	if h.lost && rec == nil {
		return nil, errors.New("what the node runs was never recorded")
	}
	if rec != nil {
		for name, a := range rec.Containers {
			h.applied[name] = &model.Container{Name: name, PriorName: a.PriorName, ConfigHash: a.Config, PriorHash: a.Prior,
				BuildVersion: a.Build, Labels: map[string]string{resolve.LabelDeployment: a.Deployment}}
			h.unsure[name] = a.Unsure
		}
	}
	h.reported = func(names ...string) bool {
		body, _, err := tx.NodeReportOf(ctx, nodeID)
		if err != nil {
			return unreadable(err) || !errors.Is(err, store.ErrNotFound)
		}
		var rep Report
		return json.Unmarshal([]byte(body), &rep) != nil || rep.ContainersUnknown ||
			slices.ContainsFunc(rep.Containers, func(c ContainerState) bool { return slices.Contains(names, c.Name) })
	}
	return h, nil
}

// of is what c may be running as: the stored assignment's container that it
// replaces, then the one last applied. The second counts where the first was
// stored and never applied: c may be what it was before.
func (h *nodeHashes) of(c model.Container) []*model.Container {
	var out []*model.Container
	for _, m := range []map[string]*model.Container{h.stored, h.applied} {
		if o := previous(m, c); o != nil {
			out = append(out, o)
		}
	}
	return out
}

// same is sameConfig with the node's key.
func (h *nodeHashes) same(stored string, computed atrest.OldHash) bool {
	return sameConfig(h.key, stored, computed)
}

// unrecorded is an error naming a container that the node may run and that
// nothing is known of, when the stored assignment is lost: what it was sent
// with can't be told.
func (h *nodeHashes) unrecorded(c model.Container) error {
	if h.lost && previous(h.applied, c) == nil && h.reported(c.Name, c.PriorName) {
		return fmt.Errorf("what container %s runs with was never recorded", c.Name)
	}
	return nil
}

// keyHash puts the hash text that c is sent with in place of c.ConfigHash,
// which the server has just computed: the text that a container of the same
// config has, else the keyed hash. Where the node may run c with an unkeyed
// hash that isn't known, it is the unkeyed one (mayBeUnkeyed).
func (h *nodeHashes) keyHash(c *model.Container, olds []*model.Container) {
	if c.ConfigHash == "" {
		return // none was computed: there is nothing to key
	}
	computed := atrest.NewOldHash(c.ConfigHash)
	text := ""
	for _, o := range olds {
		for _, t := range []string{o.ConfigHash, o.PriorHash} {
			if text == "" && h.same(t, computed) {
				text = t
			}
		}
	}
	if text == "" {
		if text = c.ConfigHash; !h.mayBeUnkeyed(*c) {
			text = h.key.Hash(hashConfig, c.ConfigHash)
		}
	}
	c.ConfigHash = text
	if c.Labels == nil {
		c.Labels = map[string]string{}
	}
	c.Labels[resolve.LabelConfigHash] = text
}

// mayBeUnkeyed reports whether the node may run c, with the config it has now,
// under an unkeyed hash that neither its stored assignment nor its applied
// record has. A deploy that failed, or that the node never got, leaves the
// container before it running, and once it is taken back that container must
// be kept. Until the node has applied a generation stored since v0.20.0, only
// its labels tell what that was. Sending the unkeyed hash then costs little:
// once such a generation is applied, the next change of the container is keyed.
func (h *nodeHashes) mayBeUnkeyed(c model.Container) bool {
	stored := previous(h.stored, c)
	if stored != nil && atrest.IsKeyed(stored.ConfigHash) {
		return false // it changed since v0.20.0, when what ran before was known
	}
	if a := previous(h.applied, c); a != nil {
		return h.unsure[a.Name]
	}
	return stored != nil || h.reported(c.Name, c.PriorName)
}

// noteApplied records what nodeID runs, from its report told of gen, the
// generation stored before the report, when that is the one it has. failed
// says that the report tells of a failure to apply it; raised is the
// generation the report raised the node's to, 0 for none.
//
// A failed apply stops at its first error, with the containers after it as
// they were and no error on them, and later reports of that generation don't
// mention it. So nothing of it takes the place of what is recorded, for good:
// it only adds the containers that had no record, so that each has one.
func noteApplied(ctx context.Context, tx *store.Store, nodeID string, gen, raised int64, told Report, failed bool) error {
	rec, err := tx.AppliedHashes(ctx, nodeID)
	if unreadable(err) && !damaged(err) {
		return nil // it may open again: nothing is written over it
	}
	if err != nil && !damaged(err) {
		return err
	}
	if raised > 0 {
		// The node applied what this server no longer knows of (its database
		// was restored): the stored body isn't of this generation. What is
		// recorded tells as before what a change since would have been sent
		// as: keyed, or unkeyed where it is unsure.
		if rec == nil {
			rec = &store.AppliedHashes{First: raised}
		}
		rec.NotApplied = raised
		return tx.PutAppliedHashes(ctx, nodeID, rec)
	}
	if gen == 0 {
		return nil
	}
	if told.ContainersUnknown || told.Generation != gen {
		switch {
		case failed && told.Generation == gen:
			// Told once: no later report of the generation says it again.
			if rec == nil {
				rec = &store.AppliedHashes{First: gen}
			}
			if rec.NotApplied == gen {
				return nil
			}
			rec.NotApplied = gen
		case rec == nil || told.ContainersUnknown || !followRenames(ctx, tx, nodeID, rec, told):
			return nil
		}
		return tx.PutAppliedHashes(ctx, nodeID, rec)
	}
	if rec == nil {
		rec = &store.AppliedHashes{First: gen}
	}
	runs, news := map[string]bool{}, false
	for _, c := range told.Containers {
		runs[c.Name] = true
		_, known := rec.Containers[c.Name]
		news = news || !known
		failed = failed || c.Error != ""
	}
	if !news && (rec.Generation == gen || rec.NotApplied == gen) {
		return nil
	}
	body, _, err := tx.Assignment(ctx, nodeID)
	if unreadable(err) {
		return nil // repairAssignment stores it again, as a new generation
	}
	if err != nil {
		return err
	}
	var a model.Assignment
	if err := json.Unmarshal(body, &a); err != nil {
		return fmt.Errorf("assignment of %s: %w", nodeID, err)
	}
	clean := !failed && rec.NotApplied != gen
	next := *rec
	next.Containers = map[string]store.AppliedHash{}
	if clean {
		next.Generation = gen
	} else {
		next.NotApplied = gen
		maps.Copy(next.Containers, rec.Containers) // one that was to go may still run
	}
	for _, c := range a.Containers {
		old, known := rec.Containers[c.Name]
		prior, renamed := rec.Containers[c.PriorName]
		switch {
		case runs[c.Name] && (clean || !known && !renamed):
			next.Containers[c.Name] = store.AppliedHash{Config: c.ConfigHash, Prior: c.PriorHash, Build: c.BuildVersion, PriorName: c.PriorName,
				Deployment: c.Labels[resolve.LabelDeployment], Unsure: (gen <= rec.First || !clean) && !atrest.IsKeyed(c.ConfigHash)}
		case known:
			next.Containers[c.Name] = old
		case renamed && runs[c.Name]:
			prior.PriorName = c.PriorName
			next.Containers[c.Name] = prior
		case renamed: // its rename failed: it goes on under its old name
			next.Containers[c.PriorName] = prior
		}
	}
	if reflect.DeepEqual(&next, rec) {
		return nil
	}
	return tx.PutAppliedHashes(ctx, nodeID, &next)
}

// followRenames has rec follow the prefix renames that told shows made though it
// is of another generation than the stored one: a change was stored while the
// node renamed. Once the names are confirmed, nothing else says which container
// of rec is the renamed one. It reports whether rec changed. An assignment that
// can't be read now tells no renames.
func followRenames(ctx context.Context, tx *store.Store, nodeID string, rec *store.AppliedHashes, told Report) bool {
	if !slices.ContainsFunc(told.Containers, func(c ContainerState) bool { _, known := rec.Containers[c.Name]; return !known }) {
		return false
	}
	body, _, err := tx.Assignment(ctx, nodeID)
	var a model.Assignment
	if err != nil || json.Unmarshal(body, &a) != nil {
		return false
	}
	changed := false
	for _, c := range a.Containers {
		old, ok := rec.Containers[c.PriorName]
		_, known := rec.Containers[c.Name]
		if !ok || known || !slices.ContainsFunc(told.Containers, func(s ContainerState) bool { return s.Name == c.Name && s.State != "" }) {
			continue
		}
		old.PriorName = c.PriorName
		rec.Containers[c.Name] = old
		delete(rec.Containers, c.PriorName)
		changed = true
	}
	return changed
}

// repairAssignment composes nodeID's stored assignment again when it can't be
// opened, from the fragments and the applied record. It is stored as a new
// generation, which makes no container again: each gets the hash text it was
// last applied with, if its config is still that one, and is made again only
// if a change of it was waiting. It is left as it is, and nothing can be
// composed for the node, when a container that the node may run has no applied
// record, or when anything of an app on the node can't be read either. The removal of every container is never
// confirmed: the agent refuses it.
//
// It returns nothing: what needs the assignment reads it next, and fails as
// it did.
func (s *Service) repairAssignment(ctx context.Context, nodeID string) {
	if _, _, err := s.st.Assignment(ctx, nodeID); !damaged(err) {
		return
	}
	gen, err := s.composeLost(ctx, nodeID)
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		s.logUnrepaired(ctx, nodeID, err)
		return
	}
	if gen > 0 {
		log.Printf("sheerglassd: the stored assignment of node %s couldn't be read; it was made again from its apps, as generation %d", nodeID, gen)
		s.wakeNode(nodeID)
	}
}

// logUnrepaired logs, once for each reason, that nodeID's stored assignment
// can't be made again. The reason is err's text without the secret values of
// the organisations the node serves and of the default organisation (every
// app's and the pseudo-apps', a backup target's password and a repository
// URL's among them), as redactError removes them. No error of composition
// carries a value, only names; should one ever, the log still holds none.
func (s *Service) logUnrepaired(ctx context.Context, nodeID string, err error) {
	if _, seen := s.damagedSeen.LoadOrStore("assignment/"+nodeID+"/"+err.Error(), true); seen {
		return
	}
	vals, verr := s.nodeSecretValues(context.WithoutCancel(ctx), nodeID)
	why := redactWith(err.Error(), vals, verr)
	log.Printf("sheerglassd: the stored assignment of node %s can't be read, and can't be made again: %s; the node keeps what it runs, and nothing can be deployed to it", nodeID, why)
}

// nodeSecretValues is every secret value (secretValues) of each organisation
// granted nodeID and of the default organisation, whose platform the node may
// run: everything a composition of the node reads from the vault.
func (s *Service) nodeSecretValues(ctx context.Context, nodeID string) ([]string, error) {
	if s.vault == nil {
		return nil, errors.New("api: no vault to read the secrets from")
	}
	orgs, err := s.st.NodeGrants(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	orgs = append(slices.Clone(orgs), s.settings.DefaultOrg())
	slices.Sort(orgs)
	var vals []string
	for _, org := range slices.Compact(orgs) {
		sc := s.eventScope(org, nil)
		apps, err := s.vault.Apps(ctx, sc)
		if err != nil {
			return nil, err
		}
		v, err := s.secretValues(ctx, sc, apps...)
		if err != nil {
			return nil, err
		}
		vals = append(vals, v...)
	}
	return vals, nil
}

// composeLost is repairAssignment's work; gen is 0 when there was nothing to
// do any more.
func (s *Service) composeLost(ctx context.Context, nodeID string) (gen int64, err error) {
	in, err := s.readNodeInputs(ctx, []string{nodeID}, nil)
	if err != nil {
		return 0, err
	}
	in.repair = true
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		gen = 0
		if _, _, err := tx.Assignment(ctx, nodeID); !damaged(err) {
			return err
		}
		a, kept, err := s.compose(ctx, tx, nodeID, in)
		if err != nil {
			return err
		}
		if _, err := sealAssignment(ctx, tx, tx.ForNode(nodeID), a, kept); err != nil {
			return err
		}
		// An app's deployment label is in its fragment; the platform's was
		// in the assignment alone.
		rec, err := tx.AppliedHashes(ctx, nodeID)
		if err != nil {
			return err
		}
		for _, c := range a.Containers {
			if c.Labels[resolve.LabelApp] == resolve.PlatformApp {
				c.Labels[resolve.LabelDeployment] = rec.Containers[c.Name].Deployment
			}
		}
		b, err := json.Marshal(a)
		if err != nil {
			return err
		}
		if gen, err = tx.PutAssignment(ctx, nodeID, b); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: platformOrg, Actor: ActorSystem, Action: "node.assignment_repaired",
			Target: nodeID, Data: map[string]any{"generation": gen, "containers": len(a.Containers)}})
		return err
	})
	return gen, err
}
