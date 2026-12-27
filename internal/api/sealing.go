package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"slices"
	"sync"

	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Sealing. A node that has a public key (its key row) is sent every secret
// value sealed to that key (package seal): in the assignment it long-polls,
// in a run it fetches and in the registry login it asks for. The same sealed
// form is what the database holds in the node's stored assignment, so a copy
// of the database does not hold the plaintext of those values. A node
// without a key is sent plaintext, as before, and Status warns of it.
//
// What is sealed: every Env value named in the container's SecretEnv (the
// prefix of a value is a hint at most: a value that already looks sealed is
// sealed again), and every backup target password. Config hashes are of
// plaintext and are set before sealing (resolve.SetConfigHash refuses a
// sealed container).
//
// Errors and logs here name env names, containers and node ids only.

// sealCapability is the query key a node sends (with value "1") to say it
// can open sealed values.
const sealCapability = "seal"

// errAgentTooOld answers a keyed node that did not send the capability.
const errAgentTooOld = "agent too old to open sealed secrets"

// sealContainerEnv seals the Env values c names in SecretEnv to pub, bound to
// c.Name and the env name, and sets c.Sealed to their names, sorted. A
// container that is sealed already is refused. A name in SecretEnv with no
// Env value is skipped.
func sealContainerEnv(pub seal.PublicKey, c *model.Container) error {
	if len(c.Sealed) != 0 {
		return fmt.Errorf("container %s: already sealed", c.Name)
	}
	names := slices.Clone(c.SecretEnv)
	slices.Sort(names)
	names = slices.Compact(names)
	var sealed []string
	for _, n := range names {
		v, ok := c.Env[n]
		if !ok {
			continue
		}
		sv, err := seal.Seal(pub, c.Name, n, v)
		if err != nil {
			return fmt.Errorf("container %s: sealing %s: %w", c.Name, n, err)
		}
		c.Env[n] = sv
		sealed = append(sealed, n)
	}
	c.Sealed = sealed
	return nil
}

// sealBackups seals the password of every backup target of jobs, bound to the
// target's name. One that kept has is sealed already.
func sealBackups(pub seal.PublicKey, jobs []model.BackupJob, kept *carried) error {
	for i := range jobs {
		for j := range jobs[i].Targets {
			t := &jobs[i].Targets[j]
			if t.PasswordSealed && kept.hasTarget(jobs[i], t.Name) {
				continue
			}
			if t.PasswordSealed {
				return fmt.Errorf("backup target %s: already sealed", t.Name)
			}
			if t.Password == "" {
				continue
			}
			sv, err := seal.Seal(pub, seal.BackupBinding(t.Name), seal.BackupPasswordName, t.Password)
			if err != nil {
				return fmt.Errorf("backup target %s: sealing its password: %w", t.Name, err)
			}
			t.Password, t.PasswordSealed = sv, true
		}
	}
	return nil
}

// nodePublicKey returns the key to seal to for nodeID: ok is false when it
// has none. A stored key that cannot be sealed to is an error, and so is a
// key that an organisation granted the node has not approved (keyHeld): the
// caller must not fall back to plaintext.
func nodePublicKey(ctx context.Context, q *store.Store, nodeID string) (pub seal.PublicKey, ok bool, err error) {
	enc, _, err := q.SealKey(ctx, nodeID)
	if errors.Is(err, store.ErrKeyHeld) {
		return seal.PublicKey{}, false, keyHeld(ctx, q, nodeID)
	}
	return decodeNodeKey(nodeID, enc, err)
}

// currentNodeKey is the key stored for nodeID, approved or not: what a key
// challenge is sealed to, never a secret.
func currentNodeKey(ctx context.Context, q *store.Store, nodeID string) (pub seal.PublicKey, ok bool, err error) {
	enc, _, err := q.NodeKey(ctx, nodeID)
	return decodeNodeKey(nodeID, enc, err)
}

// keyHeld is the refusal to seal anything to nodeID's key, or send it
// anything in the clear, while an organisation granted the node has not
// approved its key (it re-registered with a token of another organisation's).
// It names the node, never the organisations. errors.Is finds
// store.ErrKeyHeld in it.
func keyHeld(ctx context.Context, q *store.Store, nodeID string) error {
	name := nodeID
	if nodes, err := q.AllNodes(ctx); err == nil {
		for _, n := range nodes {
			if n.ID == nodeID {
				name = n.Name
			}
		}
	}
	return errors.Join(serviceErr(KindConflict, "node %s re-registered with a new key, and an owner of each organisation it serves must approve "+
		"that key before anything is sealed to it: `sheerglass nodes approve-key %s <key id>`, or the Nodes page; until then the node "+
		"keeps what it runs and is sent nothing new", name, name), store.ErrKeyHeld)
}

// decodeNodeKey is nodePublicKey of a stored key enc read with err.
func decodeNodeKey(nodeID, enc string, err error) (pub seal.PublicKey, ok bool, _ error) {
	if errors.Is(err, store.ErrNotFound) || (err == nil && enc == "") {
		return seal.PublicKey{}, false, nil
	}
	if err != nil {
		return seal.PublicKey{}, false, err
	}
	pub, err = seal.DecodePublic(enc)
	if err != nil {
		return seal.PublicKey{}, false, fmt.Errorf("node %s: its stored key cannot be sealed to", nodeID)
	}
	return pub, true, nil
}

// sealAssignment seals the secret values of a, a freshly composed assignment
// of node's, to the node's key, in place (tx names the node in a refusal): every SecretEnv value of its
// containers, every backup target password and the verifier's key
// (sealVerify); a.SealedTo is then the key id. A node with no key leaves a
// unchanged and reports false, but for the verifier's table, which it is
// never sent (its key is never sent in the clear; compose gives such a
// node none). What kept has was carried over sealed to that key (compose).
func sealAssignment(ctx context.Context, tx *store.Store, node *store.NodeScoped, a *model.Assignment, kept *carried) (sealed bool, err error) {
	nodeID := node.Node()
	enc, _, err := node.NodeKey(ctx)
	if errors.Is(err, store.ErrKeyHeld) {
		return false, keyHeld(ctx, tx, nodeID)
	}
	pub, ok, err := decodeNodeKey(nodeID, enc, err)
	if err == nil && !ok && a.Verify != nil {
		log.Printf("sheerglassd: node %s has no key, so it is sent no verifier: the routes whose lists have a token answer 403", nodeID)
		a.Verify = nil
	}
	if err != nil || !ok {
		return false, err
	}
	if a.SealedTo != "" {
		return false, fmt.Errorf("assignment of %s: already sealed", nodeID)
	}
	for i := range a.Containers {
		if kept.hasContainer(i) {
			continue
		}
		if err := sealContainerEnv(pub, &a.Containers[i]); err != nil {
			return false, fmt.Errorf("assignment of %s: %w", nodeID, err)
		}
	}
	if err := sealBackups(pub, a.Backups, kept); err != nil {
		return false, fmt.Errorf("assignment of %s: %w", nodeID, err)
	}
	if err := sealVerify(pub, a.Verify); err != nil {
		return false, fmt.Errorf("assignment of %s: %w", nodeID, err)
	}
	a.SealedTo = seal.KeyID(pub)
	return true, nil
}

// wantSealedTo is the key id an assignment stored for nodeID must be sealed
// to: "" for a node with no key.
func (s *Service) wantSealedTo(ctx context.Context, nodeID string) (string, error) {
	pub, ok, err := nodePublicKey(ctx, s.st, nodeID)
	if err != nil || !ok {
		return "", err
	}
	return seal.KeyID(pub), nil
}

// sealedAssignment returns a, nodeID's stored assignment, as the node may be
// sent it: sealed to its key now (none: unsealed). One stored before its key
// was set or changed is made again first, so the node is never sent
// plaintext it holds a key for, nor values sealed to a key it no longer has.
func (s *Service) sealedAssignment(ctx context.Context, nodeID string, a *model.Assignment) (*model.Assignment, error) {
	want, err := s.wantSealedTo(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	behind, err := s.checkedBehind(ctx, nodeID, a)
	if err != nil {
		return nil, err
	}
	if a.SealedTo != want || behind {
		if err := s.resealNode(ctx, nodeID); err != nil {
			return nil, err
		}
		if a, err = s.assignment(ctx, nodeID); err != nil {
			return nil, err
		}
		if a != nil && a.SealedTo != want {
			return nil, fmt.Errorf("assignment of %s is not sealed to its key", nodeID)
		}
		if a != nil {
			if behind, err := s.checkedBehind(ctx, nodeID, a); err != nil {
				return nil, err
			} else if behind {
				return nil, fmt.Errorf("assignment of %s leaves secret values unsealed", nodeID)
			}
		}
	}
	if a == nil || a.SealedTo == "" {
		return a, nil
	}
	return a, s.sealUnchecked(ctx, nodeID, a)
}

// sealChecks remembers, per node, the generation of the stored assignment
// sealedBehind last found clean, so a node is not checked again at every
// serve. A backfill clears it: it changes fragments without a new
// generation.
type sealChecks struct {
	mu sync.Mutex
	m  map[string]int64 // nodeKey -> clean generation
}

func (c *sealChecks) clean(k string, gen int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[k]
	return ok && g == gen
}

func (c *sealChecks) set(k string, gen int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]int64{}
	}
	c.m[k] = gen
}

func (c *sealChecks) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m = nil
}

// checkedBehind is sealedBehind for each organisation granted nodeID (any
// one behind is behind), skipped for a generation already found clean
// since the last backfill.
func (s *Service) checkedBehind(ctx context.Context, nodeID string, a *model.Assignment) (bool, error) {
	k := nodeKey(nodeID)
	if a.Generation > 0 && s.sealChecked.clean(k, a.Generation) {
		return false, nil
	}
	orgs, err := s.st.NodeGrants(ctx, nodeID)
	if err != nil {
		return false, err
	}
	// The node runs every app placed on it, of every organisation it
	// serves: each one's fragment counts.
	for _, org := range orgs {
		behind, err := s.sealedBehind(ctx, s.systemScope(org), nodeID, a)
		if err != nil || behind {
			return behind, err
		}
	}
	if a.Generation > 0 {
		s.sealChecked.set(k, a.Generation)
	}
	return false, nil
}

// sealedBehind reports whether a, nodeID's stored assignment, is sealed to
// a key yet holds in the clear an env value that it, or one of the node's
// fragments, names secret: stored before those names were known (an app
// deployed before sealing whose fragment was backfilled, with the reseal
// that follows it failed or cut short). Such an assignment is never served
// as it is. all is a handle on every app of the node's organisation: a
// handle on fewer apps is refused, since it would miss the other apps'
// secret names. A damaged fragment names none: the assignment's own names are
// still checked.
func (s *Service) sealedBehind(ctx context.Context, all *store.Scoped, nodeID string, a *model.Assignment) (bool, error) {
	if !all.AppSet().All {
		return false, fmt.Errorf("assignment of %s: the seal check needs a handle on every app of the organisation", nodeID)
	}
	if a.SealedTo == "" {
		return false, nil
	}
	if a.Verify != nil && !a.Verify.KeySealed {
		return true, nil
	}
	names := map[string][]string{}
	rows, err := nodeFragmentRows(ctx, all, nodeID)
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		if r.damaged != nil {
			s.logDamaged(all.Org(), r)
			continue
		}
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			continue // compose refuses it; nothing to compare
		}
		for _, c := range f.Containers {
			names[c.Name] = append(names[c.Name], c.SecretEnv...)
		}
	}
	for _, c := range a.Containers {
		for _, n := range slices.Concat(c.SecretEnv, names[c.Name]) {
			if _, ok := c.Env[n]; ok && !slices.Contains(c.Sealed, n) {
				return true, nil
			}
		}
	}
	return false, nil
}

// resealNode composes nodeID's assignment again from its fragments and
// stores it sealed to its key now (or plain, with none) when that is not
// what is stored: the generation then rises. It is a recompose; one that
// changes nothing leaves the generation alone. A node with no stored
// assignment is left without one.
func (s *Service) resealNode(ctx context.Context, nodeID string) error {
	// A node with nothing stored has nothing to seal; a recompose would
	// make it the platform containers of its settings.
	if _, _, err := s.st.Assignment(ctx, nodeID); errors.Is(err, store.ErrNotFound) {
		return nil
	} else if err != nil {
		return err
	}
	_, err := s.recompose(ctx, []string{nodeID}, nil, false)
	return err
}

// ResealAll recomposes every node of the box, so a stored assignment that
// is not sealed to its node's current key (a key set or changed without
// the reseal that follows it: a crash between the two, or nodes keyed
// before this version) is stored again sealed. First it fills in the
// secret env names of every organisation's apps deployed before sealing
// (backfillSecretEnv), and recomposes the nodes that run them. sheerglassd
// runs it once at start. A node whose assignment is right keeps its
// generation.
func (s *Service) ResealAll(ctx context.Context) error {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	backfilled := map[string]bool{}
	for _, o := range orgs {
		// The backfill comes first and does not need the node list: a
		// failure to list nodes must not leave apps unfilled.
		ids, err := s.backfillSecretEnv(ctx, s.systemScope(o.ID))
		s.sealChecked.reset() // fragments changed without a new generation
		if err != nil {
			// The cause names apps, nodes and containers, never values.
			log.Printf("sheerglassd: org %s: filling in the secret env of apps deployed before sealing: %v", o.ID, err)
			errs = append(errs, fmt.Errorf("org %s: %w", o.ID, err))
		}
		for _, id := range ids {
			backfilled[id] = true
		}
	}
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}
	for _, n := range nodes {
		// One sealed to its key already, with every value its fragments
		// (of every organisation granted the node) name secret sealed, is
		// left alone (no recompose), unless an app on it was just
		// backfilled.
		if !backfilled[n.ID] {
			if ok, err := s.sealedRight(ctx, n.ID); err == nil && ok {
				continue
			}
		}
		if err := s.resealNode(ctx, n.ID); errors.Is(err, store.ErrKeyHeld) {
			continue // its key awaits an approval; Status says so
		} else if err != nil {
			// The cause names ids, containers and env names, never values.
			log.Printf("sheerglassd: node %s: reseal failed: %v", n.ID, err)
			errs = append(errs, fmt.Errorf("node %s: %w", n.ID, err))
		}
	}
	return errors.Join(errs...)
}

// sealedRight reports whether nodeID's stored assignment is sealed to the
// node's key now and holds no value in the clear that it, or a fragment of
// any organisation granted the node, names secret. A node with nothing
// stored is not.
func (s *Service) sealedRight(ctx context.Context, nodeID string) (bool, error) {
	a, err := s.assignment(ctx, nodeID)
	if err != nil || a == nil {
		return false, err
	}
	want, err := s.wantSealedTo(ctx, nodeID)
	if err != nil || a.SealedTo != want {
		return false, err
	}
	orgs, err := s.st.NodeGrants(ctx, nodeID)
	if err != nil {
		return false, err
	}
	for _, o := range orgs {
		behind, err := s.sealedBehind(ctx, s.systemScope(o), nodeID, a)
		if err != nil || behind {
			return false, err
		}
	}
	return true, nil
}

// requireSealCapability refuses (409) a node that has a stored key and did
// not send seal=1: it cannot open what it would be sent, and is never sent
// plaintext. It answers before anything is stored. ok is false when the
// request was answered.
func (s *Server) requireSealCapability(w http.ResponseWriter, r *http.Request, nodeID string) bool {
	enc, _, err := s.st.NodeKey(r.Context(), nodeID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		internalError(w, err)
		return false
	}
	if enc != "" && r.URL.Query().Get(sealCapability) != "1" {
		writeErrorCode(w, http.StatusConflict, CodeAgentTooOld, errAgentTooOld)
		return false
	}
	return true
}

// plainView returns a copy of a with the sealed values taken out: sealed env
// values, which names are sealed, sealed backup passwords, the verifier's
// sealed key (the key itself never changes). Sealed values are
// random, so two assignments are the same when their plain views are; a
// changed sealed env value shows in the container's config hash, which is of
// plaintext. (A changed sealed backup password does not show: the next
// deploy, or a change of the key, stores it. See docs/follow-ups.md.)
func plainView(a *model.Assignment) model.Assignment {
	out := *a
	out.Containers = make([]model.Container, len(a.Containers))
	for i, c := range a.Containers {
		if len(c.Sealed) > 0 && c.Env != nil {
			env := maps.Clone(c.Env)
			for _, n := range c.Sealed {
				if _, ok := env[n]; ok {
					env[n] = ""
				}
			}
			c.Env = env
		}
		c.Sealed = nil
		out.Containers[i] = c
	}
	if a.Verify != nil && a.Verify.KeySealed {
		v := *a.Verify
		v.Key, v.KeySealed = "", false
		out.Verify = &v
	}
	if a.Backups != nil {
		out.Backups = make([]model.BackupJob, len(a.Backups))
		for i, j := range a.Backups {
			if j.Targets != nil {
				j.Targets = slices.Clone(j.Targets)
				for k := range j.Targets {
					if j.Targets[k].PasswordSealed {
						j.Targets[k].Password, j.Targets[k].PasswordSealed = "", false
					}
				}
			}
			out.Backups[i] = j
		}
	}
	return out
}
