package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	sgregistry "github.com/TheSphynxoid/sheerglass/internal/registry"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

func newNodeID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return "n-" + hex.EncodeToString(b), nil
}

func toStoreNode(id string, n NodeInfo, seen time.Time) store.Node {
	out := store.Node{ID: id, Name: n.Name, Arch: n.Arch, Location: n.Location, Availability: n.Availability,
		CPUs: n.CPUs, MemoryMB: n.MemoryMB, LastSeen: seen}
	for _, d := range n.Disks {
		out.Disks = append(out.Disks, store.Disk{Mount: d.Mount, SizeBytes: d.SizeBytes, FreeBytes: d.FreeBytes})
	}
	for _, g := range n.GPUs {
		out.GPUs = append(out.GPUs, store.GPU{Model: g.Model, MemoryMB: g.MemoryMB})
	}
	return out
}

func fromStoreNode(n store.Node) NodeStatus {
	out := NodeStatus{ID: n.ID, LastSeen: n.LastSeen, NodeInfo: NodeInfo{Name: n.Name, Arch: n.Arch,
		Location: n.Location, Availability: n.Availability, CPUs: n.CPUs, MemoryMB: n.MemoryMB,
		Disks: []Disk{}, GPUs: []GPU{}}, Sealing: n.PublicKey != "", PlainHTTP: plainHTTPOf(n)}
	for _, d := range n.Disks {
		out.Disks = append(out.Disks, Disk{Mount: d.Mount, SizeBytes: d.SizeBytes, FreeBytes: d.FreeBytes})
	}
	for _, g := range n.GPUs {
		out.GPUs = append(out.GPUs, GPU{Model: g.Model, MemoryMB: g.MemoryMB})
	}
	return out
}

// nodeStatuses converts nodes and sets each one's RegistryLogin from its
// latest stored report and the live registry setting registry (host/namespace).
// The login stays nil with no registry set or no report with registry_hosts.
// Of a node's report it reads only registry_hosts, the node's own Docker
// config (not one organisation's), and answers only whether org's registry
// host is among them: never a container, or anything of another
// organisation sharing the node.
func (s *Service) nodeStatuses(ctx context.Context, org, registry string, nodes []store.Node) ([]NodeStatus, error) {
	out := make([]NodeStatus, 0, len(nodes))
	holds, err := s.st.OrgNodeKeyHolds(ctx, org)
	if err != nil {
		return nil, err
	}
	for _, n := range nodes {
		ns := fromStoreNode(n)
		ns.KeyApproval = holds[n.ID]
		out = append(out, ns)
	}
	if registry == "" || len(out) == 0 {
		return out, nil
	}
	want, err := sgregistry.Host(registry)
	if err != nil {
		return out, nil // not a repository: nothing to compare
	}
	reports, err := s.st.NodeReports(ctx, org)
	if err != nil {
		return nil, err
	}
	hosts := map[string][]string{}
	for _, r := range reports {
		var rep struct {
			RegistryHosts []string `json:"registry_hosts"`
		}
		if json.Unmarshal([]byte(r.Body), &rep) == nil && rep.RegistryHosts != nil {
			hosts[r.NodeID] = rep.RegistryHosts
		}
	}
	for i := range out {
		if hs, ok := hosts[out[i].ID]; ok {
			login := slices.Contains(hs, want)
			out[i].RegistryLogin = &login
		}
	}
	return out, nil
}

// errNameTaken refuses a join token for a registered node name it was not
// minted to replace.
type errNameTaken struct{ msg string }

func (e errNameTaken) Error() string { return e.msg }

// handleRegister consumes a join token (Authorization: Bearer) and issues a
// node token. Only a token minted to replace a registered name (sheerglassd
// join-token --replace) may register under it: the node keeps its id (and its
// assignment) and its previous token stops working. A refused token stays
// unused.
func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request, _ principal) {
	ctx := r.Context()
	var req RegisterRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !appNameRe.MatchString(req.Node.Name) {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("node name %q must match %s", req.Node.Name, appNameRe))
		return
	}
	if !archForm.MatchString(req.Node.Arch) {
		writeError(w, http.StatusBadRequest, "node arch is required: lower case letters, digits and underscores")
		return
	}
	req.Node = takeNodeInfo(req.Node)
	keyID := ""
	if req.PublicKey != "" {
		k, err := seal.DecodePublic(req.PublicKey)
		if err != nil {
			writeError(w, http.StatusBadRequest, "public_key is not a valid node key")
			return
		}
		keyID = seal.KeyID(k)
		req.PublicKey = seal.EncodePublic(k) // canonical, so a later report compares equal
	}
	newID, err := newNodeID()
	if err != nil {
		internalError(w, err)
		return
	}
	var resp RegisterResponse
	err = s.st.Tx(ctx, func(tx *store.Store) error {
		org, replace, err := consumeJoinToken(ctx, tx, bearer(r))
		if err != nil {
			return err
		}
		if replace != "" && replace != req.Node.Name {
			return errNameTaken{fmt.Sprintf("this join token may only re-register node %q, not %q", replace, req.Node.Name)}
		}
		// A node's name is the box's: free across every organisation,
		// unless the token was minted to replace it.
		id, err := tx.NodeIDByName(ctx, req.Node.Name)
		fresh := false
		switch {
		case err == nil && replace != req.Node.Name:
			return errNameTaken{fmt.Sprintf("node %q is already registered; to replace it, mint a token with "+
				"`sheerglassd join-token --replace %s`", req.Node.Name, req.Node.Name)}
		case err == nil:
			// A replace token re-binds only a node granted to its own
			// organisation (the grant may have ended since it was minted).
			grants, err := tx.NodeGrants(ctx, id)
			if err != nil {
				return err
			}
			if !slices.Contains(grants, org) {
				return errNameTaken{fmt.Sprintf("this join token may not re-register node %q", req.Node.Name)}
			}
			// Nor one whose grant to it awaits its approval of the node's
			// key (held again since the token was minted).
			holds, err := tx.NodeGrantHolds(ctx, id)
			if err != nil {
				return err
			}
			if _, held := holds[org]; held {
				return errNameTaken{fmt.Sprintf("this join token may not re-register node %q: its organisation has not approved the node's key", req.Node.Name)}
			}
		case errors.Is(err, store.ErrNotFound):
			id, fresh = newID, true
		case err != nil:
			return err
		}
		if err := tx.SetJoinTokenNode(ctx, hashToken(bearer(r)), id); err != nil {
			return err
		}
		if err := tx.UpsertNode(ctx, toStoreNode(id, req.Node, time.Now())); err != nil {
			return err
		}
		// A new node is granted to the token's organisation; a re-registered
		// node keeps its grants, and gains none.
		if fresh {
			if err := tx.GrantNode(ctx, id, org, "node:"+req.Node.Name, time.Now()); err != nil {
				return err
			}
		}
		// A registration is a new machine: it replaces any earlier key. A
		// node that had one never goes back to none: it would be sent
		// plaintext.
		oldKey, oldKeyID := "", ""
		if !fresh {
			if oldKey, oldKeyID, err = tx.NodeKey(ctx, id); err != nil {
				return err
			}
			if oldKey != "" && req.PublicKey == "" {
				return errNameTaken{fmt.Sprintf("node %q has a sealing key: it re-registers only with a key of its own "+
					"(an agent of v0.11.0 or later makes one)", req.Node.Name)}
			}
		}
		if _, _, err := tx.SetNodeKey(ctx, id, req.PublicKey, keyID, time.Now()); err != nil {
			return err
		}
		// The token's organisation registered the key: a later grant of
		// the node to it is not held (grantHold).
		if err := tx.SetNodeKeyOrg(ctx, id, org); err != nil {
			return err
		}
		s.challenges.forget(nodeKey(id))
		// A new key that nothing proves is the token's organisation's to
		// trust, and every other organisation granted the node must approve
		// it before anything of theirs, or anything at all, is sealed to it
		// or sent to it (nodekeyhold.go). The same key again changes nothing.
		if !fresh && (keyID == "" || keyID != oldKeyID) {
			hold := keyID
			if hold == "" {
				hold = store.NoKeyHold
			}
			held, err := tx.HoldNodeKey(ctx, id, org, hold)
			if err != nil {
				return err
			}
			if err := s.noteKeyChange(ctx, tx, keyChange{nodeID: id, nodeName: req.Node.Name, actor: "node:" + req.Node.Name,
				action: "node.key_replace", oldKeyID: oldKeyID, newKeyID: keyID, tokenOrg: org, held: held}); err != nil {
				return err
			}
		} else if !fresh && keyID != "" {
			// The token's organisation consents to the key it re-registered.
			if err := tx.ApproveNodeKey(ctx, id, org, keyID); err != nil && !errors.Is(err, store.ErrNotFound) {
				return err
			}
			// The same key, but a new token, in the token's organisation's
			// name: every other organisation on the node reads it.
			grants, err := tx.NodeGrants(ctx, id)
			if err != nil {
				return err
			}
			for _, g := range grants {
				if g == org {
					continue
				}
				if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: g, Actor: "node:" + req.Node.Name, Action: "node.reregister", Target: id,
					Data: map[string]any{"node": req.Node.Name, "key_id": keyID, "by": "another organisation's join token"}}); err != nil {
					return err
				}
			}
		}
		tok, err := putNodeToken(ctx, tx, id)
		if err != nil {
			return err
		}
		resp = RegisterResponse{NodeID: id, NodeToken: tok}
		data := map[string]any{"name": req.Node.Name, "arch": req.Node.Arch, "location": req.Node.Location}
		if keyID != "" {
			data["key_id"] = keyID
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: "node:" + req.Node.Name,
			Action: "node.register", Target: id, Data: data})
		return err
	})
	if errors.Is(err, errNoToken) {
		writeError(w, http.StatusUnauthorized, "missing, invalid or used join token")
		return
	}
	if errors.Is(err, errJoinTokenExpired) {
		writeErrorCode(w, http.StatusUnauthorized, CodeJoinTokenExpired, joinTokenExpiredMessage)
		return
	}
	var taken errNameTaken
	if errors.As(err, &taken) {
		writeError(w, http.StatusConflict, taken.msg)
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	// A re-registration changes the node's key (or clears it): what is stored
	// for it is sealed again. A failure is not the node's to see; the
	// assignment route seals again before it serves anything.
	if err := s.resealNode(ctx, resp.NodeID); err != nil && !errors.Is(err, store.ErrKeyHeld) {
		log.Printf("sheerglassd: node %s: reseal after registration failed", resp.NodeID)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) touch(ctx context.Context, nodeID string) error {
	return s.st.TouchNode(ctx, nodeID, time.Now())
}

// assignment returns the node's assignment with its stored generation, or
// nil if it has none.
func (s *Service) assignment(ctx context.Context, nodeID string) (*model.Assignment, error) {
	body, g, err := s.st.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var a model.Assignment
	if err := json.Unmarshal(body, &a); err != nil {
		return nil, err
	}
	a.Generation = g
	return &a, nil
}

// registryLogin returns the registry pull login for nc's node pulling
// image for the organisation org: org's own login (registry,
// registry.username, registry.pull_token), and only when org is granted
// the node and uses exactly image there, in a fragment on the node or a run
// queued for it. The box's platform containers, such as a Caddy image of
// its own, are the default organisation's, and the agent asks for them
// with no org (""): that is the default organisation's login, served only
// when no other organisation of the node uses the image. nil when none
// applies. One organisation's login is never handed for another's pull.
//
// own says whether the node's own registry login and the images already on
// it may serve the pull: only the default organisation's (it owns the box
// and the node's own login). Any other organisation's pull must show its
// own access to an image before the node uses a copy it already has.
func (s *Service) registryLogin(ctx context.Context, nc *store.NodeScoped, image, org string) (l *model.RegistryAuth, own bool, err error) {
	nodeID := nc.Node()
	granted, err := nc.Orgs(ctx)
	if err != nil {
		return nil, false, err
	}
	// An organisation whose approval of the node's key is awaited is no
	// organisation of the node's here: no login of its goes to it.
	if granted, _, err = s.unheldOrgs(ctx, nodeID, granted); err != nil {
		return nil, false, err
	}
	def := s.settings.DefaultOrg()
	if org != "" && !slices.Contains(granted, org) {
		return nil, false, nil
	}
	runs, err := nc.PendingRuns(ctx)
	if err != nil {
		return nil, false, err
	}
	a, err := s.assignment(ctx, nodeID)
	if err != nil {
		return nil, false, err
	}
	platform := a != nil && slices.ContainsFunc(a.Containers, func(c model.Container) bool {
		return c.Labels[resolve.LabelApp] == resolve.PlatformApp && c.Image == image
	})
	uses := func(o string) (bool, error) {
		if (o == def && platform) || slices.ContainsFunc(runs, func(r store.Run) bool { return r.Org == o && r.Image == image }) {
			return true, nil
		}
		return fragmentsUse(ctx, s.st, s.systemScope(o), nodeID, image)
	}
	if org == "" {
		// A platform pull: the default organisation's, unless another
		// organisation of the node uses the same image.
		for _, o := range granted {
			if o == def {
				continue
			}
			if u, err := uses(o); err != nil || u {
				return nil, false, err
			}
		}
		org = def
	}
	own = org == def
	if !slices.Contains(nodeOrgs(def, granted), org) {
		return nil, own, nil
	}
	u, err := uses(org)
	if err != nil || !u {
		return nil, own, err
	}
	l, err = s.pullLogin(ctx, s.systemScope(org), image)
	return l, own, err
}

// fragmentsUse reports whether a fragment of all's apps on nodeID has a
// container of image.
func fragmentsUse(ctx context.Context, st *store.Store, all *store.Scoped, nodeID, image string) (bool, error) {
	rows, err := readableRows(carriedNodeFragments(ctx, st, all, nodeID))
	if err != nil {
		return false, err
	}
	for _, r := range rows {
		var f model.Assignment
		if err := json.Unmarshal([]byte(r.fragment), &f); err != nil {
			continue // compose refuses it; it is not run
		}
		if slices.ContainsFunc(f.Containers, func(c model.Container) bool { return c.Image == image }) {
			return true, nil
		}
	}
	return false, nil
}

// pullLogin returns the pull login of all's organisation for image, or nil
// when there is none for it: no token set, image on another registry, or no
// user for a registry other than ghcr.io (which takes any user with a
// token). all is a handle on every app: the token is a _platform secret.
func (s *Service) pullLogin(ctx context.Context, all *store.Scoped, image string) (*model.RegistryAuth, error) {
	snap, err := s.snapshot(ctx, all.Org())
	if err != nil {
		return nil, err
	}
	if !snap.RegistryTokenSet || snap.Registry == "" {
		return nil, nil
	}
	host, user, err := pullDestination(snap.Registry, snap.RegistryUser)
	if err != nil {
		return nil, err
	}
	if h, err := sgregistry.Host(image); err != nil || h != host || user == "" {
		return nil, nil
	}
	token, err := s.vault.Resolve(ctx, all, backup.PlatformApp, settings.RegistryPullTokenVault)
	if err != nil {
		return nil, fmt.Errorf("registry pull token: %w", err)
	}
	return &model.RegistryAuth{Host: host, Username: user, Password: token}, nil
}

// pullDestination is the registry host a pull token goes to and the user it
// goes with, from the settings registry and registry.username. No user means
// that nobody signs in there.
func pullDestination(registry, username string) (host, user string, err error) {
	if registry == "" {
		return "", "", nil
	}
	if host, err = sgregistry.Host(registry); err != nil {
		return "", "", err
	}
	if username == "" && host == "ghcr.io" {
		username = DefaultRegistryUser
	}
	return host, username, nil
}

// checkPullToken refuses a save that changes where a stored
// registry.pull_token would be sent (pullDestination) without giving the
// token again: whoever can change the settings but does not know the token
// could otherwise have the nodes send it to a registry of their own. cur is
// the snapshot the save replaces, proposed the one it makes. The namespace
// alone changes nothing of that. A save after which nobody signs in (no
// registry, or no user for one that needs it) passes: setting either later
// is a change that needs the token.
func checkPullToken(values map[string]json.RawMessage, cur, proposed *settings.Snapshot) error {
	if _, given := values["registry.pull_token"]; given || !cur.RegistryTokenSet {
		return nil
	}
	registry, username := cur.Registry, cur.RegistryUser
	host, user, err := pullDestination(registry, username)
	if err != nil {
		host, user = "", "" // sent nowhere now
	}
	var changed []string
	for _, k := range []string{"registry", "registry.username"} {
		if _, ok := values[k]; !ok {
			continue
		}
		if k == "registry" {
			registry = proposed.Registry
		} else {
			username = proposed.RegistryUser
		}
		h, u, err := pullDestination(registry, username)
		if err != nil {
			return serviceErr(KindInvalid, "registry: %v", err)
		}
		if h != host || u != user {
			changed = append(changed, k)
		}
		host, user = h, u
	}
	if len(changed) == 0 || user == "" {
		return nil
	}
	return serviceErr(KindInvalid, "%s: changing where the pull token is sent needs the token again: give registry.pull_token in the same save",
		strings.Join(changed, ", "))
}

// DefaultRegistryUser is the pull login's user on ghcr.io when
// registry.username is empty.
const DefaultRegistryUser = "sheerglass"

// NodeLoginHeader, set to "own" on a registry-login answer, tells the agent
// that the node's own docker login and the images already on it may serve
// the pull (the default organisation's). Without it the agent uses neither
// before the organisation shows its own access to the image.
const NodeLoginHeader = "Sheerglass-Node-Login"

// handleRegistryLogin answers a node's pull login for ?image on behalf of
// ?org (204: none). The agent asks for it at each pull; it falls back to its
// own docker login only when the answer says the pull is the node's own.
func (s *Server) handleRegistryLogin(w http.ResponseWriter, r *http.Request, p principal) {
	image := r.URL.Query().Get("image")
	if image == "" || len(image) > 512 {
		writeError(w, http.StatusBadRequest, "image is required")
		return
	}
	if !s.requireSealCapability(w, r, p.nodeID) {
		return
	}
	org := r.URL.Query().Get("org")
	if len(org) > 128 {
		writeError(w, http.StatusBadRequest, "org is too long")
		return
	}
	l, own, err := s.registryLogin(r.Context(), s.nodeScope(p), image, org)
	if err != nil {
		internalError(w, err)
		return
	}
	if own {
		w.Header().Set(NodeLoginHeader, "own")
	}
	if l != nil {
		pub, keyed, err := nodePublicKey(r.Context(), s.st, p.nodeID)
		if errors.Is(err, store.ErrKeyHeld) {
			serviceError(w, err)
			return
		}
		if err != nil {
			internalError(w, err)
			return
		}
		if keyed {
			sv, err := seal.Seal(pub, seal.RegistryContainer, seal.RegistryPasswordName, l.Password)
			if err != nil {
				internalError(w, err)
				return
			}
			l.Password, l.Sealed = sv, true
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if l == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// settling reports whether node principal p should be asked to report
// because a running deployment waits on it (store.NodeScoped.Settling).
// Only a report settles a fragment, and an agent reports by itself only
// after it applies an assignment: a container whose health check passes
// later (a new postgres resource starts as "starting") would leave its
// deployment running until some unrelated report. A failed read asks
// nothing; the next poll reads again.
func (s *Server) settling(ctx context.Context, p principal) bool {
	on, err := s.nodeScope(p).Settling(ctx)
	if err != nil {
		if ctx.Err() == nil {
			log.Printf("sheerglassd: node %s: reading its running deployments: %v", p.nodeID, err)
		}
		return false
	}
	return on
}

// handleAssignment long-polls: it answers at once if the stored generation is
// above ?after, else waits for a change up to the poll timeout and answers
// 204 No Content. A wake without a newer generation (a backup, check or
// import request queued for the node) also answers 204 at once, so the
// agent fetches the request now instead of at the end of the poll.
// ?version is the agent's version; either answer may ask the agent to
// follow the server's (TargetVersionHeader, follow.go).
// assignmentError answers a node's request for its assignment that failed
// with err: a key that awaits an organisation's approval (store.ErrKeyHeld,
// wherever it came from: a recompose its capabilities asked for, or the
// seal) is the same 409 with its plain reason, so the node keeps what it
// runs and is told why; anything else is internal.
func assignmentError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrKeyHeld) {
		serviceError(w, err)
		return
	}
	internalError(w, err)
}

func (s *Server) handleAssignment(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	var after int64
	if v := r.URL.Query().Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "after must be a generation number")
			return
		}
		after = n
	}
	if !s.requireSealCapability(w, r, p.nodeID) {
		return
	}
	s.repairAssignment(ctx, p.nodeID)
	// The node is heard from before anything its poll asks for can fail: a
	// held key's 409 below does not make it look down.
	if err := s.touch(ctx, p.nodeID); err != nil {
		internalError(w, err)
		return
	}
	s.notePlainHTTP(ctx, p.nodeID, r)
	key := nodeKey(p.nodeID)
	s.follow.seen(key, r.URL.Query().Get("version"), r.URL.Query().Get(aliveMark), time.Now())
	// A change of the agent's rolling capability recomposes the node; the
	// raised generation answers this poll.
	if err := s.noteRolling(ctx, p.nodeID, p.actor(), r.URL.Query().Get(rollingCapability) == "1"); err != nil {
		assignmentError(w, err)
		return
	}
	// So does a change of its rename capability: a node that cannot rename
	// is sent no rename (keepOldNames).
	if err := s.noteRenames(ctx, p.nodeID, p.actor(), r.URL.Query().Get(renameCapability) == "1"); err != nil {
		assignmentError(w, err)
		return
	}
	// So does a change of its verify capability: the ingress node's lists
	// with a token are checked by its verifier, or are the fixed 403. A
	// failed recompose is logged and tried again at the next poll (the
	// flag was put back), as the stats capability's below.
	if err := s.noteVerify(ctx, p.nodeID, p.actor(), r.URL.Query().Get(verifyCapability) == "1"); err != nil {
		log.Printf("sheerglassd: api: node %s: the change of its verify capability is tried again at its next poll: %v", p.nodeID, err)
	}
	// And of its tailnet capability: only an agent that applies what the
	// tailnet pair needs is given it (tailnet.go).
	tailnetAgent := r.URL.Query().Get(tailnetCapability) == "1"
	if err := s.noteTailnet(ctx, p.nodeID, p.actor(), tailnetAgent); err != nil {
		log.Printf("sheerglassd: api: node %s: the change of its tailnet capability is tried again at its next poll: %v", p.nodeID, err)
	}
	// And of its stats capability: the telemetry node's sg-otel loses the
	// Docker socket once its agent measures the containers itself. A failed
	// recompose is logged and tried again at the next poll (the flag was put
	// back): the poll goes on, so the node is not taken for down.
	if err := s.noteStats(ctx, p.nodeID, p.actor(), r.URL.Query().Get(statsCapability) == "1"); err != nil {
		log.Printf("sheerglassd: api: node %s: the change of its stats capability is tried again at its next poll: %v", p.nodeID, err)
	}
	// A change to the node that could not be composed when it was made (a
	// gate token's set or deletion, say) is composed now, before the node
	// is answered.
	s.recomposeDueNode(ctx, p.nodeID)
	answered := func() {
		s.setTarget(w, key)
		s.setChallenge(w, r, p.nodeID)
		// A node not heard from since this server started is asked to
		// report, so its sg-edge gateway (publiclocal.go) is known without
		// waiting for its next event.
		if s.edgeGW.askReport(p.nodeID, s.now()) || s.settling(ctx, p) {
			w.Header().Set(ReportRequestHeader, "1")
		}
	}
	timeout := s.waitClock().NewTimer(s.poll)
	defer timeout.Stop()
	for woken := false; ; woken = true {
		changed := s.wake.wait(key)
		a, err := s.assignment(ctx, p.nodeID)
		if err != nil {
			assignmentError(w, err)
			return
		}
		if a != nil {
			// Never serve what is not sealed to the node's key now.
			if a, err = s.sealedAssignment(ctx, p.nodeID, a); err != nil {
				assignmentError(w, err)
				return
			}
		}
		if a != nil && a.Generation > after {
			// An agent that can't run the tailnet pair is never sent it,
			// whatever is stored (its rollback's recompose may have failed:
			// noteTailnet tries again at its next poll); it keeps what it runs.
			if !tailnetAgent && hasTailnetPair(a) {
				log.Printf("sheerglassd: api: node %s: its assignment holds the tailnet pair and its agent can't run it; it is sent once composed without", p.nodeID)
				writeError(w, http.StatusConflict, "this node's assignment holds the tailnet pair, which needs an agent of v0.21.0 or later; "+
					"it is composed without the pair at the node's next poll, or upgrade the agent")
				return
			}
			answered()
			writeJSON(w, http.StatusOK, a)
			return
		}
		if woken {
			answered()
			w.WriteHeader(http.StatusNoContent)
			return
		}
		select {
		case <-changed:
		case <-timeout.C():
			answered()
			w.WriteHeader(http.StatusNoContent)
			return
		case <-ctx.Done():
			return
		}
	}
}

// maxGenerationRaise is the most one report may raise a node's assignment
// generation above the stored one. A restored control plane is behind the
// agent by the deploys made since its backup, far fewer than this; a forged
// report cannot bring the counter near overflow (2^63 / 2^20 reports).
const maxGenerationRaise = 1 << 20

// maxReportWordings is how many times a report is worded before it is
// refused, when its node's assignment changes each time meanwhile.
const maxReportWordings = 3

// errWordsStale ends a report's transaction whose words were made from
// another generation of its node's assignment than the stored one.
var errWordsStale = errors.New("api: the node's assignment changed while its report was read")

// maxReportEvents is the most events a report's intake takes: the most an
// agent keeps to send (internal/agent's maxPending).
const maxReportEvents = 100

// handleReport stores the node's actual state and volume usage, audits its
// events and advances the deployments it completes or fails. What its
// engine says is replaced first (takeReport).
func (s *Server) handleReport(w http.ResponseWriter, r *http.Request, p principal) {
	ctx := r.Context()
	var rep reportIn
	if !readJSON(w, r, &rep) {
		return
	}
	// Each event is audited inside the report's transaction, which holds
	// every organisation's writes: no more are taken than an agent keeps.
	if n := len(rep.Events) - maxReportEvents; n > 0 {
		log.Printf("sheerglassd: node %s: its report carried %d events; the last %d are kept", p.nodeID, len(rep.Events), maxReportEvents)
		rep.Events = rep.Events[n:]
	}
	// A self-upgrade's outcome is audited, not stored with the report. One
	// that does not check out is dropped: refusing the report for it would
	// hold back the node's state.
	var upgradeAudit map[string]any
	var up *UpgradeRecord
	if rep.Upgrade != nil {
		up = s.takeUpgrade(ctx, *rep.Upgrade)
	}
	// The key is taken from the report and not stored with it. One that does
	// not check out is dropped, as an upgrade outcome is: refusing the
	// report would hold back the node's state.
	var newKey seal.PublicKey
	haveKey := false
	keyProof := rep.KeyProof
	rep.KeyProof = ""
	if rep.PublicKey != "" {
		if k, err := seal.DecodePublic(rep.PublicKey); err != nil {
			log.Printf("sheerglassd: node %s: invalid public key dropped", p.nodeID)
		} else {
			newKey, haveKey = k, true
		}
		rep.PublicKey = ""
	}
	if up != nil {
		// A node speaks only for its agent, under its own id.
		up.Node, up.Server = p.nodeID, ""
		d, err := upgradeData(up)
		switch {
		case err != nil:
			// Not the record's contents: they came from the node.
			log.Printf("sheerglassd: node %s: invalid upgrade outcome dropped", p.nodeID)
		case up.Event != "started": // started is the box's own record
			upgradeAudit = d
		}
	}
	approvedOld := ""
	if haveKey {
		var ok bool
		if approvedOld, ok = s.acceptKey(w, r, p, newKey, keyProof); !ok {
			return
		}
	}
	s.repairAssignment(ctx, p.nodeID)
	keyChanged := false
	// The report is put in SheerGlass's words before the transaction, which
	// holds every organisation's writes: no text of a node is read inside it
	// (TestNoWordingInTheReportTransaction). The words name what the node's
	// assignment names; when its generation changed meanwhile, the
	// transaction ends and the report is worded again, a few times at most.
	failed := failedAt(rep)
	gen, seen := rep.Generation, rep.Seen
	var told Report // the report in SheerGlass's words: all that is kept of it
	var err error
	for try := 1; ; try++ {
		rep.Generation, rep.Seen = gen, seen
		early, earlyGen := s.takeReportOf(ctx, s.st, p.nodeID, rep)
		err = s.st.Tx(ctx, func(tx *store.Store) error {
			// A node may raise its counter (a control plane restored from an
			// old backup meets an agent that is ahead), but only by a bounded
			// step per report: a node token cannot push the counter to the
			// int64 limit, where the next assignment would overflow. The
			// clamped values are what is stored, audited and tracked.
			stored, err := tx.AssignmentGeneration(ctx, p.nodeID)
			if err != nil {
				return err
			}
			if earlyGen >= 0 && earlyGen != stored {
				return errWordsStale
			}
			ceiling := stored + maxGenerationRaise
			rep.Generation = min(rep.Generation, ceiling)
			rep.Seen = min(rep.Seen, ceiling)
			// The clamp changes no word: a container's image and ports are
			// named only for the stored generation, never above it.
			told = early
			told.Generation, told.Seen = rep.Generation, rep.Seen
			kept := told
			kept.Images = nil // recorded by track, never kept with the report
			body, err := json.Marshal(kept)
			if err != nil {
				return err
			}
			now := time.Now()
			if err := tx.TouchNode(ctx, p.nodeID, now); err != nil {
				return err
			}
			if err := tx.PutNodeReport(ctx, p.nodeID, string(body), now); err != nil {
				return err
			}
			if err := putVolumeUsage(ctx, s.nodeScope(p).In(tx), rep.Volumes, now); err != nil {
				return err
			}
			log := s.log.In(tx)
			top := max(rep.Generation, rep.Seen)
			if haveKey {
				_, oldID, err := tx.NodeKey(ctx, p.nodeID)
				if err != nil {
					return err
				}
				// The key the proof was checked against is still the node's.
				if oldID != approvedOld {
					return errKeyMoved
				}
				changed, rotated, err := tx.SetNodeKey(ctx, p.nodeID, seal.EncodePublic(newKey), seal.KeyID(newKey), now)
				if err != nil {
					return err
				}
				if changed {
					keyChanged = true
					s.challenges.forget(nodeKey(p.nodeID))
					action := "node.key_set"
					if rotated {
						action = "node.key_rotate"
					}
					// A key proved by the one before carries its approvals,
					// and the approvals still awaited are of this key now.
					if _, err := tx.MoveNodeKeyHolds(ctx, p.nodeID, seal.KeyID(newKey)); err != nil {
						return err
					}
					holds, err := tx.NodeKeyHolds(ctx, p.nodeID)
					if err != nil {
						return err
					}
					held := make([]string, 0, len(holds))
					for o := range holds {
						held = append(held, o)
					}
					slices.Sort(held)
					if err := s.noteKeyChange(ctx, tx, keyChange{nodeID: p.nodeID, nodeName: p.nodeName, actor: p.actor(), action: action,
						oldKeyID: oldID, newKeyID: seal.KeyID(newKey), held: held}); err != nil {
						return err
					}
				}
			}
			prev, raised, err := tx.RaiseGeneration(ctx, p.nodeID, top)
			if err != nil {
				return err
			}
			to := int64(0)
			if raised {
				to = top
			}
			if err := noteApplied(ctx, tx, p.nodeID, stored, to, told, failed(told.Generation)); err != nil {
				return err
			}
			if raised {
				if _, err := log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: p.actor(), Action: "node.generation_raised",
					Target: p.nodeID, Data: map[string]any{"old": prev, "new": top}}); err != nil {
					return err
				}
			}
			if upgradeAudit != nil {
				if _, err := log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: p.actor(), Action: "upgrade." + up.Event,
					Target: p.nodeID, Data: upgradeAudit}); err != nil {
					return err
				}
			}
			for _, ev := range told.Events {
				if _, err := log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: p.actor(), Action: "node.event",
					Target: p.nodeID, Data: map[string]any{"kind": ev.Kind, "message": ev.Message, "generation": rep.Generation}}); err != nil {
					return err
				}
			}
			return s.track(ctx, tx, p.nodeID, p.actor(), told)
		})
		if !errors.Is(err, errWordsStale) || try == maxReportWordings {
			break
		}
	}
	if errors.Is(err, errWordsStale) {
		writeErrorCode(w, http.StatusConflict, CodeRetry, "the node's assignment changed while its report was read; send it again")
		return
	}
	if errors.Is(err, errKeyMoved) {
		writeErrorCode(w, http.StatusConflict, CodeRetry, "the node's key changed while this report was handled; send it again")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	// The renames it shows made are recorded; a failure is logged, and the
	// next report, or the pass's retry, records them.
	if err := s.noteRenameReport(ctx, p.nodeID, told); err != nil {
		log.Printf("sheerglassd: node %s: recording its renames: %v", p.nodeID, err)
	}
	if keyChanged {
		if err := s.resealNode(ctx, p.nodeID); err != nil {
			log.Printf("sheerglassd: node %s: reseal after a key change failed: %v", p.nodeID, err)
		}
	}
	if gw, err := netip.ParseAddr(rep.EdgeGateway); err == nil && gw.Is4() {
		// Only a report carrying a gateway answers the ask: one without
		// (an older agent, sg-edge not readable now) leaves it asked.
		s.edgeGW.heardFrom(p.nodeID)
	}
	s.noteEdgeGateway(ctx, p.nodeID, rep.EdgeGateway)
	// The box's tailnet device, as the intake took it: a login it needs is
	// timed, and a new address is written to public DNS for the services
	// that ask (tailnet.go), outside the report's transaction.
	s.noteTailnetReport(ctx, p.nodeID, told.Tailnet)
	s.noteTailnetJoin(ctx, p.nodeID, told.Tailnet)
	w.WriteHeader(http.StatusNoContent)
}
