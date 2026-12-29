package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Rolling (U1). An agent that can roll a container says so on its assignment
// poll (rolling=1); the node's flag is stored, and its assignment then
// carries the deploy hash, the build version and the prior hash of each
// container (resolve.StampBuild). A node whose agent does not say so (an
// older agent) is sent none of the fields U1 added (resolve.StripU1), and
// its config hashes stay the legacy ones, so it recreates nothing.

// rollingCapability is the poll query key (value "1") a U1 agent sends.
const rollingCapability = "rolling"

// Renaming (A2b). An agent that can rename a running container (an
// assignment entry's PriorName) says so on its assignment poll (rename=1);
// the node's flag is stored (nodes.renames). A node whose agent does not
// say so (an older agent, which would create the new name and then remove
// the running container as stale) is sent no rename: every entry keeps its
// old name (keepOldNames), whatever the stored fragments say.

// renameCapability is the poll query key (value "1") an A2b agent sends.
const renameCapability = "rename"

// verifyCapability is the poll query key (value "1") of an agent that runs
// the verifier (v0.21.0): its ingress node may then be sent an
// Assignment.Verify, and an allow list with a token entry may route there.
const verifyCapability = "verify"

// tailnetCapability is the poll query key (value "1") of an agent that
// decides a tailnet entry by WhoIs on sg-tailnet, and applies what the
// pair needs (NetworkOf, Sysctls, GatewayNetwork) (v0.21.0): only its
// ingress node may be given sg-tailnet and sg-caddytailnet.
const tailnetCapability = "tailnet"

// statsCapability is the poll query key (value "1") of an agent that
// measures its containers and sends the figures to VictoriaMetrics itself
// (v0.20.0): on the telemetry node, sg-otel then loses the Docker socket.
const statsCapability = "stats"

// finishAssignment ends a compose of node's assignment a, on plaintext
// before sealing: for a node that cannot rename (renames false) every
// pending rename is undone first (keepOldNames); then for a rolling node
// it stamps every container (resolve.StampBuild, the prior hash carried
// from the container of h it goes on as: the one of the same name, or, for a
// container being renamed, of its PriorName); for any other it strips the
// U1 fields. Each container is given its own labels map first. Last, each
// gets the hash text the node knows its config by, or the keyed hash
// (nodeHashes.keyHash).
func finishAssignment(h *nodeHashes, rolling, renames bool, a *model.Assignment) error {
	for i := range a.Containers {
		a.Containers[i].Labels = maps.Clone(a.Containers[i].Labels)
	}
	if !renames {
		if err := keepOldNames(a); err != nil {
			return fmt.Errorf("assignment of %s: %w", a.NodeID, err)
		}
	}
	priorOf := map[string]string{}
	for _, c := range a.Containers {
		if c.PriorName != "" {
			priorOf[c.Name] = c.PriorName
		}
	}
	for i := range a.Containers {
		c := &a.Containers[i]
		if err := h.unrecorded(*c); err != nil {
			return fmt.Errorf("assignment of %s: %w", a.NodeID, err)
		}
		olds := h.of(*c)
		if rolling {
			if err := h.stamp(c, olds, priorOf); err != nil {
				return fmt.Errorf("assignment of %s: %w", a.NodeID, err)
			}
		} else {
			resolve.StripU1(c)
		}
		h.keyHash(c, olds)
	}
	return nil
}

// stamp is resolve.StampBuild of c over the first of olds that has c's
// config, or else the first. priorOf is the assignment's pending renames.
func (h *nodeHashes) stamp(c *model.Container, olds []*model.Container, priorOf map[string]string) error {
	var first *model.Container
	if len(olds) > 0 {
		first = olds[0]
	}
	for _, o := range olds {
		try := *c
		if o.BuildVersion == 0 && o.Name != c.Name && c.PriorName != "" {
			// A container stored before U1's stamping carries the legacy
			// hash, taken over its names as they were: compared so, a
			// rename alone keeps it. It is taken before normaliseEmpty,
			// over the container as resolved (an empty env is {} there,
			// as when the legacy hash was taken).
			l, err := legacyHashAsBefore(*c, priorOf)
			if err != nil {
				return err
			}
			try.ConfigHash = l
		}
		normaliseEmpty(&try)
		kept, err := resolve.StampBuild(&try, o, h.same)
		if err != nil {
			return err
		}
		if kept {
			*c = try
			return nil
		}
	}
	normaliseEmpty(c)
	_, err := resolve.StampBuild(c, first, h.same)
	return err
}

// keepOldNames undoes a's pending renames, for a node whose agent cannot
// rename a running container: each entry with a PriorName takes that name
// back and loses the PriorName, every DependsOn and backup job naming a
// renamed container names its old name again, and each container so
// changed gets its config hash over the names it has (resolve.SetConfigHash,
// as legacyHashAsBefore does), so the running container is kept, not
// recreated. NextName is the store's (objects), never an assignment's:
// nothing of it reaches a node.
func keepOldNames(a *model.Assignment) error {
	priorOf := map[string]string{}
	for _, c := range a.Containers {
		if c.PriorName != "" && c.PriorName != c.Name {
			priorOf[c.Name] = c.PriorName
		}
	}
	for i := range a.Containers {
		c := &a.Containers[i]
		_, renamed := priorOf[c.Name]
		depends := slices.ContainsFunc(c.DependsOn, func(d string) bool { _, ok := priorOf[d]; return ok })
		if !renamed && !depends {
			c.PriorName = "" // one equal to its own name renames nothing
			continue
		}
		r := *c
		if renamed {
			r.Name = c.PriorName
		}
		r.PriorName = ""
		r.DependsOn = slices.Clone(c.DependsOn)
		for j, d := range r.DependsOn {
			if p, ok := priorOf[d]; ok {
				r.DependsOn[j] = p
			}
		}
		r.Labels = maps.Clone(c.Labels)
		if err := resolve.SetConfigHash(&r); err != nil {
			return err
		}
		*c = r
	}
	for i := range a.Backups {
		if p, ok := priorOf[a.Backups[i].Container]; ok {
			a.Backups[i].Container = p
		}
	}
	return nil
}

// previous is the stored assignment's container (old, by name) that c
// replaces: the one of c's name, else, while c is being renamed, the one of
// its PriorName, else one stored while being renamed from c's name (a
// rename taken back: keepOldNames). nil for none.
func previous(old map[string]*model.Container, c model.Container) *model.Container {
	if o := old[c.Name]; o != nil {
		return o
	}
	if c.PriorName != "" {
		return old[c.PriorName]
	}
	return renamedFrom(old, c.Name)
}

// renamedFrom is the container of old stored while being renamed from
// name (its PriorName), nil for none or more than one.
func renamedFrom(old map[string]*model.Container, name string) *model.Container {
	var found *model.Container
	for _, o := range old {
		if o.PriorName != name {
			continue
		}
		if found != nil {
			return nil
		}
		found = o
	}
	return found
}

// renamedFromIndex is renamedFrom over a list: the index in old of the
// container stored while being renamed from name, -1 for none or more
// than one.
func renamedFromIndex(old []model.Container, name string) int {
	found := -1
	for i := range old {
		if old[i].PriorName != name {
			continue
		}
		if found >= 0 {
			return -1
		}
		found = i
	}
	return found
}

// legacyHashAsBefore is c's legacy config hash (resolve.SetConfigHash)
// under the names it had before the pending renames: its own PriorName,
// and each dependency's (priorOf: name -> prior name).
func legacyHashAsBefore(c model.Container, priorOf map[string]string) (string, error) {
	h := c
	h.Name = c.PriorName
	h.DependsOn = slices.Clone(c.DependsOn) // nil stays nil: the hash is of JSON
	for i, d := range h.DependsOn {
		if p, ok := priorOf[d]; ok {
			d = p
		}
		h.DependsOn[i] = d
	}
	h.Labels = maps.Clone(c.Labels)
	if err := resolve.SetConfigHash(&h); err != nil {
		return "", err
	}
	return h.ConfigHash, nil
}

// normaliseEmpty makes c's empty env, mounts, aliases and ports nil, so the
// deploy hash of c is the one an agent computes of the container it is sent
// whichever way it was built. They then go on the wire as null where a node
// that does not roll gets {} or []: left so, since Go agents read both the
// same.
func normaliseEmpty(c *model.Container) {
	if len(c.Env) == 0 {
		c.Env = nil
	}
	if len(c.Mounts) == 0 {
		c.Mounts = nil
	}
	if len(c.Aliases) == 0 {
		c.Aliases = nil
	}
	if len(c.Ports) == 0 {
		c.Ports = nil
	}
}

// noteRolling stores whether nodeID's agent said it can roll (on). When that
// changes it audits node.rolling (as actor, in the platform log: a node is
// the box's) and recomposes the node, so its
// assignment gains or loses the U1 fields under a raised generation, which
// answers the poll that said so. When it does not change but the stored
// assignment's form disagrees with it (formDisagrees: a recompose lost to
// two failures, say), the node is recomposed all the same. A poll that
// changes nothing only reads.
func (s *Server) noteRolling(ctx context.Context, nodeID, actor string, on bool) error {
	changed, err := s.st.SetNodeRolling(ctx, nodeID, on)
	if err != nil {
		return err
	}
	if !changed {
		stale, err := formDisagrees(ctx, s.st, nodeID, on)
		if err != nil || !stale {
			return err
		}
		_, err = s.recompose(ctx, []string{nodeID}, nil, false)
		return err
	}
	if _, err := s.recompose(ctx, []string{nodeID}, nil, false); err != nil {
		// Put the flag back, so the next poll tries again (and audits).
		if _, rerr := s.st.SetNodeRolling(ctx, nodeID, !on); rerr != nil {
			log.Printf("sheerglassd: api: node %s: restoring its rolling flag: %v", nodeID, rerr)
		}
		return err
	}
	// The change is made: a failed audit append is logged, not returned,
	// since failing the poll would not bring the entry back (the next poll
	// sees no change).
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actor, Action: "node.rolling",
		Target: nodeID, Data: map[string]any{"on": on}}); err != nil {
		log.Printf("sheerglassd: api: node %s: audit node.rolling (on=%v): %v", nodeID, on, err)
	}
	return nil
}

// noteRenames stores whether nodeID's agent said it can rename a running
// container (on), as noteRolling does the rolling flag: a change audits
// node.renames (as actor) and recomposes the node, so pending renames are
// sent to it, or taken back from it, under a raised generation; the flag is
// put back when that recompose fails. When the flag is off but the stored
// assignment still carries a rename (a recompose lost to two failures,
// say), the node is recomposed all the same. A poll that changes nothing
// only reads.
func (s *Server) noteRenames(ctx context.Context, nodeID, actor string, on bool) error {
	changed, err := s.st.SetNodeRenames(ctx, nodeID, on)
	if err != nil {
		return err
	}
	if !changed {
		if on {
			return nil
		}
		stale, err := carriesRename(ctx, s.st, nodeID)
		if err != nil || !stale {
			return err
		}
		_, err = s.recompose(ctx, []string{nodeID}, nil, false)
		return err
	}
	if _, err := s.recompose(ctx, []string{nodeID}, nil, false); err != nil {
		if _, rerr := s.st.SetNodeRenames(ctx, nodeID, !on); rerr != nil {
			log.Printf("sheerglassd: api: node %s: restoring its renames flag: %v", nodeID, rerr)
		}
		return err
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actor, Action: "node.renames",
		Target: nodeID, Data: map[string]any{"on": on}}); err != nil {
		log.Printf("sheerglassd: api: node %s: audit node.renames (on=%v): %v", nodeID, on, err)
	}
	if on {
		// An app waiting for its nodes to rename may go on (rename.go).
		s.wakeRenames()
	}
	return nil
}

// carriesRename reports whether nodeID's stored assignment has a container
// with a PriorName. A node with no stored assignment carries none.
func carriesRename(ctx context.Context, q *store.Store, nodeID string) (bool, error) {
	body, _, err := q.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Only each container's prior name is read: none is sealed.
	type prior struct {
		PriorName string `json:"prior_name"`
	}
	var a struct {
		Containers []prior `json:"containers"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return false, fmt.Errorf("assignment of %s: %w", nodeID, err)
	}
	return slices.ContainsFunc(a.Containers, func(c prior) bool { return c.PriorName != "" }), nil
}

// formDisagrees reports whether nodeID's stored assignment is not in the
// form its rolling flag (on) calls for: a container stamped with a build
// version while the flag is off, or, while it is on, containers none of
// which is stamped. A node with no stored assignment, or one with no
// container, agrees with either.
func formDisagrees(ctx context.Context, q *store.Store, nodeID string, on bool) (bool, error) {
	body, _, err := q.Assignment(ctx, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// Only each container's build version is read: none is sealed.
	type built struct {
		BuildVersion int `json:"build_version"`
	}
	var a struct {
		Containers []built `json:"containers"`
	}
	if err := json.Unmarshal(body, &a); err != nil {
		return false, fmt.Errorf("assignment of %s: %w", nodeID, err)
	}
	stamped := slices.ContainsFunc(a.Containers, func(c built) bool { return c.BuildVersion > 0 })
	if on {
		return len(a.Containers) > 0 && !stamped, nil
	}
	return stamped, nil
}

// olderBuildMessage is the WarnOlderBuild message.
const olderBuildMessage = "built by an older SheerGlass; applies at the next deploy"

// olderBuildWarnings are Status's WarnOlderBuild warnings of sc's apps, one
// per app (Key) that has a container reported, in the latest report of a
// rolling node, with a build version below resolve.BuildVersion. It reads
// only what the nodes last reported (through q, the node ring's rows) and
// the apps' stored fragments (through sc): no Docker call.
func olderBuildWarnings(ctx context.Context, q *store.Store, sc *store.Scoped) ([]Warning, error) {
	return olderBuildWarningsOf(ctx, q, sc, "")
}

// olderBuildWarningsOf is olderBuildWarnings, of app alone unless app is "".
func olderBuildWarningsOf(ctx context.Context, q *store.Store, sc *store.Scoped, app string) ([]Warning, error) {
	var rows []fragmentRow
	var err error
	if app != "" {
		rows, err = readableRows(appFragmentRows(ctx, sc, app))
	} else {
		rows, err = readableRows(fragmentRows(ctx, sc))
	}
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	// own is, by node, each of sc's containers there and its app. Only the
	// container names are read: none is sealed.
	own := map[string]map[string]string{}
	for _, r := range rows {
		var f model.Assignment
		if json.Unmarshal([]byte(r.fragment), &f) != nil {
			continue
		}
		if own[r.node] == nil {
			own[r.node] = map[string]string{}
		}
		for _, c := range f.Containers {
			own[r.node][c.Name] = r.app
			if c.PriorName != "" {
				own[r.node][c.PriorName] = r.app
			}
		}
	}
	older, err := olderContainers(ctx, q, sc.Org(), own)
	if err != nil {
		return nil, err
	}
	var apps []string
	for node, cs := range older {
		for _, c := range cs {
			if a := own[node][c]; !slices.Contains(apps, a) {
				apps = append(apps, a)
			}
		}
	}
	slices.Sort(apps)
	out := make([]Warning, 0, len(apps))
	for _, a := range apps {
		out = append(out, Warning{Kind: WarnOlderBuild, Key: a, Message: olderBuildMessage})
	}
	return out, nil
}

// olderContainers maps each rolling node of org to the containers its
// latest report gives a build version below resolve.BuildVersion, of
// those own names on it (by node: org's own containers there). A node's
// report is the whole node's, and a shared node's other organisations'
// containers are not org's: they are never read. A report whose containers
// are unknown, and a container reported only with an apply error (no
// state, not one the node runs), count for none.
func olderContainers(ctx context.Context, q *store.Store, org string, own map[string]map[string]string) (map[string][]string, error) {
	reports, err := q.RollingNodeReports(ctx, org)
	if err != nil {
		return nil, err
	}
	older := map[string][]string{}
	for _, r := range reports {
		if len(own[r.NodeID]) == 0 {
			continue
		}
		var rep Report
		if json.Unmarshal([]byte(r.Body), &rep) != nil || rep.ContainersUnknown {
			continue
		}
		for _, c := range rep.Containers {
			if _, ok := own[r.NodeID][c.Name]; ok && c.State != "" && c.BuildVersion < resolve.BuildVersion {
				older[r.NodeID] = append(older[r.NodeID], c.Name)
			}
		}
	}
	return older, nil
}

// statsRecomposeHook, when set (tests), is noteStats' recompose.
var statsRecomposeHook func() error

// noteStats stores whether nodeID's agent said it measures its containers
// (on), as noteRolling does the rolling flag: a change audits node.stats (as
// actor) and recomposes the node, so the telemetry node's assignment gains
// the metrics store's port and sg-otel loses the Docker socket (or the
// reverse, for an agent rolled back), under a raised generation; the flag is
// put back when that recompose fails. A poll that changes nothing only reads.
func (s *Server) noteStats(ctx context.Context, nodeID, actor string, on bool) error {
	changed, err := s.st.SetNodeStats(ctx, nodeID, on)
	if err != nil || !changed {
		return err
	}
	recompose := func() error { _, err := s.recompose(ctx, []string{nodeID}, nil, false); return err }
	if statsRecomposeHook != nil {
		recompose = statsRecomposeHook
	}
	if err := recompose(); err != nil {
		if _, rerr := s.st.SetNodeStats(ctx, nodeID, !on); rerr != nil {
			log.Printf("sheerglassd: api: node %s: restoring its stats flag: %v", nodeID, rerr)
		}
		return err
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actor, Action: "node.stats",
		Target: nodeID, Data: map[string]any{"on": on}}); err != nil {
		log.Printf("sheerglassd: api: node %s: audit node.stats (on=%v): %v", nodeID, on, err)
	}
	return nil
}

// tailnetRecomposeHook, when set (tests), is noteTailnet's recompose.
var tailnetRecomposeHook func() error

// noteTailnet stores whether nodeID's agent said it can run the tailnet
// pair (on): a change audits node.tailnet (as actor) and recomposes the
// node, so an ingress node whose routes need the pair gains it (or, for an
// agent rolled back, loses it, and those routes are served on no edge),
// under a raised generation. The flag is kept when that recompose fails,
// so status says what the agent can (tailnet-agent-too-old): the
// recompose is due, tried at each poll, and meanwhile an agent that can't
// run the pair is served its assignment without it (handleAssignment). A
// poll that changes nothing only reads.
func (s *Server) noteTailnet(ctx context.Context, nodeID, actor string, on bool) error {
	changed, err := s.st.SetNodeTailnet(ctx, nodeID, on)
	if err != nil || !changed {
		return err
	}
	recompose := func() error { _, err := s.recompose(ctx, []string{nodeID}, nil, false); return err }
	if tailnetRecomposeHook != nil {
		recompose = tailnetRecomposeHook
	}
	if err := recompose(); err != nil {
		s.recomposeDue.Store(nodeID, true)
		if merr := s.st.MarkRecomposeDue(ctx, nodeID); merr != nil {
			log.Printf("sheerglassd: api: node %s: mark its recompose due: %v", nodeID, merr)
		}
		log.Printf("sheerglassd: api: node %s: the change of its tailnet capability is composed at its next poll: %v", nodeID, err)
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actor, Action: "node.tailnet",
		Target: nodeID, Data: map[string]any{"on": on}}); err != nil {
		log.Printf("sheerglassd: api: node %s: audit node.tailnet (on=%v): %v", nodeID, on, err)
	}
	return nil
}

// noteVerify stores whether nodeID's agent said it runs the verifier (on),
// as noteRolling does the rolling flag: a change audits node.verify (as
// actor) and recomposes the node, so an ingress node gains the verifier's
// table and the routes whose lists have a token are checked (or, for an
// agent rolled back, those routes become the fixed 403), under a raised
// generation; the flag is put back when that recompose fails. A poll that
// changes nothing only reads.
func (s *Server) noteVerify(ctx context.Context, nodeID, actor string, on bool) error {
	changed, err := s.st.SetNodeVerify(ctx, nodeID, on)
	if err != nil || !changed {
		return err
	}
	if _, err := s.recompose(ctx, []string{nodeID}, nil, false); err != nil {
		if _, rerr := s.st.SetNodeVerify(ctx, nodeID, !on); rerr != nil {
			log.Printf("sheerglassd: api: node %s: restoring its verify flag: %v", nodeID, rerr)
		}
		return err
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: actor, Action: "node.verify",
		Target: nodeID, Data: map[string]any{"on": on}}); err != nil {
		log.Printf("sheerglassd: api: node %s: audit node.verify (on=%v): %v", nodeID, on, err)
	}
	return nil
}
