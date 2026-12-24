package api

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The list of security problems covers a whole release, and an agent runs as
// root on every node: so each node's agent is compared with it too. An agent
// with a problem that the server shares is not named: it follows the server.
//
// An agent's version is the one it polls with (followers.versionAt). That is
// in memory, and forgotten an hour after the last poll, so the watcher notes
// the last one of each node. A silent agent last heard from as a version
// without the problem has not got it; one last heard from as an affected one
// may have followed meanwhile, or not: that is not known.

// agentFollowWait is how long an agent may have a problem that the server
// does not have before the alert. Agents follow the server by themselves, one
// after the other, within minutes, and each has FollowTimeout for it: this is
// four such turns.
const agentFollowWait = time.Hour

// SecurityAgent is a node whose agent has a known security problem that the
// server does not have, or may have one.
type SecurityAgent struct {
	Node    string `json:"node"`    // "" for a node that the caller's organisation is not granted
	Version string `json:"version"` // as last heard; "" when not known
	State   string `json:"state"`   // affected, unknown
	// Problems are the ids of the problems it has, and Severity is the worst
	// one's; empty for an unknown one.
	Problems []string   `json:"problems"`
	Severity string     `json:"severity"`
	LastSeen *time.Time `json:"last_seen,omitempty"` // when the node last polled; null for never
	// TokenRefused is when the node last asked for its work with a token
	// this server doesn't know, after it was last heard from: its agent
	// runs, and it must be registered again (a rollback or a restore of the
	// server's database to before its token, say).
	TokenRefused *time.Time `json:"token_refused,omitempty"`
	// Waiting: the node polled moments ago, and not yet since SheerGlass
	// started. There is no warning of it.
	Waiting bool `json:"waiting"`
	// Message says which node it is, what is known, and what to do.
	Message string `json:"message"`

	nodeID string
	heard  bool // it polled within followForget, since the server started
	older  bool // it is older than the server, so it follows
	title  string
	// open is each problem that it has or may have, that the server has not.
	open map[string]release.State
}

// agentVersionKey is the watcher's state key for the version that node's
// agent was last heard from as, in Data.
func agentVersionKey(node string) string { return "seen/agent/" + node }

// agentsAffectedKey is the watcher's state key for since when an agent has
// problem id and the server has not.
func agentsAffectedKey(id string) string { return "seen/security-agents/" + id }

// heardAt reports whether key has polled since this server started and is not
// forgotten at now.
func (f *followers) heardAt(key string, now time.Time) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	n, ok := f.nodes[key]
	return ok && now.Sub(n.LastSeen) <= followForget
}

// securityAgents are the nodes whose agent has a problem of n, or may have
// one, that the server's version does not have, the worst first. A node that
// no organisation uses counts only while its agent polls: that is how a node
// that is gone for good is told.
func (s *Service) securityAgents(ctx context.Context, n *release.Notice, now time.Time) ([]SecurityAgent, error) {
	out := []SecurityAgent{}
	if len(n.Fixes) == 0 {
		return out, nil
	}
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return nil, err
	}
	sts, err := s.watchScope(s.settings.DefaultOrg()).NotifyStates(ctx, agentVersionKey(""))
	if err != nil {
		return nil, err
	}
	noted := map[string]string{}
	for _, st := range sts {
		noted[st.Key] = string(st.Data)
	}
	for _, node := range nodes {
		a := SecurityAgent{Node: node.Name, nodeID: node.ID, Problems: []string{}, open: map[string]release.State{},
			Version: s.follow.versionAt(nodeKey(node.ID), now), heard: s.follow.heardAt(nodeKey(node.ID), now)}
		if !node.LastSeen.IsZero() {
			a.LastSeen = &node.LastSeen
		}
		if !a.heard {
			grants, err := s.st.NodeGrants(ctx, node.ID)
			if err != nil {
				return nil, err
			}
			if len(grants) == 0 {
				continue
			}
			a.Version = noted[agentVersionKey(node.ID)]
			a.Waiting = a.LastSeen != nil && now.Sub(*a.LastSeen) < nodeDownAfter
			if at, ok := s.refusedNodeToken(node.ID); ok && (a.LastSeen == nil || at.After(*a.LastSeen)) {
				a.TokenRefused, a.Waiting = &at, false
			}
		}
		a.older = olderRelease(a.Version, s.version)
		worst := len(severityRank)
		for _, f := range n.Fixes {
			st := f.Check(a.Version)
			if st == release.NotAffected || st == f.Check(s.version) {
				continue
			}
			if st == release.Affected && !a.heard {
				st = release.Unknown
			}
			a.open[f.ID] = st
			if st != release.Affected {
				continue
			}
			a.Problems = append(a.Problems, f.ID)
			if r := slices.Index(severityRank, f.Severity); r < worst {
				worst, a.Severity, a.title = r, f.Severity, strings.TrimRight(f.Title, ". ")
			}
		}
		if len(a.open) == 0 {
			continue
		}
		a.State = release.Unknown.String()
		if len(a.Problems) > 0 {
			a.State = release.Affected.String()
		}
		a.Message = a.message()
		out = append(out, a)
	}
	slices.SortStableFunc(out, func(a, b SecurityAgent) int {
		return cmp.Or(cmp.Compare(a.rank(), b.rank()), strings.Compare(a.Node, b.Node))
	})
	return out, nil
}

// rank orders agents: the worst problem first, the unknown ones last.
func (a SecurityAgent) rank() int {
	if a.Severity == "" {
		return len(severityRank)
	}
	return slices.Index(severityRank, a.Severity)
}

// where names the node, to begin a sentence.
func (a SecurityAgent) where() string {
	if a.Node == "" {
		return "A node of another organisation"
	}
	return "Node " + a.Node
}

// message says which node it is, what is known of its agent, and what to do.
func (a SecurityAgent) message() string {
	if len(a.Problems) == 0 {
		return a.known() + " " + a.next()
	}
	has := "which has a known security problem (" + a.Severity + "): " + a.title + "."
	if n := len(a.Problems); n > 1 {
		has = fmt.Sprintf("which has %d known security problems, the worst of them (%s): %s.", n, a.Severity, a.title)
	}
	return strings.TrimSuffix(a.known(), ".") + ", " + has + " " + a.next()
}

// known is what is known of the agent.
func (a SecurityAgent) known() string {
	const so = ", so it is not known whether its agent has a security problem."
	switch {
	case len(a.Problems) > 0:
		return a.where() + ": its agent runs " + a.Version + "."
	case a.heard && a.Version == "":
		return a.where() + ": its agent does not say which release it runs" + so
	case a.heard:
		return a.where() + ": the list of security problems does not say whether its agent's version, " + a.Version + ", has one."
	case a.Waiting:
		return a.where() + ": SheerGlass has just started, and this node has not polled yet" + so
	case a.LastSeen == nil:
		return a.where() + " has never been heard from" + so
	}
	was := ""
	if a.Version != "" {
		was = " Its agent ran " + a.Version + " then."
	}
	if a.TokenRefused != nil {
		since := "has never been heard from"
		if a.LastSeen != nil {
			since = "has not been heard from since " + a.LastSeen.UTC().Format("2006-01-02 15:04 UTC")
		}
		return a.where() + " " + since + so + was + " Its agent runs: it asked for its work at " +
			a.TokenRefused.UTC().Format("2006-01-02 15:04 UTC") + ", with a token this server does not know."
	}
	return a.where() + " has not been heard from since " + a.LastSeen.UTC().Format("2006-01-02 15:04 UTC") + so + was
}

// next is what happens by itself, and what a person does.
func (a SecurityAgent) next() string {
	const byHand = `see "Agents on other nodes" in docs/install.md.`
	switch {
	case a.Waiting:
		return "Look again in a few minutes."
	case a.Node == "":
		return "An operator sees which node it is, and what to do."
	case a.heard && a.older:
		return "It follows the server by itself, mostly within minutes. If it does not, `journalctl -u sheerglass-agent -u sheerglass-agent-update` on that node says why; to upgrade it by hand, " + byHand
	case a.heard && a.Version == "":
		return "A development build, or one from before agents followed the server, never follows it. Install a release on that node by hand: " + byHand
	case a.TokenRefused != nil:
		return "That happens when the server's database went back to before the node's token (a rollback or a restore). Register the node again: " +
			"on the box `sudo -u sheerglass sheerglassd join-token --replace " + a.Node + "`, then on the node `sheerglass-agent join --token <token>`."
	case a.heard:
		return "It is not older than the server, so it does not follow it. Upgrade the server to a version without the problem that is newer than the agent's: " +
			"the agent then follows by itself. If there is none yet, install one without the problem on that node by hand: " + byHand
	}
	return "Start the node: its agent then follows the server by itself. If the node is gone for good, take it from every organisation that has it: `sheerglass platform nodes revoke " + a.Node + " <org>`."
}

// addAgents puts the agents into st, whose state is the server's own so far:
// no answer is better than that of the worst agent.
func (s *Service) addAgents(ctx context.Context, st *SecurityState, n *release.Notice, now time.Time) error {
	agents, err := s.securityAgents(ctx, n, now)
	if err != nil {
		logOnce("sheerglassd: update: the agents' versions can't be compared with the list of security problems")
		st.Agents = []SecurityAgent{}
		if st.State == release.NotAffected.String() {
			st.State = release.Unknown.String()
			st.Reason = "The versions of the agents on the nodes can't be read."
		}
		return err
	}
	st.Agents = agents
	for _, a := range agents {
		if a.State == release.Affected.String() || st.State == release.NotAffected.String() {
			st.State = a.State
		}
	}
	return nil
}

// hideNodes takes the names of the nodes that org is not granted from st.
func (s *Service) hideNodes(ctx context.Context, st *SecurityState, org string) error {
	for i := range st.Agents {
		a := &st.Agents[i]
		grants, err := s.st.NodeGrants(ctx, a.nodeID)
		if err != nil {
			return err
		}
		if slices.Contains(grants, org) {
			continue
		}
		a.Node, a.LastSeen = "", nil
		if len(a.Problems) > 0 {
			a.Message = a.message()
		} else {
			a.Message = a.where() + ": it is not known whether its agent has a security problem. " + a.next()
		}
	}
	return nil
}

// AgentsShort says in short which agents have a known problem, "" for none.
func (st *SecurityState) AgentsShort() string {
	var hit []SecurityAgent
	for _, a := range st.Agents {
		if a.State == release.Affected.String() {
			hit = append(hit, a)
		}
	}
	switch len(hit) {
	case 0:
		return ""
	case 1:
		return hit[0].where() + ": its agent has a known security problem (" + hit[0].Severity + ")."
	}
	return fmt.Sprintf("The agents on %d nodes have known security problems, the worst of them (%s).", len(hit), hit[0].Severity)
}

// noteAgents notes the version each node's agent polls with.
func (s *Service) noteAgents(ctx context.Context, sc *store.Scoped, now time.Time) error {
	nodes, err := s.st.AllNodes(ctx)
	if err != nil {
		return err
	}
	for _, n := range nodes {
		v := s.follow.versionAt(nodeKey(n.ID), now)
		if v == "" {
			continue
		}
		old, _, err := sc.NotifyStateOf(ctx, agentVersionKey(n.ID))
		if err != nil {
			return err
		}
		if v == string(old.Data) {
			continue
		}
		if err := sc.PutNotifyState(ctx, store.NotifyState{Key: agentVersionKey(n.ID), Data: []byte(v)}); err != nil {
			return err
		}
	}
	return nil
}

// agentsDue reports whether an agent has had problem id, which the server
// has not, for agentFollowWait. has says that one has it, and may that one
// has it or may have it: the time runs on while that is not known.
func agentsDue(ctx context.Context, sc *store.Scoped, id string, has, may bool, now time.Time) (bool, error) {
	key := agentsAffectedKey(id)
	if !may {
		if _, found, err := sc.NotifyStateOf(ctx, key); err != nil || !found {
			return false, err
		}
		return false, sc.DeleteNotifyState(ctx, key)
	}
	if !has {
		return false, nil
	}
	since, err := firstSeen(ctx, sc, key, now)
	if err != nil {
		return false, err
	}
	if since.After(now) { // the clock was wrong then
		return false, sc.PutNotifyState(ctx, store.NotifyState{Key: key, PendingSince: now})
	}
	return now.Sub(since) >= agentFollowWait, nil
}

// watchAgents hands raise an alert for each problem that an agent has and the
// server has not: after agentFollowWait, and for agents of which it is only
// not known while the problem's alert is open. It returns the problems that
// an agent has or may have.
func (s *Service) watchAgents(ctx context.Context, sc *store.Scoped, c securityCheck, st *SecurityState, now time.Time, raise func(notify.Event) error) (map[string]bool, error) {
	if err := s.noteAgents(ctx, sc, now); err != nil {
		return nil, err
	}
	open := map[string]bool{}
	for _, f := range c.notice.Fixes {
		var has, may []SecurityAgent
		for _, a := range st.Agents {
			switch state, ok := a.open[f.ID]; {
			case ok && state == release.Affected:
				has = append(has, a)
			case ok:
				may = append(may, a)
			}
		}
		due, err := agentsDue(ctx, sc, f.ID, len(has) > 0, len(has)+len(may) > 0, now)
		if err != nil {
			return nil, err
		}
		if len(has)+len(may) == 0 {
			continue
		}
		open[f.ID] = true
		if len(has) == 0 {
			due = slices.Contains(c.open, f.ID)
		}
		// The server's own alert is enough while it has the problem too.
		if !due || f.Check(s.version) == release.Affected {
			continue
		}
		if err := raise(agentEvent(s.version, f, has, may)); err != nil {
			return nil, err
		}
	}
	return open, nil
}

// maxAgentsNamed bounds the nodes an alert names.
const maxAgentsNamed = 5

// agentEvent is the alert about f on the agents that have it, or may have it.
// Its key is that of the server's own alert, so that security.fixed ends both.
func agentEvent(server string, f release.Fix, has, may []SecurityAgent) notify.Event {
	first := "An agent has a known security problem (" + f.Severity + "). The server, SheerGlass " + server + ", does not have it:"
	switch {
	case len(has) == 0:
		first = "It is not known whether an agent still has a security problem (" + f.Severity + "):"
	case f.Check(server) != release.NotAffected:
		first = "An agent has a known security problem (" + f.Severity + "):"
	}
	lines := []string{first, f.Title}
	var names []string
	agents := slices.Concat(has, may)
	for i, a := range agents {
		if i == maxAgentsNamed {
			more := fmt.Sprintf("%d more", len(agents)-i)
			lines, names = append(lines, "And "+more+": `sheerglass status` names them."), append(names, more)
			break
		}
		lines, names = append(lines, a.known()+" "+a.next()), append(names, a.Node)
	}
	lines = append(lines, "What it allows: "+f.Allows, "What to do: "+f.Do)
	if f.Advisory != "" {
		lines = append(lines, "Advisory: "+advisoryURL(f))
	}
	return notify.Event{Kind: notify.SecurityAffected, Box: true, Subject: f.ID, NodeName: strings.Join(names, ", "),
		Body: strings.Join(lines, "\n"), Link: "/platform"}
}

// refusedNodeTokens is when each node last polled with a token the server
// doesn't know. In memory: the agent polls again within minutes after a
// restart. Bounded, as anyone can send such a poll.
type refusedNodeTokens struct {
	mu sync.Mutex
	at map[string]time.Time
}

// maxRefusedNodeTokens bounds refusedNodeTokens; the oldest goes first.
const maxRefusedNodeTokens = 1024

// nodeTokenRefused notes that a poll for node (its id, from the path) came at
// at with a token the server doesn't know. An id of no node is never shown.
func (s *Service) nodeTokenRefused(node string, at time.Time) {
	r := &s.refusedTokens
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.at == nil {
		r.at = map[string]time.Time{}
	}
	if _, ok := r.at[node]; !ok && len(r.at) >= maxRefusedNodeTokens {
		oldest := ""
		for k, t := range r.at {
			if oldest == "" || t.Before(r.at[oldest]) {
				oldest = k
			}
		}
		delete(r.at, oldest)
	}
	r.at[node] = at
}

// refusedNodeToken is when a poll for node last came with a token the server
// doesn't know.
func (s *Service) refusedNodeToken(node string) (time.Time, bool) {
	r := &s.refusedTokens
	r.mu.Lock()
	defer r.mu.Unlock()
	at, ok := r.at[node]
	return at, ok
}
