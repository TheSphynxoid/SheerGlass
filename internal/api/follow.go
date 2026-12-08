package api

import (
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// Agents follow the server's version: each long-poll tells the server the
// agent's version (?version=), and the server answers one agent at a time
// with TargetVersionHeader set to its own version. The agent, as root,
// fetches and verifies that release and swaps itself (docs/install.md,
// Agents on other nodes).

// TargetVersionHeader carries, on a poll's answer, the version the agent is
// asked to upgrade to.
const TargetVersionHeader = "Sheerglass-Target-Version"

// FollowTimeout is how long one node has to reach the server's version
// before the next node is asked.
const FollowTimeout = 15 * time.Minute

// FollowRetryAfter is how long a node that timed out is left alone, unless
// its reported version changes: a broken node must not hold the one slot
// every FollowTimeout.
const FollowRetryAfter = 6 * time.Hour

// followForget is when a node that stopped polling is forgotten.
const followForget = time.Hour

// followNode is one agent as its polls describe it.
type followNode struct {
	Key      string // org and node id
	Version  string // the version its last poll sent; "" for none
	LastSeen time.Time
}

// followMiss is a node that did not reach the server's version in
// FollowTimeout: when, and the version it reported then.
type followMiss struct {
	At      time.Time
	Version string
}

// followState is the server version being followed, the node asked to
// follow it (Node, since Since) and the nodes that timed out on it.
type followState struct {
	Server   string
	Node     string
	Since    time.Time
	TimedOut map[string]followMiss
}

// chooseFollower returns which node follows server now. Only a node whose
// reported version is a release older than server, and that polled within
// NodeOnlineWithin, is asked; the one seen longest ago first. The node
// asked keeps the target until it reports a version not older than server,
// or FollowTimeout passes; then the next one is asked. A node that timed
// out is not asked again for FollowRetryAfter, unless its reported version
// changes; meanwhile the other older nodes are asked, and when there are
// none, nobody is. A new server version starts afresh. A server without a
// release version asks nobody.
func chooseFollower(server string, nodes []followNode, st followState, now time.Time) followState {
	if !release.ValidVersion(server) {
		return followState{}
	}
	if st.Server != server {
		st = followState{}
	}
	older := func(n followNode) bool {
		return release.ValidVersion(n.Version) && semver.Compare(n.Version, server) < 0
	}
	timedOut := map[string]followMiss{}
	for k, m := range st.TimedOut {
		if now.Sub(m.At) < FollowRetryAfter {
			timedOut[k] = m
		}
	}
	out := func(node string, since time.Time) followState {
		r := followState{Server: server, Node: node, Since: since, TimedOut: timedOut}
		if len(r.TimedOut) == 0 {
			r.TimedOut = nil
		}
		return r
	}
	if st.Node != "" {
		i := slices.IndexFunc(nodes, func(n followNode) bool { return n.Key == st.Node })
		switch {
		case i >= 0 && !older(nodes[i]):
			delete(timedOut, st.Node) // done
		case now.Sub(st.Since) < FollowTimeout:
			return out(st.Node, st.Since)
		default:
			v := ""
			if i >= 0 {
				v = nodes[i].Version
			}
			timedOut[st.Node] = followMiss{At: now, Version: v}
		}
	}
	var cands []followNode
	for _, n := range nodes {
		if !older(n) || now.Sub(n.LastSeen) > NodeOnlineWithin {
			continue
		}
		if m, ok := timedOut[n.Key]; ok && m.Version == n.Version {
			continue
		}
		cands = append(cands, n)
	}
	if len(cands) == 0 {
		return out("", time.Time{})
	}
	slices.SortFunc(cands, func(a, b followNode) int {
		if c := a.LastSeen.Compare(b.LastSeen); c != 0 {
			return c
		}
		return strings.Compare(a.Key, b.Key)
	})
	return out(cands[0].Key, now)
}

// followers is the server's memory of the agents' versions, from their
// polls. It is not stored: after a restart, the agents' next polls refill
// it within a poll timeout.
type followers struct {
	mu    sync.Mutex
	nodes map[string]followNode
	state followState
}

// seen records a poll from key with version (only a release version is
// kept; anything else counts as none).
func (f *followers) seen(key, version string, now time.Time) {
	if !release.ValidVersion(version) {
		version = ""
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.nodes == nil {
		f.nodes = map[string]followNode{}
	}
	f.nodes[key] = followNode{Key: key, Version: version, LastSeen: now}
}

// version is the release version key last polled with ("" for none, or
// not heard from since this server started).
func (f *followers) version(key string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nodes[key].Version
}

// target returns the version key is asked to follow now ("" for none).
func (f *followers) target(server, key string, now time.Time) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	nodes := make([]followNode, 0, len(f.nodes))
	for k, n := range f.nodes {
		if now.Sub(n.LastSeen) > followForget {
			delete(f.nodes, k)
			continue
		}
		nodes = append(nodes, n)
	}
	f.state = chooseFollower(server, nodes, f.state, now)
	if f.state.Node == key {
		return server
	}
	return ""
}

// setTarget sets TargetVersionHeader on a poll's answer for the node key
// when it is the one asked to follow the server.
func (s *Service) setTarget(w http.ResponseWriter, key string) {
	if t := s.follow.target(s.version, key, time.Now()); t != "" {
		w.Header().Set(TargetVersionHeader, t)
	}
}
