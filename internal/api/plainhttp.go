package api

import (
	"context"
	"log"
	"net"
	"net/http"
	"net/netip"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// A node that joined with a token from before the server's pin has none,
// and polls over plain HTTP: its token and what it is sent cross the network
// in the clear. Its poll marks it (nodes.plain_http_at); its organisations'
// status and the operators' overview say so with the fix, and the operators
// get node.insecure once. A poll over TLS clears the mark. Plain HTTP that
// stays on the server's own machine (loopback, or from one of its own
// addresses to another) marks nothing.

// plainFix is what to do about node name polling over plain HTTP.
func plainFix(name string) string {
	return "Node " + name + " polls the control plane over plain HTTP, without a pinned key: its token and what it is sent cross the network in the clear. " +
		"Re-join it with a join token from v0.20.0 or later, which carries the server's pin: `sheerglass join-token --replace " + name +
		"` (or `sheerglassd join-token --replace " + name + "` on the box), then `sheerglass-agent join --token <token>` on the node"
}

// plainFromElsewhere reports whether r came over plain HTTP from another
// machine than the server's.
func plainFromElsewhere(r *http.Request) bool {
	if r.TLS != nil {
		return false
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false // a unix socket, or no network address at all
	}
	remote, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	remote = remote.Unmap()
	if remote.IsLoopback() {
		return false
	}
	if la, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ta, ok := la.(*net.TCPAddr); ok {
			if local, ok := netip.AddrFromSlice(ta.IP); ok && local.Unmap() == remote {
				return false
			}
		}
	}
	return true
}

// notePlainHTTP marks or clears node nodeID's plain HTTP by its poll r, and
// raises node.insecure when the mark is new. The store is written only when
// what is known of the node changes (plainSeen). It fails no poll.
func (s *Service) notePlainHTTP(ctx context.Context, nodeID string, r *http.Request) {
	plain := plainFromElsewhere(r)
	if was, ok := s.plainSeen.Load(nodeID); ok && was.(bool) == plain {
		return
	}
	marked, err := s.st.SetNodePlainHTTP(ctx, nodeID, plain, time.Now())
	if err != nil {
		log.Printf("sheerglassd: api: node %s: recording its transport: %v", nodeID, err)
		return
	}
	s.plainSeen.Store(nodeID, plain)
	if !marked {
		return
	}
	name, err := s.st.NodeName(ctx, nodeID)
	if err != nil {
		log.Printf("sheerglassd: api: node %s: its name for node.insecure: %v", nodeID, err)
		return
	}
	s.raise(ctx, nil, notify.Event{Kind: notify.NodeInsecure, Box: true, NodeName: name, Subject: name,
		Link: "/platform", Body: plainFix(name) + "."})
}

// plainNodeWarnings are Status's warnings of org's nodes that poll over
// plain HTTP, each with its fix.
func plainNodeWarnings(nodes []NodeStatus) []Warning {
	var out []Warning
	for _, n := range nodes {
		if n.PlainHTTP {
			out = append(out, Warning{Kind: WarnNodePlainHTTP, Key: n.Name, Message: plainFix(n.Name)})
		}
	}
	return out
}

// plainHTTPOf is whether n was found polling over plain HTTP.
func plainHTTPOf(n store.Node) bool { return !n.PlainHTTPAt.IsZero() }
