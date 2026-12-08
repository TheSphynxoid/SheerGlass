package api

import (
	"context"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/settings"
)

// A public entry that is routed but never reached: the ingress proxies
// (sg-caddy, sg-caddy-public) connect to public_listen over sg-edge, and a
// host firewall that drops traffic from the edge network to the host (ufw
// with INPUT policy DROP, say) leaves the site answering 502 while every
// part of SheerGlass looks right. sheerglassd cannot see a dropped packet;
// it can see that no request came. Status warns when the entry has been
// routed for publicQuietAfter and no pinned proxy has sent a request since
// the route was made. A public entry nobody visited looks the same, so the
// warning says "no request yet", not that it is broken.

// publicQuietAfter is how long a routed public entry may go without a
// request from its proxies before Status warns. Long enough for an owner
// to try the site after turning it on, short enough to catch a firewall
// before anyone else does.
const publicQuietAfter = 10 * time.Minute

// PublicActivity records when a pinned ingress proxy last reached the
// public listener. The zero value is ready; it is safe for concurrent use.
type PublicActivity struct {
	last atomic.Int64 // unix ns; 0: none since start
}

// Seen records a request accepted from a pinned proxy at t.
func (p *PublicActivity) Seen(t time.Time) {
	if p != nil {
		p.last.Store(t.UnixNano())
	}
}

// Last is when a pinned proxy last reached the listener (zero: never
// since start).
func (p *PublicActivity) Last() time.Time {
	if p == nil {
		return time.Time{}
	}
	n := p.last.Load()
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n)
}

// watchPublic restarts the quiet window: the public entry's routing may
// have changed (a save of the public settings, a gateway report).
func (s *Service) watchPublic() {
	s.publicWatch.Store(s.now().UnixNano())
}

// publicQuietProblem is Status's warning when snap's public entry is on and
// routed (public_listen is the gateway the ingress node reported) and no
// pinned proxy has reached the listener for publicQuietAfter since the
// quiet window began. "" otherwise, and always when the server has no
// public listener or no PublicActivity.
func (s *Service) publicQuietProblem(ctx context.Context, org string, snap *settings.Snapshot) (kind, msg string, err error) {
	if s.publicAct == nil || snap.Public.Mode == settings.PublicOff || snap.Public.Hostname == "" || s.publicListen == "" || org != s.settings.DefaultOrg() {
		return "", "", nil
	}
	nodes, err := s.st.Nodes(ctx, org)
	if err != nil {
		return "", "", err
	}
	id := ingressNodeID(snap, nodes)
	if id == "" {
		return "", "", nil
	}
	if gw, ok := s.edgeGW.get(org, id); !ok || gw != listenAddr(s.publicListen) {
		return "", "", nil // not routed: publicGatewayProblem says why
	}
	since := time.Unix(0, s.publicWatch.Load())
	now := s.now()
	if now.Sub(since) < publicQuietAfter || !s.publicAct.Last().Before(since) {
		return "", "", nil
	}
	return WarnPublicEntryNoRequest, fmt.Sprintf("No request has reached the public listener %s from the ingress proxies yet, in the %d minutes since the public entry %s was routed or sheerglassd started. "+
		"That is expected if nobody has visited it. If a visit fails (Cloudflare or the browser shows 502), the proxies may not reach public_listen. "+
		"Check that the public listener is running (`systemctl status sheerglassd-public.socket`, and sheerglassd's journal for an error about the public listener), "+
		"then whether a host firewall drops TCP from ingress.edge_subnet %s to %s; allow it (see \"Host firewall\" in docs/install.md)",
		s.publicListen, int(now.Sub(since)/time.Minute), snap.Public.Hostname, snap.Ingress.EdgeSubnet, s.publicListen), nil
}
