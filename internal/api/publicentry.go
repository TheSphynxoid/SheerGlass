package api

import (
	"log"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"
)

// hstsValue is the Strict-Transport-Security the public listener sends:
// 180 days, this host only (no includeSubDomains: the owner's other names
// are not ours to pin).
const hstsValue = "max-age=15552000"

// forwardedHeaders are the headers that name a client address. After the
// entry has read what it trusts, none reaches a handler.
var forwardedHeaders = []string{"X-Forwarded-For", "X-Real-IP", "CF-Connecting-IP", "Forwarded", "True-Client-IP", "X-Client-IP", "X-Forwarded-Host", "X-Forwarded-Proto", "CF-Visitor"}

// PublicEntry is the gate in front of the public listener's handler. Each
// field is read on every request, so a change of setting takes effect at
// once.
type PublicEntry struct {
	// Peers are the TCP peers allowed to speak for a client: the pinned
	// addresses of the ingress proxies.
	Peers func() []netip.Addr
	// Host is public.hostname; Mode is public.mode (off, tunnel, direct).
	Host, Mode func() string
	// Activity, when set, is told of each request from a pinned peer
	// (Status warns when none comes; publicquiet.go).
	Activity *PublicActivity
	// SignedIn reports whether a request carries a valid token or session:
	// only a request it says no to waits for its body in the strangers'
	// places (gateBody). Nil: every request is a stranger's.
	SignedIn func(*http.Request) bool
}

// Wrap is next behind the gate. A request is served only when the public
// entry is on (a mode other than off and a hostname) and its TCP peer is
// a pinned ingress proxy, and then under the client address that proxy
// reports as the rightmost X-Forwarded-For entry: a missing or malformed
// one is a 400, never the proxy's own address (it would put every client
// in one sign-in bucket). It sets Strict-Transport-Security and marks the
// request public for the UI.
func (e PublicEntry) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if e.Mode == nil || e.Host == nil || e.Peers == nil || (e.Mode() != "tunnel" && e.Mode() != "direct") || e.Host() == "" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Strict-Transport-Security", hstsValue)
		peer, ok := peerAddr(r.RemoteAddr)
		if !ok || !pinned(e.Peers(), peer) {
			logPublicRefusal(r.RemoteAddr)
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		e.Activity.Seen(time.Now())
		client, ok := rightmostForwarded(r.Header.Values("X-Forwarded-For"))
		if !ok {
			http.Error(w, "bad request: no client address", http.StatusBadRequest)
			return
		}
		if cameOverHTTP(e.Mode(), r) {
			// The visitor used plain http at Cloudflare; the proxy should have
			// redirected it. Never serve a sign-in over http.
			http.Error(w, "use https", http.StatusUpgradeRequired)
			return
		}
		for _, h := range forwardedHeaders {
			r.Header.Del(h)
		}
		ctx := WithPublic(WithClientAddr(r.Context(), client))
		r, release, ok := gateBody(w, r.WithContext(ctx), client, e.SignedIn)
		if !ok {
			return
		}
		defer release()
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// cameOverHTTP is whether Cloudflare's CF-Visitor reports the visitor's
// request as plain http. Only tunnel mode consults it (Cloudflare's edge
// sets it); X-Forwarded-Proto is not believed, since our own Caddy may set it
// to http when cloudflared sent none, and in direct mode a client could send
// CF-Visitor itself.
func cameOverHTTP(mode string, r *http.Request) bool {
	if mode != "tunnel" {
		return false
	}
	for _, v := range r.Header.Values("CF-Visitor") {
		if strings.Contains(strings.ReplaceAll(v, " ", ""), `"scheme":"http"`) {
			return true
		}
	}
	return false
}

// lastPublicRefusal is the unix time of the last logged refusal.
var lastPublicRefusal atomic.Int64

// logPublicRefusal logs a refused peer at most once a minute: anyone able to
// reach the listener could otherwise fill the log.
func logPublicRefusal(remote string) {
	now := time.Now().Unix()
	last := lastPublicRefusal.Load()
	if now-last < 60 || !lastPublicRefusal.CompareAndSwap(last, now) {
		return
	}
	log.Printf("sheerglassd: public listener refused a connection from %s (not an ingress proxy)", remote)
}

// peerAddr is the address of a "host:port" TCP peer.
func peerAddr(remote string) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remote)
	if err != nil {
		return netip.Addr{}, false
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}

func pinned(peers []netip.Addr, a netip.Addr) bool {
	for _, p := range peers {
		if p.Unmap() == a {
			return true
		}
	}
	return false
}

// rightmostForwarded is the last entry of the X-Forwarded-For header
// lines: the hop our own proxy appended; the ones before it are whatever
// the client sent.
func rightmostForwarded(lines []string) (netip.Addr, bool) {
	if len(lines) == 0 {
		return netip.Addr{}, false
	}
	parts := strings.Split(lines[len(lines)-1], ",")
	a, err := netip.ParseAddr(strings.TrimSpace(parts[len(parts)-1]))
	if err != nil || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
