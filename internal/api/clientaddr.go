package api

import (
	"context"
	"net"
	"net/http"
	"net/netip"
)

type clientAddrKey struct{}
type publicKey struct{}

// WithClientAddr is ctx carrying a as the client's address: the one the
// ingress proxy vouched for. Only PublicEntry.Wrap sets it, after checking
// the TCP peer is a pinned ingress proxy.
func WithClientAddr(ctx context.Context, a netip.Addr) context.Context {
	return context.WithValue(ctx, clientAddrKey{}, a.Unmap())
}

// WithPublic marks ctx as a request that came in on the public listener.
func WithPublic(ctx context.Context) context.Context {
	return context.WithValue(ctx, publicKey{}, true)
}

// IsPublic reports whether ctx belongs to a request on the public listener.
func IsPublic(ctx context.Context) bool {
	v, _ := ctx.Value(publicKey{}).(bool)
	return v
}

// ClientAddr is the address r came from, without a port: the one the
// public entry took from the ingress proxy (WithClientAddr), otherwise the
// TCP peer. Forwarding headers are never read here: on the private
// listener they change nothing.
func ClientAddr(r *http.Request) string {
	if a, ok := r.Context().Value(clientAddrKey{}).(netip.Addr); ok {
		return a.String()
	}
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return host
	}
	return r.RemoteAddr
}

// limitAddr is addr as a key for the per-address limits that refuse. On
// the public listener an IPv6 address counts per /64, since a client
// controls its whole /64 and a limit per /128 would be none; not wider, as
// a mobile carrier gives each of its subscribers a /64 of one shared /48,
// and one of them must not get the others refused. What only slows, or
// shares the codes from new places out, counts per /48 (slowAddr). Audit entries keep the
// full address; the private listener keeps every address as it is (a
// tailnet's IPv6 addresses share a /64 but belong to different machines).
func limitAddr(ctx context.Context, addr string) string {
	if !IsPublic(ctx) {
		return addr
	}
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	a = a.Unmap()
	if !a.Is6() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return addr
	}
	return p.String()
}

// slowAddr is addr as a key for what only slows, or shares out: on the
// public listener an IPv6 address counts per /48, which a client easily
// holds whole (a tunnel broker gives one away); otherwise as limitAddr.
func slowAddr(ctx context.Context, addr string) string {
	a, err := netip.ParseAddr(addr)
	if !IsPublic(ctx) || err != nil || !a.Unmap().Is6() {
		return limitAddr(ctx, addr)
	}
	p, err := a.Unmap().Prefix(48)
	if err != nil {
		return limitAddr(ctx, addr)
	}
	return p.String()
}

// accountKey is the key an account's failed attempts are counted under. The
// public listener has its own counter: anyone on the internet can fail an
// account's sign-ins, and that must not lock its owner out of the private
// listener. (The address limit is per address and needs no split.)
func accountKey(ctx context.Context, id string) string {
	if IsPublic(ctx) {
		return "account:public:" + id
	}
	return "account:" + id
}

// HasClientAddr reports whether ctx carries the ingress's client address.
func HasClientAddr(ctx context.Context) bool {
	_, ok := ctx.Value(clientAddrKey{}).(netip.Addr)
	return ok
}

// RequireClientAddr is next, but a public request that carries no client
// address (it did not come through PublicEntry.Wrap) is refused with 500:
// never served under the TCP peer, the proxy's own address.
func RequireClientAddr(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !HasClientAddr(r.Context()) {
			http.Error(w, "public listener misassembled: no client address", http.StatusInternalServerError)
			return
		}
		next.ServeHTTP(w, r)
	})
}
