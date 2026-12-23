package api

import (
	"io"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

// How long a request's body may take to arrive, counted from its headers. A
// body is read whole before anything acts on it (perm, account), so this
// bounds how long a request can keep the rights it had at its headers, and
// how long it holds the server's memory. A request with no body is not
// bounded here: a stream's answer may take as long as it lasts.
var (
	// bodyTimeout is for every request, on either listener.
	bodyTimeout = 60 * time.Second
	// strangerBodyTimeout is for a request on the public listener that
	// carries no valid token or session: a sign-in, an invite's acceptance.
	strangerBodyTimeout = 10 * time.Second
)

// What the public listener lets strangers (requests that carry no valid
// token or session) keep waiting for a body at once: one address (IPv6 its
// /64), one network (an IPv4 /24, an IPv6 /48), and all of them. Past
// maxBodies only a network that keeps none waiting gets a place, up to
// maxBodiesHard: strangers who hold all they may leave room for a sign-in
// from elsewhere. A request past a bound waits for nothing: it is answered
// 503 at once. A signed-in caller's request takes no place.
var (
	maxBodiesPerAddr = 8
	maxBodiesPerNet  = 16
	maxBodies        = 512
	maxBodiesHard    = 1024
)

// maxStrangerBody is the most a route that anyone may call on the public
// listener reads of a body: a sign-in is far smaller.
const maxStrangerBody = 64 << 10

// hasBody reports whether r comes with a body to read.
func hasBody(r *http.Request) bool { return r.Body != nil && r.Body != http.NoBody }

// BoundBodies is h behind a deadline on each request's body: it must arrive
// whole within bodyTimeout of the headers. Once it has, the deadline is
// lifted, so that nothing after it (the answer, a stream) is cut.
func BoundBodies(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasBody(r) {
			r = boundBody(w, r, bodyTimeout, nil)
		}
		h.ServeHTTP(w, r)
	})
}

// boundBody sets r's read deadline d from now and returns r with a body
// that lifts it once read whole, and then calls done (nil for none).
func boundBody(w http.ResponseWriter, r *http.Request, d time.Duration, done func()) *http.Request {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(d))
	b := &deadlineBody{ReadCloser: r.Body, rc: rc, done: done}
	r2 := *r
	r2.Body = b
	return &r2
}

// deadlineBody lifts its request's read deadline once it is read to its end.
// A body that is not read to its end keeps the deadline: the server's own
// read of what is left after the handler is bounded by it too.
type deadlineBody struct {
	io.ReadCloser
	rc   *http.ResponseController
	once sync.Once
	done func()
}

func (b *deadlineBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		b.once.Do(func() {
			_ = b.rc.SetReadDeadline(time.Time{})
			if b.done != nil {
				b.done()
			}
		})
	}
	return n, err
}

// bodyGate counts the strangers' bodies the public listener waits for, by
// address, by network and in all.
type bodyGate struct {
	mu    sync.Mutex
	by    map[string]int
	total int
}

var publicBodies = &bodyGate{by: map[string]int{}}

// placeKeys are the keys client's bodies are counted under: its address
// ("a:", IPv6 its /64) and its network ("n:", an IPv4 /24, an IPv6 /48).
func placeKeys(client netip.Addr) (addr, network string) {
	client = client.Unmap()
	ab, nb := 32, 24
	if client.Is6() {
		ab, nb = 64, 48
	}
	a, err := client.Prefix(ab)
	n, err2 := client.Prefix(nb)
	if err != nil || err2 != nil {
		return "a:" + client.String(), "n:" + client.String()
	}
	return "a:" + a.String(), "n:" + n.String()
}

// take counts one more body from client, unless that is past a bound; the
// release it returns may be called more than once.
func (g *bodyGate) take(client netip.Addr) (release func(), ok bool) {
	ak, nk := placeKeys(client)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.by[ak] >= maxBodiesPerAddr || g.by[nk] >= maxBodiesPerNet || g.total >= maxBodiesHard ||
		g.total >= maxBodies && g.by[nk] > 0 {
		return nil, false
	}
	g.total++
	g.by[ak]++
	g.by[nk]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.total--
			for _, k := range []string{ak, nk} {
				if g.by[k]--; g.by[k] <= 0 {
					delete(g.by, k)
				}
			}
		})
	}, true
}

// gateBody bounds a public request's body. A request signedIn says yes to
// (its token or session checked, not only named) is left to BoundBodies'
// deadline. A stranger's takes a place (bodyGate), or is answered 503 at
// once, and has strangerBodyTimeout. ok is false when it answered.
func gateBody(w http.ResponseWriter, r *http.Request, client netip.Addr, signedIn func(*http.Request) bool) (_ *http.Request, release func(), ok bool) {
	if !hasBody(r) || signedIn != nil && signedIn(r) {
		return r, func() {}, true
	}
	release, ok = publicBodies.take(client)
	if !ok {
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Connection", "close")
		http.Error(w, "too many requests waiting for their body: try again shortly", http.StatusServiceUnavailable)
		return nil, nil, false
	}
	return boundBody(w, r, strangerBodyTimeout, release), release, true
}
