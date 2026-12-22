package api

import (
	"io"
	"net/http"
	"sync"
	"time"
)

// How long a request's body may take to arrive, counted from its headers. A
// body is read whole before anything acts on it (perm, account), so this
// bounds how long a request can keep the rights it had at its headers, and
// how long it holds the server's memory. A request with no body is not
// bounded here: a stream's answer may take as long as it lasts.
var (
	// bodyTimeout is for a caller who names a credential (a token or a
	// session cookie), on either listener.
	bodyTimeout = 60 * time.Second
	// strangerBodyTimeout is for a request on the public listener that
	// names none: a sign-in, an invite's acceptance.
	strangerBodyTimeout = 10 * time.Second
)

// What the public listener lets one client address, and every client
// together, keep waiting for a body at once. A request past either waits
// for nothing: it is answered 503 at once.
var (
	maxBodiesPerClient = 16
	maxBodies          = 256
)

// maxStrangerBody is the most a route that anyone may call on the public
// listener reads of a body: a sign-in is far smaller.
const maxStrangerBody = 64 << 10

// hasBody reports whether r comes with a body to read.
func hasBody(r *http.Request) bool { return r.Body != nil && r.Body != http.NoBody }

// namesCredential reports whether r carries a token or a cookie: a stranger's
// request carries neither.
func namesCredential(r *http.Request) bool {
	return r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != ""
}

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

// bodyGate counts the bodies the public listener waits for, by client
// address and in all.
type bodyGate struct {
	mu    sync.Mutex
	by    map[string]int
	total int
}

var publicBodies = &bodyGate{by: map[string]int{}}

// take counts one more body from client, unless that is past a limit; the
// release it returns may be called more than once.
func (g *bodyGate) take(client string) (release func(), ok bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.total >= maxBodies || g.by[client] >= maxBodiesPerClient {
		return nil, false
	}
	g.total++
	g.by[client]++
	var once sync.Once
	return func() {
		once.Do(func() {
			g.mu.Lock()
			defer g.mu.Unlock()
			g.total--
			if g.by[client]--; g.by[client] <= 0 {
				delete(g.by, client)
			}
		})
	}, true
}

// gateBody bounds a public request's body: one more for its client and in
// all, or a 503 at once; then a deadline, shorter for a stranger. ok is
// false when it answered.
func gateBody(w http.ResponseWriter, r *http.Request, client string) (_ *http.Request, release func(), ok bool) {
	if !hasBody(r) {
		return r, func() {}, true
	}
	release, ok = publicBodies.take(client)
	if !ok {
		w.Header().Set("Retry-After", "5")
		w.Header().Set("Connection", "close")
		http.Error(w, "too many requests waiting for their body: try again shortly", http.StatusServiceUnavailable)
		return nil, nil, false
	}
	d := bodyTimeout
	if !namesCredential(r) {
		d = strangerBodyTimeout
	}
	return boundBody(w, r, d, release), release, true
}
