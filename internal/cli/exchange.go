package cli

import (
	"context"
	"io"
	"net/http"
	"sync"
)

// exchange sends the one request that spends a refresh token. It can be
// stopped as long as nothing of the request's body, which holds the token,
// was sent; from then on only the answer tells the new token.
type exchange struct {
	next http.RoundTripper

	mu            sync.Mutex
	sent, stopped bool
}

// stop reports whether nothing was sent, and then nothing will be.
func (e *exchange) stop() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.sent {
		e.stopped = true
	}
	return e.stopped
}

func (e *exchange) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Body != nil {
		body, again := r.Body, r.GetBody
		r = r.Clone(r.Context())
		r.Body = exchangeBody{body, e}
		if again != nil {
			r.GetBody = func() (io.ReadCloser, error) {
				b, err := again()
				return exchangeBody{b, e}, err
			}
		}
	}
	next := e.next
	if next == nil {
		next = http.DefaultTransport
	}
	return next.RoundTrip(r)
}

// exchangeBody is read only once a connection is there and the body is
// being sent.
type exchangeBody struct {
	io.ReadCloser
	e *exchange
}

func (b exchangeBody) Read(p []byte) (int, error) {
	b.e.mu.Lock()
	defer b.e.mu.Unlock()
	if b.e.stopped {
		return 0, context.Canceled
	}
	b.e.sent = true
	return b.ReadCloser.Read(p)
}
