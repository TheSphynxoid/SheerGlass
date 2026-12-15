package api

import (
	"bytes"
	"context"
	"net/http"
	"net/url"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// The in-process dispatcher (Ruling 6): the proposal worker (and /mcp
// later) runs an agent's request through its route's handler, as the HTTP
// API would, never by calling a service method itself.

// dispatcher runs a request on a route as a principal, in process. Service
// holds the one NewServer set (its private surface's).
type dispatcher interface {
	dispatchAs(ctx context.Context, p principal, rt route, req HeldRequest) (status int, body []byte)
}

// dispatchAs runs req on route rt as p, in process: an *http.Request with
// rt's path values, query and body, and rt.h called with a recorder. The
// context carries p's audit attribution as the HTTP door's does (source
// oauth, the client, the access, its label and mode), and the route's
// access is checked again (a refusal is answered as the HTTP door answers
// it). Callers must have passed agentGate for this request.
func (s *Server) dispatchAs(ctx context.Context, p principal, rt route, req HeldRequest) (int, []byte) {
	rec := &recorder{h: http.Header{}}
	method, path, ok := strings.Cut(rt.pattern, " ")
	if !ok || rt.h == nil {
		writeError(rec, http.StatusInternalServerError, "internal error")
		return rec.result()
	}
	for k, v := range req.Path {
		path = strings.ReplaceAll(path, "{"+k+"}", url.PathEscape(v))
	}
	u := &url.URL{Path: path, RawQuery: req.Query.Encode()}
	if p.kind == kindAgent {
		ctx = audit.WithAgent(audit.WithSource(ctx, audit.SourceOAuth), p.clientID, p.clientName, p.grantID, p.agentLabel, p.agentMode)
	} else {
		ctx = audit.WithSource(ctx, audit.SourceCLI)
	}
	r, err := http.NewRequestWithContext(ctx, method, "http://dispatch.invalid"+u.RequestURI(), bytes.NewReader(req.Body))
	if err != nil {
		writeError(rec, http.StatusBadRequest, "the request does not form: "+err.Error())
		return rec.result()
	}
	for k, v := range req.Path {
		r.SetPathValue(k, v)
	}
	if len(bytes.TrimSpace(req.Body)) > 0 {
		r.Header.Set("Content-Type", "application/json")
	}
	app := ""
	if rt.access.check == CheckApp {
		app = req.Path["app"]
	}
	if perm, err := s.admits(ctx, p.as(ctx), rt.access, app); err != nil {
		if code, _ := ErrorStatus(err); code == http.StatusInternalServerError {
			internalError(rec, err)
			return rec.result()
		}
		code, msg := refusal(err, perm)
		writeError(rec, code, msg)
		return rec.result()
	}
	rt.h(s, rec, r, p)
	return rec.result()
}

// recorder is the ResponseWriter of an in-process request: it keeps the
// status and the body.
type recorder struct {
	h    http.Header
	code int
	buf  bytes.Buffer
}

func (w *recorder) Header() http.Header { return w.h }

func (w *recorder) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.buf.Write(b)
}

func (w *recorder) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}

func (w *recorder) result() (int, []byte) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.code, w.buf.Bytes()
}

// dispatcherBox holds a dispatcher in Service.dispatchTo (an atomic.Value
// keeps one concrete type).
type dispatcherBox struct{ d dispatcher }

// dispatcher is the server the worker dispatches through, nil before
// NewServer.
func (s *Service) dispatcher() dispatcher {
	b, _ := s.dispatchTo.Load().(dispatcherBox)
	return b.d
}
