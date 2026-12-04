package ui

import (
	"fmt"
	"net/http"
	"strings"
)

// Server-sent events. A stream is one response that stays open: events
// carry re-rendered fragments for htmx-ext-sse, comments keep the
// connection (and the page's Live indicator) alive, and the stream ends
// when the client goes away (the request context is done).

// sseStream writes one event stream.
type sseStream struct {
	w  http.ResponseWriter
	fl http.Flusher
	r  *http.Request
}

// newSSE starts a stream on w: the headers, a 200 and a flush so the
// browser sees the connection open. It reports false, having written
// nothing, when w cannot flush.
func newSSE(w http.ResponseWriter, r *http.Request) (*sseStream, bool) {
	fl, ok := w.(http.Flusher)
	if !ok {
		return nil, false
	}
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	fl.Flush()
	return &sseStream{w: w, fl: fl, r: r}, true
}

// done is closed when the client disconnects.
func (s *sseStream) done() <-chan struct{} { return s.r.Context().Done() }

// event writes one event: its name and data, which may span lines (each
// becomes a data field; \r\n and \r count as line ends), then flushes.
func (s *sseStream) event(name, data string) error {
	data = strings.ReplaceAll(strings.ReplaceAll(data, "\r\n", "\n"), "\r", "\n")
	var b strings.Builder
	if name != "" {
		b.WriteString("event: " + name + "\n")
	}
	for _, line := range strings.Split(data, "\n") {
		b.WriteString("data: " + line + "\n")
	}
	b.WriteString("\n")
	return s.write(b.String())
}

// comment writes a comment line, which clients ignore: a heartbeat.
func (s *sseStream) comment(text string) error {
	text = strings.NewReplacer("\r", " ", "\n", " ").Replace(text)
	return s.write(": " + text + "\n\n")
}

func (s *sseStream) write(p string) error {
	if _, err := fmt.Fprint(s.w, p); err != nil {
		return err
	}
	s.fl.Flush()
	return nil
}

// eventID is event with an id field: the browser sends the last id it saw
// as Last-Event-ID when it reconnects.
func (s *sseStream) eventID(name, id, data string) error {
	if strings.ContainsAny(id, "\r\n") {
		return fmt.Errorf("sse: bad event id")
	}
	if err := s.write("id: " + id + "\n"); err != nil {
		return err
	}
	return s.event(name, data)
}
