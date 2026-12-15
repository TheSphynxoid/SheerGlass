package api

import (
	"context"
	"errors"
	"io"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/redact"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// agentLogLine is the longest line of an agent's log read redacted whole:
// a longer one is redacted in windows (redact.NewReader).
const agentLogLine = 64 << 10

// agentRedactor returns, for an agent, a function that redacts from text
// the values app receives from the vault (the secrets it lists and those
// its resources keep there, a database's password among them), and those
// values; for anyone else it returns nil. The values are resolved through
// a's own handle for perm, the permission the read it serves already
// checked, and are held only in memory for that read: never logged,
// stored or answered. A value shorter than redact.MinLen is left out; a
// value of several lines is also redacted line by line.
func (s *Service) agentRedactor(ctx context.Context, a Actor, app string, perm authz.Permission) (func(string) string, []string, error) {
	if !a.IsAgent() {
		return nil, nil, nil
	}
	sc, err := s.scope(ctx, a, perm)
	if err != nil {
		return nil, nil, err
	}
	ms, err := s.vault.List(ctx, sc, app)
	if err != nil {
		return nil, nil, err
	}
	var vals []string
	for _, m := range ms {
		v, err := s.vault.Resolve(ctx, sc, app, m.Name)
		if errors.Is(err, store.ErrNotFound) {
			continue // deleted since the listing
		}
		if err != nil {
			return nil, nil, err
		}
		vals = append(vals, v)
	}
	vals = redact.Long(redact.Lines(vals))
	return func(t string) string { return redact.Values(t, vals...) }, vals, nil
}

// redactedReadCloser is a redacting reader over a stream that closes it.
type redactedReadCloser struct {
	io.Reader
	io.Closer
}

// agentLogs wraps rc, app's log stream, for an agent: every value of
// agentRedactor is redacted from it. Anyone else's stream is returned as
// it is. On an error rc is closed.
func (s *Service) agentLogs(ctx context.Context, a Actor, app string, rc io.ReadCloser) (io.ReadCloser, error) {
	if !a.IsAgent() {
		return rc, nil
	}
	_, vals, err := s.agentRedactor(ctx, a, app, authz.LogsRead)
	if err != nil {
		rc.Close()
		return nil, err
	}
	return redactedReadCloser{Reader: redact.NewReader(rc, vals, agentLogLine), Closer: rc}, nil
}

// agentRunOutput redacts an agent's read of a run's output. raw is the
// kept output from rawStart (some bytes before the offset asked for, so
// that a value begun before it is seen whole), from the offset the caller
// asked for at or after rawStart. Unless done, the last bytes, as many as
// the longest value less one, are held back (moved back further to the
// start of a value they cut) for the next read; out.Next is where that
// read starts.
func agentRunOutput(raw []byte, rawStart, from int64, done bool, vals []string) (data []byte, start, next int64) {
	start = max(from, rawStart)
	idx := int(start - rawStart)
	if idx > len(raw) {
		idx = len(raw)
	}
	cut := len(raw)
	if !done {
		longest := 0
		for _, v := range vals {
			longest = max(longest, len(v))
		}
		cut = max(len(raw)-(longest-1), idx)
		for _, sp := range redact.Spans(string(raw), vals) {
			if sp.From < cut && sp.To > cut {
				cut = max(sp.From, idx)
			}
		}
	}
	return []byte(redact.Window(string(raw[:cut]), idx, vals...)), start, rawStart + int64(cut)
}
