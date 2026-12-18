package api

import (
	"context"
	"maps"
	"net/http"
	"strconv"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The most links in one answer, and with the entries themselves.
const (
	maxAuditLinks   = 5000
	maxAuditEntries = 500
)

// AuditProof shows that the log of a's organisation continues one that somebody
// saw before: what each entry after after adds to its hash, and with entries the
// entries themselves. It needs audit.read at organisation scope, as VerifyAudit
// does, and membership, as the list of entries does.
func (s *Service) AuditProof(ctx context.Context, a Actor, after int64, entries bool) (*AuditProof, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.AuditRead); err != nil {
		return nil, err
	}
	if err := s.requireMember(ctx, a, "AuditProof"); err != nil {
		return nil, err
	}
	sc, err := s.scope(ctx, a, authz.AuditRead)
	if err != nil {
		return nil, err
	}
	return s.auditProof(ctx, sc, after, entries)
}

// PlatformAuditProof is AuditProof for the platform's log. It needs
// PermOperator.
func (s *Service) PlatformAuditProof(ctx context.Context, a Actor, after int64, entries bool) (*AuditProof, error) {
	ctx = a.with(ctx)
	if err := needOperator(a); err != nil {
		return nil, err
	}
	return s.auditProof(ctx, s.systemScope(platformOrg), after, entries)
}

func (s *Service) auditProof(ctx context.Context, sc *store.Scoped, after int64, entries bool) (*AuditProof, error) {
	if after < 0 {
		return nil, serviceErr(KindInvalid, "after must be a non-negative number")
	}
	limit := maxAuditLinks
	if entries {
		limit = maxAuditEntries
	}
	p, err := s.log.Proof(ctx, sc, after, limit, entries)
	if err != nil {
		return nil, err
	}
	out := &AuditProof{LogID: p.LogID, Org: p.Org, After: p.After, Start: p.Start, Links: []AuditLink{}, Seq: p.Seq, Hash: p.Hash, SignsAt: p.SignsAt}
	// The entries' texts pass the read filter that the list of entries
	// passes: one whose text holds what the reader may not see is not sent,
	// nor its salt, only the hash that the chain needs.
	read := make([]audit.Entry, len(p.Links))
	for i, k := range p.Links {
		if k.Entry == "" {
			continue
		}
		e, err := audit.ReadEntryText(k.Entry)
		if err != nil {
			return nil, err
		}
		read[i] = e
	}
	shown, err := entryReadFilter(ctx, sc, read)
	if err != nil {
		return nil, err
	}
	for i, k := range p.Links {
		l := AuditLink{Seq: k.Seq, Content: k.Content, Salt: k.Salt, Entry: k.Entry}
		if k.Entry != "" && !shown.whole(read[i]) {
			l.Salt, l.Entry, l.Withheld = "", "", true
		}
		out.Links = append(out.Links, l)
	}
	out.WentBack = s.auditWentBack(p.Org)
	if p.LogID != "" && p.Seq > 0 && p.Hash != "" {
		out.HeadLine = audit.Head{LogID: p.LogID, Org: p.Org, Seq: p.Seq, Hash: p.Hash}.Line(s.now())
	}
	return out, nil
}

// proofQuery reads ?after and ?entries; false: refused already.
func proofQuery(w http.ResponseWriter, r *http.Request) (after int64, entries, ok bool) {
	q := r.URL.Query()
	if v := q.Get("after"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 0 {
			writeError(w, http.StatusBadRequest, "after must be a non-negative number")
			return 0, false, false
		}
		after = n
	}
	v := q.Get("entries")
	return after, v == "1" || v == "true", true
}

func (s *Server) handleAuditProof(w http.ResponseWriter, r *http.Request, p principal) {
	after, entries, ok := proofQuery(w, r)
	if !ok {
		return
	}
	out, err := s.AuditProof(r.Context(), p.as(r.Context()), after, entries)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handlePlatformAuditProof(w http.ResponseWriter, r *http.Request, p principal) {
	after, entries, ok := proofQuery(w, r)
	if !ok {
		return
	}
	out, err := s.PlatformAuditProof(r.Context(), p.as(r.Context()), after, entries)
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// entryFilter is the one read filter of audit entries: what a reader of a log
// is shown of each entry's text. Every reader that shows entry text applies
// it (TestEveryEntryTextReaderFilters).
type entryFilter struct {
	gone func(audit.Entry) bool
}

// entryReadFilter is the read filter of es, entries of sc's log.
func entryReadFilter(ctx context.Context, sc *store.Scoped, es []audit.Entry) (entryFilter, error) {
	gone, err := specDigestsGone(ctx, sc, es)
	if err != nil {
		return entryFilter{}, err
	}
	return entryFilter{gone: gone}, nil
}

// data is e's data as a list shows it: without what the reader may not see
// (the digest of a spec of an app not in the organisation now).
func (f entryFilter) data(e audit.Entry) map[string]any {
	if !f.gone(e) {
		return e.Data
	}
	d := maps.Clone(e.Data)
	delete(d, "digest")
	return d
}

// whole reports whether e's exact text may be shown, as a proof shows it:
// only when nothing of it is held back.
func (f entryFilter) whole(e audit.Entry) bool { return !f.gone(e) }
