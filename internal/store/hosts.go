package store

import (
	"context"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/hostname"
)

// A host assignment gives a hostname in a zone the box manages (or, with
// Subtree, the host and every name under it) to one organisation: the only
// hosts an organisation other than the default may serve. An operator
// assigns them; the table is owned by the organisation it names.

// HostAssignment is one assigned host.
type HostAssignment struct {
	Host      string
	Subtree   bool
	Org       string
	CreatedAt time.Time
	CreatedBy string
}

// HostCovers reports whether h covers host: host is h.Host, or h is a
// subtree and host is a name under it.
func HostCovers(h HostAssignment, host string) bool {
	a, host := hostname.Canonical(h.Host), hostname.Canonical(host)
	return host == a || (h.Subtree && strings.HasSuffix(host, "."+a))
}

// PutHostAssignment stores h, its host in canonical form, replacing an
// assignment of the same host: given to another organisation, the host
// moves to h.Org. The caller decides whether that may happen (an
// operator's AssignHost refuses a move). It stays on the store: an
// operator assigns the box's hosts to an organisation, outside any
// organisation's access.
func (s *Store) PutHostAssignment(ctx context.Context, h HostAssignment) error {
	h.Host = hostname.Canonical(h.Host)
	_, err := s.q.ExecContext(ctx, `INSERT INTO host_assignments(host, subtree, org_id, created_at, created_by) VALUES(?,?,?,?,?)
		ON CONFLICT(host) DO UPDATE SET subtree=excluded.subtree, org_id=excluded.org_id,
			created_at=excluded.created_at, created_by=excluded.created_by`,
		h.Host, h.Subtree, h.Org, ts(h.CreatedAt), h.CreatedBy)
	return err
}

// AssignedHosts lists the hosts assigned to the handle's organisation, by
// host.
func (sc *Scoped) AssignedHosts(ctx context.Context) ([]HostAssignment, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT host, subtree, org_id, created_at, created_by FROM host_assignments
		WHERE org_id=@sg_org ORDER BY host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []HostAssignment
	for rows.Next() {
		var h HostAssignment
		var at int64
		if err := rows.Scan(&h.Host, &h.Subtree, &h.Org, &at, &h.CreatedBy); err != nil {
			return nil, err
		}
		h.CreatedAt = fromTS(at)
		out = append(out, h)
	}
	return out, rows.Err()
}
