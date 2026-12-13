package store

import (
	"context"
	"database/sql"
	"errors"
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

// ErrHostHeld is PutHostAssignment's refusal of a host assigned to
// another organisation.
var ErrHostHeld = errors.New("store: the host is assigned to another organisation")

// PutHostAssignment stores h, its host in canonical form. An assignment
// of the same host to the same organisation is replaced (its subtree, time
// and author updated); one to another organisation is refused with
// ErrHostHeld and left as it is: a host never moves between organisations
// here. The caller checks overlaps with other hosts (an operator's
// AssignHost, in the same transaction). It stays on the store: an operator
// assigns the box's hosts to an organisation, outside any organisation's
// access.
func (s *Store) PutHostAssignment(ctx context.Context, h HostAssignment) error {
	h.Host = hostname.Canonical(h.Host)
	res, err := s.q.ExecContext(ctx, `INSERT INTO host_assignments(host, subtree, org_id, created_at, created_by) VALUES(?,?,?,?,?)
		ON CONFLICT(host) DO UPDATE SET subtree=excluded.subtree,
			created_at=excluded.created_at, created_by=excluded.created_by
		WHERE host_assignments.org_id=excluded.org_id`,
		h.Host, h.Subtree, h.Org, ts(h.CreatedAt), h.CreatedBy)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrHostHeld
	}
	return nil
}

// DeleteHostAssignment ends the assignment of host (in any spelling);
// ErrNotFound when there is none. It stays on the store: an operator ends
// an assignment of the box's hosts.
func (s *Store) DeleteHostAssignment(ctx context.Context, host string) error {
	res, err := s.q.ExecContext(ctx, `DELETE FROM host_assignments WHERE host=?`, hostname.Canonical(host))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// HostAssignments lists every organisation's assigned hosts, by host. It
// stays on the store: the operator's list of the box's hosts.
func (s *Store) HostAssignments(ctx context.Context) ([]HostAssignment, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT host, subtree, org_id, created_at, created_by FROM host_assignments ORDER BY host`)
	if err != nil {
		return nil, err
	}
	return scanHostAssignments(rows)
}

// HostHolder is the assignment covering host (in any spelling): its own,
// or else the nearest subtree above it. ok is false when none does. It
// stays on the store and is read only to refuse: which organisation holds
// a host is never shown to another.
func (s *Store) HostHolder(ctx context.Context, host string) (HostAssignment, bool, error) {
	host = hostname.Canonical(host)
	rows, err := s.q.QueryContext(ctx, `SELECT host, subtree, org_id, created_at, created_by FROM host_assignments
		WHERE host=?1 OR (subtree=1 AND length(?1) > length(host) AND substr(?1, -length(host)-1) = '.' || host)
		ORDER BY length(host) DESC LIMIT 1`, host)
	if err != nil {
		return HostAssignment{}, false, err
	}
	hs, err := scanHostAssignments(rows)
	if err != nil || len(hs) == 0 {
		return HostAssignment{}, false, err
	}
	return hs[0], true, nil
}

// scanHostAssignments reads rows of (host, subtree, org_id, created_at,
// created_by) and closes them.
func scanHostAssignments(rows *sql.Rows) ([]HostAssignment, error) {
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

// AssignedHosts lists the hosts assigned to the handle's organisation, by
// host.
func (sc *Scoped) AssignedHosts(ctx context.Context) ([]HostAssignment, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT host, subtree, org_id, created_at, created_by FROM host_assignments
		WHERE org_id=@sg_org ORDER BY host`)
	if err != nil {
		return nil, err
	}
	return scanHostAssignments(rows)
}
