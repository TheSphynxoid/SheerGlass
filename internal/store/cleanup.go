package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/model"
)

// Image cleanup's records. Nodes are the box's, so a node's "clean up now"
// requests (cleanup_requests) and its cleanup runs (cleanup_runs) are
// box-wide rows, keyed by the node: each function takes the node and reads
// or writes only its rows.

// PutCleanupRequest queues a "clean up now" request id for nodeID, asked
// by by at at.
func (s *Store) PutCleanupRequest(ctx context.Context, id, nodeID, by string, at time.Time) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO cleanup_requests(id,node_id,requested_by,at) VALUES(?,?,?,?)`,
		id, nodeID, by, ts(at))
	return err
}

// PendingCleanupRequests lists the ids of nodeID's requests not yet
// finished, oldest first. A request stays pending until a run answers it.
func (s *Store) PendingCleanupRequests(ctx context.Context, nodeID string) ([]string, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT id FROM cleanup_requests
		WHERE node_id=? AND finished_at=0 ORDER BY at, rowid`, nodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// FinishCleanupRequest marks nodeID's request id finished at at. A request
// already finished stays as it was (a retried report). ErrNotFound for an
// id that is not nodeID's: another node's request is never touched.
func (s *Store) FinishCleanupRequest(ctx context.Context, nodeID, id string, at time.Time) error {
	var finished int64
	err := s.q.QueryRowContext(ctx, `SELECT finished_at FROM cleanup_requests WHERE id=? AND node_id=?`, id, nodeID).Scan(&finished)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	if err != nil || finished != 0 {
		return err
	}
	_, err = s.q.ExecContext(ctx, `UPDATE cleanup_requests SET finished_at=? WHERE id=? AND node_id=? AND finished_at=0`,
		ts(at), id, nodeID)
	return err
}

// PutCleanupRun records one of nodeID's cleanup runs. A run already
// recorded under r.RunID is ErrExists when it is nodeID's (a retried
// report: nothing changes) and ErrNotFound when it is another node's.
func (s *Store) PutCleanupRun(ctx context.Context, nodeID string, r model.CleanupResult) error {
	removed := r.Removed
	if removed == nil {
		removed = []model.RemovedImage{}
	}
	b, err := json.Marshal(removed)
	if err != nil {
		return err
	}
	ok := 0
	if r.OK {
		ok = 1
	}
	return s.Tx(ctx, func(tx *Store) error {
		errText, err := tx.sealText(ctx, "cleanup_runs", "error_enc", "", r.Error, r.RunID)
		if err != nil {
			return err
		}
		n, err := rowsAffected(tx.q.ExecContext(ctx, `INSERT INTO cleanup_runs(id,node_id,request_id,ok,error_enc,removed,freed_bytes,started_at,finished_at)
			VALUES(?,?,?,?,?,?,?,?,?) ON CONFLICT(id) DO NOTHING`,
			r.RunID, nodeID, r.RequestID, ok, errText, string(b), r.FreedBytes, ts(r.Started), ts(r.Finished)))
		if err != nil || n > 0 {
			return err
		}
		var owner string
		if err := tx.q.QueryRowContext(ctx, `SELECT node_id FROM cleanup_runs WHERE id=?`, r.RunID).Scan(&owner); err != nil {
			return err
		}
		if owner != nodeID {
			return ErrNotFound
		}
		return ErrExists
	})
}

// CleanupRuns lists nodeID's newest runs, at most limit (0: all), newest
// first.
func (s *Store) CleanupRuns(ctx context.Context, nodeID string, limit int) ([]model.CleanupResult, error) {
	if limit <= 0 {
		limit = -1
	}
	rows, err := s.q.QueryContext(ctx, `SELECT id,request_id,ok,error_enc,removed,freed_bytes,started_at,finished_at FROM cleanup_runs
		WHERE node_id=? ORDER BY finished_at DESC, rowid DESC LIMIT ?`, nodeID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.CleanupResult{}
	for rows.Next() {
		var r model.CleanupResult
		var ok int
		var errText atrest.Sealed
		var removed string
		var st, fin int64
		if err := rows.Scan(&r.RunID, &r.RequestID, &ok, &errText, &removed, &r.FreedBytes, &st, &fin); err != nil {
			return nil, err
		}
		if r.Error, _, err = s.openRecord(ctx, "cleanup_runs", "error_enc", "", errText, r.RunID); err != nil {
			return nil, err
		}
		r.OK = ok != 0
		if err := json.Unmarshal([]byte(removed), &r.Removed); err != nil {
			return nil, fmt.Errorf("store: cleanup run %s: %w", r.RunID, err)
		}
		r.Started, r.Finished = fromTS(st), fromTS(fin)
		out = append(out, r)
	}
	return out, rows.Err()
}

// NodeDeployment is one done or running deployment of an app with a fragment on a
// node: its id, the images it was given (service to image, for build
// services) and the spec it deployed (nil when that version is gone or can't
// be opened).
type NodeDeployment struct {
	Org, App, ID string
	SpecVersion  int
	Images       map[string]string
	Spec         []byte
	StartedAt    time.Time
	Running      bool // not finished yet
}

// NodeDeployments lists, for each app of the handle's node's organisations
// that has a fragment on the node (a container, volume or network there),
// its newest perApp done deployments, newest first, each with its spec,
// then its newest perApp running ones (Running); by organisation, then app.
// A failed deployment is not listed: it is no rollback target.
func (nc *NodeScoped) NodeDeployments(ctx context.Context, perApp int) ([]NodeDeployment, error) {
	if perApp <= 0 {
		return nil, fmt.Errorf("store: node deployments: perApp %d", perApp)
	}
	rows, err := nc.Q().QueryContext(ctx, `SELECT org_id, app, id, spec_version, images, started_at, raw_enc, found, state FROM (
		SELECT d.org_id AS org_id, d.app AS app, d.id AS id, d.spec_version AS spec_version, d.images AS images, d.started_at AS started_at, s.raw_enc AS raw_enc, s.version AS found, d.state AS state,
			ROW_NUMBER() OVER (PARTITION BY d.org_id, d.app, d.state ORDER BY d.started_at DESC, d.id DESC) AS n
		FROM deployments d
		JOIN app_fragments f ON f.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND f.org_id=d.org_id AND f.app=d.app AND f.node_id=@sg_node
		LEFT JOIN specs s ON s.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND s.org_id=d.org_id AND s.app=d.app AND s.version=d.spec_version
		WHERE d.org_id IN (SELECT value FROM json_each(@sg_node_orgs)) AND d.state IN ('done','running')
	) WHERE n<=@per ORDER BY org_id, app, state, n`, sql.Named("per", perApp))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NodeDeployment
	for rows.Next() {
		var d NodeDeployment
		var images, state string
		var raw atrest.Sealed
		var found sql.NullInt64
		var st int64
		if err := rows.Scan(&d.Org, &d.App, &d.ID, &d.SpecVersion, &images, &st, &raw, &found, &state); err != nil {
			return nil, err
		}
		if found.Valid {
			spec, ok, err := nc.st.openRecord(ctx, "specs", "raw_enc", d.Org, raw, d.App, d.SpecVersion)
			if err != nil {
				return nil, err
			}
			if ok {
				d.Spec = []byte(spec)
			}
		}
		if err := json.Unmarshal([]byte(images), &d.Images); err != nil {
			return nil, fmt.Errorf("store: deployment %s: images: %w", d.ID, err)
		}
		d.StartedAt, d.Running = fromTS(st), state == "running"
		out = append(out, d)
	}
	return out, rows.Err()
}

// PruneCleanup deletes nodeID's cleanup runs beyond its newest keepRuns
// and those finished before before, and its finished requests from before
// before. A pending request is never deleted: it waits for a run.
func (s *Store) PruneCleanup(ctx context.Context, nodeID string, keepRuns int, before time.Time) error {
	if _, err := s.q.ExecContext(ctx, `DELETE FROM cleanup_runs WHERE node_id=? AND (finished_at<? OR id NOT IN (
		SELECT id FROM cleanup_runs WHERE node_id=? ORDER BY finished_at DESC, rowid DESC LIMIT ?))`,
		nodeID, ts(before), nodeID, keepRuns); err != nil {
		return err
	}
	_, err := s.q.ExecContext(ctx, `DELETE FROM cleanup_requests WHERE node_id=? AND finished_at<>0 AND finished_at<?`,
		nodeID, ts(before))
	return err
}
