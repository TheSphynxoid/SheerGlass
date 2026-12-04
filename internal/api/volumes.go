package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/data/volume"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Volume caps. Agents report each volume's use; the latest report of a node
// replaces its stored usage. A capped volume at its cap refuses new deploys
// of its app; status shows every app volume with its level.

// putVolumeUsage replaces nodeID's stored volume usage with vols, keeping
// only volumes in the node's current assignment. It runs inside the
// report's transaction.
func putVolumeUsage(ctx context.Context, tx *store.Store, org, nodeID string, vols []VolumeUsage, at time.Time) error {
	if _, err := tx.Q().ExecContext(ctx, `DELETE FROM volume_usage WHERE org_id=? AND node_id=?`, org, nodeID); err != nil {
		return err
	}
	body, _, err := tx.Assignment(ctx, org, nodeID)
	if errors.Is(err, store.ErrNotFound) {
		return nil // nothing assigned: no volume is ours to record
	}
	if err != nil {
		return err
	}
	var a model.Assignment
	if err := json.Unmarshal(body, &a); err != nil {
		return fmt.Errorf("assignment of %s: %w", nodeID, err)
	}
	assigned := map[string]bool{}
	for _, v := range a.Volumes {
		assigned[v.Name] = true
	}
	for _, v := range vols {
		if !assigned[v.Name] {
			continue
		}
		if _, err := tx.Q().ExecContext(ctx, `INSERT INTO volume_usage(org_id, node_id, name, used_bytes, cap_bytes, at)
			VALUES(?,?,?,?,?,?) ON CONFLICT(org_id, node_id, name) DO UPDATE SET
			used_bytes=excluded.used_bytes, cap_bytes=excluded.cap_bytes, at=excluded.at`,
			org, nodeID, v.Name, v.UsedBytes, v.CapBytes, at.UnixNano()); err != nil {
			return err
		}
	}
	return nil
}

// volumeUsed is the highest use any node reported for the volume, and
// whether any did.
func (s *Service) volumeUsed(ctx context.Context, org, name string) (int64, bool, error) {
	var used sql.NullInt64
	err := s.st.Q().QueryRowContext(ctx, `SELECT MAX(used_bytes) FROM volume_usage WHERE org_id=? AND name=?`,
		org, name).Scan(&used)
	return used.Int64, used.Valid, err
}

// fullVolumes returns a message naming every capped volume of a that its
// latest reported use has filled, or "" if none. The cap is the one a asks
// for, so raising it in the spec lets the deploy through.
func (s *Service) fullVolumes(ctx context.Context, org string, a *spec.App) (string, error) {
	var full []string
	for _, rn := range slices.Sorted(maps.Keys(a.Resources)) {
		r := a.Resources[rn]
		if r.Volume == nil {
			continue
		}
		capBytes, err := resolve.ParseBytes(r.Volume.Size)
		if err != nil || capBytes == 0 {
			continue // a bad size is reported by resolve; no size grows
		}
		name := "sg-" + a.Name + "-" + rn
		used, ok, err := s.volumeUsed(ctx, org, name)
		if err != nil {
			return "", err
		}
		if ok && volume.Level(used, capBytes) == volume.Full {
			full = append(full, fmt.Sprintf("volume %s is full (%s used of its %s cap)",
				name, volume.Human(used), volume.Human(capBytes)))
		}
	}
	if len(full) == 0 {
		return "", nil
	}
	return strings.Join(full, "; ") + "; free space or raise its size in the spec, then deploy again", nil
}

// appVolumes returns the latest reported use of the volumes in app's
// fragments, sorted by name.
func (s *Service) appVolumes(ctx context.Context, org, app string) ([]VolumeStatus, error) {
	rows, err := s.st.Q().QueryContext(ctx, `SELECT node_id, fragment FROM app_fragments WHERE org_id=? AND app=?`, org, app)
	if err != nil {
		return nil, err
	}
	type key struct{ node, name string }
	var keys []key
	for rows.Next() {
		var node, raw string
		if err := rows.Scan(&node, &raw); err != nil {
			rows.Close()
			return nil, err
		}
		var f model.Assignment
		if err := json.Unmarshal([]byte(raw), &f); err != nil {
			rows.Close()
			return nil, fmt.Errorf("fragment %s on %s: %w", app, node, err)
		}
		for _, v := range f.Volumes {
			keys = append(keys, key{node, v.Name})
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := []VolumeStatus{}
	for _, k := range keys {
		v := VolumeStatus{Name: k.name}
		err := s.st.Q().QueryRowContext(ctx, `SELECT used_bytes, cap_bytes FROM volume_usage
			WHERE org_id=? AND node_id=? AND name=?`, org, k.node, k.name).Scan(&v.UsedBytes, &v.CapBytes)
		if errors.Is(err, sql.ErrNoRows) {
			continue // not measured yet
		}
		if err != nil {
			return nil, err
		}
		v.Level = volume.Level(v.UsedBytes, v.CapBytes)
		out = append(out, v)
	}
	slices.SortFunc(out, func(a, b VolumeStatus) int { return strings.Compare(a.Name, b.Name) })
	return out, nil
}
