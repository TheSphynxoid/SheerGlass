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
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/resolve"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Volume caps. Agents report each volume's use; the latest report of a node
// replaces its stored usage. A capped volume at its cap refuses new deploys
// of its app; status shows every app volume with its level.

// putVolumeUsage replaces the stored volume usage of nc's node with vols,
// in each organisation the node is granted to: each volume goes to the
// organisation whose recorded object it is (ObjectOwners), and only a
// volume in the node's current assignment counts. A volume no granted
// organisation has recorded is dropped. nc is bound to the report's
// transaction.
func putVolumeUsage(ctx context.Context, nc *store.NodeScoped, vols []VolumeUsage, at time.Time) error {
	orgs, err := nc.Orgs(ctx)
	if err != nil {
		return err
	}
	byOrg := map[string][]store.VolumeUsage{}
	body, _, err := nc.Assignment(ctx)
	switch {
	case errors.Is(err, store.ErrNotFound):
		// nothing assigned: no volume is ours to record
	case unreadable(err):
		return nil // not known now: what was recorded stays, and the report counts
	case err != nil:
		return err
	default:
		var a model.Assignment
		if err := json.Unmarshal(body, &a); err != nil {
			return fmt.Errorf("assignment of %s: %w", nc.Node(), err)
		}
		assigned := map[string]bool{}
		for _, v := range a.Volumes {
			assigned[v.Name] = true
		}
		var held []string
		for _, v := range vols {
			if assigned[v.Name] {
				held = append(held, v.Name)
			}
		}
		owners, err := nc.ObjectOwners(ctx, string(names.Volume), held)
		if err != nil {
			return err
		}
		for _, v := range vols {
			o, ok := owners[v.Name]
			if !assigned[v.Name] || !ok {
				continue
			}
			byOrg[o.Org] = append(byOrg[o.Org], store.VolumeUsage{Name: v.Name, UsedBytes: v.UsedBytes, CapBytes: v.CapBytes})
		}
	}
	for _, org := range orgs {
		if err := nc.PutVolumeUsage(ctx, org, byOrg[org], at); err != nil {
			return err
		}
	}
	return nil
}

// volumeUsed is the highest use any node of sc's organisation reported
// for the volume, and whether any did.
func (s *Service) volumeUsed(ctx context.Context, sc *store.Scoped, name string) (int64, bool, error) {
	var used sql.NullInt64
	err := sc.Q().QueryRowContext(ctx, `SELECT MAX(used_bytes) FROM volume_usage WHERE org_id=@sg_org AND name=@name`,
		sql.Named("name", name)).Scan(&used)
	return used.Int64, used.Valid, err
}

// fullVolumes returns a message naming every capped volume of a that its
// latest reported use has filled, or "" if none. The cap is the one a asks
// for, so raising it in the spec lets the deploy through. sc is the
// deploy's handle, nm the app's names.
func (s *Service) fullVolumes(ctx context.Context, sc *store.Scoped, a *spec.App, nm *names.Table) (string, error) {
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
		name := nm.Name(names.Volume, rn)
		used, ok, err := s.volumeUsed(ctx, sc, name)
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
// fragments, sorted by name; none for an app outside sc's apps.
func (s *Service) appVolumes(ctx context.Context, sc *store.Scoped, app string) ([]VolumeStatus, error) {
	frags, err := appFragmentRows(ctx, sc, app)
	if err == nil {
		frags, err = readableRows(carryRows(ctx, s.st, sc, frags))
	}
	if err != nil {
		return nil, err
	}
	type key struct{ node, name string }
	var keys []key
	for _, fr := range frags {
		var f model.Assignment
		if err := json.Unmarshal([]byte(fr.fragment), &f); err != nil {
			return nil, fmt.Errorf("fragment %s on %s: %w", app, fr.node, err)
		}
		for _, v := range f.Volumes {
			keys = append(keys, key{fr.node, v.Name})
		}
	}
	out := []VolumeStatus{}
	for _, k := range keys {
		v := VolumeStatus{Name: k.name}
		err := sc.Q().QueryRowContext(ctx, `SELECT used_bytes, cap_bytes FROM volume_usage
			WHERE org_id=@sg_org AND node_id=@node AND name=@name`,
			sql.Named("node", k.node), sql.Named("name", k.name)).Scan(&v.UsedBytes, &v.CapBytes)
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
