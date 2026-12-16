package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// AppliedHash is the hash text that a container of a node was last applied
// with. Config and Prior are of one config: Prior may stand in for Config
// only where the config is still that one.
type AppliedHash struct {
	Config     string `json:"config"`          // the config hash, which is also the container's label
	Prior      string `json:"prior,omitempty"` // the label of one made before the node rolled, for the same config
	Build      int    `json:"build,omitempty"` // its build version
	PriorName  string `json:"prior_name,omitempty"`
	Deployment string `json:"deployment,omitempty"`
	// Unsure: the hash is unkeyed, and the container may have another unkeyed
	// one. The generation it was recorded at failed, or was stored before
	// v0.19.0, so that a failure was reported to the older server.
	Unsure bool `json:"unsure,omitempty"`
}

// AppliedHashes is what is known of the containers a node runs, from its
// reports: a report names no hash, so it is the stored assignment's at the
// generation the node reported applied.
type AppliedHashes struct {
	Containers map[string]AppliedHash `json:"containers"` // by container name
	Generation int64                  `json:"generation"` // the last one applied without a failure; 0: none yet
	// First is the node's generation when the record began: what was stored
	// before it is not known.
	First int64 `json:"first"`
	// NotApplied is the latest generation that failed. It stays that: only
	// the first report after a failed apply tells of it.
	NotApplied int64 `json:"not_applied,omitempty"`
}

// AppliedHashes returns node nodeID's record, nil when it has none.
func (s *Store) AppliedHashes(ctx context.Context, nodeID string) (*AppliedHashes, error) {
	var sealed atrest.Sealed
	err := s.q.QueryRowContext(ctx, `SELECT applied_enc FROM assignments WHERE node_id=?`, nodeID).Scan(&sealed)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	text, err := s.openText(ctx, "assignments", "applied_enc", "", sealed, nodeID)
	if err != nil || text == "" {
		return nil, err
	}
	var h AppliedHashes
	if err := json.Unmarshal([]byte(text), &h); err != nil {
		return nil, fmt.Errorf("store: the applied hashes of node %s do not parse", nodeID)
	}
	return &h, nil
}

// PutAppliedHashes stores node nodeID's record beside its assignment;
// ErrNotFound for a node that has none.
func (s *Store) PutAppliedHashes(ctx context.Context, nodeID string, h *AppliedHashes) error {
	b, err := json.Marshal(h)
	if err != nil {
		return err
	}
	return s.Tx(ctx, func(tx *Store) error {
		sealed, err := tx.sealText(ctx, "assignments", "applied_enc", "", string(b), nodeID)
		if err != nil {
			return err
		}
		return found(tx.q.ExecContext(ctx, `UPDATE assignments SET applied_enc=? WHERE node_id=?`, sealed, nodeID))
	})
}
