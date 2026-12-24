package settings

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// ErrNotDamaged refuses to clear a setting whose value opens, or that has no
// stored value: such a setting is changed with a save (sheerglass settings).
var ErrNotDamaged = errors.New("the setting's stored value opens, or there is none: change it with `sheerglass settings set` or `reset` while the server runs")

// Damaged lists the settings of the handle's organisation whose stored value
// can't be opened, by key. It names them only.
func (s *Store) Damaged(ctx context.Context, sc *store.Scoped) ([]string, error) {
	rows, err := readRows(ctx, sc, s.vault)
	if err != nil {
		return nil, err
	}
	var out []string
	for k, r := range rows {
		if r.Err != nil {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out, nil
}

// ClearDamaged deletes the stored value of key, which can't be opened, so the
// setting is at its default: what sheerglassd clear-setting does, while the
// server is stopped, for a setting that keeps it from starting. It refuses a
// value that opens, or none (ErrNotDamaged). The vault is left as it is: a
// backup target's repository password can't be named without the row.
// Nothing is audited here: whoever calls it records it.
func (s *Store) ClearDamaged(ctx context.Context, sc *store.Scoped, key string) error {
	return sc.Tx(ctx, func(in *store.Scoped) error {
		d, err := s.Damaged(ctx, in)
		if err != nil {
			return err
		}
		if !slices.Contains(d, key) {
			return fmt.Errorf("settings: clear %s: %w", key, ErrNotDamaged)
		}
		if _, err := in.Q().ExecContext(ctx, `DELETE FROM settings WHERE org_id=@sg_org AND key=@key`, sql.Named("key", key)); err != nil {
			return fmt.Errorf("settings: clear %s: %w", key, err)
		}
		return nil
	})
}
