package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// BumpRestart raises the restart generation of service in the handle's app
// with id appID by one (the first bump makes it 1) and records when and by
// whom; it returns the new generation. The app must exist and be within
// the handle's apps (ErrNotFound).
func (sc *Scoped) BumpRestart(ctx context.Context, appID, service, by string, at time.Time) (gen int64, err error) {
	err = sc.Tx(ctx, func(tx *Scoped) error {
		var one int
		err := tx.Q().QueryRowContext(ctx, `SELECT 1 FROM apps
			WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`,
			sql.Named("id", appID)).Scan(&one)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("store: restart %s: %w", service, ErrNotFound)
		}
		if err != nil {
			return err
		}
		err = tx.Q().QueryRowContext(ctx, `UPDATE service_restarts SET gen=gen+1, at=@at, by_name=@by
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND app_id=@app_id AND service=@service RETURNING gen`,
			sql.Named("at", ts(at)), sql.Named("by", by), sql.Named("app_id", appID),
			sql.Named("service", service)).Scan(&gen)
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		gen = 1
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO service_restarts(org_id, app_id, service, gen, at, by_name)
			VALUES(@sg_org, @app_id, @service, 1, @at, @by)`,
			sql.Named("app_id", appID), sql.Named("service", service), sql.Named("at", ts(at)), sql.Named("by", by))
		return err
	})
	return gen, err
}

// RestartGens returns the restart generation of every service of the
// handle's app with id appID that was ever restarted; empty for an app
// outside the handle's apps or never restarted.
func (sc *Scoped) RestartGens(ctx context.Context, appID string) (map[string]int64, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT service, gen FROM service_restarts
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND app_id=@id`,
		sql.Named("id", appID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var s string
		var g int64
		if err := rows.Scan(&s, &g); err != nil {
			return nil, err
		}
		out[s] = g
	}
	return out, rows.Err()
}
