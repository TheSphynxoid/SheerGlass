package api

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// TestDamagedValueIsNeverWrittenBack is internal/store's test of the same
// name for the paths here and in the vault that read a value and write it
// again: each fails on a damaged one, and the cell stays as it is.
func TestDamagedValueIsNeverWrittenBack(t *testing.T) {
	f := notifyFixture(t, nil)
	ctx := context.Background()
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	svc := f.srv.Service()
	if _, err := svc.CreateChannel(ctx, adminOf(org), ChannelRequest{Name: "ops", Service: "slack", URL: slackURL}); err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(ctx, f.st, `UPDATE notify_channels SET disabled_reason='off' WHERE org_id=?`, org); err != nil {
		t.Fatal(err)
	}
	sc := allApps(f.st, org)
	if err := sc.PutNotifyState(ctx, store.NotifyState{Key: "svc/a1/web", Severity: "warning", Data: []byte(`{"node":"n1"}`)}); err != nil {
		t.Fatal(err)
	}
	q := store.Unscoped(f.st, "damage a value")
	newName := "ops2"
	for _, w := range []struct {
		name, table, column, where string
		run                        func() error
	}{
		{"rewriteFragments", "app_fragments", "fragment_enc", `app='galerie'`, func() error {
			return rewriteInTx(ctx, sc, "galerie", func(a *model.Assignment) (bool, error) { return true, nil })
		}},
		{"Vault.Rehome", "secrets", "value_enc", `app='galerie'`, func() error {
			return f.st.Tx(ctx, func(tx *store.Store) error {
				own := sc.In(tx)
				// The app's row alone: RehomeApp checks the rest itself.
				if _, err := store.Unscoped(tx, "rename the app").ExecContext(ctx, `UPDATE apps SET name='galerie2' WHERE org_id=? AND name='galerie'`, org); err != nil {
					return err
				}
				_, err := f.vault.Rehome(ctx, own, own, "galerie", "galerie2")
				return err
			})
		}},
		{"UpdateChannel", "notify_channels", "disabled_reason_enc", `name='ops'`, func() error {
			return svc.UpdateChannel(ctx, adminOf(org), "ops", ChannelUpdate{Name: &newName})
		}},
		{"watchContainer", "notify_state", "data_enc", `key='svc/a1/web'`, func() error {
			return svc.watchContainer(ctx, sc, containerWatch{org: org, appID: "a1", app: "galerie", node: store.Node{ID: "n1"}, name: "web",
				present: true, current: true, state: ContainerState{State: StateRunning}}, time.Unix(1000, 0))
		}},
	} {
		t.Run(w.name, func(t *testing.T) {
			from := ` FROM ` + w.table + ` WHERE org_id='` + org + `' AND ` + w.where + ` AND ` + w.column + ` IS NOT NULL ORDER BY rowid LIMIT 1`
			var id int64
			var was, now []byte
			if err := q.QueryRowContext(ctx, `SELECT rowid, `+w.column+from).Scan(&id, &was); err != nil {
				t.Fatalf("no value to damage: %v", err)
			}
			damaged := slices.Clone(was)
			damaged[len(damaged)-1] ^= 1
			set := func(b []byte) {
				t.Helper()
				if _, err := q.ExecContext(ctx, `UPDATE `+w.table+` SET `+w.column+`=? WHERE rowid=?`, b, id); err != nil {
					t.Fatal(err)
				}
			}
			set(damaged)
			if err := w.run(); !errors.Is(err, atrest.ErrCannotOpen) {
				t.Errorf("err = %v, want ErrCannotOpen", err)
			}
			if err := q.QueryRowContext(ctx, `SELECT `+w.column+` FROM `+w.table+` WHERE rowid=?`, id).Scan(&now); err != nil || !bytes.Equal(now, damaged) {
				t.Errorf("the damaged cell changed (%v)", err)
			}
			// Undamaged, it works: the failure was the damage's.
			set(was)
			if err := w.run(); err != nil {
				t.Errorf("undamaged: %v", err)
			}
		})
	}
}
