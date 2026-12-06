// Package secrets stores application secrets encrypted at rest. Each
// organisation has a random data key, wrapped by the master key; secret values
// are encrypted with the data key and bound to their org, app and name. Values
// are never logged, audited or included in errors; reveals are audited.
package secrets

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// ErrDecrypt is returned (wrapped with names only) when a data key or secret
// cannot be decrypted: wrong master key, tampering, or a moved ciphertext.
var ErrDecrypt = errors.New("secrets: decryption failed")

// MaskedDisplay is what is shown in place of every secret value.
const MaskedDisplay = "••••••••"

// Sources of a secret.
const (
	SourceCLI       = "cli"
	SourceGenerated = "generated"
)

// generatorActor is the audit actor for secrets created by Generate.
const generatorActor = "sheerglass"

// Masked describes a secret without its value.
type Masked struct {
	Name, Source, SetBy string
	SetAt               time.Time
	Display             string
}

// Vault encrypts, stores and reveals secrets.
type Vault struct {
	st *store.Store
	// log is written with log.In(tx) inside the vault's transaction so the
	// record and its audit entry commit together.
	log    *audit.Log
	master []byte
}

// New returns a Vault over st, auditing to log, using master to wrap data keys.
func New(st *store.Store, log *audit.Log, master []byte) *Vault {
	return &Vault{st: st, log: log, master: append([]byte(nil), master...)}
}

// In returns a Vault bound to st, typically the tx-bound store passed to a
// store.Tx callback (like audit.Log.In). Its writes, and their secret.set
// audit entries, join that transaction and roll back with it.
func (v *Vault) In(st *store.Store) *Vault {
	return &Vault{st: st, log: v.log.In(st), master: v.master}
}

func dataKeyAAD(org string) []byte { return []byte("sheerglass:datakey:" + org) }

func secretAAD(org, app, name string) []byte { return []byte(org + "/" + app + "/" + name) }

func target(app, name string) string { return app + "/" + name }

// dataKey returns org's data key, creating and storing it if create is set.
// Must be called inside a transaction when create is true.
func (v *Vault) dataKey(ctx context.Context, tx *store.Store, org string, create bool) ([]byte, error) {
	var wrapped []byte
	err := tx.Q().QueryRowContext(ctx, `SELECT wrapped FROM secret_data_keys WHERE org_id=?`, org).Scan(&wrapped)
	switch {
	case err == nil:
		k, err := open(v.master, wrapped, dataKeyAAD(org))
		if err != nil {
			return nil, fmt.Errorf("secrets: unwrap data key for org %q: %w", org, err)
		}
		return k, nil
	case !errors.Is(err, sql.ErrNoRows):
		return nil, fmt.Errorf("secrets: load data key for org %q: %w", org, err)
	case !create:
		return nil, fmt.Errorf("secrets: no data key for org %q: %w", org, store.ErrNotFound)
	}
	k := make([]byte, KeySize)
	if _, err := io.ReadFull(rand.Reader, k); err != nil {
		return nil, fmt.Errorf("secrets: generate data key for org %q: %w", org, err)
	}
	wrapped, err = seal(v.master, k, dataKeyAAD(org))
	if err != nil {
		return nil, fmt.Errorf("secrets: wrap data key for org %q: %w", org, err)
	}
	if _, err := tx.Q().ExecContext(ctx, `INSERT INTO secret_data_keys(org_id, wrapped, created_at) VALUES(?,?,?)`,
		org, wrapped, time.Now().UnixNano()); err != nil {
		return nil, fmt.Errorf("secrets: store data key for org %q: %w", org, err)
	}
	return k, nil
}

func (v *Vault) put(ctx context.Context, tx *store.Store, org, app, name, value, source, actor string) error {
	k, err := v.dataKey(ctx, tx, org, true)
	if err != nil {
		return err
	}
	ct, err := seal(k, []byte(value), secretAAD(org, app, name))
	if err != nil {
		return fmt.Errorf("secrets: encrypt %s/%s/%s: %w", org, app, name, err)
	}
	if _, err := tx.Q().ExecContext(ctx, `INSERT INTO secrets(org_id, app, name, ciphertext, source, set_by, set_at)
		VALUES(?,?,?,?,?,?,?)
		ON CONFLICT(org_id, app, name) DO UPDATE SET
			ciphertext=excluded.ciphertext, source=excluded.source,
			set_by=excluded.set_by, set_at=excluded.set_at`,
		org, app, name, ct, source, actor, time.Now().UnixNano()); err != nil {
		return fmt.Errorf("secrets: store %s/%s/%s: %w", org, app, name, err)
	}
	_, err = v.log.In(tx).Append(ctx, audit.Entry{
		OrgID: org, Actor: actor, Action: "secret.set", Target: target(app, name),
		Data: map[string]any{"app": app, "name": name, "source": source},
	})
	if err != nil {
		return fmt.Errorf("secrets: audit set %s/%s/%s: %w", org, app, name, err)
	}
	return nil
}

// get decrypts a secret. It returns store.ErrNotFound (wrapped) if absent.
func (v *Vault) get(ctx context.Context, tx *store.Store, org, app, name string) (string, error) {
	var ct []byte
	err := tx.Q().QueryRowContext(ctx, `SELECT ciphertext FROM secrets WHERE org_id=? AND app=? AND name=?`,
		org, app, name).Scan(&ct)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("secrets: %s/%s/%s: %w", org, app, name, store.ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("secrets: load %s/%s/%s: %w", org, app, name, err)
	}
	k, err := v.dataKey(ctx, tx, org, false)
	if err != nil {
		return "", err
	}
	pt, err := open(k, ct, secretAAD(org, app, name))
	if err != nil {
		return "", fmt.Errorf("secrets: decrypt %s/%s/%s: %w", org, app, name, err)
	}
	return string(pt), nil
}

// Set stores (or rotates) a secret and audits secret.set with its name only.
func (v *Vault) Set(ctx context.Context, org, app, name, value, actor string) error {
	return v.st.Tx(ctx, func(tx *store.Store) error {
		return v.put(ctx, tx, org, app, name, value, SourceCLI, actor)
	})
}

// Delete removes a secret, if there is one, and audits secret.delete with
// its name only. It reports whether there was one.
func (v *Vault) Delete(ctx context.Context, org, app, name, actor string) (bool, error) {
	var found bool
	err := v.st.Tx(ctx, func(tx *store.Store) error {
		res, err := tx.Q().ExecContext(ctx, `DELETE FROM secrets WHERE org_id=? AND app=? AND name=?`, org, app, name)
		if err != nil {
			return fmt.Errorf("secrets: delete %s/%s/%s: %w", org, app, name, err)
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		found = true
		_, err = v.log.In(tx).Append(ctx, audit.Entry{
			OrgID: org, Actor: actor, Action: "secret.delete", Target: target(app, name),
			Data: map[string]any{"app": app, "name": name},
		})
		if err != nil {
			return fmt.Errorf("secrets: audit delete %s/%s/%s: %w", org, app, name, err)
		}
		return nil
	})
	return found, err
}

// Resolve returns a secret's value for internal use. It is not audited.
func (v *Vault) Resolve(ctx context.Context, org, app, name string) (string, error) {
	return v.get(ctx, v.st, org, app, name)
}

// Reveal returns a secret's value to a person and audits secret.reveal.
func (v *Vault) Reveal(ctx context.Context, org, app, name, actor string) (string, error) {
	var val string
	err := v.st.Tx(ctx, func(tx *store.Store) error {
		var err error
		if val, err = v.get(ctx, tx, org, app, name); err != nil {
			return err
		}
		_, err = v.log.In(tx).Append(ctx, audit.Entry{
			OrgID: org, Actor: actor, Action: "secret.reveal", Target: target(app, name),
			Data: map[string]any{"app": app, "name": name},
		})
		if err != nil {
			return fmt.Errorf("secrets: audit reveal %s/%s/%s: %w", org, app, name, err)
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return val, nil
}

// List returns an app's secrets, sorted by name, with values masked.
func (v *Vault) List(ctx context.Context, org, app string) ([]Masked, error) {
	rows, err := v.st.Q().QueryContext(ctx, `SELECT name, source, set_by, set_at FROM secrets
		WHERE org_id=? AND app=? ORDER BY name`, org, app)
	if err != nil {
		return nil, fmt.Errorf("secrets: list %s/%s: %w", org, app, err)
	}
	defer rows.Close()
	var out []Masked
	for rows.Next() {
		var m Masked
		var at int64
		if err := rows.Scan(&m.Name, &m.Source, &m.SetBy, &at); err != nil {
			return nil, fmt.Errorf("secrets: list %s/%s: %w", org, app, err)
		}
		m.SetAt = time.Unix(0, at).UTC()
		m.Display = MaskedDisplay
		out = append(out, m)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("secrets: list %s/%s: %w", org, app, err)
	}
	return out, nil
}

// Generate returns the secret's value, creating it from n random bytes
// (URL-safe base64, no padding) with Source "generated" if it does not exist.
// An existing secret is returned unchanged, so the value is stable.
// Its secret.set audit entry uses the system actor "sheerglass".
func (v *Vault) Generate(ctx context.Context, org, app, name string, n int) (string, error) {
	if n <= 0 {
		return "", fmt.Errorf("secrets: generate %s/%s/%s: byte count must be positive", org, app, name)
	}
	var val string
	err := v.st.Tx(ctx, func(tx *store.Store) error {
		existing, err := v.get(ctx, tx, org, app, name)
		if err == nil {
			val = existing
			return nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return fmt.Errorf("secrets: generate %s/%s/%s: %w", org, app, name, err)
		}
		val = base64.RawURLEncoding.EncodeToString(buf)
		return v.put(ctx, tx, org, app, name, val, SourceGenerated, generatorActor)
	})
	if err != nil {
		return "", err
	}
	return val, nil
}

// Apps lists the apps that hold at least one secret, sorted, the platform's
// included.
func (v *Vault) Apps(ctx context.Context, org string) ([]string, error) {
	rows, err := v.st.Q().QueryContext(ctx, `SELECT DISTINCT app FROM secrets WHERE org_id=? ORDER BY app`, org)
	if err != nil {
		return nil, fmt.Errorf("secrets: list apps of %s: %w", org, err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var a string
		if err := rows.Scan(&a); err != nil {
			return nil, fmt.Errorf("secrets: list apps of %s: %w", org, err)
		}
		out = append(out, a)
	}
	return out, rows.Err()
}
