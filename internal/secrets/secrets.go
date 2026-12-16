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
	"strings"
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

// Vault encrypts, stores and reveals secrets. It holds no store: every
// method takes the scoped handle (store.Scoped) it works through, and a
// caller's transaction is the handle it passes (from sc.Tx).
type Vault struct {
	// log appends through the handle, in its transaction (log.With(tx)),
	// so a record and its audit entry commit together.
	log    *audit.Log
	master []byte
}

// New returns a Vault auditing to log, using master to wrap data keys.
func New(log *audit.Log, master []byte) *Vault {
	return &Vault{log: log, master: append([]byte(nil), master...)}
}

func dataKeyAAD(org string) []byte { return []byte("sheerglass:datakey:" + org) }

func secretAAD(org, app, name string) []byte { return []byte(org + "/" + app + "/" + name) }

func target(app, name string) string { return app + "/" + name }

// inScope refuses, with store.ErrOutOfScope, an app outside the handle's
// apps: a pseudo-app (a name starting with _) is reached only through an
// all-apps handle.
func inScope(sc *store.Scoped, app, name string) error {
	if err := sc.CheckApp(app); err != nil {
		return fmt.Errorf("secrets: %s/%s/%s: %w", sc.Org(), app, name, err)
	}
	return nil
}

// dataKey returns the handle's organisation's data key, creating and
// storing it if create is set. Must be called inside a transaction when
// create is true. secret_data_keys is the organisation's alone: any handle
// on it reaches the key, and the key alone reveals nothing.
func (v *Vault) dataKey(ctx context.Context, sc *store.Scoped, create bool) ([]byte, error) {
	org := sc.Org()
	var wrapped []byte
	err := sc.Q().QueryRowContext(ctx, `SELECT wrapped FROM secret_data_keys WHERE org_id=@sg_org`).Scan(&wrapped)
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
	if _, err := sc.Q().ExecContext(ctx, `INSERT INTO secret_data_keys(org_id, wrapped, created_at) VALUES(@sg_org, @wrapped, @at)`,
		sql.Named("wrapped", wrapped), sql.Named("at", time.Now().UnixNano())); err != nil {
		return nil, fmt.Errorf("secrets: store data key for org %q: %w", org, err)
	}
	return k, nil
}

// audit appends e, about app, to the handle's organisation's chain inside
// the handle's transaction (tx is a handle sc.Tx gave), through the handle.
func (v *Vault) audit(ctx context.Context, tx *store.Scoped, app string, e audit.Entry) error {
	if to, ok := ctx.Value(auditToKey{}).(auditTo); ok {
		e.OrgID, e.App = to.org, app
		_, err := to.log.Append(ctx, e)
		return err
	}
	e.OrgID, e.App = tx.Org(), app
	_, err := v.log.With(tx).Append(ctx, e)
	return err
}

type auditToKey struct{}

type auditTo struct {
	log *audit.Log
	org string
}

// AuditTo returns ctx in which the vault's entries (secret.set,
// secret.delete, secret.reveal) go to org's log through l, in place of
// the log of the handle's organisation. l must join the write's
// transaction (audit.Log.In with the transaction's store), so the secret
// and its entry still commit together. It is for secrets kept in one
// organisation's vault on behalf of another log's owner: the box's
// notification channels, the operators', kept in the default
// organisation and audited in the platform log, which its members do not
// read.
func AuditTo(ctx context.Context, l *audit.Log, org string) context.Context {
	return context.WithValue(ctx, auditToKey{}, auditTo{log: l, org: org})
}

// put writes a secret through tx, a handle in a transaction, and audits it.
func (v *Vault) put(ctx context.Context, tx *store.Scoped, app, name, value, source, actor string) error {
	org := tx.Org()
	k, err := v.dataKey(ctx, tx, true)
	if err != nil {
		return err
	}
	ct, err := seal(k, []byte(value), secretAAD(org, app, name))
	if err != nil {
		return fmt.Errorf("secrets: encrypt %s/%s/%s: %w", org, app, name, err)
	}
	at := time.Now().UnixNano()
	res, err := tx.Q().ExecContext(ctx, `UPDATE secrets SET ciphertext=@ct, source=@source, set_by=@by, set_at=@at
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND name=@name`,
		sql.Named("ct", ct), sql.Named("source", source), sql.Named("by", actor), sql.Named("at", at),
		sql.Named("app", app), sql.Named("name", name))
	if err != nil {
		return fmt.Errorf("secrets: store %s/%s/%s: %w", org, app, name, err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("secrets: store %s/%s/%s: %w", org, app, name, err)
	}
	if n == 0 {
		if _, err := tx.Q().ExecContext(ctx, `INSERT INTO secrets(org_id, app, name, ciphertext, source, set_by, set_at)
			VALUES(@sg_org, @app, @name, @ct, @source, @by, @at)`,
			sql.Named("app", app), sql.Named("name", name), sql.Named("ct", ct),
			sql.Named("source", source), sql.Named("by", actor), sql.Named("at", at)); err != nil {
			return fmt.Errorf("secrets: store %s/%s/%s: %w", org, app, name, err)
		}
	}
	err = v.audit(ctx, tx, app, audit.Entry{
		Actor: actor, Action: "secret.set", Target: target(app, name),
		Data: map[string]any{"app": app, "name": name, "source": source},
	})
	if err != nil {
		return fmt.Errorf("secrets: audit set %s/%s/%s: %w", org, app, name, err)
	}
	return nil
}

// get decrypts a secret. It returns store.ErrNotFound (wrapped) if absent.
func (v *Vault) get(ctx context.Context, sc *store.Scoped, app, name string) (string, error) {
	org := sc.Org()
	var ct []byte
	err := sc.Q().QueryRowContext(ctx, `SELECT ciphertext FROM secrets
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND name=@name`,
		sql.Named("app", app), sql.Named("name", name)).Scan(&ct)
	if errors.Is(err, sql.ErrNoRows) {
		return "", fmt.Errorf("secrets: %s/%s/%s: %w", org, app, name, store.ErrNotFound)
	}
	if err != nil {
		return "", fmt.Errorf("secrets: load %s/%s/%s: %w", org, app, name, err)
	}
	k, err := v.dataKey(ctx, sc, false)
	if err != nil {
		return "", err
	}
	pt, err := open(k, ct, secretAAD(org, app, name))
	if err != nil {
		return "", fmt.Errorf("secrets: decrypt %s/%s/%s: %w", org, app, name, err)
	}
	return string(pt), nil
}

// Set stores (or rotates) a secret and audits secret.set with its name
// only. Through a handle from sc.Tx it joins that transaction.
func (v *Vault) Set(ctx context.Context, sc *store.Scoped, app, name, value, actor string) error {
	if err := inScope(sc, app, name); err != nil {
		return err
	}
	return sc.Tx(ctx, func(tx *store.Scoped) error {
		return v.put(ctx, tx, app, name, value, SourceCLI, actor)
	})
}

// Delete removes a secret, if there is one, and audits secret.delete with
// its name only. It reports whether there was one.
func (v *Vault) Delete(ctx context.Context, sc *store.Scoped, app, name, actor string) (bool, error) {
	if err := inScope(sc, app, name); err != nil {
		return false, err
	}
	org := sc.Org()
	var found bool
	err := sc.Tx(ctx, func(tx *store.Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `DELETE FROM secrets
			WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app AND name=@name`,
			sql.Named("app", app), sql.Named("name", name))
		if err != nil {
			return fmt.Errorf("secrets: delete %s/%s/%s: %w", org, app, name, err)
		}
		n, err := res.RowsAffected()
		if err != nil || n == 0 {
			return err
		}
		found = true
		err = v.audit(ctx, tx, app, audit.Entry{
			Actor: actor, Action: "secret.delete", Target: target(app, name),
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
func (v *Vault) Resolve(ctx context.Context, sc *store.Scoped, app, name string) (string, error) {
	if err := inScope(sc, app, name); err != nil {
		return "", err
	}
	return v.get(ctx, sc, app, name)
}

// Reveal returns a secret's value to a person and audits secret.reveal.
func (v *Vault) Reveal(ctx context.Context, sc *store.Scoped, app, name, actor string) (string, error) {
	if err := inScope(sc, app, name); err != nil {
		return "", err
	}
	org := sc.Org()
	var val string
	err := sc.Tx(ctx, func(tx *store.Scoped) error {
		var err error
		if val, err = v.get(ctx, tx, app, name); err != nil {
			return err
		}
		err = v.audit(ctx, tx, app, audit.Entry{
			Actor: actor, Action: "secret.reveal", Target: target(app, name),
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
func (v *Vault) List(ctx context.Context, sc *store.Scoped, app string) ([]Masked, error) {
	org := sc.Org()
	if err := sc.CheckApp(app); err != nil {
		return nil, fmt.Errorf("secrets: list %s/%s: %w", org, app, err)
	}
	rows, err := sc.Q().QueryContext(ctx, `SELECT name, source, set_by, set_at FROM secrets
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app ORDER BY name`,
		sql.Named("app", app))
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
func (v *Vault) Generate(ctx context.Context, sc *store.Scoped, app, name string, n int) (string, error) {
	org := sc.Org()
	if n <= 0 {
		return "", fmt.Errorf("secrets: generate %s/%s/%s: byte count must be positive", org, app, name)
	}
	if err := inScope(sc, app, name); err != nil {
		return "", err
	}
	var val string
	err := sc.Tx(ctx, func(tx *store.Scoped) error {
		existing, err := v.get(ctx, tx, app, name)
		if err == nil {
			val = existing
			return nil
		}
		if !errors.Is(err, store.ErrNotFound) {
			return err
		}
		// Only for an app that is there: one made for an app removed
		// meanwhile would wait under its name for the next app of it.
		if !strings.HasPrefix(app, "_") {
			if _, err := tx.AppIDByName(ctx, app); err != nil {
				return fmt.Errorf("secrets: generate %s/%s/%s: the app: %w", org, app, name, err)
			}
		}
		buf := make([]byte, n)
		if _, err := io.ReadFull(rand.Reader, buf); err != nil {
			return fmt.Errorf("secrets: generate %s/%s/%s: %w", org, app, name, err)
		}
		val = base64.RawURLEncoding.EncodeToString(buf)
		return v.put(ctx, tx, app, name, val, SourceGenerated, generatorActor)
	})
	if err != nil {
		return "", err
	}
	return val, nil
}

// Apps lists, sorted, the handle's apps that hold at least one secret. The
// pseudo-apps (the platform's, names starting with _) are listed only to an
// all-apps handle.
func (v *Vault) Apps(ctx context.Context, sc *store.Scoped) ([]string, error) {
	org := sc.Org()
	rows, err := sc.Q().QueryContext(ctx, `SELECT DISTINCT app FROM secrets
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) ORDER BY app`)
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

// Rehome moves every secret of from's app to to's newName, re-encrypting
// each with to's data key (made if missing) and its new AAD
// (<to's org>/<newName>/<name>), keeping its source, set_by and set_at, and
// deletes the source rows. It returns the names moved, sorted, and audits
// nothing.
//
// It is store.RehomeApp's SecretsRehomer, and only that call reaches it
// usefully: RehomeApp gives it two all-apps handles bound to one
// transaction, after the app's rows are at their new home, and checks that
// every secret moved. Rehome refuses to run before that (an app newName in
// to, none called app in from), so it cannot move the secrets without the
// rows. A pseudo-app (the platform's _platform and _accounts: the settings'
// and the box's own secrets) is refused with store.ErrOutOfScope, as is a
// handle on some apps only. Values are never in an error: a secret that
// does not decrypt is named, with ErrDecrypt.
func (v *Vault) Rehome(ctx context.Context, from, to *store.Scoped, app, newName string) ([]string, error) {
	src, dst := from.Org(), to.Org()
	if app == "" || newName == "" || strings.HasPrefix(app, "_") || strings.HasPrefix(newName, "_") {
		return nil, fmt.Errorf("secrets: rehome %s/%s to %s/%s: a pseudo-app is not an app: %w", src, app, dst, newName, store.ErrOutOfScope)
	}
	if !from.AppSet().All || !to.AppSet().All {
		return nil, fmt.Errorf("secrets: rehome %s/%s to %s/%s: needs handles on every app: %w", src, app, dst, newName, store.ErrOutOfScope)
	}
	if src == dst && app == newName {
		return nil, fmt.Errorf("secrets: rehome %s/%s: the app is already there", src, app)
	}
	// The rows go first (store.RehomeApp): the app is to's newName now, and
	// from has no app called app.
	if _, err := to.AppIDByName(ctx, newName); err != nil {
		return nil, fmt.Errorf("secrets: rehome %s/%s to %s/%s: the app is not there yet (store.RehomeApp moves it, then its secrets): %w",
			src, app, dst, newName, err)
	}
	switch _, err := from.AppIDByName(ctx, app); {
	case err == nil:
		return nil, fmt.Errorf("secrets: rehome %s/%s to %s/%s: the app is still %s/%s (store.RehomeApp moves it, then its secrets)",
			src, app, dst, newName, src, app)
	case !errors.Is(err, store.ErrNotFound):
		return nil, fmt.Errorf("secrets: rehome %s/%s to %s/%s: %w", src, app, dst, newName, err)
	}

	type row struct {
		name, source, by string
		at               int64
		ct               []byte
	}
	rows, err := from.Q().QueryContext(ctx, `SELECT name, ciphertext, source, set_by, set_at FROM secrets
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app ORDER BY name`,
		sql.Named("app", app))
	if err != nil {
		return nil, fmt.Errorf("secrets: rehome %s/%s: load: %w", src, app, err)
	}
	var all []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.name, &r.ct, &r.source, &r.by, &r.at); err != nil {
			rows.Close()
			return nil, fmt.Errorf("secrets: rehome %s/%s: load: %w", src, app, err)
		}
		all = append(all, r)
	}
	if err := rows.Close(); err != nil {
		return nil, fmt.Errorf("secrets: rehome %s/%s: load: %w", src, app, err)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("secrets: rehome %s/%s: load: %w", src, app, err)
	}
	if len(all) == 0 {
		return nil, nil
	}

	srcKey, err := v.dataKey(ctx, from, false)
	if err != nil {
		return nil, err
	}
	defer clear(srcKey)
	dstKey, err := v.dataKey(ctx, to, true)
	if err != nil {
		return nil, err
	}
	defer clear(dstKey)
	names := make([]string, 0, len(all))
	for _, r := range all {
		// One plaintext at a time, as bytes, wiped once sealed again.
		pt, err := open(srcKey, r.ct, secretAAD(src, app, r.name))
		if err != nil {
			return nil, fmt.Errorf("secrets: rehome: decrypt %s/%s/%s: %w", src, app, r.name, err)
		}
		ct, err := seal(dstKey, pt, secretAAD(dst, newName, r.name))
		clear(pt)
		if err != nil {
			return nil, fmt.Errorf("secrets: rehome: encrypt %s/%s/%s: %w", dst, newName, r.name, err)
		}
		if _, err := to.Q().ExecContext(ctx, `INSERT INTO secrets(org_id, app, name, ciphertext, source, set_by, set_at)
			VALUES(@sg_org, @app, @name, @ct, @source, @by, @at)`,
			sql.Named("app", newName), sql.Named("name", r.name), sql.Named("ct", ct),
			sql.Named("source", r.source), sql.Named("by", r.by), sql.Named("at", r.at)); err != nil {
			return nil, fmt.Errorf("secrets: rehome: store %s/%s/%s: %w", dst, newName, r.name, err)
		}
		names = append(names, r.name)
	}
	res, err := from.Q().ExecContext(ctx, `DELETE FROM secrets
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps))) AND app=@app`,
		sql.Named("app", app))
	if err != nil {
		return nil, fmt.Errorf("secrets: rehome %s/%s: delete: %w", src, app, err)
	}
	if n, err := res.RowsAffected(); err != nil || n != int64(len(all)) {
		return nil, fmt.Errorf("secrets: rehome %s/%s: deleted %d of %d secrets: %v", src, app, n, len(all), err)
	}
	return names, nil
}

// Source is the vault bound to a handle, for a resolver that names the
// organisation with each secret (resolve.SecretSource).
type Source struct {
	v  *Vault
	sc *store.Scoped
}

// Source returns the vault bound to sc.
func (v *Vault) Source(sc *store.Scoped) Source { return Source{v: v, sc: sc} }

// Resolve resolves a secret through the bound handle. An organisation other
// than the handle's is store.ErrOutOfScope.
func (s Source) Resolve(ctx context.Context, org, app, name string) (string, error) {
	if s.v == nil || s.sc == nil || org != s.sc.Org() {
		return "", fmt.Errorf("secrets: %s/%s/%s: %w", org, app, name, store.ErrOutOfScope)
	}
	return s.v.Resolve(ctx, s.sc, app, name)
}

// Orgs is the vault reached by organisation, for SheerGlass's own parts
// that name the organisation with each secret (the managed-Postgres
// driver, the Cloudflare token reader): each call goes through the handle
// open returns for that organisation.
type Orgs struct {
	v    *Vault
	open func(org string) *store.Scoped
}

// Orgs returns the vault reached through open.
func (v *Vault) Orgs(open func(org string) *store.Scoped) Orgs { return Orgs{v: v, open: open} }

// Resolve is Vault.Resolve through org's handle.
func (o Orgs) Resolve(ctx context.Context, org, app, name string) (string, error) {
	return o.v.Resolve(ctx, o.open(org), app, name)
}

// Generate is Vault.Generate through org's handle.
func (o Orgs) Generate(ctx context.Context, org, app, name string, n int) (string, error) {
	return o.v.Generate(ctx, o.open(org), app, name, n)
}
