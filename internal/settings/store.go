package settings

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/jsonin"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// PlatformApp is the vault app that holds secret settings, under each
// entry's VaultName.
const PlatformApp = "_platform"

// Audit actions of the settings store.
const (
	ActionChange   = "settings.change"
	ActionImported = "settings.imported"
	// ActionRecoveryKeyConfirm is the audit action of SaveReadOnly for the
	// recovery key's confirmation.
	ActionRecoveryKeyConfirm = "recovery_key.confirm"
)

// Errors of a refused save. Each is wrapped with the keys or groups at fault.
// Every error of a save refused for its values (as opposed to a store
// failure) also matches ErrInvalid; its message names keys, never a secret
// value.
var (
	ErrInvalid  = errors.New("invalid settings")
	ErrGroups   = errors.New("one save may change only one group")
	ErrReadOnly = errors.New("read-only")
	ErrSetOnly  = errors.New("set-only")
)

// Row is a stored setting.
type Row struct {
	Value     json.RawMessage
	UpdatedAt time.Time
	UpdatedBy string
	// Err is why the value can't be opened (store.IsUnreadable): Value is
	// then nil. Saving the setting again replaces it.
	Err error
	// stored is the value as the row holds it: for backup.targets, without
	// the repositories' passwords, which Value has back in place.
	stored json.RawMessage
	// Loose: the row holds the value in a form a save now refuses, and
	// Value and stored are it as it is read (Snapshot.Loose).
	Loose bool
}

// Change is one key a save changes. Old and New are nil when the key is
// unset (its default); for a secret both are always nil.
type Change struct {
	Key      string
	Old, New json.RawMessage
	Secret   bool
	// Unread: there was a value, which can't be opened. Old is nil.
	Unread bool
}

// Store keeps each org's settings in the settings table and its secret
// settings in the vault (app PlatformApp). It never stores a secret value
// in the table.
//
// Every method takes a handle on the organisation (store.Scoped), never an
// organisation name: the rows it reads and writes are the handle's. The
// handle must reach every app, since the secret settings live under the
// pseudo-app PlatformApp, which an app-scoped handle never reaches
// (store.ErrOutOfScope).
//
// Saves are serialised per org by a lock in the Store. Commit takes it;
// Save takes it and also publishes the result to a Holder (and runs the
// caller's apply step) before releasing it, so two concurrent saves can
// never leave the holder on the older snapshot. Every writer that
// publishes to a Holder must go through Save.
type Store struct {
	vault *secrets.Vault
	log   *audit.Log

	mu    sync.Mutex
	locks map[string]*sync.Mutex
}

// NewStore returns a Store writing secret settings to vault and audit
// entries to log. Its transactions are the handles' own (sc.Tx): a handle
// already in a transaction joins it.
func NewStore(vault *secrets.Vault, log *audit.Log) *Store {
	return &Store{vault: vault, log: log, locks: map[string]*sync.Mutex{}}
}

// lock takes org's save lock and returns its release.
func (s *Store) lock(org string) func() {
	s.mu.Lock()
	m := s.locks[org]
	if m == nil {
		m = &sync.Mutex{}
		s.locks[org] = m
	}
	s.mu.Unlock()
	m.Lock()
	return m.Unlock
}

// Load returns org's snapshot and its stored rows, by key. Secret settings
// have no row; the snapshot says whether they are set. A value that can't be
// opened is an error: never the default in its place (Repairing).
func (s *Store) Load(ctx context.Context, sc *store.Scoped) (*Snapshot, map[string]Row, error) {
	snap, rows, err := s.Repairing(ctx, sc)
	if err != nil {
		return nil, nil, err
	}
	if len(snap.Unread) > 0 {
		k := snap.Unread[slices.IndexFunc(snap.Unread, func(k string) bool { return rows[k].Err != nil })]
		return nil, nil, fmt.Errorf("settings: read %s of org %q: %w", k, sc.Org(), rows[k].Err)
	}
	return snap, rows, nil
}

// Repairing is Load for what repairs a damaged setting: the settings that
// can't be opened are at their default in the snapshot and named in its Unread
// (every stored one, when the rest doesn't fit together without them).
// Only a comparison that takes them for unknown may use it.
func (s *Store) Repairing(ctx context.Context, sc *store.Scoped) (*Snapshot, map[string]Row, error) {
	rows, err := readRows(ctx, sc, s.vault)
	if err != nil {
		return nil, nil, err
	}
	set, err := secretsSet(ctx, sc, s.vault)
	if err != nil {
		return nil, nil, err
	}
	values, unread := readable(rows)
	snap, err := build(values, set, looseKeys(rows, nil))
	if snap != nil {
		snap.Loose = looseKeys(rows, nil)
	}
	if err != nil && len(unread) > 0 {
		// What is left does not fit together without them.
		unread = sortedKeys(rows)
		snap, err = Build(nil, set)
	}
	if snap != nil {
		snap.Unread = unread
	}
	if err != nil {
		return nil, nil, fmt.Errorf("settings: stored settings of org %q: %w", sc.Org(), err)
	}
	return snap, rows, nil
}

// looseKeys are the keys of rows read loosely (Row.Loose), but those of
// saved, which a save replaces.
func looseKeys(rows map[string]Row, saved map[string]json.RawMessage) []string {
	var out []string
	for _, k := range sortedKeys(rows) {
		if _, ok := saved[k]; rows[k].Loose && !ok {
			out = append(out, k)
		}
	}
	return out
}

// readable splits rows into the values that can be read and the keys of those
// that can't.
func readable(rows map[string]Row) (values map[string]json.RawMessage, unread []string) {
	values = make(map[string]json.RawMessage, len(rows))
	for _, k := range sortedKeys(rows) {
		if rows[k].Err != nil {
			unread = append(unread, k)
		} else {
			values[k] = rows[k].Value
		}
	}
	return values, unread
}

// Snapshot returns the handle's organisation's snapshot as stored. A
// Holder's load function calls it with a handle on the org it loads.
func (s *Store) Snapshot(ctx context.Context, sc *store.Scoped) (*Snapshot, error) {
	snap, _, err := s.Load(ctx, sc)
	return snap, err
}

// Propose validates a save of values (setting key to JSON; null resets a
// key to its default) and returns the snapshot and changes it would make,
// writing nothing.
func (s *Store) Propose(ctx context.Context, sc *store.Scoped, values map[string]json.RawMessage) (*Snapshot, []Change, error) {
	p, err := plan(ctx, sc, s.vault, values, false)
	if err != nil {
		return nil, nil, err
	}
	return p.snap, p.changes, nil
}

// Commit validates and saves values in one transaction: the rows, the vault
// writes for secret keys and one settings.change audit entry (whose source
// comes from ctx). A secret key also gets the vault's own secret.set entry,
// which names the secret only. All keys must belong to one group (else
// ErrGroups); a ReadOnly key is refused (ErrReadOnly), and so is null for a
// secret key (ErrSetOnly). A save that changes nothing writes nothing. On
// any error nothing is written.
//
// Commit does not publish the snapshot: a caller holding a Holder uses Save.
func (s *Store) Commit(ctx context.Context, actor string, sc *store.Scoped, values map[string]json.RawMessage) (*Snapshot, []Change, error) {
	defer s.lock(sc.Org())()
	return s.commit(ctx, actor, sc, values)
}

// Save is Commit followed, under the same per-org lock, by h.Set(org, snap)
// (when h is not nil) and then(old, snap, changes) (when then is not nil).
// old is the snapshot the save replaces, read under the lock before the
// commit (from h, or from the store when h is nil), so then always sees
// the predecessor of snap, never an older one. It is how a settings save
// reaches the running server (SaveSettings in the api package):
//
//	snap, changes, err := store.Save(ctx, actor, sc, values, holder,
//		func(old, snap *settings.Snapshot, changes []settings.Change) {
//			// apply once per group, from old to snap: recompose,
//			// reschedule, reconnect; record effects and warnings in
//			// variables of the caller.
//		})
//
// Because commit, swap and apply run under one lock, concurrent saves of an
// org publish their snapshots in commit order and the holder always ends on
// what the database holds. A dry run uses Propose and takes no lock. then
// must not save settings of the same org (it would deadlock). Neither the
// swap nor then runs when the commit fails or changes nothing, or while other
// settings can't be read (snap.Unread): what was saved takes effect with them.
func (s *Store) Save(ctx context.Context, actor string, sc *store.Scoped, values map[string]json.RawMessage,
	h *Holder, then func(old, snap *Snapshot, changes []Change)) (*Snapshot, []Change, error) {
	return s.SaveChecked(ctx, actor, sc, values, h, nil, then)
}

// SaveChecked is Save with check (when not nil) run under the lock on old,
// the snapshot the save replaces, before the commit: a check that depends
// on the current settings cannot be raced by another save of org. When
// check fails nothing is written and its error is returned as it is. check
// must not save settings of the same org.
func (s *Store) SaveChecked(ctx context.Context, actor string, sc *store.Scoped, values map[string]json.RawMessage,
	h *Holder, check func(old *Snapshot) error, then func(old, snap *Snapshot, changes []Change)) (*Snapshot, []Change, error) {
	org := sc.Org()
	defer s.lock(org)()
	var old *Snapshot
	var err error
	if h != nil {
		old, err = h.For(ctx, org)
	} else {
		old, err = s.Snapshot(ctx, sc)
	}
	if store.IsUnreadable(err) {
		// This save may be the one that repairs it.
		old, _, err = s.Repairing(ctx, sc)
	}
	if err != nil {
		return nil, nil, err
	}
	if check != nil {
		if err := check(old); err != nil {
			return nil, nil, err
		}
	}
	snap, changes, err := s.commit(ctx, actor, sc, values)
	if err != nil {
		return nil, nil, err
	}
	if len(changes) == 0 || len(snap.Unread) > 0 {
		return snap, changes, nil // with others still unreadable, nothing can take effect
	}
	if h != nil {
		h.Set(org, snap)
	}
	if then != nil {
		then(old, snap, changes)
	}
	return snap, changes, nil
}

// SaveReadOnly is the one write path of a ReadOnly key: it stores value for
// key, which must be ReadOnly, in one transaction with one audit entry named
// auditAction (not settings.change), and, under the same per-org lock Save takes,
// swaps the snapshot into h (when not nil). It does not touch the apply
// state of the key's group. A value the key already holds changes nothing:
// no write, no audit entry, no swap, and changed is false. Errors name the
// key, never a secret value.
func (s *Store) SaveReadOnly(ctx context.Context, actor string, sc *store.Scoped, key string, value json.RawMessage, auditAction string, h *Holder) (snap *Snapshot, changed bool, err error) {
	e, ok := Lookup(key)
	switch {
	case !ok:
		return nil, false, invalid(fmt.Errorf("settings: %s: unknown setting", key))
	case !e.ReadOnly:
		return nil, false, invalid(fmt.Errorf("settings: %s: is not read-only; save it with a settings save", key))
	case auditAction == "":
		return nil, false, errors.New("settings: a read-only save needs an audit action")
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, value); err != nil {
		return nil, false, invalid(fmt.Errorf("%s: not valid JSON", key))
	}
	org := sc.Org()
	defer s.lock(org)()
	err = sc.Tx(ctx, func(in *store.Scoped) error {
		changed = false
		rows, err := readRows(ctx, in, s.vault)
		if err != nil {
			return err
		}
		set, err := secretsSet(ctx, in, s.vault)
		if err != nil {
			return err
		}
		values, unread := readable(rows)
		if len(unread) > 0 && !slices.Equal(unread, []string{key}) {
			return fmt.Errorf("settings: read %s of org %q: %w", unread[0], org, rows[unread[0]].Err)
		}
		var old json.RawMessage
		if r, ok := rows[key]; ok {
			old = r.Value
		}
		values[key] = compact.Bytes()
		if snap, err = build(values, set, looseKeys(rows, map[string]json.RawMessage{key: nil})); err != nil {
			return invalid(err)
		}
		snap.Loose = looseKeys(rows, map[string]json.RawMessage{key: nil})
		if sameJSON(old, compact.Bytes()) && !rows[key].Loose {
			return nil
		}
		changed = true
		if err := putRow(ctx, in, key, compact.String(), time.Now().UnixNano(), actor); err != nil {
			return fmt.Errorf("settings: save %s: %w", key, err)
		}
		_, err = s.log.With(in).Append(ctx, audit.Entry{
			OrgID: org, Actor: actor, Action: auditAction, Target: key,
			Data: map[string]any{"key": key, "old": jsonOrNull(old), "new": json.RawMessage(compact.Bytes())},
		})
		if err != nil {
			return fmt.Errorf("settings: audit %s: %w", auditAction, err)
		}
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	if changed && h != nil {
		h.Set(org, snap)
	}
	return snap, changed, nil
}

// actionText is how a refusal names e's own action.
func actionText(e Entry) string {
	if e.Action == "" {
		return "its own action"
	}
	return "`" + e.Action + "`"
}

func (s *Store) commit(ctx context.Context, actor string, sc *store.Scoped, values map[string]json.RawMessage) (*Snapshot, []Change, error) {
	org := sc.Org()
	var p *saveplan
	err := sc.Tx(ctx, func(in *store.Scoped) error {
		var err error
		if p, err = plan(ctx, in, s.vault, values, false); err != nil {
			return err
		}
		if len(p.changes) == 0 {
			return nil
		}
		logged, err := write(ctx, in, s.vault, actor, p)
		if err != nil {
			return err
		}
		_, err = s.log.With(in).Append(ctx, audit.Entry{
			OrgID: org, Actor: actor, Action: ActionChange, Target: string(p.group),
			Data: map[string]any{"group": string(p.group), "changes": logged},
		})
		if err != nil {
			return fmt.Errorf("settings: audit the %s save: %w", p.group, err)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return p.snap, p.changes, nil
}

// write stores p's changes through sc (a handle in the save's
// transaction): rows, resets and vault writes. It returns the changes as an
// audit entry lists them.
func write(ctx context.Context, sc *store.Scoped, v *secrets.Vault, actor string, p *saveplan) ([]map[string]any, error) {
	now := time.Now().UnixNano()
	logged := make([]map[string]any, 0, len(p.changes))
	for _, c := range p.changes {
		e, _ := Lookup(c.Key)
		switch {
		case c.Secret:
			if err := v.Set(ctx, sc, PlatformApp, e.VaultName, p.secrets[c.Key], actor); err != nil {
				return nil, fmt.Errorf("settings: save %s to the vault: %w", c.Key, err)
			}
			logged = append(logged, map[string]any{"key": c.Key, "secret": true})
			continue
		case c.New == nil:
			if c.Key == "backup.targets" {
				if _, err := splitTargets(ctx, sc, v, actor, nil, p.stored[c.Key]); err != nil {
					return nil, err
				}
			}
			if _, err := sc.Q().ExecContext(ctx, `DELETE FROM settings WHERE org_id=@sg_org AND key=@key`,
				sql.Named("key", c.Key)); err != nil {
				return nil, fmt.Errorf("settings: reset %s: %w", c.Key, err)
			}
		default:
			value := []byte(c.New)
			if c.Key == "backup.targets" {
				// The repositories' passwords go into the vault.
				var err error
				if value, err = splitTargets(ctx, sc, v, actor, c.New, p.stored[c.Key]); err != nil {
					return nil, err
				}
			}
			if err := putRow(ctx, sc, c.Key, string(value), now, actor); err != nil {
				return nil, fmt.Errorf("settings: save %s: %w", c.Key, err)
			}
		}
		// Repository passwords in backup targets are logged masked. An
		// operator's value (Entry.OperatorValue) is not logged here at all:
		// the organisation's members read this log. The caller writes it
		// to the platform log (SaveSettings in the api package).
		l := map[string]any{"key": c.Key, "old": jsonOrNull(Mask(c.Key, c.Old)), "new": jsonOrNull(Mask(c.Key, c.New))}
		if e.OperatorValue {
			l = map[string]any{"key": c.Key, "operator_value": true}
		}
		if c.Unread {
			l["old_unreadable"] = true
		}
		logged = append(logged, l)
	}
	return logged, nil
}

// putRow stores value for key in the handle's organisation, through sc (a
// handle in a transaction, so the update and the insert are one write).
// A handle refuses an upsert, so it updates the row and inserts it when
// there was none.
func putRow(ctx context.Context, sc *store.Scoped, key, value string, at int64, by string) error {
	row, err := store.RowKey(key)
	if err != nil {
		return err
	}
	sealed, err := sc.Seal(ctx, "settings", "value_enc", row, []byte(value))
	if err != nil {
		return err
	}
	res, err := sc.Q().ExecContext(ctx, `UPDATE settings SET value_enc=@value, updated_at=@at, updated_by=@by
		WHERE org_id=@sg_org AND key=@key`,
		sql.Named("value", sealed), sql.Named("at", at), sql.Named("by", by), sql.Named("key", key))
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n > 0 {
		return err
	}
	_, err = sc.Q().ExecContext(ctx, `INSERT INTO settings(org_id, key, value_enc, updated_at, updated_by)
		VALUES(@sg_org, @key, @value, @at, @by)`,
		sql.Named("key", key), sql.Named("value", sealed), sql.Named("at", at), sql.Named("by", by))
	return err
}

// Empty reports whether the handle's organisation has no stored setting rows. It is not a marker
// of anything: resetting every key, or setting only secret keys, leaves the
// table empty. The YAML import (Import) gates on Imported, never on
// Empty.
func (s *Store) Empty(ctx context.Context, sc *store.Scoped) (bool, error) {
	var n int
	if err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM settings WHERE org_id=@sg_org`).Scan(&n); err != nil {
		return false, fmt.Errorf("settings: count rows of org %q: %w", sc.Org(), err)
	}
	return n == 0, nil
}

// Imported reports whether the handle's organisation's audit log holds a
// settings.imported entry: the durable marker that the YAML import has run
// for it. A damaged entry counts.
func (s *Store) Imported(ctx context.Context, sc *store.Scoped) (bool, error) {
	done, err := s.log.Has(ctx, sc, ActionImported)
	if err != nil {
		return false, fmt.Errorf("settings: read the import marker of org %q: %w", sc.Org(), err)
	}
	return done, nil
}

// saveplan is a validated save.
type saveplan struct {
	group   Group
	snap    *Snapshot
	changes []Change
	secrets map[string]string          // setting key to value, for secret keys
	stored  map[string]json.RawMessage // the rows as they hold the values now
}

// invalidError marks a save refused for its values: it matches ErrInvalid
// and keeps its message.
type invalidError struct{ err error }

func (e invalidError) Error() string   { return e.err.Error() }
func (e invalidError) Unwrap() []error { return []error{e.err, ErrInvalid} }

func invalid(err error) error {
	if err == nil {
		return nil
	}
	return invalidError{err}
}

// plan validates values against the stored settings of the handle's
// organisation, read through sc and v. Errors name keys, never a
// secret value; those about the values match ErrInvalid. Only the import
// (multiGroup) may span groups; its plan's group is meaningless.
func plan(ctx context.Context, sc *store.Scoped, v *secrets.Vault, values map[string]json.RawMessage, multiGroup bool) (*saveplan, error) {
	if len(values) == 0 {
		return nil, invalid(errors.New("settings: nothing to save"))
	}
	keys := sortedKeys(values)
	var errs []error
	groups := map[Group]bool{}
	for _, k := range keys {
		e, ok := Lookup(k)
		if !ok {
			errs = append(errs, fmt.Errorf("settings: %s: unknown setting", k))
			continue
		}
		groups[e.Group] = true
	}
	if err := errors.Join(errs...); err != nil {
		return nil, invalid(err)
	}
	if len(groups) > 1 && !multiGroup {
		var titles []string
		for _, g := range Groups() {
			if groups[g] {
				titles = append(titles, g.Title())
			}
		}
		return nil, invalid(fmt.Errorf("settings: %w; these keys are in %s", ErrGroups, joinAnd(titles)))
	}
	// Registry order, so changes and audit entries read like the page.
	slices.SortFunc(keys, func(a, b string) int { return index[a] - index[b] })
	for _, k := range keys {
		e, _ := Lookup(k)
		switch {
		case holdsNUL(values[k]):
			// Some reach a node (a backup repository, the tunnel's token),
			// which gives no value with one to a process; none means one.
			errs = append(errs, fmt.Errorf("settings: %s: the value holds a NUL byte, which no setting takes", k))
		case e.ReadOnly:
			errs = append(errs, fmt.Errorf("settings: %s: %w: it is changed by %s, not by a save", k, ErrReadOnly, actionText(e)))
		case e.Secret && isNull(values[k]):
			errs = append(errs, fmt.Errorf("settings: %s: %w: a secret can be replaced but not cleared", k, ErrSetOnly))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, invalid(err)
	}

	rows, err := readRows(ctx, sc, v)
	if err != nil {
		return nil, err
	}
	set, err := secretsSet(ctx, sc, v)
	if err != nil {
		return nil, err
	}
	merged, unread := readable(rows)
	unread = slices.DeleteFunc(unread, func(k string) bool { _, saved := values[k]; return saved })
	p := &saveplan{secrets: map[string]string{}, stored: map[string]json.RawMessage{}}
	for k, r := range rows {
		p.stored[k] = r.stored
	}
	newVals := map[string]json.RawMessage{}
	for _, k := range keys {
		e, _ := Lookup(k)
		p.group = e.Group
		r := values[k]
		if k == "backup.targets" && !isNull(r) {
			// Read as the checks read it before anything reads it as a
			// map: "repo" and "REPO" would be two keys there and one to a
			// check (jsonin).
			if err := jsonin.Check(r, reflect.TypeFor[[]config.TargetConf]()); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", k, err))
				continue
			}
			// The views show repository passwords masked; a value sent
			// back that way keeps the stored passwords.
			u, err := unmaskTargets(r, rows[k].Value)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			r = u
		}
		switch {
		case e.Secret:
			merged[k] = r // validated by Build, never kept
		case isNull(r):
			delete(merged, k)
		default:
			var buf bytes.Buffer
			if err := json.Compact(&buf, r); err != nil {
				errs = append(errs, fmt.Errorf("%s: not valid JSON", k))
				continue
			}
			merged[k] = buf.Bytes()
			newVals[k] = buf.Bytes()
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, invalid(err)
	}
	if p.snap, err = build(merged, set, looseKeys(rows, values)); err != nil {
		if len(unread) > 0 {
			err = fmt.Errorf("%w (%s can't be read: save it again too, in the same save if it is of this group)", err, joinAnd(unread))
		}
		return nil, invalid(err)
	}
	if err := p.snap.saveCheck(values); err != nil {
		return nil, invalid(err)
	}
	p.snap.Unread = unread
	p.snap.Loose = looseKeys(rows, values)
	for _, k := range keys {
		e, _ := Lookup(k)
		if e.Secret {
			var val string
			if err := json.Unmarshal(values[k], &val); err != nil {
				return nil, invalid(fmt.Errorf("%s: must be a string", k))
			}
			p.secrets[k] = val
			p.changes = append(p.changes, Change{Key: k, Secret: true})
			continue
		}
		old, damaged := rows[k].Value, rows[k].Err != nil
		// A value stored loosely is written anew, also when it reads the same.
		if !damaged && !rows[k].Loose && sameJSON(old, newVals[k]) {
			continue
		}
		p.changes = append(p.changes, Change{Key: k, Old: old, New: newVals[k], Unread: damaged})
	}
	return p, nil
}

// holdsNUL reports whether the JSON value v holds a NUL byte in a string or
// an object's key, however it is written (\u0000).
func holdsNUL(v json.RawMessage) bool {
	if !bytes.Contains(v, []byte(`\u0000`)) && bytes.IndexByte(v, 0) < 0 {
		return false
	}
	var x any
	if json.Unmarshal(v, &x) != nil {
		return bytes.IndexByte(v, 0) >= 0 // the validators name the bad shape
	}
	var walk func(any) bool
	walk = func(x any) bool {
		switch x := x.(type) {
		case string:
			return strings.IndexByte(x, 0) >= 0
		case []any:
			return slices.ContainsFunc(x, walk)
		case map[string]any:
			for k, v := range x {
				if strings.IndexByte(k, 0) >= 0 || walk(v) {
					return true
				}
			}
		}
		return false
	}
	return walk(x)
}

// readRows returns the stored rows of the handle's organisation. Rows of
// keys no longer in the registry, and any secret key, are skipped. One that
// can't be opened is there with its Err.
func readRows(ctx context.Context, sc *store.Scoped, vault *secrets.Vault) (map[string]Row, error) {
	org := sc.Org()
	rs, err := sc.Q().QueryContext(ctx, `SELECT key, value_enc, updated_at, updated_by FROM settings WHERE org_id=@sg_org`)
	if err != nil {
		return nil, fmt.Errorf("settings: read org %q: %w", org, err)
	}
	defer rs.Close()
	out := map[string]Row{}
	for rs.Next() {
		var k string
		var sealed atrest.Sealed
		var at int64
		var r Row
		if err := rs.Scan(&k, &sealed, &at, &r.UpdatedBy); err != nil {
			return nil, fmt.Errorf("settings: read org %q: %w", org, err)
		}
		e, ok := Lookup(k)
		if !ok || e.Secret {
			continue
		}
		row, err := store.RowKey(k)
		if err != nil {
			return nil, fmt.Errorf("settings: read org %q: %w", org, err)
		}
		v, err := sc.Unseal(ctx, "settings", "value_enc", row, sealed)
		if store.IsUnreadable(err) {
			v, r.Err = nil, err
		} else if err != nil {
			return nil, fmt.Errorf("settings: read %s of org %q: %w", k, org, err)
		}
		if r.Err == nil && e.stored != nil {
			// One reading of it, for every reader below and after.
			v, r.Loose = e.stored(v)
		}
		r.Value, r.stored = json.RawMessage(v), json.RawMessage(v)
		if k == "backup.targets" && r.Err == nil {
			// The repositories' passwords, back from the vault.
			joined, err := joinTargets(ctx, sc, vault, v)
			if errors.Is(err, store.ErrNotFound) || errors.Is(err, secrets.ErrDecrypt) {
				r.Value, r.Err = nil, err
			} else if err != nil {
				return nil, fmt.Errorf("settings: read %s of org %q: %w", k, org, err)
			} else {
				r.Value = joined
				// Read as it is used, with its passwords: what the stored
				// form alone doesn't show (repo_password_secret is
				// SheerGlass's own) is judged on it.
				r.Loose = r.Loose || e.laxOnly(joined)
			}
		}
		r.UpdatedAt = time.Unix(0, at).UTC()
		out[k] = r
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("settings: read org %q: %w", org, err)
	}
	return out, nil
}

// secretsSet says, by setting key, which secret settings the handle's
// organisation has in the vault, read through sc. They live under the
// pseudo-app PlatformApp, which only an all-apps handle reaches.
func secretsSet(ctx context.Context, sc *store.Scoped, v *secrets.Vault) (map[string]bool, error) {
	ms, err := v.List(ctx, sc, PlatformApp)
	if err != nil {
		return nil, fmt.Errorf("settings: list secret settings of org %q: %w", sc.Org(), err)
	}
	names := map[string]bool{}
	for _, m := range ms {
		names[m.Name] = true
	}
	set := map[string]bool{}
	for _, e := range registry {
		if e.Secret && names[e.VaultName] {
			set[e.Key] = true
		}
	}
	return set, nil
}

// sameJSON reports whether a and b (nil meaning unset) hold the same value.
func sameJSON(a, b json.RawMessage) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	if bytes.Equal(a, b) {
		return true
	}
	var x, y any
	if json.Unmarshal(a, &x) != nil || json.Unmarshal(b, &y) != nil {
		return false
	}
	cx, err1 := json.Marshal(x)
	cy, err2 := json.Marshal(y)
	return err1 == nil && err2 == nil && bytes.Equal(cx, cy)
}

func jsonOrNull(r json.RawMessage) json.RawMessage {
	if r == nil {
		return json.RawMessage("null")
	}
	return r
}

// joinAnd joins words as "a, b and c".
func joinAnd(ws []string) string {
	if len(ws) <= 1 {
		return strings.Join(ws, "")
	}
	return strings.Join(ws[:len(ws)-1], ", ") + " and " + ws[len(ws)-1]
}
