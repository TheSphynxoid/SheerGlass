// Package audit is the append-only, hash-chained change log. The chain is per
// organisation: each entry's hash covers the previous entry's hash.
package audit

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// GenesisHash is the PrevHash of the first entry of every organisation.
var GenesisHash = strings.Repeat("0", 64)

// Where an entry came from.
const (
	SourceCLI    = "cli"
	SourceUI     = "ui"
	SourceAgent  = "agent"
	SourceSystem = "system"
	// SourceOAuth is an agent acting under a person's OAuth grant.
	SourceOAuth = "oauth"
)

// Digest versions. v1 does not cover the source; v2 does; v3 also covers
// the app's id.
const (
	DigestV1 = 1
	DigestV2 = 2
	DigestV3 = 3
)

type sourceKey struct{}

// WithSource returns ctx carrying the source Append records.
func WithSource(ctx context.Context, source string) context.Context {
	return context.WithValue(ctx, sourceKey{}, source)
}

// SourceFrom returns the source carried by ctx, or "".
func SourceFrom(ctx context.Context) string {
	s, _ := ctx.Value(sourceKey{}).(string)
	return s
}

type agentKey struct{}

// agentInfo is who an agent's entry is attributed to besides the person.
type agentInfo struct{ clientID, clientName, grant string }

// WithAgent returns ctx carrying the client and grant Append adds to an
// entry's Data as client_id, client_name and grant: ids and names, never a
// token.
func WithAgent(ctx context.Context, clientID, clientName, grantID string) context.Context {
	return context.WithValue(ctx, agentKey{}, agentInfo{clientID, clientName, grantID})
}

// DerivedSource derives the source of an entry from its actor: owner is the
// CLI, node:<name> an agent, anything else the system.
func DerivedSource(actor string) string {
	switch {
	case actor == "owner":
		return SourceCLI
	case strings.HasPrefix(actor, "node:"):
		return SourceAgent
	}
	return SourceSystem
}

// OldReasonHidden stands for a reason recorded before v0.18.0, which may quote
// Docker or another tool.
const OldReasonHidden = "This reason was recorded before v0.18.0 and is not shown."

// oldTextKeys are the keys of an entry's data under which releases before
// v0.18.0 kept such a reason: "message" is a node's event.
var oldTextKeys = []string{"error", "message"}

// hideOldText takes what may quote Docker out of data, an entry's from before
// v0.18.0. The stored entry keeps it: Verify checks the real text.
func hideOldText(data map[string]any) {
	for _, k := range oldTextKeys {
		if v, ok := data[k]; ok && v != "" {
			data[k] = OldReasonHidden
		}
	}
}

// programForm is a program's name or path as one is written: anything else in
// its place may be a whole command line.
var programForm = regexp.MustCompile(`^[A-Za-z0-9._+/-]*[A-Za-z0-9._+-]$`)

// Program is the name of the program that argv starts, "" for one that isn't a
// plain name or path. It is all an entry tells of a command: an argument may be
// a secret, and an entry stays for good. The run itself has the whole command.
func Program(argv []string) string {
	if len(argv) == 0 || !programForm.MatchString(argv[0]) || strings.HasPrefix(argv[0], "-") {
		return ""
	}
	if name := path.Base(argv[0]); len(name) <= 64 {
		return name
	}
	return ""
}

// hideCommand puts the program in place of the whole command that the entry of
// a run has from before v0.20.0. The stored entry keeps it: Verify checks the
// real one.
func hideCommand(data map[string]any) {
	old, ok := data["command"]
	if !ok {
		return
	}
	var first []string
	if argv, ok := old.([]any); ok && len(argv) > 0 {
		if s, ok := argv[0].(string); ok {
			first = []string{s}
		}
	}
	delete(data, "command")
	data["program"] = Program(first)
}

// Entry is one audit record. For entries written before digest v2 Source is
// derived from Actor when listed.
//
// App names the app the entry is about, set by the caller ("" for an entry
// about the organisation). Append resolves it to AppID, the app's id, in
// its own transaction; AppID stays "" for an unknown app or a pseudo-app
// (a name starting with _), and on entries from before digest v3. List
// returns AppID, never App.
type Entry struct {
	Seq                          int64
	OrgID, Actor, Action, Target string
	App, AppID                   string
	Source                       string
	DigestVersion                int
	Data                         map[string]any
	At                           time.Time
	PrevHash, Hash               string
	// Unreadable says that the entry's encrypted part does not open (List):
	// Data, PrevHash and Hash are then empty, and Verify reports the entry.
	Unreadable bool
}

// Filter narrows List. Zero fields match everything. Newest orders by seq
// descending; Before, when positive, keeps only entries with a lower seq (a
// paging cursor).
//
// AppID, an app's permanent id, matches the entries about that app,
// whatever it was called when they were written: those carrying its id,
// and, from before entries carried an app id (digest version below 3, no
// app id), those whose target is the app's name now or below it
// ("<name>/..."), whose action is of no family in OrgActionFamilies, and
// written at or after the app was created, provided the app has never
// been renamed or moved (store.NamesFinal): a name it holds by a rename
// or a move was another app's when such an entry was written. A former
// name is never looked up. With AppID set, App is not read.
//
// App, without AppID, matches the entries whose target is App or below it,
// by name alone.
type Filter struct {
	Action, Target, Actor string
	Source, App, AppID    string
	Since                 time.Time
	Limit                 int
	Newest                bool
	Before                int64
}

// Log reads and writes the audit chain.
type Log struct {
	st *store.Store
	// sc, when set (With), is the handle appends write through, in its
	// transaction.
	sc *store.Scoped
}

// New returns a Log over st.
func New(st *store.Store) *Log { return &Log{st: st} }

// In returns a Log bound to st, typically the tx-bound store passed to a
// store.Tx callback. Use it inside store.Tx so Append joins the transaction
// instead of waiting on it.
func (l *Log) In(st *store.Store) *Log { return &Log{st: st} }

// With returns a Log whose appends join sc's transaction (a handle from
// sc.Tx) and write through sc: the entry must be about one of sc's apps,
// or, on a handle reaching every app, about anything in its organisation.
// The chain's head is still read across the whole organisation.
func (l *Log) With(sc *store.Scoped) *Log { return &Log{st: l.st, sc: sc} }

// likeEscaper makes a value literal inside LIKE ... ESCAPE '\'.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func atString(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// digest computes sha256(prevHash || canonical JSON). data is the already
// canonical JSON text of the entry data; map keys are sorted by encoding/json.
// v2 adds the version and the source to v1's fields, v3 the app's id.
func digest(version int, prev string, seq int64, org, actor, source, action, target, appID, data string, at time.Time) (string, error) {
	m := map[string]any{
		"seq": seq, "org_id": org, "actor": actor, "action": action,
		"target": target, "data": json.RawMessage(data), "at": atString(at),
	}
	if version >= DigestV2 {
		m["v"], m["source"] = version, source
	}
	if version >= DigestV3 {
		m["app_id"] = appID
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(prev), b...))
	return hex.EncodeToString(sum[:]), nil
}

// Append adds e to its organisation's chain, assigning Seq, At (if zero),
// AppID, PrevHash and Hash. Appends are serialised through the store's
// transaction. On a Log from With, e must be of the handle's organisation
// and the handle must reach its app (store.ErrOutOfScope otherwise).
func (l *Log) Append(ctx context.Context, e Entry) (Entry, error) {
	if e.OrgID == "" {
		return Entry{}, errors.New("audit: org_id required")
	}
	if ag, ok := ctx.Value(agentKey{}).(agentInfo); ok && ag.grant != "" {
		// A copy: the caller's map is not ours to change.
		data := make(map[string]any, len(e.Data)+3)
		for k, v := range e.Data {
			data[k] = v
		}
		data["client_id"], data["client_name"], data["grant"] = ag.clientID, ag.clientName, ag.grant
		e.Data = data
	}
	if e.Data == nil {
		e.Data = map[string]any{}
	}
	raw, err := json.Marshal(e.Data)
	if err != nil {
		return Entry{}, err
	}
	if e.At.IsZero() {
		e.At = time.Now()
	}
	e.At = time.Unix(0, e.At.UnixNano()).UTC()
	if e.Source = SourceFrom(ctx); e.Source == "" {
		e.Source = DerivedSource(e.Actor)
	}
	e.DigestVersion, e.AppID = DigestV3, ""
	// The chain is the organisation's, across every app: its head and the
	// app's id are read through a handle on every app of e's organisation.
	chain := store.NewScope(e.OrgID, store.AppSet{All: true})
	if l.sc != nil {
		if l.sc.Org() != e.OrgID {
			return Entry{}, fmt.Errorf("audit: an entry of another organisation than the handle's: %w", store.ErrOutOfScope)
		}
		err = l.sc.Tx(ctx, func(tx *store.Scoped) error {
			return appendIn(ctx, tx, tx.Rescope(chain), &e, string(raw))
		})
	} else {
		err = l.st.For(chain).Tx(ctx, func(tx *store.Scoped) error {
			return appendIn(ctx, tx, tx, &e, string(raw))
		})
	}
	if err != nil {
		return Entry{}, fmt.Errorf("audit: append %s: %w", e.Action, err)
	}
	return e, nil
}

// appendIn appends e inside a transaction: the app's id and the chain's
// head are read through chain (every app), the entry written through w
// (which refuses an app it does not reach).
func appendIn(ctx context.Context, w, chain *store.Scoped, e *Entry, raw string) error {
	if e.App != "" && !strings.HasPrefix(e.App, "_") {
		err := chain.Q().QueryRowContext(ctx, `SELECT id FROM apps WHERE org_id=@sg_org AND name=@app
			AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids)))`, sql.Named("app", e.App)).Scan(&e.AppID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	e.Seq, e.PrevHash = 1, GenesisHash
	var seq int64
	var head storedHashes
	row := chain.Q().QueryRowContext(ctx, `SELECT seq, prev_hash, hash, old_hashes_enc FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) ORDER BY seq DESC LIMIT 1`)
	switch err := row.Scan(&seq, &head.prev, &head.hash, &head.sealed); {
	case err == nil:
		e.Seq = seq + 1
		switch _, hash, err := head.open(ctx, chain, seq); {
		case err == nil:
			e.PrevHash = hash
		case unreadable(err):
			// It stops no work: the entry starts from GenesisHash again, and
			// Verify reports the head. Logged here, for a server's owner who
			// never runs it; a retried transaction can log it twice.
			log.Printf("audit: organisation %s: entry %d can't be opened, so the hash chain starts again at entry %d; sheerglass audit --verify reports it",
				e.OrgID, seq, e.Seq)
		default:
			return err
		}
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	h, err := digest(DigestV3, e.PrevHash, e.Seq, e.OrgID, e.Actor, e.Source, e.Action, e.Target, e.AppID, raw, e.At)
	if err != nil {
		return err
	}
	e.Hash = h
	key, err := store.RowKey(e.Seq)
	if err != nil {
		return err
	}
	data, err := w.Seal(ctx, "audit", "data_enc", key, []byte(raw))
	if err != nil {
		return err
	}
	// The digest has no key: in the clear, it would let anyone with the file
	// test a guess of the entry.
	hashes, err := w.Seal(ctx, "audit", "old_hashes_enc", key, store.JoinHashes(e.Hash, e.PrevHash))
	if err != nil {
		return err
	}
	_, err = w.Q().ExecContext(ctx,
		`INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, app_id, data_enc, at, prev_hash, hash, old_hashes_enc)
		VALUES (@sg_org, @seq, @actor, @source, @v, @action, @target, @app_id, @data, @at, '', '', @hashes)`,
		sql.Named("seq", e.Seq), sql.Named("actor", e.Actor), sql.Named("source", e.Source), sql.Named("v", e.DigestVersion),
		sql.Named("action", e.Action), sql.Named("target", e.Target), sql.Named("app_id", e.AppID), sql.Named("data", data),
		sql.Named("at", e.At.UnixNano()), sql.Named("hashes", hashes))
	return err
}

// storedHashes is an entry's hash columns as stored: the plain ones are empty
// and sealed (old_hashes_enc) holds both.
type storedHashes struct {
	prev, hash string
	sealed     []byte // scanned by open, so that a damaged one is the entry's fault
}

// errHashes is an entry whose hashes are not sealed: whoever can write to the
// file could make such ones.
var errHashes = fmt.Errorf("audit: the entry's hashes are not as they were stored: %w", atrest.ErrCannotOpen)

func (h storedHashes) open(ctx context.Context, sc *store.Scoped, seq int64) (prev, hash string, err error) {
	if h.sealed == nil || h.prev != "" || h.hash != "" {
		return "", "", errHashes
	}
	b, err := openCell(ctx, sc, "old_hashes_enc", seq, h.sealed)
	if err != nil {
		return "", "", err
	}
	if hash, prev = store.SplitHashes(b); hash == "" {
		return "", "", errHashes
	}
	return prev, hash, nil
}

// openCell opens raw, the entry seq's value of column.
func openCell(ctx context.Context, sc *store.Scoped, column string, seq int64, raw []byte) ([]byte, error) {
	row, err := store.RowKey(seq)
	if err != nil {
		return nil, err
	}
	var v atrest.Sealed
	if raw != nil {
		if err := v.Scan(raw); errors.Is(err, atrest.ErrNewerVersion) {
			return nil, fmt.Errorf("audit: entry %d: %w", seq, err)
		} else if err != nil {
			return nil, fmt.Errorf("audit: entry %d: %w: %w", seq, atrest.ErrCannotOpen, err)
		}
	}
	return sc.Unseal(ctx, "audit", column, row, v)
}

// unreadable reports an entry that is stored and can't be opened, as against
// a database that can't be read now.
func unreadable(err error) bool {
	return errors.Is(err, atrest.ErrCannotOpen) || errors.Is(err, atrest.ErrNewerVersion)
}

// Verify walks the chain of the handle's organisation and returns the seq
// of the first entry that is altered, out of sequence (including a deleted
// one), mislinked, or whose encrypted data or hashes don't open (also one
// moved from another entry). Also reported: an unknown digest version; an entry of
// a lower version than one before it (a downgrade); a v1 entry with a
// stored source; and an entry before v3 with an app id, which its digest
// does not cover. 0 means intact. The walk needs the whole chain: a handle
// that does not reach every app is refused (store.ErrOutOfScope).
// Removal of the newest entries cannot be detected without an external anchor.
func (l *Log) Verify(ctx context.Context, sc *store.Scoped) (int64, error) {
	if !sc.AppSet().All {
		return 0, fmt.Errorf("audit: verify walks the whole chain: %w", store.ErrOutOfScope)
	}
	org := sc.Org()
	rows, err := sc.Q().QueryContext(ctx,
		`SELECT seq, actor, source, digest_version, action, target, app_id, data_enc, at, prev_hash, hash, old_hashes_enc FROM audit
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) ORDER BY seq`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	want, prev, top := int64(1), GenesisHash, DigestV1
	for rows.Next() {
		var seq, at int64
		var ver int
		var actor, source, action, target, appID string
		var sealed []byte
		var hashes storedHashes
		if err := rows.Scan(&seq, &actor, &source, &ver, &action, &target, &appID, &sealed, &at, &hashes.prev, &hashes.hash, &hashes.sealed); err != nil {
			return 0, err
		}
		if seq != want {
			return want, nil
		}
		ph, h, err := hashes.open(ctx, sc, seq)
		if unreadable(err) || err == nil && ph != prev {
			return seq, nil
		}
		if err != nil {
			return 0, err
		}
		data, err := openCell(ctx, sc, "data_enc", seq, sealed)
		if unreadable(err) {
			return seq, nil
		}
		if err != nil {
			return 0, err
		}
		switch {
		case ver < DigestV1 || ver > DigestV3, ver < top,
			ver == DigestV1 && source != "", ver < DigestV3 && appID != "":
			return seq, nil
		}
		top = ver
		calc, err := digest(ver, prev, seq, org, actor, source, action, target, appID, string(data), time.Unix(0, at))
		if err != nil || calc != h {
			return seq, nil
		}
		prev = h
		want++
	}
	return 0, rows.Err()
}

// RenameAction is the action of an app's rename; its data's "from" is the
// app's former name and "to" its new one. Nothing reads former names from
// it: an app's history is found by its id.
const RenameAction = "app.rename"

// List returns the entries of the handle's organisation, filtered, in seq
// order. A handle on every app lists every entry. A handle on some apps
// lists the entries about them: those carrying one of their ids, and,
// from before entries carried an app id (digest version below 3), those
// legacyMatch attributes to one of them (by the name it holds now, never
// a former one). Entries about the organisation never show on it: after
// the upgrade they carry no app id, and before it they are told apart by
// their action's family. An entry whose encrypted part doesn't open is
// listed too, with Unreadable set. One from before v0.18.0 has OldReasonHidden
// for its reason.
func (l *Log) List(ctx context.Context, sc *store.Scoped, f Filter) ([]Entry, error) {
	before, err := l.st.OldTextBefore(ctx)
	if err != nil {
		return nil, err
	}
	q, args := f.where()
	out, err := listRows(ctx, sc, before, `SELECT `+entryCols+` FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))`+q, args, f)
	if err != nil || sc.AppSet().All {
		return out, err
	}
	old, err := legacy(ctx, sc, before, f)
	if err != nil || len(old) == 0 {
		return out, err
	}
	out = append(out, old...)
	slices.SortFunc(out, func(a, b Entry) int {
		if f.Newest {
			return cmp.Compare(b.Seq, a.Seq)
		}
		return cmp.Compare(a.Seq, b.Seq)
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// Has reports whether the log of the handle's organisation has an entry with
// action that the handle reaches. It opens none.
func (l *Log) Has(ctx context.Context, sc *store.Scoped, action string) (bool, error) {
	var ok bool
	err := sc.Q().QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND action=@action)`, sql.Named("action", action)).Scan(&ok)
	return ok, err
}

// OrgActionFamilies are the families of the organisation's own actions
// (the part of an action before its first dot, or the whole action, as
// "signin"). Their targets are org slugs, accounts, tokens, nodes, hosts,
// keys and ids, which can equal an app's name, but such an entry is never
// an app's: an entry from before app ids is matched to an app by name only
// when its action is in none of these families.
var OrgActionFamilies = []string{
	"account", "approval", "auth", "cleanup", "dns", "host", "invite", "keys", "member", "node", "notify", "oauth", "operator",
	"org", "platform", "ps", "recovery_key", "session", "settings", "signin", "token", "tunnel", "ui", "upgrade",
}

// legacyMatch is the condition, on an audit row, that it is from before
// app ids and about one of the apps whose ids are in the JSON array bound
// to @<ids>: its action is of no family in the JSON array bound to
// @<families> (OrgActionFamilies); its target is the app's name now, or
// below it; the app was created at or before the entry; and the app has
// never been renamed or moved, so it held that name when the entry was
// written. Every v3 entry had its app resolved when it was written, so a
// v3 entry with no app id is the organisation's, never an app's. The apps
// are read through the statement's handle (its markers).
func legacyMatch(ids, families string) string {
	return `(audit.app_id = '' AND audit.digest_version < 3
		AND NOT EXISTS (SELECT 1 FROM json_each(@` + families + `) o
			WHERE audit.action = o.value OR substr(audit.action, 1, length(o.value) + 1) = o.value || '.')
		AND EXISTS (SELECT 1 FROM apps a WHERE a.org_id=@sg_org
			AND (@sg_all OR a.id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND a.id IN (SELECT value FROM json_each(@` + ids + `))
			AND a.names <> '` + store.NamesFinal + `' AND a.created_at <= audit.at
			AND (audit.target = a.name OR substr(audit.target, 1, length(a.name) + 1) = a.name || '/')))`
}

// legacy lists, for a handle on some apps, the entries from before app
// ids about its apps (legacyMatch). Those older rows carry no app, so the
// handle's own predicate cannot select them; they are read through a
// handle on every app of its organisation, restricted to them and to the
// apps the caller's handle gives.
func legacy(ctx context.Context, sc *store.Scoped, before time.Time, f Filter) ([]Entry, error) {
	ids, err := appIDs(ctx, sc)
	if err != nil || len(ids) == 0 {
		return nil, err
	}
	ib, err := json.Marshal(ids)
	if err != nil {
		return nil, err
	}
	fb, err := json.Marshal(OrgActionFamilies)
	if err != nil {
		return nil, err
	}
	q, args := f.where()
	every := sc.Rescope(store.NewScope(sc.Org(), store.AppSet{All: true}))
	return listRows(ctx, every, before, `SELECT `+entryCols+` FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND `+legacyMatch("ids", "families")+q,
		append(args, sql.Named("ids", string(ib)), sql.Named("families", string(fb))), f)
}

// appIDs are the ids of the handle's apps.
func appIDs(ctx context.Context, sc *store.Scoped) ([]string, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT id FROM apps WHERE org_id=@sg_org
		AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

const entryCols = `seq, org_id, actor, source, digest_version, action, target, app_id, data_enc, at, prev_hash, hash, old_hashes_enc`

// where is f's conditions, appended to a WHERE, and the ORDER BY and
// LIMIT, with their named arguments.
func (f Filter) where() (string, []any) {
	var q string
	var args []any
	if f.Action != "" {
		q += ` AND action=@f_action`
		args = append(args, sql.Named("f_action", f.Action))
	}
	if f.Target != "" {
		q += ` AND target=@f_target`
		args = append(args, sql.Named("f_target", f.Target))
	}
	if f.Actor != "" {
		q += ` AND actor=@f_actor`
		args = append(args, sql.Named("f_actor", f.Actor))
	}
	if f.Source != "" {
		// Rows written before digest v2 store no source; theirs is derived
		// from the actor, so match on that too.
		q += ` AND (source=@f_source`
		args = append(args, sql.Named("f_source", f.Source))
		switch f.Source {
		case SourceCLI:
			q += ` OR (source='' AND actor='owner')`
		case SourceAgent:
			q += ` OR (source='' AND actor LIKE 'node:%')`
		case SourceSystem:
			q += ` OR (source='' AND actor<>'owner' AND actor NOT LIKE 'node:%')`
		}
		q += `)`
	}
	switch {
	case f.AppID != "":
		ib, _ := json.Marshal([]string{f.AppID})
		fb, _ := json.Marshal(OrgActionFamilies)
		q += ` AND (app_id=@f_app_id OR ` + legacyMatch("f_app_ids", "f_families") + `)`
		args = append(args, sql.Named("f_app_id", f.AppID), sql.Named("f_app_ids", string(ib)), sql.Named("f_families", string(fb)))
	case f.App != "":
		q += ` AND (target=@f_app OR target LIKE @f_app_below ESCAPE '\')`
		args = append(args, sql.Named("f_app", f.App), sql.Named("f_app_below", likeEscaper.Replace(f.App)+"/%"))
	}
	if f.Before > 0 {
		q += ` AND seq<@f_before`
		args = append(args, sql.Named("f_before", f.Before))
	}
	if !f.Since.IsZero() {
		q += ` AND at>=@f_since`
		args = append(args, sql.Named("f_since", f.Since.UnixNano()))
	}
	if f.Newest {
		q += ` ORDER BY seq DESC`
	} else {
		q += ` ORDER BY seq`
	}
	if f.Limit > 0 {
		q += ` LIMIT @f_limit`
		args = append(args, sql.Named("f_limit", f.Limit))
	}
	return q, args
}

// listRows runs q, a SELECT of entryCols, through sc. The reason of an entry
// from before before is hidden, and so is every command.
func listRows(ctx context.Context, sc *store.Scoped, before time.Time, q string, args []any, f Filter) ([]Entry, error) {
	rows, err := sc.Q().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var sealed []byte
		var hashes storedHashes
		var at int64
		if err := rows.Scan(&e.Seq, &e.OrgID, &e.Actor, &e.Source, &e.DigestVersion, &e.Action, &e.Target, &e.AppID,
			&sealed, &at, &hashes.prev, &hashes.hash, &hashes.sealed); err != nil {
			return nil, err
		}
		prev, hash, err := hashes.open(ctx, sc, e.Seq)
		var data []byte
		if err == nil {
			data, err = openCell(ctx, sc, "data_enc", e.Seq, sealed)
		}
		switch {
		case err == nil:
			e.PrevHash, e.Hash = prev, hash
			if err := json.Unmarshal(data, &e.Data); err != nil {
				return nil, err
			}
		case unreadable(err):
			e.Unreadable = true
		default:
			return nil, err
		}
		e.At = time.Unix(0, at).UTC()
		if e.At.Before(before) {
			hideOldText(e.Data)
		}
		hideCommand(e.Data)
		if e.Source == "" {
			e.Source = DerivedSource(e.Actor)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
