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
	"slices"
	"strings"
	"time"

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
type agentInfo struct{ clientID, clientName, grant, label, mode string }

// WithAgent returns ctx carrying the client, the access (grant), its label
// and its mode, which Append adds to an entry's Data as client_id,
// client_name, grant, agent_label and mode: ids, names and a mode, never a
// token.
func WithAgent(ctx context.Context, clientID, clientName, grantID, label, mode string) context.Context {
	return context.WithValue(ctx, agentKey{}, agentInfo{clientID, clientName, grantID, label, mode})
}

type agentEnvKey struct{}

// WithAgentEnvHint returns ctx marking a person's request as sent from what
// looks like an agent's environment (the CLI found one and said so): Append
// adds "agent_env": "suspected" to the entry's Data. The caller sets it for
// a person's request only, never an agent's or an integration's.
func WithAgentEnvHint(ctx context.Context) context.Context {
	return context.WithValue(ctx, agentEnvKey{}, true)
}

type proposalKey struct{}

type proposalInfo struct {
	id     string
	action int
}

// WithProposal returns ctx marking the request as action (its 1-based
// number) of the agent proposal id, which the server's worker runs:
// Append adds proposal_id and action to every entry's Data.
func WithProposal(ctx context.Context, id string, action int) context.Context {
	return context.WithValue(ctx, proposalKey{}, proposalInfo{id, action})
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
		data := make(map[string]any, len(e.Data)+5)
		for k, v := range e.Data {
			data[k] = v
		}
		data["client_id"], data["client_name"], data["grant"] = ag.clientID, ag.clientName, ag.grant
		data["agent_label"], data["mode"] = ag.label, ag.mode
		e.Data = data
	}
	if pr, ok := ctx.Value(proposalKey{}).(proposalInfo); ok && pr.id != "" {
		data := make(map[string]any, len(e.Data)+2)
		for k, v := range e.Data {
			data[k] = v
		}
		data["proposal_id"], data["action"] = pr.id, pr.action
		e.Data = data
	}
	if hint, _ := ctx.Value(agentEnvKey{}).(bool); hint {
		data := make(map[string]any, len(e.Data)+1)
		for k, v := range e.Data {
			data[k] = v
		}
		data["agent_env"] = "suspected"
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
	var hash string
	row := chain.Q().QueryRowContext(ctx, `SELECT seq, hash FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) ORDER BY seq DESC LIMIT 1`)
	switch err := row.Scan(&seq, &hash); {
	case err == nil:
		e.Seq, e.PrevHash = seq+1, hash
	case !errors.Is(err, sql.ErrNoRows):
		return err
	}
	h, err := digest(DigestV3, e.PrevHash, e.Seq, e.OrgID, e.Actor, e.Source, e.Action, e.Target, e.AppID, raw, e.At)
	if err != nil {
		return err
	}
	e.Hash = h
	_, err = w.Q().ExecContext(ctx,
		`INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, app_id, data, at, prev_hash, hash)
		VALUES (@sg_org, @seq, @actor, @source, @v, @action, @target, @app_id, @data, @at, @prev, @hash)`,
		sql.Named("seq", e.Seq), sql.Named("actor", e.Actor), sql.Named("source", e.Source), sql.Named("v", e.DigestVersion),
		sql.Named("action", e.Action), sql.Named("target", e.Target), sql.Named("app_id", e.AppID), sql.Named("data", raw),
		sql.Named("at", e.At.UnixNano()), sql.Named("prev", e.PrevHash), sql.Named("hash", e.Hash))
	return err
}

// Verify walks the chain of the handle's organisation and returns the seq
// of the first entry that is altered, out of sequence (including a deleted
// one) or mislinked. Also reported: an unknown digest version; an entry of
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
		`SELECT seq, actor, source, digest_version, action, target, app_id, data, at, prev_hash, hash FROM audit
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) ORDER BY seq`)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	want, prev, top := int64(1), GenesisHash, DigestV1
	for rows.Next() {
		var seq, at int64
		var ver int
		var actor, source, action, target, appID, data, ph, h string
		if err := rows.Scan(&seq, &actor, &source, &ver, &action, &target, &appID, &data, &at, &ph, &h); err != nil {
			return 0, err
		}
		if seq != want || ph != prev {
			return want, nil
		}
		switch {
		case ver < DigestV1 || ver > DigestV3, ver < top,
			ver == DigestV1 && source != "", ver < DigestV3 && appID != "":
			return seq, nil
		}
		top = ver
		calc, err := digest(ver, prev, seq, org, actor, source, action, target, appID, data, time.Unix(0, at))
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
// their action's family.
func (l *Log) List(ctx context.Context, sc *store.Scoped, f Filter) ([]Entry, error) {
	q, args := f.where()
	out, err := listRows(ctx, sc, `SELECT `+entryCols+` FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))`+q, args, f)
	if err != nil || sc.AppSet().All {
		return out, err
	}
	old, err := legacy(ctx, sc, f)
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

// OrgActionFamilies are the families of the organisation's own actions
// (the part of an action before its first dot, or the whole action, as
// "signin"). Their targets are org slugs, accounts, tokens, nodes, hosts,
// keys and ids, which can equal an app's name, but such an entry is never
// an app's: an entry from before app ids is matched to an app by name only
// when its action is in none of these families.
var OrgActionFamilies = []string{
	"account", "agent", "approval", "auth", "dns", "host", "invite", "member", "node", "oauth", "operator",
	"org", "platform", "ps", "recovery_key", "settings", "signin", "token", "tunnel", "ui", "upgrade",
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
func legacy(ctx context.Context, sc *store.Scoped, f Filter) ([]Entry, error) {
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
	return listRows(ctx, every, `SELECT `+entryCols+` FROM audit WHERE org_id=@sg_org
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

const entryCols = `seq, org_id, actor, source, digest_version, action, target, app_id, data, at, prev_hash, hash`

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

// listRows runs q, a SELECT of entryCols, through sc.
func listRows(ctx context.Context, sc *store.Scoped, q string, args []any, f Filter) ([]Entry, error) {
	rows, err := sc.Q().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var data string
		var at int64
		if err := rows.Scan(&e.Seq, &e.OrgID, &e.Actor, &e.Source, &e.DigestVersion, &e.Action, &e.Target, &e.AppID,
			&data, &at, &e.PrevHash, &e.Hash); err != nil {
			return nil, err
		}
		e.At = time.Unix(0, at).UTC()
		if e.Source == "" {
			e.Source = DerivedSource(e.Actor)
		}
		if err := json.Unmarshal([]byte(data), &e.Data); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
