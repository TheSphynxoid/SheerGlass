// Package audit is the append-only, hash-chained change log. The chain is per
// organisation: each entry's hash covers the previous entry's hash.
package audit

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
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

// Digest versions. v1 does not cover the source; v2 does.
const (
	DigestV1 = 1
	DigestV2 = 2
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

// Entry is one audit record. For entries written before digest v2 Source is
// derived from Actor when listed.
type Entry struct {
	Seq                          int64
	OrgID, Actor, Action, Target string
	Source                       string
	DigestVersion                int
	Data                         map[string]any
	At                           time.Time
	PrevHash, Hash               string
}

// Filter narrows List. Zero fields match everything. App matches the target
// app and its sub-targets (app/NAME). Newest orders by seq descending; Before,
// when positive, keeps only entries with a lower seq (a paging cursor).
type Filter struct {
	Action, Target, Actor string
	Source, App           string
	Since                 time.Time
	Limit                 int
	Newest                bool
	Before                int64
}

// Log reads and writes the audit chain.
type Log struct{ st *store.Store }

// New returns a Log over st.
func New(st *store.Store) *Log { return &Log{st: st} }

// In returns a Log bound to st, typically the tx-bound store passed to a
// store.Tx callback. Use it inside store.Tx so Append joins the transaction
// instead of waiting on it.
func (l *Log) In(st *store.Store) *Log { return &Log{st: st} }

// likeEscaper makes a value literal inside LIKE ... ESCAPE '\'.
var likeEscaper = strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)

func atString(t time.Time) string { return t.UTC().Format(time.RFC3339Nano) }

// digest computes sha256(prevHash || canonical JSON). data is the already
// canonical JSON text of the entry data; map keys are sorted by encoding/json.
func digest(version int, prev string, seq int64, org, actor, source, action, target, data string, at time.Time) (string, error) {
	m := map[string]any{
		"seq": seq, "org_id": org, "actor": actor, "action": action,
		"target": target, "data": json.RawMessage(data), "at": atString(at),
	}
	if version == DigestV2 {
		m["v"], m["source"] = DigestV2, source
	}
	b, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(prev), b...))
	return hex.EncodeToString(sum[:]), nil
}

// Append adds e to its organisation's chain, assigning Seq, At (if zero),
// PrevHash and Hash. Appends are serialised through store.Tx.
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
	e.DigestVersion = DigestV2
	err = l.st.Tx(ctx, func(tx *store.Store) error {
		e.Seq, e.PrevHash = 1, GenesisHash
		var seq int64
		var hash string
		row := tx.Q().QueryRowContext(ctx, `SELECT seq, hash FROM audit WHERE org_id=? ORDER BY seq DESC LIMIT 1`, e.OrgID)
		switch err := row.Scan(&seq, &hash); {
		case err == nil:
			e.Seq, e.PrevHash = seq+1, hash
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		h, err := digest(DigestV2, e.PrevHash, e.Seq, e.OrgID, e.Actor, e.Source, e.Action, e.Target, string(raw), e.At)
		if err != nil {
			return err
		}
		e.Hash = h
		_, err = tx.Q().ExecContext(ctx,
			`INSERT INTO audit(org_id, seq, actor, source, digest_version, action, target, data, at, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?,?)`,
			e.OrgID, e.Seq, e.Actor, e.Source, e.DigestVersion, e.Action, e.Target, string(raw), e.At.UnixNano(), e.PrevHash, e.Hash)
		return err
	})
	if err != nil {
		return Entry{}, err
	}
	return e, nil
}

// Verify walks the chain of org and returns the seq of the first entry that is
// altered, out of sequence (including a deleted one) or mislinked. A v1 entry
// with a stored source, an unknown digest version, or a v1 entry after a v2
// one (a downgrade) is reported too. 0 means intact.
// Removal of the newest entries cannot be detected without an external anchor.
func (l *Log) Verify(ctx context.Context, org string) (int64, error) {
	rows, err := l.st.Q().QueryContext(ctx,
		`SELECT seq, actor, source, digest_version, action, target, data, at, prev_hash, hash FROM audit WHERE org_id=? ORDER BY seq`, org)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	want, prev, sawV2 := int64(1), GenesisHash, false
	for rows.Next() {
		var seq, at int64
		var ver int
		var actor, source, action, target, data, ph, h string
		if err := rows.Scan(&seq, &actor, &source, &ver, &action, &target, &data, &at, &ph, &h); err != nil {
			return 0, err
		}
		if seq != want || ph != prev {
			return want, nil
		}
		if (ver != DigestV1 && ver != DigestV2) || (ver == DigestV1 && (source != "" || sawV2)) {
			return seq, nil
		}
		sawV2 = sawV2 || ver == DigestV2
		calc, err := digest(ver, prev, seq, org, actor, source, action, target, data, time.Unix(0, at))
		if err != nil || calc != h {
			return seq, nil
		}
		prev = h
		want++
	}
	return 0, rows.Err()
}

// List returns entries of org in seq order, filtered.
func (l *Log) List(ctx context.Context, org string, f Filter) ([]Entry, error) {
	q := `SELECT seq, org_id, actor, source, digest_version, action, target, data, at, prev_hash, hash FROM audit WHERE org_id=?`
	args := []any{org}
	if f.Action != "" {
		q += ` AND action=?`
		args = append(args, f.Action)
	}
	if f.Target != "" {
		q += ` AND target=?`
		args = append(args, f.Target)
	}
	if f.Actor != "" {
		q += ` AND actor=?`
		args = append(args, f.Actor)
	}
	if f.Source != "" {
		// Rows written before digest v2 store no source; theirs is derived
		// from the actor, so match on that too.
		q += ` AND (source=?`
		args = append(args, f.Source)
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
	if f.App != "" {
		q += ` AND (target=? OR target LIKE ? ESCAPE '\')`
		args = append(args, f.App, likeEscaper.Replace(f.App)+"/%")
	}
	if f.Before > 0 {
		q += ` AND seq<?`
		args = append(args, f.Before)
	}
	if !f.Since.IsZero() {
		q += ` AND at>=?`
		args = append(args, f.Since.UnixNano())
	}
	if f.Newest {
		q += ` ORDER BY seq DESC`
	} else {
		q += ` ORDER BY seq`
	}
	if f.Limit > 0 {
		q += ` LIMIT ?`
		args = append(args, f.Limit)
	}
	rows, err := l.st.Q().QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		var e Entry
		var data string
		var at int64
		if err := rows.Scan(&e.Seq, &e.OrgID, &e.Actor, &e.Source, &e.DigestVersion, &e.Action, &e.Target, &data, &at, &e.PrevHash, &e.Hash); err != nil {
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
