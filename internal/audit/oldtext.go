package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// oldTexts says which entries are from before v0.18.0, and so may quote Docker
// or another tool in their reason (hideOldText).
//
// The time kept in the database says it, but that time, and an entry's own, are
// numbers that anybody who can write the database can change. So until the log
// is sealed, every entry from before v0.20.0 counts as old, and the seal of the platform's log has, encrypted, the
// number of the last such entry of each log: an entry's content is encrypted
// for its number, and can't be given another.
type oldTexts struct {
	all    bool             // the seal can't be read: every reason counts as old
	unsure bool             // no seal yet: only an entry of digest v4 whose hash is right is new
	to     map[string]int64 // by organisation
	before time.Time
	// fits reports whether an entry of digest v4 has the hash of its text.
	// Without the organisation's key nobody can make one.
	fits func(ctx context.Context, e Entry, data, prev, hash string) (bool, error)
}

func (o oldTexts) has(e Entry, fits bool) bool {
	return o.all || o.unsure && !fits || e.Seq <= o.to[e.OrgID] || e.At.Before(o.before)
}

func (l *Log) oldTexts(ctx context.Context) (oldTexts, error) {
	before, err := l.st.OldTextBefore(ctx)
	if err != nil {
		return oldTexts{}, err
	}
	out := oldTexts{before: before, fits: l.fits}
	_, sealed, err := l.st.AuditPeriod(ctx, 0)
	if err != nil {
		return oldTexts{}, err
	}
	if !sealed {
		// Never signed, unless somebody took the signatures out.
		out.all, out.unsure = l.signer != nil && l.neverSigned() != nil, l.signer != nil
		return out, nil
	}
	out.to, out.all, err = l.sealedOldTexts(ctx)
	return out, err
}

func (l *Log) fits(ctx context.Context, e Entry, data, prev, hash string) (bool, error) {
	salt, err := l.salt(ctx, e.OrgID, e.Seq)
	if err != nil {
		return false, err
	}
	text, err := entryText(e.DigestVersion, e.Seq, e.OrgID, e.Actor, e.Source, e.Action, e.Target, e.AppID, data, e.At)
	return err == nil && linkHash(prev, contentHash(salt, text)) == hash, nil
}

// sealedOldTexts is what the platform log's newest readable seal has, and
// whether there is none. It is remembered: no later seal says anything else.
func (l *Log) sealedOldTexts(ctx context.Context) (to map[string]int64, missing bool, err error) {
	l.state.mu.Lock()
	to = l.state.oldTo
	l.state.mu.Unlock()
	if to != nil {
		return to, false, nil
	}
	sc := l.whole(platformLog)
	rows, err := sc.Q().QueryContext(ctx, `SELECT seq, data_enc FROM audit WHERE org_id=@sg_org
		AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND action=@action AND typeof(seq)='integer' ORDER BY seq DESC`,
		sql.Named("action", SealAction))
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for rows.Next() {
		var seq int64
		var sealed []byte
		if err := rows.Scan(&seq, &sealed); err != nil {
			return nil, false, err
		}
		b, err := openCell(ctx, sc, "data_enc", seq, sealed)
		if unreadable(err) {
			continue
		}
		if err != nil {
			return nil, false, err
		}
		var s seal
		if json.Unmarshal(b, &s) == nil && s.OldText != nil {
			l.state.mu.Lock()
			l.state.oldTo = s.OldText
			l.state.mu.Unlock()
			return s.OldText, false, nil
		}
	}
	return nil, true, rows.Err()
}

// findOldTexts is oldTexts.to for a seal that is about to be written: what the
// last one had, else what the entries say now.
//
// For a first seal, an entry that doesn't check out counts as old with every one
// before it: its time may have been changed. bad is the last one of each log.
func (l *Log) findOldTexts(ctx context.Context, kind string, logs []store.AuditLogEnd, bad func(org string) int64) (map[string]int64, error) {
	if kind != kindFirst {
		to, missing, err := l.sealedOldTexts(ctx)
		if err != nil || !missing {
			return to, err
		}
	}
	before, err := l.st.OldTextBefore(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string]int64{}
	for _, e := range logs {
		if e.Org == "" {
			continue
		}
		// Once something may have been changed, every entry from before v0.20.0
		// counts as old.
		cond, arg := `at<@x`, before.UnixNano()
		if kind != kindFirst {
			cond, arg = `digest_version<@x`, DigestV4
		}
		var n sql.NullInt64
		if err := l.whole(e.Org).Q().QueryRowContext(ctx, `SELECT MAX(seq) FROM audit WHERE org_id=@sg_org
			AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND seq<=@to AND `+cond, sql.Named("to", e.Seq), sql.Named("x", arg)).Scan(&n); err != nil {
			return nil, err
		}
		if last := max(n.Int64, min(bad(e.Org), e.Seq)); last > 0 {
			out[e.Org] = last
		}
	}
	return out, nil
}
