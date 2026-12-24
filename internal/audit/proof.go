package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Proof shows that a log continues a head somebody saw: what each entry since
// adds to the hash. Whoever remembers the head computes the rest (Continues),
// and takes nothing from the server's word.
type Proof struct {
	LogID, Org string // LogID is "" until the log is signed
	// After is where Links begin: the number asked for, or the first entry a
	// proof can begin after, if that is later. Start is that entry's hash, for
	// who remembers none yet; "" when the log doesn't have it.
	After int64
	Start string
	Links []ProofLink
	// Seq and Hash are the newest entry's.
	Seq  int64
	Hash string
	// SignsAt is, while LogID is "", about when the first key is made; zero
	// when this process doesn't know.
	SignsAt time.Time
}

// ProofLink is one entry of a Proof. Salt and Entry, the exact text that was
// hashed, are there if they were asked for: with them the reader checks the
// entry itself. Content is "" for an entry that can't be opened.
type ProofLink struct {
	Link
	Salt, Entry string
}

// Proof is the proof for the entries after after in sc's log, at most limit of
// them. after beyond the newest entry gives the newest one and no links. It
// needs the whole log (store.ErrOutOfScope).
//
// No proof begins before the first entry of digest v4, and neither that entry's
// content hash nor its salt is ever given: its hash covers the last one without
// a salt, so with either a guess of a hidden text could be tested.
func (l *Log) Proof(ctx context.Context, sc *store.Scoped, after int64, limit int, entries bool) (Proof, error) {
	if !sc.AppSet().All {
		return Proof{}, fmt.Errorf("audit: a proof covers the whole log: %w", store.ErrOutOfScope)
	}
	out := Proof{Org: sc.Org(), After: max(after, 0)}
	state, err := l.st.AuditState(ctx)
	if err != nil {
		return Proof{}, err
	}
	for i := len(state.Periods) - 1; i >= 0; i-- {
		if p := state.Periods[i]; p.Kind != kindNext {
			out.LogID = logID(p.PublicKey)
			break
		}
	}
	if out.LogID == "" {
		l.state.mu.Lock()
		out.SignsAt = l.state.signsAt
		l.state.mu.Unlock()
	}
	for _, e := range state.Logs {
		if e.Org == sc.Org() {
			out.Seq = e.Seq
		}
	}
	if out.Seq == 0 {
		out.After, out.Start = 0, GenesisHash
		return out, nil
	}
	if out.Hash, err = saltedHash(ctx, sc, out.Seq); err != nil {
		return Proof{}, err
	}
	if out.After == 0 {
		// The first salted entry after older ones, if there are any.
		var old sql.NullInt64
		if err := sc.Q().QueryRowContext(ctx, `SELECT MAX(seq) FROM audit WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND seq<=@to AND digest_version<4`, sql.Named("to", out.Seq)).Scan(&old); err != nil {
			return Proof{}, err
		}
		if old.Int64 > 0 {
			out.After = min(old.Int64+1, out.Seq)
		}
	}
	if out.Start, err = saltedHash(ctx, sc, out.After); err != nil {
		return Proof{}, err
	}
	for at := out.After; len(out.Links) < limit; {
		es, err := batch(ctx, sc, at, out.Seq)
		if err != nil {
			return Proof{}, err
		}
		for _, e := range es {
			if e.version < DigestV4 || e.hashes.sealed != nil {
				// An entry with no salt, or the first after one: the proof
				// begins again after it.
				out.After, out.Links = e.seq, nil
				if out.Start, err = saltedHash(ctx, sc, e.seq); err != nil {
					return Proof{}, err
				}
			} else if len(out.Links) < limit {
				k, err := l.proofLink(ctx, sc, e, entries)
				if err != nil {
					return Proof{}, err
				}
				out.Links = append(out.Links, k)
			}
			at = e.seq
		}
		if len(es) < walkBatch {
			break
		}
	}
	return out, nil
}

// HashAt is the hash of entry seq of sc's log, "" when the log has no entry of
// that number with a salt. A witness's claim is compared with it. It needs the
// whole log (store.ErrOutOfScope).
func (l *Log) HashAt(ctx context.Context, sc *store.Scoped, seq int64) (string, error) {
	if !sc.AppSet().All {
		return "", fmt.Errorf("audit: a head covers the whole log: %w", store.ErrOutOfScope)
	}
	if seq < 1 {
		return "", nil
	}
	return saltedHash(ctx, sc, seq)
}

// IsHash reports whether s is a hash as this package writes one: 64 lower-case
// hex characters.
func IsHash(s string) bool { return isHash(s) }

// saltedHash is the hash of the entry seq, "" if it has none with a salt.
func saltedHash(ctx context.Context, sc *store.Scoped, seq int64) (string, error) {
	if seq == 0 {
		return GenesisHash, nil
	}
	var h string
	err := sc.Q().QueryRowContext(ctx, `SELECT hash FROM audit WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
		AND seq=@seq AND digest_version=4`, sql.Named("seq", seq)).Scan(&h)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return h, err
}

func (l *Log) proofLink(ctx context.Context, sc *store.Scoped, e stored, entry bool) (ProofLink, error) {
	k := ProofLink{Link: Link{Seq: e.seq}}
	data, err := openCell(ctx, sc, "data_enc", e.seq, e.data)
	if unreadable(err) || err == nil && e.odd {
		return k, nil
	}
	if err != nil {
		return k, err
	}
	text, err := entryText(int(e.version), e.seq, sc.Org(), e.actor, e.source, e.action, e.target, e.appID, string(data), time.Unix(0, e.at))
	if err != nil {
		return k, nil // the data is no JSON
	}
	// The salt of the hash key the entry was written with.
	salt, err := l.salt(ctx, sc.Org(), e.seq)
	if err != nil {
		return k, err
	}
	if prev, hash, herr := e.hashes.open(ctx, sc, e.seq, int(e.version)); herr == nil {
		if salt, _, err = l.saltOf(ctx, sc.Org(), e.seq, text, prev, hash); err != nil {
			return k, err
		}
	}
	k.Content = contentHash(salt, text)
	if entry {
		k.Salt, k.Entry = salt, string(text)
	}
	return k, nil
}

// Check is whether the entry of k fits its content hash, with its salt, and is
// the entry that the link names in org's log.
func (k ProofLink) Check(org string) error {
	if k.Content != contentHash(k.Salt, []byte(k.Entry)) {
		return fmt.Errorf("%w: entry %d is not the one that its hash is of", ErrConflict, k.Seq)
	}
	seq, inOrg, _, err := ReadEntry(k.Entry)
	if err != nil || seq != k.Seq || inOrg != org {
		return fmt.Errorf("%w: what is shown as entry %d is another one", ErrConflict, k.Seq)
	}
	return nil
}
