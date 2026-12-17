package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The audit log's signatures. internal/audit says what is signed and checks
// it; here they are only rows. A damaged one is returned as far as it can be
// read, never as an error: no signature then fits it, and work goes on.

// AuditPeriod is a row of audit_epochs: a period in which the server signs
// the logs' heads with one key.
type AuditPeriod struct {
	Number                                   int64
	Kind                                     string
	PublicKey, PrevHash, LogsHash, Signature []byte
	Started                                  string // Unix nanoseconds, in decimal
}

// AuditHead is a row of audit_heads: the newest signed entry of a log in a
// period in which the log changed.
type AuditHead struct {
	Org         string
	Period, Seq int64
	Hash        string
	Signature   []byte
}

// AuditLogEnd is where a log ends.
type AuditLogEnd struct {
	Org string
	Seq int64 // the newest entry (AuditEnd)
	// Odd is rows that are no entry of the log: their number is none, or below
	// 1, or far above the newest, or the organisation's id is no text.
	Odd int64
}

// AuditState is every period, every signed head and every log's end, all
// from one moment.
type AuditState struct {
	Periods []AuditPeriod // by number
	Heads   []AuditHead   // by organisation and period
	Logs    []AuditLogEnd // by organisation
}

const (
	periodCols = `epoch, kind, public_key, prev_hash, logs_hash, signature, started_at`
	headCols   = `org_id, epoch, seq, hash, signature`
)

type scanner interface{ Scan(dest ...any) error }

// number is v as SQLite gave it; -1 for what is no number, which no row of
// ours has.
func number(v any) int64 {
	if n, ok := v.(int64); ok {
		return n
	}
	return -1
}

// cell is v as text, whatever its type.
func cell(v any) string {
	switch v := v.(type) {
	case nil:
		return ""
	case int64:
		return strconv.FormatInt(v, 10)
	case []byte:
		return string(v)
	}
	return fmt.Sprint(v)
}

func scanPeriod(row scanner) (AuditPeriod, error) {
	var v [7]any
	if err := row.Scan(&v[0], &v[1], &v[2], &v[3], &v[4], &v[5], &v[6]); err != nil {
		return AuditPeriod{}, err
	}
	return AuditPeriod{Number: number(v[0]), Kind: cell(v[1]), PublicKey: []byte(cell(v[2])), PrevHash: []byte(cell(v[3])),
		LogsHash: []byte(cell(v[4])), Signature: []byte(cell(v[5])), Started: cell(v[6])}, nil
}

func scanHead(row scanner) (AuditHead, error) {
	var v [5]any
	if err := row.Scan(&v[0], &v[1], &v[2], &v[3], &v[4]); err != nil {
		return AuditHead{}, err
	}
	h := AuditHead{Org: cell(v[0]), Period: number(v[1]), Seq: number(v[2]), Hash: cell(v[3]), Signature: []byte(cell(v[4]))}
	if _, ok := v[0].(string); !ok {
		h.Period = -1 // it looks like an organisation's, and no query finds it
	}
	return h, nil
}

// AuditPeriod is period n, or the newest one when n is 0. ok is false when
// there is none.
func (s *Store) AuditPeriod(ctx context.Context, n int64) (p AuditPeriod, ok bool, err error) {
	where, args := `1`, []any(nil)
	if n != 0 {
		where, args = `epoch=?`, []any{n}
	}
	p, err = scanPeriod(s.q.QueryRowContext(ctx, `SELECT `+periodCols+` FROM audit_epochs WHERE `+where+` ORDER BY epoch DESC LIMIT 1`, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return AuditPeriod{}, false, nil
	}
	if err != nil {
		return AuditPeriod{}, false, fmt.Errorf("store: read an audit period: %w", err)
	}
	return p, true, nil
}

// AuditPeriod is Store.AuditPeriod in the handle's transaction. Periods are
// the box's, and hold nothing secret: public keys, hashes and signatures.
func (sc *Scoped) AuditPeriod(ctx context.Context, n int64) (p AuditPeriod, ok bool, err error) {
	if sc.scope.org == "" {
		return AuditPeriod{}, false, ErrOutOfScope
	}
	return sc.st.AuditPeriod(ctx, n)
}

// AddAuditPeriod stores a new period.
func (s *Store) AddAuditPeriod(ctx context.Context, p AuditPeriod) error {
	started, err := strconv.ParseInt(p.Started, 10, 64)
	if err != nil {
		return fmt.Errorf("store: an audit period's start: %w", err)
	}
	if _, err := s.q.ExecContext(ctx, `INSERT INTO audit_epochs(`+periodCols+`) VALUES(?,?,?,?,?,?,?)`,
		p.Number, p.Kind, p.PublicKey, p.PrevHash, p.LogsHash, p.Signature, started); err != nil {
		return fmt.Errorf("store: add an audit period: %w", err)
	}
	return nil
}

// AuditHead is the newest signed head of the organisation's log; ok is false
// when there is none.
func (sc *Scoped) AuditHead(ctx context.Context) (h AuditHead, ok bool, err error) {
	h, err = scanHead(sc.Q().QueryRowContext(ctx, `SELECT `+headCols+` FROM audit_heads WHERE org_id=@sg_org ORDER BY epoch DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return AuditHead{}, false, nil
	}
	if err != nil {
		return AuditHead{}, false, fmt.Errorf("store: read the audit log's signed head: %w", err)
	}
	return h, true, nil
}

// PutAuditHead stores h as the signed head of the organisation's log in its
// period, in place of that period's earlier one. h.Org is not read.
func (sc *Scoped) PutAuditHead(ctx context.Context, h AuditHead) error {
	args := []any{sql.Named("epoch", h.Period), sql.Named("seq", h.Seq), sql.Named("hash", h.Hash), sql.Named("sig", h.Signature)}
	res, err := sc.Q().ExecContext(ctx, `UPDATE audit_heads SET seq=@seq, hash=@hash, signature=@sig WHERE org_id=@sg_org AND epoch=@epoch`, args...)
	var n int64
	if err == nil {
		n, err = res.RowsAffected()
	}
	if err == nil && n == 0 {
		_, err = sc.Q().ExecContext(ctx, `INSERT INTO audit_heads(org_id, epoch, seq, hash, signature) VALUES(@sg_org, @epoch, @seq, @hash, @sig)`, args...)
	}
	if err == nil {
		if err = sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM audit_heads WHERE org_id=@sg_org AND epoch=@epoch AND seq=@seq AND hash=@hash AND signature=@sig`,
			args...).Scan(&n); err == nil && n != 1 {
			err = ErrNotStored
		}
	}
	if err != nil {
		return fmt.Errorf("store: store the audit log's signed head: %w", err)
	}
	return nil
}

// ErrNotStored is a row that was written without an error and isn't there.
// Something in the database keeps it out, so what it belongs to must fail.
var ErrNotStored = errors.New("the row was written and is not there: something in the database keeps it out")

// maxAuditSeq bounds an entry's number: one above it is damaged. No log comes
// near it, and the next number can always be counted.
const maxAuditSeq = 1 << 53

// AuditEnd is the number of the newest entry of the organisation's log, 0 for
// none. The entries of a log follow each other, so a single row far above them
// is none of them: it must not push the next number out of reach.
func (sc *Scoped) AuditEnd(ctx context.Context) (int64, error) {
	const at = ` FROM audit WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
		AND typeof(seq)='integer' AND seq `
	var top int64
	if err := sc.Q().QueryRowContext(ctx, `SELECT COALESCE(MAX(seq), 0)`+at+`BETWEEN 1 AND @max`, sql.Named("max", int64(maxAuditSeq))).Scan(&top); err != nil {
		return 0, fmt.Errorf("store: find the audit log's newest entry: %w", err)
	}
	if top <= 1 {
		return top, nil
	}
	head, _, err := sc.AuditHead(ctx)
	if err != nil {
		return 0, err
	}
	if top < maxAuditSeq {
		if top == head.Seq {
			return top, nil
		}
		var n int
		if err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*)`+at+`=@seq`, sql.Named("seq", top-1)).Scan(&n); err != nil || n > 0 {
			return top, err
		}
	}
	// From the signed entry, else the first one, on to where the numbers stop.
	var end sql.NullInt64
	err = sc.Q().QueryRowContext(ctx, `SELECT a.seq FROM audit a WHERE a.org_id=@sg_org AND (@sg_all OR a.app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND typeof(a.seq)='integer' AND a.seq>=@from AND a.seq<@max
			AND NOT EXISTS (SELECT 1 FROM audit b WHERE b.org_id=@sg_org AND (@sg_all OR b.app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND b.seq=a.seq+1)
		ORDER BY a.seq LIMIT 1`, sql.Named("from", max(head.Seq, 1)), sql.Named("max", int64(maxAuditSeq))).Scan(&end)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, fmt.Errorf("store: find the audit log's newest entry: %w", err)
	}
	if head.Seq > 0 && end.Int64 > head.Seq && end.Int64 == top {
		return min(head.Seq, top), nil // only the far row is left after the signed one
	}
	return end.Int64, nil
}

// AfterCommit is Store.AfterCommit for the handle's transaction.
func (sc *Scoped) AfterCommit(fn func()) { sc.st.AfterCommit(fn) }

// AuditHeads is the newest signed head of every log up to a period. It goes
// from organisation to organisation, not through every row: the key moves
// with the write lock held.
func (s *Store) AuditHeads(ctx context.Context, upTo int64) ([]AuditHead, error) {
	rows, err := s.q.QueryContext(ctx, `WITH RECURSIVE o(id) AS (
			SELECT MIN(org_id) FROM audit_heads
			UNION ALL
			SELECT (SELECT MIN(org_id) FROM audit_heads WHERE org_id>o.id) FROM o WHERE o.id IS NOT NULL)
		SELECT h.org_id, h.epoch, h.seq, h.hash, h.signature FROM o
			JOIN audit_heads h ON h.org_id=o.id AND h.epoch=(SELECT MAX(epoch) FROM audit_heads WHERE org_id=o.id AND epoch<=?)
		ORDER BY h.org_id`, upTo)
	return collectHeads(rows, err)
}

// DropAuditHeads deletes every head that names no period before from.
func (s *Store) DropAuditHeads(ctx context.Context, from int64) error {
	if _, err := s.q.ExecContext(ctx, `DELETE FROM audit_heads WHERE typeof(epoch)<>'integer' OR epoch<1 OR epoch>=?`, from); err != nil {
		return fmt.Errorf("store: delete the audit logs' heads of no period: %w", err)
	}
	return nil
}

func collectHeads(rows *sql.Rows, err error) ([]AuditHead, error) {
	if err != nil {
		return nil, fmt.Errorf("store: read the audit logs' signed heads: %w", err)
	}
	defer rows.Close()
	var out []AuditHead
	for rows.Next() {
		h, err := scanHead(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// AuditLogs is where every log ends, a deleted organisation's too.
func (s *Store) AuditLogs(ctx context.Context) ([]AuditLogEnd, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT org_id, COUNT(*) FROM audit GROUP BY org_id ORDER BY org_id`)
	if err != nil {
		return nil, fmt.Errorf("store: read the audit logs' ends: %w", err)
	}
	defer rows.Close()
	var out []AuditLogEnd
	odd := map[string]int64{}
	for rows.Next() {
		var id any
		var n int64
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		if org, ok := id.(string); ok {
			out = append(out, AuditLogEnd{Org: org})
		} else {
			odd[cell(id)] += n
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	for i := range out {
		e := &out[i]
		if e.Seq, err = s.For(NewScope(e.Org, AppSet{All: true})).AuditEnd(ctx); err != nil && e.Org != "" {
			return nil, err
		}
		if err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM audit WHERE org_id=? AND (typeof(seq)<>'integer' OR seq<1 OR seq>?)`, e.Org, e.Seq).Scan(&e.Odd); err != nil {
			return nil, fmt.Errorf("store: read the audit logs' ends: %w", err)
		}
		e.Odd += odd[e.Org]
		delete(odd, e.Org)
	}
	for org, n := range odd {
		out = append(out, AuditLogEnd{Org: org, Odd: n})
	}
	slices.SortFunc(out, func(a, b AuditLogEnd) int { return strings.Compare(a.Org, b.Org) })
	return out, nil
}

// DropAuditPeriods deletes the periods from number from on: far above every
// one that SheerGlass made, they would leave no number for the next.
func (s *Store) DropAuditPeriods(ctx context.Context, from int64) error {
	if _, err := s.q.ExecContext(ctx, `DELETE FROM audit_epochs WHERE epoch>=?`, from); err != nil {
		return fmt.Errorf("store: delete audit periods: %w", err)
	}
	return nil
}

// AuditState reads all of it in one read transaction, which holds up no
// write.
func (s *Store) AuditState(ctx context.Context) (AuditState, error) {
	if s.tx {
		return s.auditState(ctx)
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return AuditState{}, err
	}
	defer tx.Rollback()
	return (&Store{db: s.db, q: tx, tx: true, ring: s.ring}).auditState(ctx)
}

func (s *Store) auditState(ctx context.Context) (AuditState, error) {
	var out AuditState
	rows, err := s.q.QueryContext(ctx, `SELECT `+periodCols+` FROM audit_epochs ORDER BY epoch`)
	if err != nil {
		return out, fmt.Errorf("store: read the audit periods: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		p, err := scanPeriod(rows)
		if err != nil {
			return out, err
		}
		out.Periods = append(out.Periods, p)
	}
	if err := rows.Err(); err != nil {
		return out, err
	}
	if out.Heads, err = collectHeads(s.q.QueryContext(ctx, `SELECT `+headCols+` FROM audit_heads ORDER BY org_id, epoch`)); err != nil {
		return out, err
	}
	out.Logs, err = s.AuditLogs(ctx)
	return out, err
}

// Durable makes everything that is committed safe from a power cut.
func (s *Store) Durable(ctx context.Context) error {
	return s.DurableTx(ctx, func(tx *Store) error {
		// A transaction that writes nothing flushes nothing. This writes a
		// number again that nobody reads.
		var n int64
		if err := tx.q.QueryRowContext(ctx, `PRAGMA user_version`).Scan(&n); err != nil {
			return err
		}
		_, err := tx.q.ExecContext(ctx, fmt.Sprintf(`PRAGMA user_version=%d`, n))
		return err
	})
}

// SQLiteVersion is the version of the SQLite that is built in.
func (s *Store) SQLiteVersion(ctx context.Context) (v string, err error) {
	return v, s.q.QueryRowContext(ctx, `SELECT sqlite_version()`).Scan(&v)
}

// DurableTx is Tx for a change after which something outside the database is
// destroyed: when it returns nil, the change is on the disk and survives a
// power cut, as does everything committed before it. (A normal commit
// survives the end of the process; a power cut can take back the last ones.)
func (s *Store) DurableTx(ctx context.Context, fn func(*Store) error) (err error) {
	if s.tx {
		return errors.New("store: a durable transaction can't join another")
	}
	conn, err := s.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	var was int
	if err := conn.QueryRowContext(ctx, `PRAGMA synchronous`).Scan(&was); err != nil {
		return err
	}
	// The setting is the connection's, and can't change inside a transaction.
	if _, err := conn.ExecContext(ctx, `PRAGMA synchronous=FULL`); err != nil {
		return err
	}
	defer func() {
		if _, perr := conn.ExecContext(context.WithoutCancel(ctx), fmt.Sprintf(`PRAGMA synchronous=%d`, was)); perr != nil {
			_ = conn.Raw(func(any) error { return driver.ErrBadConn }) // never back into the pool
		}
	}()
	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	return s.runTx(tx, fn)
}
