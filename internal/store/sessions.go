package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// UI sessions. sessions is an exception table (ExceptionTables): a session
// is found by the hash of its cookie before any principal exists, so these
// are named *Store operations, not a scoped handle's. Each names only the
// sessions table (and accounts, a box table) and one session by its hash,
// or one account's sessions; none reads or writes another organisation's
// owned rows.

// SessionRow is one stored UI session. Times are as stored (Unix
// nanoseconds, local zone); ReauthAt is zero when the session never proved
// its authenticator, ProvedAt when it proved its person neither at its
// sign-in nor since (a session a switch of organisation made).
type SessionRow struct {
	Org, AccountID, IDHash                  string
	CreatedAt, LastSeen, ReauthAt, ProvedAt time.Time
}

// PutSession stores a new session of account in org, whose cookie hashes to
// idHash, created and last seen at now. It first sweeps every session (of
// any organisation) last seen before idle or created before max, so
// abandoned rows do not pile up. Run it in a
// transaction (Tx) to make the sweep, the insert and the caller's audit
// entry one change.
func (s *Store) PutSession(ctx context.Context, org, account, idHash string, now, idle, max time.Time, proved bool) error {
	if _, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE last_seen < ? OR created_at < ?`,
		idle.UnixNano(), max.UnixNano()); err != nil {
		return err
	}
	var provedAt int64
	if proved {
		provedAt = now.UnixNano()
	}
	_, err := s.q.ExecContext(ctx, `INSERT INTO sessions(org_id, account_id, id_hash, created_at, last_seen, proved_at) VALUES(?,?,?,?,?,?)`,
		org, account, idHash, now.UnixNano(), now.UnixNano(), provedAt)
	return err
}

// ContinueSession makes the session whose cookie hashes to idHash the
// successor of one that ended with its organisation: it keeps created, the
// time its sign-in started, and the counts of attempts made under the old
// session's credential (every login_attempts key ending in "|"+from), carried
// to its own (to). Run it in the transaction of PutSession.
func (s *Store) ContinueSession(ctx context.Context, idHash string, created time.Time, from, to string) error {
	if _, err := s.q.ExecContext(ctx, `UPDATE sessions SET created_at=? WHERE id_hash=? AND created_at>?`,
		created.UnixNano(), idHash, created.UnixNano()); err != nil {
		return err
	}
	if from == "" || to == "" || from == to {
		return nil
	}
	_, err := s.q.ExecContext(ctx, `INSERT INTO login_attempts(key, failures, window_start)
		SELECT substr(key, 1, length(key)-length(?1)) || ?2, failures, window_start FROM login_attempts
		WHERE length(key) > length(?1) AND substr(key, -length(?1)) = ?1
		ON CONFLICT(key) DO UPDATE SET failures=max(login_attempts.failures, excluded.failures),
			window_start=min(login_attempts.window_start, excluded.window_start)`, "|"+from, "|"+to)
	return err
}

// SessionByHash is the session whose cookie hashes to h; ErrNotFound if
// there is none.
func (s *Store) SessionByHash(ctx context.Context, h string) (SessionRow, error) {
	var r SessionRow
	var created, seen, reauth, proved int64
	err := s.q.QueryRowContext(ctx, `SELECT org_id, account_id, created_at, last_seen, reauth_at, proved_at FROM sessions WHERE id_hash=?`, h).
		Scan(&r.Org, &r.AccountID, &created, &seen, &reauth, &proved)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionRow{}, ErrNotFound
	}
	if err != nil {
		return SessionRow{}, err
	}
	r.IDHash = h
	r.CreatedAt, r.LastSeen = time.Unix(0, created), time.Unix(0, seen)
	if reauth != 0 {
		r.ReauthAt = time.Unix(0, reauth)
	}
	if proved != 0 {
		r.ProvedAt = time.Unix(0, proved)
	}
	return r, nil
}

// ClearSessionProof forgets that the session whose cookie hashes to h proved
// its person. An unknown hash is not an error.
func (s *Store) ClearSessionProof(ctx context.Context, h string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE sessions SET proved_at=0, reauth_at=0 WHERE id_hash=?`, h)
	return err
}

// DeleteSession deletes the session whose cookie hashes to h. An unknown
// hash is not an error.
func (s *Store) DeleteSession(ctx context.Context, h string) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, h)
	return err
}

// TouchSession sets the last_seen of the session whose cookie hashes to h.
// An unknown hash is not an error.
func (s *Store) TouchSession(ctx context.Context, h string, at time.Time) error {
	_, err := s.q.ExecContext(ctx, `UPDATE sessions SET last_seen=? WHERE id_hash=?`, at.UnixNano(), h)
	return err
}

// EndSession deletes the session whose cookie hashes to h and returns its
// organisation and its account's name: "" when no account owns it (a
// session from before accounts, or an account since deleted). An unknown
// hash is ErrNotFound. Run it in a transaction (Tx) with the audit entry
// that records the end.
func (s *Store) EndSession(ctx context.Context, h string) (org, actor string, err error) {
	err = s.q.QueryRowContext(ctx, `SELECT s.org_id, COALESCE(a.name, '') FROM sessions s
		LEFT JOIN accounts a ON a.id=s.account_id WHERE s.id_hash=?`, h).Scan(&org, &actor)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", ErrNotFound
	}
	if err != nil {
		return "", "", err
	}
	if _, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, h); err != nil {
		return "", "", err
	}
	return org, actor, nil
}

// SessionCounts is how many sessions account holds in each organisation it
// has one in (account-wide: the person's own sessions, across
// organisations).
func (s *Store) SessionCounts(ctx context.Context, account string) (map[string]int, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT org_id, COUNT(*) FROM sessions WHERE account_id=? GROUP BY org_id`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	counts := map[string]int{}
	for rows.Next() {
		var o string
		var n int
		if err := rows.Scan(&o, &n); err != nil {
			return nil, err
		}
		counts[o] = n
	}
	return counts, rows.Err()
}

// DeleteAccountSessions deletes every session of account, in every
// organisation (account-wide: the person signs out everywhere).
func (s *Store) DeleteAccountSessions(ctx context.Context, account string) error {
	if err := s.sessionsEnded(ctx, account); err != nil {
		return err
	}
	_, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE account_id=?`, account)
	return err
}

// sessionsEnded counts one more ending of every session of account
// (accounts.sessions_ended). It comes before the sessions are deleted, so
// that a session made after the deletion, or between the two outside a
// transaction, finds the count changed.
func (s *Store) sessionsEnded(ctx context.Context, account string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE accounts SET sessions_ended=sessions_ended+1 WHERE id=? AND id<>''`, account)
	return err
}

// AccountSessionsEnded is accounts.sessions_ended of account: how many times
// every session of it was ended at once. An unknown account is ErrNotFound.
func (s *Store) AccountSessionsEnded(ctx context.Context, account string) (int64, error) {
	var n int64
	err := s.q.QueryRowContext(ctx, `SELECT sessions_ended FROM accounts WHERE id=?`, account).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return n, err
}

// SetSessionOrg moves the session whose cookie hashes to h to org, and
// forgets that it proved its person (proved_at, reauth_at): a switch of
// organisation has proved nothing yet. It reports whether there was such a
// session.
func (s *Store) SetSessionOrg(ctx context.Context, h, org string) (bool, error) {
	n, err := s.execCount(ctx, `UPDATE sessions SET org_id=?, proved_at=0, reauth_at=0 WHERE id_hash=?`, org, h)
	return n == 1, err
}
