// Package session keeps the web UI's sign-in sessions. A session is a random
// cookie value; only its sha256 is stored. Session ids, cookie values and
// CSRF tokens never appear in errors, logs or audit entries.
package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// CookieName is the session cookie.
const CookieName = "sg_session"

// PublicCookieName is the session cookie on the public listener: the
// __Host- prefix makes browsers accept it only Secure, Path=/ and without a
// Domain, so a sibling host cannot plant or shadow it.
const PublicCookieName = "__Host-sg_session"

// NameFor is the session cookie name on the listener: public or private.
func NameFor(public bool) string {
	if public {
		return PublicCookieName
	}
	return CookieName
}

// A session ends after IdleTimeout without a request, and MaxAge after it
// was created however active it is.
const (
	IdleTimeout = 12 * time.Hour
	MaxAge      = 7 * 24 * time.Hour
)

// touchEvery bounds last_seen writes: a lookup within this long of the
// stored last_seen does not write it. So the stored last_seen can lag the
// last request by up to touchEvery, and a session's effective idle window
// is between IdleTimeout - touchEvery and IdleTimeout after its last
// request (11h59m to 12h), never longer.
const touchEvery = time.Minute

// legacyActor is the audit actor of a session no account owns (one made
// before sessions carried an account).
const legacyActor = "owner"

var (
	// ErrNoSession is a cookie that names no session.
	ErrNoSession = errors.New("session: no such session")
	// ErrExpired is a session past IdleTimeout or MaxAge; Lookup deletes it.
	ErrExpired = errors.New("session: expired")
)

// Session is one signed-in browser: the account and the organisation it
// acts in. A session an older version made has no AccountID and is not
// valid: the browser signs in again.
type Session struct {
	Org, AccountID, IDHash string
	CreatedAt, LastSeen    time.Time
	// ReauthAt is when the person last proved their authenticator in this
	// session (zero: never).
	ReauthAt time.Time
}

// Store keeps sessions in the state database and audits sign-in and
// sign-out with source ui.
type Store struct {
	st  *store.Store
	log *audit.Log
	// Now is the clock; tests replace it.
	Now func() time.Time
}

// New returns a session store over st, auditing to log.
func New(st *store.Store, log *audit.Log) *Store {
	return &Store{st: st, log: log, Now: time.Now}
}

func hashID(cookie string) string {
	sum := sha256.Sum256([]byte(cookie))
	return hex.EncodeToString(sum[:])
}

// uiCtx is ctx with the audit source ui: every session change comes from
// the UI.
func uiCtx(ctx context.Context) context.Context { return audit.WithSource(ctx, audit.SourceUI) }

// Create starts a session of account (named name in the audit) in org,
// audits ui.sign_in and returns the cookie value: 32 random bytes,
// base64url. It first deletes every session (of any org) past IdleTimeout
// or MaxAge, so abandoned rows do not pile up.
func (s *Store) Create(ctx context.Context, org, accountID, name string) (string, error) {
	if org == "" || accountID == "" || name == "" {
		return "", errors.New("session: org, account and name required")
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: generate id: %w", err)
	}
	cookie := base64.RawURLEncoding.EncodeToString(b)
	now := s.Now()
	ctx = uiCtx(ctx)
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM sessions WHERE last_seen < ? OR created_at < ?`,
			now.Add(-IdleTimeout).UnixNano(), now.Add(-MaxAge).UnixNano()); err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `INSERT INTO sessions(org_id, account_id, id_hash, created_at, last_seen) VALUES(?,?,?,?,?)`,
			org, accountID, hashID(cookie), now.UnixNano(), now.UnixNano()); err != nil {
			return err
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: name, Action: "ui.sign_in", Target: org})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("session: create: %w", err)
	}
	return cookie, nil
}

// expired reports whether a session created at created and last seen at
// seen has ended by now.
func expired(now, created, seen time.Time) bool {
	return now.Sub(seen) > IdleTimeout || now.Sub(created) > MaxAge
}

// Lookup returns the session cookie names. An unknown cookie is
// ErrNoSession; an expired session is deleted and ErrExpired. last_seen is
// written at most once a minute.
func (s *Store) Lookup(ctx context.Context, cookie string) (Session, error) {
	return s.lookup(ctx, cookie, true)
}

// Valid is Lookup without the touch: it never writes last_seen, so a
// stream that checks its session every few seconds does not keep an idle
// session alive. An expired session is still deleted.
func (s *Store) Valid(ctx context.Context, cookie string) (Session, error) {
	return s.lookup(ctx, cookie, false)
}

func (s *Store) lookup(ctx context.Context, cookie string, touch bool) (Session, error) {
	if cookie == "" {
		return Session{}, ErrNoSession
	}
	h := hashID(cookie)
	var org, account string
	var created, seen, reauth int64
	err := s.st.Q().QueryRowContext(ctx, `SELECT org_id, account_id, created_at, last_seen, reauth_at FROM sessions WHERE id_hash=?`, h).
		Scan(&org, &account, &created, &seen, &reauth)
	if errors.Is(err, sql.ErrNoRows) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: lookup: %w", err)
	}
	now := s.Now()
	sess := Session{Org: org, AccountID: account, IDHash: h, CreatedAt: time.Unix(0, created), LastSeen: time.Unix(0, seen)}
	if reauth != 0 {
		sess.ReauthAt = time.Unix(0, reauth)
	}
	if expired(now, sess.CreatedAt, sess.LastSeen) {
		if _, err := s.st.Q().ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, h); err != nil {
			return Session{}, fmt.Errorf("session: delete expired: %w", err)
		}
		return Session{}, ErrExpired
	}
	if touch && now.Sub(sess.LastSeen) >= touchEvery {
		if _, err := s.st.Q().ExecContext(ctx, `UPDATE sessions SET last_seen=? WHERE id_hash=?`, now.UnixNano(), h); err != nil {
			return Session{}, fmt.Errorf("session: touch: %w", err)
		}
		sess.LastSeen = time.Unix(0, now.UnixNano())
	}
	return sess, nil
}

// Delete ends the session cookie names and audits ui.sign_out. An unknown
// cookie is not an error.
func (s *Store) Delete(ctx context.Context, cookie string) error {
	return s.end(ctx, cookie, "ui.sign_out")
}

// End ends the session cookie names because the server no longer accepts it
// (its account was removed from the organisation, or demoted out of it) and
// audits ui.session_ended, not a sign-out. An unknown cookie is not an error.
func (s *Store) End(ctx context.Context, cookie string) error {
	return s.end(ctx, cookie, "ui.session_ended")
}

func (s *Store) end(ctx context.Context, cookie, action string) error {
	if cookie == "" {
		return nil
	}
	h := hashID(cookie)
	ctx = uiCtx(ctx)
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		var org, name string
		err := tx.Q().QueryRowContext(ctx, `SELECT s.org_id, COALESCE(a.name, ?) FROM sessions s
			LEFT JOIN accounts a ON a.id=s.account_id WHERE s.id_hash=?`, legacyActor, h).Scan(&org, &name)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM sessions WHERE id_hash=?`, h); err != nil {
			return err
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: name, Action: action, Target: org})
		return err
	})
	if err != nil {
		return fmt.Errorf("session: end: %w", err)
	}
	return nil
}

// DeleteAll ends every session of account, in every organisation, and
// audits ui.sign_out_all in the log of each organisation that had one (and
// in org, the one the caller acts in, whose own session counts) with the
// number ended there. name is the account's name for the audit.
func (s *Store) DeleteAll(ctx context.Context, org, account, name string) error {
	if org == "" || account == "" || name == "" {
		return errors.New("session: org, account and name required")
	}
	ctx = uiCtx(ctx)
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		rows, err := tx.Q().QueryContext(ctx, `SELECT org_id, COUNT(*) FROM sessions WHERE account_id=? GROUP BY org_id ORDER BY org_id`, account)
		if err != nil {
			return err
		}
		counts := map[string]int{org: 0}
		var orgs []string
		for rows.Next() {
			var o string
			var n int
			if err := rows.Scan(&o, &n); err != nil {
				rows.Close()
				return err
			}
			counts[o] = n
			orgs = append(orgs, o)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM sessions WHERE account_id=?`, account); err != nil {
			return err
		}
		if !slices.Contains(orgs, org) {
			orgs = append(orgs, org)
		}
		for _, o := range orgs {
			if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: o, Actor: name, Action: "ui.sign_out_all", Target: o,
				Data: map[string]any{"sessions": counts[o]}}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("session: delete all: %w", err)
	}
	return nil
}

// SetOrg moves the session cookie names to org and audits ui.switch_org in
// it. The caller has checked that the session's account is a member of org
// (the request after it is refused otherwise: a session's actor is its
// account's membership of its org). An unknown cookie is ErrNoSession.
func (s *Store) SetOrg(ctx context.Context, cookie, org, name string) error {
	if cookie == "" || org == "" || name == "" {
		return errors.New("session: cookie, org and name required")
	}
	ctx = uiCtx(ctx)
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		res, err := tx.Q().ExecContext(ctx, `UPDATE sessions SET org_id=? WHERE id_hash=?`, org, hashID(cookie))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrNoSession
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: name, Action: "ui.switch_org", Target: org})
		return err
	})
	if errors.Is(err, ErrNoSession) {
		return err
	}
	if err != nil {
		return fmt.Errorf("session: switch org: %w", err)
	}
	return nil
}

// CSRFToken is the CSRF token of the session cookie names: HMAC-SHA256
// keyed by the cookie value over "sheerglass-csrf", base64url. It changes
// with the session and needs no storage.
func CSRFToken(cookie string) string {
	m := hmac.New(sha256.New, []byte(cookie))
	m.Write([]byte("sheerglass-csrf"))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
