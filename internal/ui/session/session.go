// Package session keeps the web UI's sign-in sessions. A session is a random
// cookie value; only its sha256 is stored. Session ids, cookie values and
// CSRF tokens never appear in errors, logs or audit entries.
package session

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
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
	// ProvedAt is when the session last proved its person: its sign-in or a
	// code since (zero: never, as one a switch of organisation made).
	ProvedAt time.Time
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

// ErrSessionsEnded is the refusal of a check made by Unended: every session
// of the account was ended since its stamp was read.
var ErrSessionsEnded = errors.New("session: every session of the account was ended meanwhile")

// Stamp is a stamp of the session cookie names, read in one transaction with
// it: how many times every session of its account was ended at once
// (store.AccountSessionsEnded). It is ErrSessionsEnded when the session is
// gone. A session made from it later checks it with Unended, so that
// nothing that ends every session of the account (a password change, an
// authenticator replaced or reset, "sign out everywhere") meanwhile leaves
// a new one behind.
func (s *Store) Stamp(ctx context.Context, cookie string) (int64, error) {
	var stamp int64
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		row, err := tx.SessionByHash(ctx, hashID(cookie))
		if errors.Is(err, store.ErrNotFound) {
			return ErrSessionsEnded
		}
		if err != nil {
			return err
		}
		stamp, err = tx.AccountSessionsEnded(ctx, row.AccountID)
		if errors.Is(err, store.ErrNotFound) {
			return ErrSessionsEnded
		}
		return err
	})
	return stamp, err
}

// Unended is a check for Create: it refuses (ErrSessionsEnded) when every
// session of account was ended since stamp (from Stamp) was read.
func Unended(account string, stamp int64) func(context.Context, *store.Store) error {
	return func(ctx context.Context, tx *store.Store) error {
		n, err := tx.AccountSessionsEnded(ctx, account)
		if errors.Is(err, store.ErrNotFound) || (err == nil && n != stamp) {
			return ErrSessionsEnded
		}
		return err
	}
}

// uiCtx is ctx with the audit source ui: every session change comes from
// the UI.
func uiCtx(ctx context.Context) context.Context { return audit.WithSource(ctx, audit.SourceUI) }

// Create starts a session of account (named name in the audit) in org,
// audits ui.sign_in and returns the cookie value: 32 random bytes,
// base64url. It first deletes every session (of any org) past IdleTimeout
// or MaxAge, so abandoned rows do not pile up.
//
// Each of checks runs first in the session's transaction; an error of one
// creates nothing and is returned as it is.
//
// The session has proved nothing (a switch of organisation): one made by a
// sign-in is made with SignedIn.
func (s *Store) Create(ctx context.Context, org, accountID, name string, checks ...func(context.Context, *store.Store) error) (string, error) {
	return s.create(ctx, org, accountID, name, false, checks)
}

// SignedIn is Create for a sign-in, whose password and authenticator code
// prove its person now: a session proved so recently may read a secret's
// value (api.SecretsProofFor).
func (s *Store) SignedIn(ctx context.Context, org, accountID, name string, checks ...func(context.Context, *store.Store) error) (string, error) {
	return s.create(ctx, org, accountID, name, true, checks)
}

// Continue is Create for the session that follows prev, which ended with its
// organisation (deleted, or left): the new one ends when prev would have
// (MaxAge after its sign-in), and the limits on codes and passwords tried
// under prev's credential go on counting under its own. credential is the
// limits' name of a session's credential, by its IDHash.
func (s *Store) Continue(ctx context.Context, prev Session, org, name string, credential func(idHash string) string, checks ...func(context.Context, *store.Store) error) (string, error) {
	return s.create(ctx, org, prev.AccountID, name, false, checks, func(ctx context.Context, tx *store.Store, idHash string) error {
		return tx.ContinueSession(ctx, idHash, prev.CreatedAt, credential(prev.IDHash), credential(idHash))
	})
}

func (s *Store) create(ctx context.Context, org, accountID, name string, proved bool, checks []func(context.Context, *store.Store) error, after ...func(context.Context, *store.Store, string) error) (string, error) {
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
	var refused error
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		for _, check := range checks {
			if refused = check(ctx, tx); refused != nil {
				return refused
			}
		}
		if err := tx.PutSession(ctx, org, accountID, hashID(cookie), now, now.Add(-IdleTimeout), now.Add(-MaxAge), proved); err != nil {
			return err
		}
		for _, f := range after {
			if err := f(ctx, tx, hashID(cookie)); err != nil {
				return err
			}
		}
		_, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: name, Action: "ui.sign_in", Target: org})
		return err
	})
	if refused != nil {
		return "", refused
	}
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
	row, err := s.st.SessionByHash(ctx, h)
	if errors.Is(err, store.ErrNotFound) {
		return Session{}, ErrNoSession
	}
	if err != nil {
		return Session{}, fmt.Errorf("session: lookup: %w", err)
	}
	now := s.Now()
	sess := Session{Org: row.Org, AccountID: row.AccountID, IDHash: h, CreatedAt: row.CreatedAt, LastSeen: row.LastSeen, ReauthAt: row.ReauthAt, ProvedAt: row.ProvedAt}
	if expired(now, sess.CreatedAt, sess.LastSeen) {
		if err := s.st.DeleteSession(ctx, h); err != nil {
			return Session{}, fmt.Errorf("session: delete expired: %w", err)
		}
		return Session{}, ErrExpired
	}
	if touch && now.Sub(sess.LastSeen) >= touchEvery {
		if err := s.st.TouchSession(ctx, h, now); err != nil {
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
		org, name, err := tx.EndSession(ctx, h)
		if errors.Is(err, store.ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if name == "" {
			name = legacyActor
		}
		_, err = s.log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: name, Action: action, Target: org})
		return err
	})
	if err != nil {
		return fmt.Errorf("session: end: %w", err)
	}
	return nil
}

// DeleteAll ends every session of account, in every organisation, denies
// the codes it approved that no agent redeemed yet (store.DenyApprovedCodes),
// deletes the open invites it made (store.RevokeAccountInvites),
// and audits ui.sign_out_all in the log of each organisation that had a
// session (and in org, the one the caller acts in, whose own session counts)
// with the number ended there, and in org's the approvals denied. name is
// the account's name for the audit.
func (s *Store) DeleteAll(ctx context.Context, org, account, name string) error {
	if org == "" || account == "" || name == "" {
		return errors.New("session: org, account and name required")
	}
	ctx = uiCtx(ctx)
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		counts, err := tx.SessionCounts(ctx, account)
		if err != nil {
			return err
		}
		orgs := slices.Sorted(maps.Keys(counts))
		if err := tx.DeleteAccountSessions(ctx, account); err != nil {
			return err
		}
		// A code a session approved and no agent redeemed yet would become
		// a grant after the sign-out: it ends with the sessions.
		denied, err := tx.DenyApprovedCodes(ctx, account)
		if err != nil {
			return err
		}
		// And the invites the account made: whoever held a session may
		// have handed them out.
		invs, err := tx.RevokeAccountInvites(ctx, account)
		if err != nil {
			return err
		}
		if !slices.Contains(orgs, org) {
			orgs = append(orgs, org)
		}
		for _, o := range orgs {
			data := map[string]any{"sessions": counts[o]}
			if o == org {
				data["approvals_denied"], data["invites_revoked"] = denied, invs
			}
			if _, err := s.log.In(tx).Append(ctx, audit.Entry{OrgID: o, Actor: name, Action: "ui.sign_out_all", Target: o,
				Data: data}); err != nil {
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
// it. The session has proved its person no more (its proof and its
// re-authentication end): a code or a new sign-in proves it again. The caller has checked that the session's account is a member of org
// (the request after it is refused otherwise: a session's actor is its
// account's membership of its org). An unknown cookie is ErrNoSession.
func (s *Store) SetOrg(ctx context.Context, cookie, org, name string) error {
	if cookie == "" || org == "" || name == "" {
		return errors.New("session: cookie, org and name required")
	}
	ctx = uiCtx(ctx)
	err := s.st.Tx(ctx, func(tx *store.Store) error {
		found, err := tx.SetSessionOrg(ctx, hashID(cookie), org)
		if err != nil {
			return err
		}
		if !found {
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

// CSRFToken is the CSRF token of the session cookie names, in org, the
// organisation a page is shown for: HMAC-SHA256 keyed by the cookie value
// over "sheerglass-csrf" and org, base64url. It changes with the session and
// with its organisation, so a page shown before the session moved to another
// organisation writes to neither, and needs no storage.
func CSRFToken(cookie, org string) string {
	m := hmac.New(sha256.New, []byte(cookie))
	m.Write([]byte("sheerglass-csrf\x00" + org))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
