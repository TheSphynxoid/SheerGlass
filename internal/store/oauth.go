package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// ErrTicketRefused is returned by UseTicket when the hold cannot be used:
// it is unknown, not approved, already used, past its ticket time, or the
// request hash differs. It says which of these only by not saying.
var ErrTicketRefused = errors.New("store: approval ticket refused")

// OAuthClient is a registered OAuth client. Clients are box-wide. The
// first-party CLI client (id sheerglass-cli) has no redirect URIs.
type OAuthClient struct {
	ID, Name, CreatedAddr string
	RedirectURIs          []string
	FirstParty            bool
	CreatedAt             time.Time
}

// AgentGrant is one person's consent for one client in one organisation.
type AgentGrant struct {
	ID, OrgID, AccountID, ClientID string
	Scopes                         []string
	// Apps limits the grant to these app ids. nil is every app; an empty,
	// non-nil slice is no app at all.
	Apps                           []string
	CreatedAt, ExpiresAt, LastUsed time.Time
}

// OAuthCode is an authorisation code (Kind "code") or a device code (Kind
// "device"). Hash is the sha256 of the code; UserCodeHash that of the
// device flow's user code, keyed once stored (keyedhash.go). State is pending, approved or denied. Used is
// set once by UseCode.
type OAuthCode struct {
	Hash, Kind, UserCodeHash, ClientID, OrgID, AccountID string
	Scopes                                               []string
	Apps                                                 []string // app ids; nil is every app
	RedirectURI, Challenge, Resource, State, GrantID     string
	LifetimeS                                            int64
	Used                                                 bool
	ExpiresAt, LastPoll                                  time.Time
}

// ApprovalHold is a held risky request. State is pending, approved,
// denied, used or expired. RequestHash covers the canonical request with
// secret values replaced by their hashes, and is keyed once stored
// (keyedhash.go); MaskedRequest is the JSON the
// person is shown. No secret value is stored.
type ApprovalHold struct {
	ID, OrgID, GrantID, AccountID, Method, Pattern, Summary string
	RequestHash, State                                      string
	AppID                                                   string // the app it acts on; "" for none
	MaskedRequest                                           json.RawMessage
	// Damaged: the summary or the request can't be opened, so nobody can see
	// what would be approved.
	Damaged                                      bool
	TargetGen                                    int64
	CreatedAt, ExpiresAt, DecidedAt, TicketUntil time.Time
}

func joinScopes(s []string) string { return strings.Join(s, ",") }

func splitScopes(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, ",")
}

// ---- clients ----

// PutOAuthClient stores a client; a taken id is ErrExists.
func (s *Store) PutOAuthClient(ctx context.Context, c OAuthClient) error {
	uris := c.RedirectURIs
	if uris == nil {
		uris = []string{}
	}
	b, err := json.Marshal(uris)
	if err != nil {
		return err
	}
	if c.CreatedAt.IsZero() {
		c.CreatedAt = time.Now().UTC()
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO oauth_clients(id,name,redirect_uris,first_party,created_at,created_addr) VALUES(?,?,?,?,?,?)`,
		c.ID, c.Name, string(b), c.FirstParty, ts(c.CreatedAt), c.CreatedAddr)
	if isUnique(err) {
		return fmt.Errorf("%w: oauth client", ErrExists)
	}
	if err != nil {
		return fmt.Errorf("store: put oauth client: %w", err)
	}
	return nil
}

// OAuthClient returns a client by id; ErrNotFound if there is none.
func (s *Store) OAuthClient(ctx context.Context, id string) (OAuthClient, error) {
	var c OAuthClient
	var uris string
	var created int64
	err := s.q.QueryRowContext(ctx, `SELECT id,name,redirect_uris,first_party,created_at,created_addr FROM oauth_clients WHERE id=?`, id).
		Scan(&c.ID, &c.Name, &uris, &c.FirstParty, &created, &c.CreatedAddr)
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthClient{}, ErrNotFound
	}
	if err != nil {
		return OAuthClient{}, err
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return OAuthClient{}, fmt.Errorf("store: oauth client redirect uris: %w", err)
	}
	if len(c.RedirectURIs) == 0 {
		c.RedirectURIs = nil
	}
	c.CreatedAt = fromTS(created)
	return c, nil
}

// CountUngrantedClients counts the clients that are not first-party and
// have no grant (what registration caps).
func (s *Store) CountUngrantedClients(ctx context.Context) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_clients WHERE first_party=0
		AND id NOT IN (SELECT client_id FROM agent_grants)`).Scan(&n)
	return n, err
}

// DeleteStaleClients deletes the clients with no grant, not first-party,
// created before before, and returns how many there were.
func (s *Store) DeleteStaleClients(ctx context.Context, before time.Time) (int, error) {
	return s.execCount(ctx, `DELETE FROM oauth_clients WHERE first_party=0 AND created_at<?
		AND id NOT IN (SELECT client_id FROM agent_grants)`, before.UnixNano())
}

// ---- grants ----

// PutGrant stores a grant of the handle's organisation. g.OrgID is the
// handle's, or "" for it; any other is ErrOutOfScope.
func (sc *Scoped) PutGrant(ctx context.Context, g AgentGrant) error {
	if g.OrgID != "" && g.OrgID != sc.Org() {
		return fmt.Errorf("%w: a grant of another organisation", ErrOutOfScope)
	}
	if g.CreatedAt.IsZero() {
		g.CreatedAt = time.Now().UTC()
	}
	_, err := sc.Q().ExecContext(ctx, `INSERT INTO agent_grants(id,org_id,account_id,client_id,scopes,created_at,expires_at,last_used,apps)
		VALUES(@id,@sg_org,@account,@client,@scopes,@created,@expires,@used,@apps)`,
		sql.Named("id", g.ID), sql.Named("account", g.AccountID), sql.Named("client", g.ClientID), sql.Named("scopes", joinScopes(g.Scopes)),
		sql.Named("created", ts(g.CreatedAt)), sql.Named("expires", ts(g.ExpiresAt)), sql.Named("used", ts(g.LastUsed)),
		sql.Named("apps", joinApps(g.Apps)))
	if isUnique(err) {
		return fmt.Errorf("%w: grant", ErrExists)
	}
	if err != nil {
		return fmt.Errorf("store: put grant: %w", err)
	}
	return nil
}

const grantCols = `id,org_id,account_id,client_id,scopes,created_at,expires_at,last_used,apps`

// grantColsQ is grantCols through a handle, apps qualified (a column named
// like an owned table must be).
const grantColsQ = `agent_grants.id,agent_grants.org_id,agent_grants.account_id,agent_grants.client_id,agent_grants.scopes,
	agent_grants.created_at,agent_grants.expires_at,agent_grants.last_used,agent_grants.apps`

func scanGrant(r rowScanner) (AgentGrant, error) {
	var g AgentGrant
	var scopes, apps string
	var created, exp, used int64
	if err := r.Scan(&g.ID, &g.OrgID, &g.AccountID, &g.ClientID, &scopes, &created, &exp, &used, &apps); err != nil {
		return AgentGrant{}, err
	}
	g.Scopes = splitScopes(scopes)
	var err error
	if g.Apps, err = splitApps(apps); err != nil {
		return AgentGrant{}, err
	}
	g.CreatedAt, g.ExpiresAt, g.LastUsed = fromTS(created), fromTS(exp), fromTS(used)
	return g, nil
}

// TouchGrant sets grant id's last_used to now when it is older than
// now-every, so a busy agent's grant is written at most once per every.
func (s *Store) TouchGrant(ctx context.Context, id string, now time.Time, every time.Duration) error {
	_, err := s.q.ExecContext(ctx, `UPDATE agent_grants SET last_used=? WHERE id=? AND last_used<=?`,
		now.UnixNano(), id, now.Add(-every).UnixNano())
	return err
}

// Grant returns a grant by id; ErrNotFound if there is none.
func (s *Store) Grant(ctx context.Context, id string) (AgentGrant, error) {
	g, err := scanGrant(s.q.QueryRowContext(ctx, `SELECT `+grantCols+` FROM agent_grants WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return AgentGrant{}, ErrNotFound
	}
	return g, err
}

// Grants lists the handle's organisation's grants, oldest first; account
// "" lists all of them.
func (sc *Scoped) Grants(ctx context.Context, account string) ([]AgentGrant, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+grantColsQ+` FROM agent_grants
		WHERE org_id=@sg_org AND (@account='' OR account_id=@account) ORDER BY created_at, id`, sql.Named("account", account))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AgentGrant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// deleteGrantRows deletes a grant's agent tokens, refresh tokens, codes
// and open holds, then the grant, in the current executor.
func (s *Store) deleteGrantRows(ctx context.Context, id string) error {
	for _, q := range []string{
		`DELETE FROM api_tokens WHERE grant_id=?`,
		`DELETE FROM refresh_tokens WHERE grant_id=?`,
		`DELETE FROM oauth_codes WHERE grant_id=?`,
		`UPDATE approval_holds SET state='expired' WHERE grant_id=? AND state IN ('pending','approved')`,
		`DELETE FROM agent_grants WHERE id=?`,
	} {
		if _, err := s.q.ExecContext(ctx, q, id); err != nil {
			return err
		}
	}
	return nil
}

// DeleteGrant deletes the handle's organisation's grant with its agent
// tokens, refresh tokens, codes and open holds, in one transaction;
// ErrNotFound if there is no such grant there.
func (sc *Scoped) DeleteGrant(ctx context.Context, id string) error {
	return sc.Tx(ctx, func(tx *Scoped) error {
		var n int
		if err := tx.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM agent_grants WHERE org_id=@sg_org AND id=@grant`,
			sql.Named("grant", id)).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return ErrNotFound
		}
		return tx.deleteGrantRows(ctx, id)
	})
}

// revokeGrantsWhere deletes every grant matching a WHERE clause, with what
// each one issued, and returns how many grants there were.
func (s *Store) revokeGrantsWhere(ctx context.Context, where string, args ...any) (int, error) {
	var n int
	err := s.Tx(ctx, func(tx *Store) error {
		rows, err := tx.q.QueryContext(ctx, `SELECT id FROM agent_grants WHERE `+where, args...)
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if err := tx.deleteGrantRows(ctx, id); err != nil {
				return err
			}
		}
		n = len(ids)
		return nil
	})
	return n, err
}

// DeleteExpiredGrants deletes the grants that ended by now (one with no
// end counts as ended), with everything they issued, and returns how many
// there were.
func (s *Store) DeleteExpiredGrants(ctx context.Context, now time.Time) (int, error) {
	return s.revokeGrantsWhere(ctx, `expires_at<=?`, now.UnixNano())
}

// DeleteExpiredAgentTokens deletes the agent access tokens that expired
// by now and returns how many there were. (Their grant's refresh tokens
// stay while the grant lives, so a reused one is still seen.)
func (s *Store) DeleteExpiredAgentTokens(ctx context.Context, now time.Time) (int, error) {
	return s.execCount(ctx, `DELETE FROM api_tokens WHERE kind='agent' AND expires_at<=?`, now.UnixNano())
}

// RevokeGrants deletes an account's grants in the handle's organisation,
// with their tokens, and returns how many there were.
func (sc *Scoped) RevokeGrants(ctx context.Context, account string) (int, error) {
	var n int
	err := sc.Tx(ctx, func(tx *Scoped) error {
		rows, err := tx.Q().QueryContext(ctx, `SELECT id FROM agent_grants WHERE org_id=@sg_org AND account_id=@account`,
			sql.Named("account", account))
		if err != nil {
			return err
		}
		var ids []string
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return err
			}
			ids = append(ids, id)
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
		for _, id := range ids {
			if err := tx.deleteGrantRows(ctx, id); err != nil {
				return err
			}
		}
		n = len(ids)
		return nil
	})
	return n, err
}

// deleteGrantRows is the store's deleteGrantRows through the handle: the
// grant's agent tokens, refresh tokens, codes and open holds, then the
// grant. Refresh tokens and codes are box tables, which a handle's Q
// refuses: they are a named operation here, reached only through the
// grant's row in the handle's organisation.
func (sc *Scoped) deleteGrantRows(ctx context.Context, id string) error {
	if sc.scope.org == "" {
		return fmt.Errorf("%w: a handle needs an organisation", ErrOutOfScope)
	}
	for _, q := range []string{
		`DELETE FROM refresh_tokens WHERE grant_id IN (SELECT id FROM agent_grants WHERE org_id=@sg_org AND id=@grant)`,
		`DELETE FROM oauth_codes WHERE grant_id IN (SELECT id FROM agent_grants WHERE org_id=@sg_org AND id=@grant)`,
	} {
		if _, err := sc.st.q.ExecContext(ctx, q, sql.Named("sg_org", sc.scope.org), sql.Named("grant", id)); err != nil {
			return err
		}
	}
	for _, q := range []string{
		`DELETE FROM api_tokens WHERE org_id=@sg_org AND grant_id=@grant`,
		`UPDATE approval_holds SET state='expired' WHERE org_id=@sg_org AND grant_id=@grant AND state IN ('pending','approved')`,
		`DELETE FROM agent_grants WHERE org_id=@sg_org AND id=@grant`,
	} {
		if _, err := sc.Q().ExecContext(ctx, q, sql.Named("grant", id)); err != nil {
			return err
		}
	}
	return nil
}

// RevokeAccountGrants deletes an account's grants in every organisation,
// with their tokens, and returns how many there were.
func (s *Store) RevokeAccountGrants(ctx context.Context, account string) (int, error) {
	if account == "" {
		return 0, nil
	}
	return s.revokeGrantsWhere(ctx, `account_id=?`, account)
}

// ---- codes ----

// PutCode stores an authorisation or device code (already hashed).
func (s *Store) PutCode(ctx context.Context, c OAuthCode) error {
	userCode, err := s.keyed(ctx, hashUserCode, c.UserCodeHash)
	if err != nil {
		return fmt.Errorf("store: put code: %w", err)
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO oauth_codes(hash,kind,user_code_hash,client_id,org_id,account_id,scopes,redirect_uri,challenge,resource,lifetime_s,state,grant_id,used,expires_at,last_poll,apps)
		VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		c.Hash, c.Kind, userCode, c.ClientID, c.OrgID, c.AccountID, joinScopes(c.Scopes), c.RedirectURI, c.Challenge, c.Resource,
		c.LifetimeS, c.State, c.GrantID, c.Used, ts(c.ExpiresAt), ts(c.LastPoll), joinApps(c.Apps))
	if isUnique(err) { // a taken code or user code: the caller draws again
		return fmt.Errorf("%w: code", ErrExists)
	}
	if err != nil {
		return fmt.Errorf("store: put code: %w", err)
	}
	return nil
}

const codeCols = `hash,kind,user_code_hash,client_id,org_id,account_id,scopes,redirect_uri,challenge,resource,lifetime_s,state,grant_id,used,expires_at,last_poll,apps`

func scanCode(r rowScanner) (OAuthCode, error) {
	var c OAuthCode
	var scopes, apps string
	var exp, poll int64
	if err := r.Scan(&c.Hash, &c.Kind, &c.UserCodeHash, &c.ClientID, &c.OrgID, &c.AccountID, &scopes, &c.RedirectURI,
		&c.Challenge, &c.Resource, &c.LifetimeS, &c.State, &c.GrantID, &c.Used, &exp, &poll, &apps); err != nil {
		return OAuthCode{}, err
	}
	c.Scopes = splitScopes(scopes)
	var err error
	if c.Apps, err = splitApps(apps); err != nil {
		return OAuthCode{}, err
	}
	c.ExpiresAt, c.LastPoll = fromTS(exp), fromTS(poll)
	return c, nil
}

// CodeByHash returns a code by its hash; ErrNotFound if there is none.
func (s *Store) CodeByHash(ctx context.Context, h string) (OAuthCode, error) {
	c, err := scanCode(s.q.QueryRowContext(ctx, `SELECT `+codeCols+` FROM oauth_codes WHERE hash=?`, h))
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthCode{}, ErrNotFound
	}
	return c, err
}

// CodeByUserCode returns a device code by the hash of its user code;
// ErrNotFound if there is none.
func (s *Store) CodeByUserCode(ctx context.Context, h string) (OAuthCode, error) {
	if h == "" {
		return OAuthCode{}, ErrNotFound
	}
	hs, err := s.keyedAll(ctx, hashUserCode, h)
	if err != nil {
		return OAuthCode{}, err
	}
	c, err := scanCode(s.q.QueryRowContext(ctx, `SELECT `+codeCols+` FROM oauth_codes WHERE user_code_hash IN (SELECT value FROM json_each(?))`, hs))
	if errors.Is(err, sql.ErrNoRows) {
		return OAuthCode{}, ErrNotFound
	}
	return c, err
}

// UseCode marks a code used, atomically. It returns the code and true the
// first time. When the code was already used it returns the code (so the
// caller can revoke what it issued) and false; for an unknown code it
// returns false and a zero code.
func (s *Store) UseCode(ctx context.Context, h string) (OAuthCode, bool, error) {
	c, err := scanCode(s.q.QueryRowContext(ctx, `UPDATE oauth_codes SET used=1 WHERE hash=? AND used=0 RETURNING `+codeCols, h))
	if err == nil {
		return c, true, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return OAuthCode{}, false, err
	}
	c, err = s.CodeByHash(ctx, h)
	if errors.Is(err, ErrNotFound) {
		return OAuthCode{}, false, nil
	}
	return c, false, err
}

// SetCodeState sets a code's state (pending, approved or denied) and the
// grant it issued; ErrNotFound if there is no such code.
func (s *Store) SetCodeState(ctx context.Context, h, state, grantID string) error {
	n, err := s.execCount(ctx, `UPDATE oauth_codes SET state=?, grant_id=? WHERE hash=?`, state, grantID, h)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// GrantCode records on an approved code the grant made from it. A code no
// longer approved (denied meanwhile), already holding a grant, or unknown
// is ErrNotFound: it makes no grant.
func (s *Store) GrantCode(ctx context.Context, h, grantID string) error {
	n, err := s.execCount(ctx, `UPDATE oauth_codes SET grant_id=? WHERE hash=? AND state='approved' AND grant_id=''`, grantID, h)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// ApproveCode approves a pending code for a person: the organisation, the
// account, the scopes they allowed, the apps (ids; nil: every app, when
// none were asked for) and the grant's lifetime in seconds. A code that is
// not pending (or unknown) is ErrNotFound.
func (s *Store) ApproveCode(ctx context.Context, h, org, account string, scopes, apps []string, lifetimeS int64) error {
	n, err := s.execCount(ctx, `UPDATE oauth_codes SET state='approved', org_id=?, account_id=?, scopes=?, lifetime_s=?, apps=?
		WHERE hash=? AND state='pending'`, org, account, joinScopes(scopes), lifetimeS, joinApps(apps), h)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// DenyApprovedCodes denies an account's codes that a person approved and
// no agent redeemed yet (no grant made from them), in every organisation,
// and returns how many there were: they would otherwise become grants.
func (s *Store) DenyApprovedCodes(ctx context.Context, account string) (int, error) {
	return s.execCount(ctx, `UPDATE oauth_codes SET state='denied' WHERE account_id=? AND account_id<>'' AND state='approved' AND grant_id=''`, account)
}

// CountPendingDeviceCodes counts the device codes waiting for a person at
// now: pending, unused and unexpired (what device authorisation caps).
func (s *Store) CountPendingDeviceCodes(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM oauth_codes WHERE kind='device' AND state='pending' AND used=0 AND expires_at>?`,
		now.UnixNano()).Scan(&n)
	return n, err
}

// DeleteExpiredCodes deletes the codes, used or not, that expired before
// before, and returns how many there were. A used code is kept until then
// so that its reuse is still seen.
func (s *Store) DeleteExpiredCodes(ctx context.Context, before time.Time) (int, error) {
	return s.execCount(ctx, `DELETE FROM oauth_codes WHERE expires_at<?`, before.UnixNano())
}

// TouchCodePoll records when a device code was last polled.
func (s *Store) TouchCodePoll(ctx context.Context, h string, now time.Time) error {
	_, err := s.q.ExecContext(ctx, `UPDATE oauth_codes SET last_poll=? WHERE hash=?`, ts(now), h)
	return err
}

// ---- refresh tokens ----

// PutRefresh stores a refresh token (already hashed) for a grant.
func (s *Store) PutRefresh(ctx context.Context, hash, grantID string) error {
	_, err := s.q.ExecContext(ctx, `INSERT INTO refresh_tokens(hash,grant_id,created_at) VALUES(?,?,?)`,
		hash, grantID, time.Now().UnixNano())
	if err != nil {
		return fmt.Errorf("store: put refresh token: %w", err)
	}
	return nil
}

// RefreshToken returns the grant a refresh token (by hash) belongs to and
// whether it was used; ErrNotFound if there is none.
func (s *Store) RefreshToken(ctx context.Context, hash string) (grantID string, used bool, err error) {
	var usedAt int64
	err = s.q.QueryRowContext(ctx, `SELECT grant_id, used_at FROM refresh_tokens WHERE hash=?`, hash).Scan(&grantID, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, ErrNotFound
	}
	if err != nil {
		return "", false, err
	}
	return grantID, usedAt != 0, nil
}

// RotateRefresh, in one transaction, marks oldHash used and stores newHash
// for the same grant. When oldHash was already used it changes nothing and
// returns reused=true with the grant id, so the caller ends the grant. An
// unknown oldHash is ErrNotFound.
func (s *Store) RotateRefresh(ctx context.Context, oldHash, newHash string, now time.Time) (grantID string, reused bool, err error) {
	err = s.Tx(ctx, func(tx *Store) error {
		var used int64
		err := tx.q.QueryRowContext(ctx, `SELECT grant_id, used_at FROM refresh_tokens WHERE hash=?`, oldHash).Scan(&grantID, &used)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if used != 0 {
			reused = true
			return nil
		}
		n, err := tx.execCount(ctx, `UPDATE refresh_tokens SET used_at=? WHERE hash=? AND used_at=0`, now.UnixNano(), oldHash)
		if err != nil {
			return err
		}
		if n == 0 {
			reused = true
			return nil
		}
		_, err = tx.q.ExecContext(ctx, `INSERT INTO refresh_tokens(hash,grant_id,created_at) VALUES(?,?,?)`, newHash, grantID, now.UnixNano())
		return err
	})
	if err != nil {
		return "", false, err
	}
	return grantID, reused, nil
}

// ---- holds ----

// PutHold stores a hold of the handle's organisation. h.OrgID is the
// handle's, or "" for it; any other is ErrOutOfScope.
func (sc *Scoped) PutHold(ctx context.Context, h ApprovalHold) error {
	if h.OrgID != "" && h.OrgID != sc.Org() {
		return fmt.Errorf("%w: a hold of another organisation", ErrOutOfScope)
	}
	masked := h.MaskedRequest
	if len(masked) == 0 {
		masked = json.RawMessage(`{}`)
	}
	err := sc.Tx(ctx, func(tx *Scoped) error {
		summary, err := tx.st.sealText(ctx, "approval_holds", "summary_enc", tx.Org(), h.Summary, h.ID)
		if err != nil {
			return err
		}
		request, err := tx.st.sealText(ctx, "approval_holds", "masked_request_enc", tx.Org(), string(masked), h.ID)
		if err != nil {
			return err
		}
		hash, err := tx.st.keyed(ctx, hashRequest, h.RequestHash, h.ID)
		if err != nil {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO approval_holds(id,org_id,grant_id,account_id,method,pattern,summary_enc,request_hash,masked_request_enc,target_gen,state,created_at,expires_at,decided_at,ticket_until,app_id)
			VALUES(@id,@sg_org,@grant,@account,@method,@pattern,@summary,@hash,@masked,@gen,@state,@created,@expires,@decided,@ticket,@app)`,
			sql.Named("id", h.ID), sql.Named("grant", h.GrantID), sql.Named("account", h.AccountID), sql.Named("method", h.Method),
			sql.Named("pattern", h.Pattern), sql.Named("summary", summary), sql.Named("hash", hash), sql.Named("masked", request),
			sql.Named("gen", h.TargetGen), sql.Named("state", h.State), sql.Named("created", ts(h.CreatedAt)), sql.Named("expires", ts(h.ExpiresAt)),
			sql.Named("decided", ts(h.DecidedAt)), sql.Named("ticket", ts(h.TicketUntil)), sql.Named("app", h.AppID))
		return err
	})
	if err != nil {
		return fmt.Errorf("store: put hold: %w", err)
	}
	return nil
}

// PutHoldCapped stores a pending hold only if its grant has fewer than max
// pending holds that have not run out. The count and the insert are one
// transaction, which the store begins IMMEDIATE (it holds the write lock
// from its start), so concurrent callers never pass the cap. It reports
// whether the hold was stored.
func (sc *Scoped) PutHoldCapped(ctx context.Context, h ApprovalHold, max int) (bool, error) {
	stored := false
	err := sc.Tx(ctx, func(tx *Scoped) error {
		var n int
		if err := tx.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM approval_holds
			WHERE org_id=@sg_org AND grant_id=@grant AND state='pending' AND expires_at>@now`,
			sql.Named("grant", h.GrantID), sql.Named("now", time.Now().UnixNano())).Scan(&n); err != nil {
			return fmt.Errorf("store: put hold: %w", err)
		}
		if n >= max {
			return nil
		}
		stored = true
		return tx.PutHold(ctx, h)
	})
	if err != nil {
		return false, err
	}
	return stored, nil
}

const holdCols = `id,org_id,grant_id,account_id,method,pattern,summary_enc,request_hash,masked_request_enc,target_gen,state,created_at,expires_at,decided_at,ticket_until,app_id`

func (s *Store) scanHold(ctx context.Context, r rowScanner) (ApprovalHold, error) {
	var h ApprovalHold
	var summary, request atrest.Sealed
	var created, exp, decided, ticket int64
	if err := r.Scan(&h.ID, &h.OrgID, &h.GrantID, &h.AccountID, &h.Method, &h.Pattern, &summary, &h.RequestHash, &request,
		&h.TargetGen, &h.State, &created, &exp, &decided, &ticket, &h.AppID); err != nil {
		return ApprovalHold{}, err
	}
	var err error
	var said, asked bool
	if h.Summary, said, err = s.openRecord(ctx, "approval_holds", "summary_enc", h.OrgID, summary, h.ID); err != nil {
		return ApprovalHold{}, err
	}
	masked, asked, err := s.openRecord(ctx, "approval_holds", "masked_request_enc", h.OrgID, request, h.ID)
	if err != nil {
		return ApprovalHold{}, err
	}
	if h.MaskedRequest = json.RawMessage(masked); !asked {
		h.MaskedRequest = json.RawMessage(`{}`)
	}
	h.Damaged = !said || !asked
	h.CreatedAt, h.ExpiresAt, h.DecidedAt, h.TicketUntil = fromTS(created), fromTS(exp), fromTS(decided), fromTS(ticket)
	return h, nil
}

// Hold returns a hold by id; ErrNotFound if there is none.
func (s *Store) Hold(ctx context.Context, id string) (ApprovalHold, error) {
	h, err := s.scanHold(ctx, s.q.QueryRowContext(ctx, `SELECT `+holdCols+` FROM approval_holds WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return ApprovalHold{}, ErrNotFound
	}
	return h, err
}

// Holds lists the handle's organisation's holds, oldest first, optionally
// of one account ("" for all) and in the given states (none for any).
func (sc *Scoped) Holds(ctx context.Context, account string, states ...string) ([]ApprovalHold, error) {
	st, err := json.Marshal(states)
	if err != nil {
		return nil, err
	}
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+holdCols+` FROM approval_holds
		WHERE org_id=@sg_org AND (@account='' OR account_id=@account)
		AND (@nstates=0 OR state IN (SELECT value FROM json_each(@states))) ORDER BY created_at, id`,
		sql.Named("account", account), sql.Named("nstates", len(states)), sql.Named("states", string(st)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ApprovalHold
	for rows.Next() {
		h, err := sc.st.scanHold(ctx, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// CountPendingHolds counts the pending holds of the handle's
// organisation's grant grantID.
func (sc *Scoped) CountPendingHolds(ctx context.Context, grantID string) (int, error) {
	var n int
	err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM approval_holds WHERE org_id=@sg_org AND grant_id=@grant AND state='pending'`,
		sql.Named("grant", grantID)).Scan(&n)
	return n, err
}

// DecideHold moves the handle's organisation's pending hold to approved or
// denied. An approved hold carries a ticket usable until ticketUntil. A
// hold that is not pending (or unknown there) is ErrNotFound. The
// decision time is the store's clock.
func (sc *Scoped) DecideHold(ctx context.Context, id, state string, ticketUntil time.Time) error {
	if state != "approved" && state != "denied" {
		return fmt.Errorf("store: hold state %q is not a decision", state)
	}
	return sc.updatePendingHold(ctx, `UPDATE approval_holds SET state=@state, decided_at=@now, ticket_until=@ticket
		WHERE org_id=@sg_org AND id=@id AND state='pending'`,
		sql.Named("state", state), sql.Named("now", time.Now().UnixNano()), sql.Named("ticket", ts(ticketUntil)), sql.Named("id", id))
}

// updatePendingHold runs an UPDATE of one pending hold: ErrNotFound when it
// changed none.
func (sc *Scoped) updatePendingHold(ctx context.Context, q string, args ...any) error {
	res, err := sc.Q().ExecContext(ctx, q, args...)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return ErrNotFound
	}
	return nil
}

// UseTicket spends an approved hold's ticket: the hold must be approved,
// its request hash must equal requestHash and now must be before its ticket
// time. It sets the hold used (once) and returns it; otherwise
// ErrTicketRefused and nothing changes.
func (s *Store) UseTicket(ctx context.Context, id, requestHash string, now time.Time) (ApprovalHold, error) {
	var h ApprovalHold
	if requestHash == "" {
		return h, ErrTicketRefused
	}
	requestHash, err := s.keyedAll(ctx, hashRequest, requestHash, id)
	if err != nil {
		return h, err
	}
	err = s.Tx(ctx, func(tx *Store) (err error) {
		h, err = tx.scanHold(ctx, tx.q.QueryRowContext(ctx, `UPDATE approval_holds SET state='used'
			WHERE id=? AND state='approved' AND request_hash IN (SELECT value FROM json_each(?)) AND ticket_until>? RETURNING `+holdCols,
			id, requestHash, now.UnixNano()))
		return err
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ApprovalHold{}, ErrTicketRefused
	}
	if err != nil {
		return ApprovalHold{}, err
	}
	return h, nil
}

// FinishHold sets the handle's organisation's pending hold used without a
// ticket: a fill-in request is answered by the person typing the value, not
// by the agent re-sending anything. A hold that is not pending (or unknown
// there) is ErrNotFound.
func (sc *Scoped) FinishHold(ctx context.Context, id string) error {
	return sc.updatePendingHold(ctx, `UPDATE approval_holds SET state='used', decided_at=@now
		WHERE org_id=@sg_org AND id=@id AND state='pending'`, sql.Named("now", time.Now().UnixNano()), sql.Named("id", id))
}

// ExpireHolds marks the pending holds past their expiry as expired and
// returns how many there were.
func (s *Store) ExpireHolds(ctx context.Context, now time.Time) (int, error) {
	return s.execCount(ctx, `UPDATE approval_holds SET state='expired' WHERE state='pending' AND expires_at<=?`, now.UnixNano())
}

// ExpireTickets marks the approved holds whose ticket time has passed as
// expired and returns how many there were.
func (s *Store) ExpireTickets(ctx context.Context, now time.Time) (int, error) {
	return s.execCount(ctx, `UPDATE approval_holds SET state='expired' WHERE state='approved' AND ticket_until<=?`, now.UnixNano())
}

// ExpireAppHolds expires the handle's organisation's pending and approved
// holds of the app appID (its permanent id), as a rename or a move of it
// does: an approval given for the app under its old name or organisation
// never runs, and a pending one can no longer be approved. A hold that
// was decided keeps its decision time; one still pending takes at as its
// decision time. It returns how many it expired. An app that is not one
// of the handle's apps is ErrNotFound, and nothing changes.
func (sc *Scoped) ExpireAppHolds(ctx context.Context, appID string, at time.Time) (int, error) {
	if appID == "" {
		return 0, ErrNotFound
	}
	var n int
	err := sc.Tx(ctx, func(tx *Scoped) error {
		var found int
		if err := tx.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM apps
			WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`,
			sql.Named("id", appID)).Scan(&found); err != nil {
			return err
		}
		if found == 0 {
			return ErrNotFound
		}
		res, err := tx.Q().ExecContext(ctx, `UPDATE approval_holds
			SET state='expired', decided_at=CASE WHEN decided_at=0 THEN @at ELSE decided_at END
			WHERE org_id=@sg_org AND app_id=@id AND state IN ('pending','approved')
			AND app_id IN (SELECT id FROM apps WHERE org_id=@sg_org AND (@sg_all OR id IN (SELECT value FROM json_each(@sg_app_ids))))`,
			sql.Named("id", appID), sql.Named("at", ts(at)))
		if err != nil {
			return err
		}
		c, err := res.RowsAffected()
		n = int(c)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

// ---- known commands ----

// RecordCommand remembers that an account has run a command (by the hash
// of its argv) in an app. Recording twice is fine.
func (sc *Scoped) RecordCommand(ctx context.Context, account, app, argvHash string) error {
	argvHash, err := sc.st.keyed(ctx, hashCommand, argvHash, sc.scope.org, account)
	if err != nil {
		return err
	}
	_, err = sc.Q().ExecContext(ctx, `INSERT OR IGNORE INTO approved_commands(org_id,account_id,app,argv_hash) VALUES(@sg_org,@account,@app,@hash)`,
		sql.Named("account", account), sql.Named("app", app), sql.Named("hash", argvHash))
	return err
}

// KnownCommand reports whether RecordCommand has seen the command.
func (sc *Scoped) KnownCommand(ctx context.Context, account, app, argvHash string) (bool, error) {
	argvHash, err := sc.st.keyedAll(ctx, hashCommand, argvHash, sc.scope.org, account)
	if err != nil {
		return false, err
	}
	var n int
	err = sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM approved_commands
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))
		AND account_id=@account AND app=@app AND argv_hash IN (SELECT value FROM json_each(@hash))`,
		sql.Named("account", account), sql.Named("app", app), sql.Named("hash", argvHash)).Scan(&n)
	return n > 0, err
}

// ---- sessions ----

// SessionReauth is when the session whose stored (hashed) id is sessionHash
// last proved its person's authenticator: the zero time if never;
// ErrNotFound if there is no such session.
func (s *Store) SessionReauth(ctx context.Context, sessionHash string) (time.Time, error) {
	var at int64
	err := s.q.QueryRowContext(ctx, `SELECT reauth_at FROM sessions WHERE id_hash=?`, sessionHash).Scan(&at)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, ErrNotFound
	}
	if err != nil {
		return time.Time{}, err
	}
	if at == 0 {
		return time.Time{}, nil
	}
	return time.Unix(0, at).UTC(), nil
}

// SetReauth records when the session whose stored (hashed) id is
// sessionHash last proved its person's authenticator, which proves its person
// too (proved_at); ErrNotFound if there is no such session.
func (s *Store) SetReauth(ctx context.Context, sessionHash string, at time.Time) error {
	n, err := s.execCount(ctx, `UPDATE sessions SET reauth_at=?, proved_at=? WHERE id_hash=?`, ts(at), ts(at), sessionHash)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}
