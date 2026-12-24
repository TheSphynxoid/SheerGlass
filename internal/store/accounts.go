package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/identity"
)

// ErrExists is returned when a unique name (slug, account name) is taken.
var ErrExists = errors.New("store: already exists")

// Invite errors. None of them names the invite code or its hash.
var (
	ErrInviteInvalid = errors.New("store: invite not found")
	ErrInviteUsed    = errors.New("store: invite already used")
	ErrInviteExpired = errors.New("store: invite expired")
)

// newPrefix makes organisation prefixes; tests replace it.
var newPrefix = identity.NewPrefix

const maxPrefixTries = 100

// Org is an organisation. Prefix is "" until FillOrgPrefixes has run.
type Org struct {
	ID, Slug, Name, Prefix string
	CreatedAt              time.Time
}

// Account is a person. Password is the stored hash. TOTP is 0 (none), 1
// (pending) or 2 (confirmed). Email is the address notifications go to
// ("" none), usable once EmailVerifiedAt is set; EmailPromptDismissed
// stops the prompt to add one.
type Account struct {
	ID, Name, Password   string
	TOTP                 int
	TOTPLastStep         int64
	Operator             bool
	Failures             int
	LockedUntil          time.Time
	CreatedAt            time.Time
	Email                string
	EmailVerifiedAt      time.Time
	EmailPromptDismissed bool
	// SessionsEnded is accounts.sessions_ended: how many times every
	// session of the account was ended at once.
	SessionsEnded int64
}

// Member is an account's membership of an organisation. Its access is its
// role bindings (Bindings); the members.role column is written "" and read
// by nothing since v0.16.0.
type Member struct {
	OrgID, AccountID string
}

// Invite is a single-use invitation. Hash is the sha256 of the code. OrgID is
// "" for an operator (platform) invite.
type Invite struct {
	Hash, OrgID, Role, CreatedBy string
	// Ref is how a listing names it (inviteRef of its hash): reads fill it
	// in, and the hash never leaves the store.
	Ref      string
	Operator bool
	// Apps limits the invite's role to these app ids; nil is every app.
	Apps              []string
	ExpiresAt, UsedAt time.Time
}

// APIToken is a stored token. ID is what listings and revocation use; Hash
// is the sha256 of the token. Kind is personal, integration, legacy-owner
// or box.
type APIToken struct {
	ID, Hash, OrgID, AccountID, Kind, Name, CreatedBy string
	// GrantID is the agent grant an agent token belongs to; "" otherwise.
	GrantID string
	Scopes  []string
	// Apps limits the token to these app ids. nil is every app; an empty,
	// non-nil slice is no app at all.
	Apps                           []string
	ExpiresAt, CreatedAt, LastUsed time.Time
}

func randHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("store: random id: %w", err)
	}
	return hex.EncodeToString(b), nil
}

func isUnique(err error) bool {
	return err != nil && strings.Contains(err.Error(), "UNIQUE constraint failed")
}

// allocPrefix picks a prefix no other organisation uses and that no
// object name can be read as: no app is called p or p-<x> (whose legacy
// names start sg-p-), and no recorded object name starts sg-p-.
func (s *Store) allocPrefix(ctx context.Context) (string, error) {
	for range maxPrefixTries {
		p, err := newPrefix()
		if err != nil {
			return "", err
		}
		var n int
		err = s.q.QueryRowContext(ctx, `SELECT
			(SELECT COUNT(*) FROM orgs WHERE prefix=@p)
			+ (SELECT COUNT(*) FROM specs WHERE app=@p OR substr(app, 1, length(@p)+1)=@p||'-')
			+ (SELECT COUNT(*) FROM apps WHERE name=@p OR substr(name, 1, length(@p)+1)=@p||'-')
			+ (SELECT COUNT(*) FROM objects WHERE substr(name, 1, length(@p)+4)='sg-'||@p||'-'
				OR substr(next_name, 1, length(@p)+4)='sg-'||@p||'-')`, sql.Named("p", p)).Scan(&n)
		if err != nil {
			return "", err
		}
		if n == 0 {
			return p, nil
		}
	}
	return "", errors.New("store: could not find a free organisation prefix")
}

// FillOrgPrefixes gives every organisation without a prefix a random one
// that no other organisation and no app uses.
func (s *Store) FillOrgPrefixes(ctx context.Context) error {
	return s.Tx(ctx, func(tx *Store) error {
		rows, err := tx.q.QueryContext(ctx, `SELECT id FROM orgs WHERE prefix IS NULL ORDER BY id`)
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
			p, err := tx.allocPrefix(ctx)
			if err != nil {
				return err
			}
			if _, err := tx.q.ExecContext(ctx, `UPDATE orgs SET prefix=? WHERE id=?`, p, id); err != nil {
				return err
			}
		}
		return nil
	})
}

const orgCols = `id,slug,name,COALESCE(prefix,''),created_at`

func scanOrg(r rowScanner) (Org, error) {
	var o Org
	var at int64
	err := r.Scan(&o.ID, &o.Slug, &o.Name, &o.Prefix, &at)
	o.CreatedAt = fromTS(at)
	return o, err
}

// Orgs lists every organisation, by slug.
func (s *Store) Orgs(ctx context.Context) ([]Org, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+orgCols+` FROM orgs ORDER BY slug`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Org
	for rows.Next() {
		o, err := scanOrg(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// CreateOrg creates an organisation with a random id and prefix. A taken
// slug is ErrExists.
func (s *Store) CreateOrg(ctx context.Context, slug, name string) (Org, error) {
	id, err := randHex(8)
	if err != nil {
		return Org{}, err
	}
	var o Org
	err = s.Tx(ctx, func(tx *Store) error {
		p, err := tx.allocPrefix(ctx)
		if err != nil {
			return err
		}
		o = Org{ID: id, Slug: slug, Name: name, Prefix: p, CreatedAt: time.Now().UTC()}
		if _, err := tx.q.ExecContext(ctx, `INSERT INTO orgs(id,slug,name,prefix,created_at) VALUES(?,?,?,?,?)`,
			o.ID, o.Slug, o.Name, o.Prefix, ts(o.CreatedAt)); err != nil {
			return err
		}
		return tx.seedNotifyRules(ctx, o.ID)
	})
	if isUnique(err) {
		return Org{}, fmt.Errorf("%w: organisation %q", ErrExists, slug)
	}
	if err != nil {
		return Org{}, err
	}
	return o, nil
}

// EnsureOrg returns the organisation with id, creating it (slug and name
// id, a prefix allocated like CreateOrg's) when there is none. It makes the
// row of an org that predates organisations (the configured default org).
func (s *Store) EnsureOrg(ctx context.Context, id string) (Org, error) {
	var o Org
	err := s.Tx(ctx, func(tx *Store) error {
		got, err := tx.Org(ctx, id)
		if err == nil {
			o = got
			return nil
		}
		if !errors.Is(err, ErrNotFound) {
			return err
		}
		p, err := tx.allocPrefix(ctx)
		if err != nil {
			return err
		}
		o = Org{ID: id, Slug: id, Name: id, Prefix: p, CreatedAt: time.Now().UTC()}
		if _, err := tx.q.ExecContext(ctx, `INSERT INTO orgs(id,slug,name,prefix,created_at) VALUES(?,?,?,?,?)`,
			o.ID, o.Slug, o.Name, o.Prefix, ts(o.CreatedAt)); err != nil {
			return err
		}
		return tx.seedNotifyRules(ctx, o.ID)
	})
	if isUnique(err) {
		return Org{}, fmt.Errorf("%w: organisation %q", ErrExists, id)
	}
	if err != nil {
		return Org{}, err
	}
	return o, nil
}

// Org returns an organisation by id; ErrNotFound if there is none.
func (s *Store) Org(ctx context.Context, id string) (Org, error) {
	o, err := scanOrg(s.q.QueryRowContext(ctx, `SELECT `+orgCols+` FROM orgs WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Org{}, ErrNotFound
	}
	return o, err
}

// OrgBySlug returns an organisation by slug; ErrNotFound if there is none.
func (s *Store) OrgBySlug(ctx context.Context, slug string) (Org, error) {
	o, err := scanOrg(s.q.QueryRowContext(ctx, `SELECT `+orgCols+` FROM orgs WHERE slug=?`, slug))
	if errors.Is(err, sql.ErrNoRows) {
		return Org{}, ErrNotFound
	}
	return o, err
}

// CreateAccount creates an account with a random id. password is the
// already-hashed password. A taken name is ErrExists.
func (s *Store) CreateAccount(ctx context.Context, name, password string, operator bool) (Account, error) {
	id, err := randHex(8)
	if err != nil {
		return Account{}, err
	}
	a := Account{ID: id, Name: name, Password: password, Operator: operator, CreatedAt: time.Now().UTC()}
	_, err = s.q.ExecContext(ctx, `INSERT INTO accounts(id,name,password,operator,created_at) VALUES(?,?,?,?,?)`,
		a.ID, a.Name, a.Password, boolInt(operator), ts(a.CreatedAt))
	if isUnique(err) {
		return Account{}, fmt.Errorf("%w: account %q", ErrExists, name)
	}
	if err != nil {
		return Account{}, err
	}
	return a, nil
}

const accountCols = `id,name,password,totp,totp_last_step,operator,failures,locked_until,created_at,
	email,email_verified_at,email_prompt_dismissed,sessions_ended`

func scanAccount(r rowScanner) (Account, error) {
	var a Account
	var op, dismissed int
	var locked, at, verified int64
	err := r.Scan(&a.ID, &a.Name, &a.Password, &a.TOTP, &a.TOTPLastStep, &op, &a.Failures, &locked, &at,
		&a.Email, &verified, &dismissed, &a.SessionsEnded)
	a.Operator, a.EmailPromptDismissed = op != 0, dismissed != 0
	a.LockedUntil, a.CreatedAt, a.EmailVerifiedAt = fromTS(locked), fromTS(at), fromTS(verified)
	return a, err
}

// Account returns an account by id; ErrNotFound if there is none.
func (s *Store) Account(ctx context.Context, id string) (Account, error) {
	a, err := scanAccount(s.q.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE id=?`, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	return a, err
}

// AccountByName returns an account by name; ErrNotFound if there is none.
func (s *Store) AccountByName(ctx context.Context, name string) (Account, error) {
	a, err := scanAccount(s.q.QueryRowContext(ctx, `SELECT `+accountCols+` FROM accounts WHERE name=?`, name))
	if errors.Is(err, sql.ErrNoRows) {
		return Account{}, ErrNotFound
	}
	return a, err
}

// SetMember adds an account to the handle's organisation or changes its
// role: its bindings there become one org-scope binding of role, made by
// by (the acting account, "" for none) (see SetBindings).
func (sc *Scoped) SetMember(ctx context.Context, account, role, by string) error {
	return sc.SetBindings(ctx, account, []RoleBinding{{RoleID: role, ScopeKind: ScopeKindOrg, CreatedBy: by}})
}

// RemoveMember removes an account from the handle's organisation, with its
// role bindings there; ErrNotFound if it was not a member.
func (sc *Scoped) RemoveMember(ctx context.Context, account string) error {
	return sc.Tx(ctx, func(tx *Scoped) error {
		res, err := tx.Q().ExecContext(ctx, `DELETE FROM members WHERE org_id=@sg_org AND account_id=@account`, sql.Named("account", account))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		_, err = tx.Q().ExecContext(ctx, `DELETE FROM role_bindings WHERE org_id=@sg_org AND principal_kind=@kind AND principal_id=@account`,
			sql.Named("kind", PrincipalAccount), sql.Named("account", account))
		return err
	})
}

func scanMembers(rows *sql.Rows, err error) ([]Member, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Member
	for rows.Next() {
		var m Member
		if err := rows.Scan(&m.OrgID, &m.AccountID); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Member returns account's membership of the handle's organisation;
// ErrNotFound if it is not a member.
func (sc *Scoped) Member(ctx context.Context, account string) (Member, error) {
	m := Member{OrgID: sc.Org(), AccountID: account}
	var one int
	err := sc.Q().QueryRowContext(ctx, `SELECT 1 FROM members WHERE org_id=@sg_org AND account_id=@account`,
		sql.Named("account", account)).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return Member{}, ErrNotFound
	}
	if err != nil {
		return Member{}, err
	}
	return m, nil
}

// Members lists the handle's organisation's members.
func (sc *Scoped) Members(ctx context.Context) ([]Member, error) {
	return scanMembers(sc.Q().QueryContext(ctx, `SELECT org_id,account_id FROM members WHERE org_id=@sg_org ORDER BY org_id,account_id`))
}

// Memberships lists the organisations an account belongs to. It stays on
// the store: it reads across organisations, for the account itself.
func (s *Store) Memberships(ctx context.Context, account string) ([]Member, error) {
	return scanMembers(s.q.QueryContext(ctx, `SELECT org_id,account_id FROM members WHERE account_id=? ORDER BY org_id,account_id`, account))
}

// PutInvite stores an invite to the handle's organisation (by hash; the
// code itself is never stored). inv.OrgID is the handle's, or "" for it;
// any other is ErrOutOfScope. An invite must expire: a zero ExpiresAt is
// refused.
func (sc *Scoped) PutInvite(ctx context.Context, inv Invite) error {
	if inv.OrgID != "" && inv.OrgID != sc.Org() {
		return fmt.Errorf("%w: an invite to another organisation", ErrOutOfScope)
	}
	if inv.ExpiresAt.IsZero() {
		return errors.New("store: put invite: an invite needs an expiry")
	}
	_, err := sc.Q().ExecContext(ctx, `INSERT INTO invites(hash,org_id,role,operator,created_by,expires_at,used_at,apps)
		VALUES(@hash,@sg_org,@role,@operator,@by,@expires,0,@apps)`, sql.Named("hash", inv.Hash), sql.Named("role", inv.Role),
		sql.Named("operator", boolInt(inv.Operator)), sql.Named("by", inv.CreatedBy), sql.Named("expires", ts(inv.ExpiresAt)),
		sql.Named("apps", joinApps(inv.Apps)))
	return err
}

// inviteCols are the columns scanInvites reads (apps qualified: a bare
// apps names the apps table to the handle's check).
const inviteCols = `hash,org_id,role,operator,created_by,expires_at,used_at,invites.apps`

func scanInvites(rows *sql.Rows, err error) ([]Invite, error) {
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Invite
	for rows.Next() {
		var inv Invite
		var op int
		var exp, used int64
		var apps string
		if err := rows.Scan(&inv.Hash, &inv.OrgID, &inv.Role, &op, &inv.CreatedBy, &exp, &used, &apps); err != nil {
			return nil, err
		}
		if inv.Apps, err = splitApps(apps); err != nil {
			return nil, err
		}
		inv.Ref, inv.Operator, inv.ExpiresAt = inviteRef(inv.Hash), op != 0, fromTS(exp)
		out = append(out, inv)
	}
	return out, rows.Err()
}

// Invites lists the handle's organisation's invites that are unused and
// not expired at now, oldest first.
func (sc *Scoped) Invites(ctx context.Context, now time.Time) ([]Invite, error) {
	return scanInvites(sc.Q().QueryContext(ctx, `SELECT `+inviteCols+` FROM invites
		WHERE org_id=@sg_org AND used_at=0 AND expires_at>@now ORDER BY expires_at, hash`, sql.Named("now", now.UnixNano())))
}

// DeleteInvites deletes the handle's organisation's unused invites whose
// refs are listed, and returns how many it deleted.
func (sc *Scoped) DeleteInvites(ctx context.Context, refs ...string) (int, error) {
	n := 0
	err := sc.Tx(ctx, func(tx *Scoped) error {
		invs, err := scanInvites(tx.Q().QueryContext(ctx, `SELECT `+inviteCols+` FROM invites WHERE org_id=@sg_org AND used_at=0`))
		if err != nil {
			return err
		}
		for _, inv := range invs {
			if !slices.Contains(refs, inv.Ref) {
				continue
			}
			if _, err := tx.Q().ExecContext(ctx, `DELETE FROM invites WHERE org_id=@sg_org AND hash=@hash AND used_at=0`,
				sql.Named("hash", inv.Hash)); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// PlatformInvites lists the operator invites of no organisation that are
// unused and not expired at now, oldest first.
func (s *Store) PlatformInvites(ctx context.Context, now time.Time) ([]Invite, error) {
	return scanInvites(s.q.QueryContext(ctx, `SELECT `+inviteCols+` FROM invites
		WHERE org_id='' AND operator<>0 AND used_at=0 AND expires_at>? ORDER BY expires_at, hash`, now.UnixNano()))
}

// DeletePlatformInvites deletes the unused operator invites of no
// organisation whose refs are listed, and returns how many it deleted.
func (s *Store) DeletePlatformInvites(ctx context.Context, refs ...string) (int, error) {
	n := 0
	err := s.Tx(ctx, func(tx *Store) error {
		invs, err := scanInvites(tx.q.QueryContext(ctx, `SELECT `+inviteCols+` FROM invites WHERE org_id='' AND used_at=0`))
		if err != nil {
			return err
		}
		for _, inv := range invs {
			if !slices.Contains(refs, inv.Ref) {
				continue
			}
			if _, err := tx.q.ExecContext(ctx, `DELETE FROM invites WHERE org_id='' AND hash=? AND used_at=0`, inv.Hash); err != nil {
				return err
			}
			n++
		}
		return nil
	})
	return n, err
}

// RevokeAccountInvites deletes every unused invite account made, in every
// organisation and none (operator invites), and returns how many: the
// recovery of an account (its authenticator reset or replaced, its password
// changed, every session ended) ends what a thief who held it could have
// handed out.
func (s *Store) RevokeAccountInvites(ctx context.Context, account string) (int, error) {
	if account == "" {
		return 0, nil
	}
	return s.execCount(ctx, `DELETE FROM invites WHERE created_by=? AND used_at=0`, account)
}

// PutPlatformInvite stores an operator invite of no organisation (an empty
// org_id), which makes an operator account; its OrgID must be "". It
// belongs to no organisation's handle. An invite must expire.
func (s *Store) PutPlatformInvite(ctx context.Context, inv Invite) error {
	if inv.OrgID != "" || !inv.Operator {
		return errors.New("store: put platform invite: an operator invite of no organisation")
	}
	if inv.ExpiresAt.IsZero() {
		return errors.New("store: put invite: an invite needs an expiry")
	}
	_, err := s.q.ExecContext(ctx, `INSERT INTO invites(hash,org_id,role,operator,created_by,expires_at,used_at,apps)
		VALUES(?,'',?,1,?,?,0,?)`, inv.Hash, inv.Role, inv.CreatedBy, ts(inv.ExpiresAt), joinApps(inv.Apps))
	return err
}

// TakeInvite marks an invite used and returns it, in one transaction. An
// unknown invite is ErrInviteInvalid, a used one ErrInviteUsed and one
// expired at now ErrInviteExpired (and stays unused). An invite with no
// expiry never expires.
func (s *Store) TakeInvite(ctx context.Context, hash string, now time.Time) (Invite, error) {
	var inv Invite
	err := s.Tx(ctx, func(tx *Store) error {
		var op int
		var exp, used int64
		var apps string
		err := tx.q.QueryRowContext(ctx, `SELECT hash,org_id,role,operator,created_by,expires_at,used_at,apps FROM invites WHERE hash=?`,
			hash).Scan(&inv.Hash, &inv.OrgID, &inv.Role, &op, &inv.CreatedBy, &exp, &used, &apps)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrInviteInvalid
		}
		if err != nil {
			return err
		}
		if inv.Apps, err = splitApps(apps); err != nil {
			return err
		}
		if used != 0 {
			return ErrInviteUsed
		}
		if exp != 0 && exp <= now.UnixNano() {
			return ErrInviteExpired
		}
		res, err := tx.q.ExecContext(ctx, `UPDATE invites SET used_at=? WHERE hash=? AND used_at=0`, now.UnixNano(), hash)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n != 1 {
			return ErrInviteUsed
		}
		inv.Operator, inv.ExpiresAt, inv.UsedAt = op != 0, fromTS(exp), now.UTC()
		inv.Ref = inviteRef(inv.Hash)
		return nil
	})
	if err != nil {
		return Invite{}, err
	}
	return inv, nil
}

// newTokenRow fills in a token's id and creation time when they are empty.
func newTokenRow(t APIToken) (APIToken, error) {
	if t.ID == "" {
		id, err := randHex(8)
		if err != nil {
			return APIToken{}, err
		}
		t.ID = id
	}
	if t.CreatedAt.IsZero() {
		t.CreatedAt = time.Now().UTC()
	}
	return t, nil
}

// PutAPIToken stores a token of the handle's organisation and returns it
// with its id and creation time filled in when they were empty. t.OrgID is
// the handle's, or "" for it; any other is ErrOutOfScope.
func (sc *Scoped) PutAPIToken(ctx context.Context, t APIToken) (APIToken, error) {
	if t.OrgID != "" && t.OrgID != sc.Org() {
		return APIToken{}, fmt.Errorf("%w: a token of another organisation", ErrOutOfScope)
	}
	t, err := newTokenRow(t)
	if err != nil {
		return APIToken{}, err
	}
	t.OrgID = sc.Org()
	_, err = sc.Q().ExecContext(ctx, `INSERT INTO api_tokens(hash,id,org_id,account_id,kind,name,scopes,expires_at,created_by,created_at,last_used,grant_id,apps)
		VALUES(@hash,@id,@sg_org,@account,@kind,@name,@scopes,@expires,@by,@created,@used,@grant,@apps)`,
		sql.Named("hash", t.Hash), sql.Named("id", t.ID), sql.Named("account", t.AccountID), sql.Named("kind", t.Kind),
		sql.Named("name", t.Name), sql.Named("scopes", strings.Join(t.Scopes, ",")), sql.Named("expires", ts(t.ExpiresAt)),
		sql.Named("by", t.CreatedBy), sql.Named("created", ts(t.CreatedAt)), sql.Named("used", ts(t.LastUsed)),
		sql.Named("grant", t.GrantID), sql.Named("apps", joinApps(t.Apps)))
	if err != nil {
		return APIToken{}, fmt.Errorf("store: put api token: %w", err)
	}
	return t, nil
}

// PutPlatformToken stores a platform token (an empty org_id: an operator's
// sign-in token) and returns it like PutAPIToken; its OrgID must be "". It
// belongs to no organisation's handle.
func (s *Store) PutPlatformToken(ctx context.Context, t APIToken) (APIToken, error) {
	if t.OrgID != "" {
		return APIToken{}, errors.New("store: put platform token: a platform token has no organisation")
	}
	t, err := newTokenRow(t)
	if err != nil {
		return APIToken{}, err
	}
	_, err = s.q.ExecContext(ctx, `INSERT INTO api_tokens(hash,id,org_id,account_id,kind,name,scopes,expires_at,created_by,created_at,last_used,grant_id,apps)
		VALUES(?,?,'',?,?,?,?,?,?,?,?,?,?)`, t.Hash, t.ID, t.AccountID, t.Kind, t.Name,
		strings.Join(t.Scopes, ","), ts(t.ExpiresAt), t.CreatedBy, ts(t.CreatedAt), ts(t.LastUsed), t.GrantID, joinApps(t.Apps))
	if err != nil {
		return APIToken{}, fmt.Errorf("store: put api token: %w", err)
	}
	return t, nil
}

// APIToken returns a token by its hash; ErrNotFound if there is none.
func (s *Store) APIToken(ctx context.Context, hash string) (APIToken, error) {
	var t APIToken
	var scopes, apps string
	var exp, created, used int64
	err := s.q.QueryRowContext(ctx, `SELECT hash,id,org_id,account_id,kind,name,scopes,expires_at,created_by,created_at,last_used,grant_id,apps
		FROM api_tokens WHERE hash=?`, hash).Scan(&t.Hash, &t.ID, &t.OrgID, &t.AccountID, &t.Kind, &t.Name,
		&scopes, &exp, &t.CreatedBy, &created, &used, &t.GrantID, &apps)
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrNotFound
	}
	if err != nil {
		return APIToken{}, err
	}
	if t.Apps, err = splitApps(apps); err != nil {
		return APIToken{}, err
	}
	if scopes != "" {
		t.Scopes = strings.Split(scopes, ",")
	}
	t.ExpiresAt, t.CreatedAt, t.LastUsed = fromTS(exp), fromTS(created), fromTS(used)
	return t, nil
}

// TouchAPIToken sets a token's last_used to now when it is older than
// now-every, so a busy token is written at most once per every.
func (s *Store) TouchAPIToken(ctx context.Context, hash string, now time.Time, every time.Duration) error {
	_, err := s.q.ExecContext(ctx, `UPDATE api_tokens SET last_used=? WHERE hash=? AND last_used<=?`,
		now.UnixNano(), hash, now.Add(-every).UnixNano())
	return err
}

// RevokeTokens deletes an account's tokens in the handle's organisation,
// agent tokens included, and returns how many there were. Its tokens in
// other organisations stay.
func (sc *Scoped) RevokeTokens(ctx context.Context, account string) (int, error) {
	var n int
	err := sc.Tx(ctx, func(tx *Scoped) error {
		// The count is taken first: the person's agent grants end with
		// their tokens, and their agent tokens go with the grants.
		if err := tx.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE org_id=@sg_org AND account_id=@account`,
			sql.Named("account", account)).Scan(&n); err != nil {
			return err
		}
		if _, err := tx.RevokeGrants(ctx, account); err != nil {
			return err
		}
		_, err := tx.Q().ExecContext(ctx, `DELETE FROM api_tokens WHERE org_id=@sg_org AND account_id=@account`, sql.Named("account", account))
		return err
	})
	return n, err
}

// tokenListColsQ is the token columns a handle reads, apps qualified (a
// column named like an owned table must be, through a handle).
const tokenListColsQ = `api_tokens.id,api_tokens.org_id,api_tokens.account_id,api_tokens.kind,api_tokens.name,api_tokens.scopes,
	api_tokens.expires_at,api_tokens.created_by,api_tokens.created_at,api_tokens.last_used,api_tokens.grant_id,api_tokens.apps`

// scanTokenRow scans tokenListColsQ; the hash is left empty.
func scanTokenRow(r rowScanner) (APIToken, error) {
	var t APIToken
	var scopes, apps string
	var exp, created, used int64
	if err := r.Scan(&t.ID, &t.OrgID, &t.AccountID, &t.Kind, &t.Name, &scopes, &exp, &t.CreatedBy, &created, &used, &t.GrantID, &apps); err != nil {
		return APIToken{}, err
	}
	var err error
	if t.Apps, err = splitApps(apps); err != nil {
		return APIToken{}, err
	}
	if scopes != "" {
		t.Scopes = strings.Split(scopes, ",")
	}
	t.ExpiresAt, t.CreatedAt, t.LastUsed = fromTS(exp), fromTS(created), fromTS(used)
	return t, nil
}

// APITokens lists the handle's organisation's tokens, oldest first,
// without their hashes.
func (sc *Scoped) APITokens(ctx context.Context) ([]APIToken, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+tokenListColsQ+` FROM api_tokens WHERE org_id=@sg_org ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		t, err := scanTokenRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// APITokenByID returns the handle's organisation's token by id, without
// its hash; ErrNotFound if there is no such token there.
func (sc *Scoped) APITokenByID(ctx context.Context, id string) (APIToken, error) {
	t, err := scanTokenRow(sc.Q().QueryRowContext(ctx, `SELECT `+tokenListColsQ+` FROM api_tokens WHERE org_id=@sg_org AND id=@id`,
		sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return APIToken{}, ErrNotFound
	}
	return t, err
}

// DeleteAPIToken deletes the handle's organisation's token by id;
// ErrNotFound if there is no such token there.
func (sc *Scoped) DeleteAPIToken(ctx context.Context, id string) error {
	res, err := sc.Q().ExecContext(ctx, `DELETE FROM api_tokens WHERE org_id=@sg_org AND id=@id`, sql.Named("id", id))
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

// RevokeSessions deletes an account's UI sessions in one organisation and
// returns how many there were.
func (s *Store) RevokeSessions(ctx context.Context, org, account string) (int, error) {
	res, err := s.q.ExecContext(ctx, `DELETE FROM sessions WHERE org_id=? AND account_id=?`, org, account)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// RenameOrg sets an organisation's slug and name. A taken slug is
// ErrExists; an unknown organisation ErrNotFound.
func (s *Store) RenameOrg(ctx context.Context, id, slug, name string) error {
	res, err := s.q.ExecContext(ctx, `UPDATE orgs SET slug=?, name=? WHERE id=?`, slug, name, id)
	if isUnique(err) {
		return fmt.Errorf("%w: organisation %q", ErrExists, slug)
	}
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

// AppCount is how many apps (with any spec) the handle reaches.
func (sc *Scoped) AppCount(ctx context.Context) (int, error) {
	var n int
	err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(DISTINCT app) FROM specs
		WHERE org_id=@sg_org AND (@sg_all OR app IN (SELECT value FROM json_each(@sg_apps)))`).Scan(&n)
	return n, err
}

// NodeCount is how many nodes are granted to an organisation.
func (s *Store) NodeCount(ctx context.Context, org string) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM node_grants WHERE org_id=?`, org).Scan(&n)
	return n, err
}

// RevokeIntegrationTokens deletes the integration tokens createdBy (an
// account id) made in the handle's organisation and returns how many
// there were.
func (sc *Scoped) RevokeIntegrationTokens(ctx context.Context, createdBy string) (int, error) {
	res, err := sc.Q().ExecContext(ctx, `DELETE FROM api_tokens WHERE org_id=@sg_org AND kind='integration' AND created_by=@by`,
		sql.Named("by", createdBy))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// DeleteOrg deletes an organisation with its settings, vault secrets and
// vault key, members, invites, API tokens, join tokens, UI sessions, agent
// access records (grants, codes, refresh tokens, holds, known commands),
// apps, custom roles with their permissions and role bindings, its node
// grants, assigned hosts, recorded objects and its notifications (channels,
// rules, events, inbox, deliveries, mutes, state), in one transaction;
// ErrNotFound if there is none. Its audit log stays, and with it the
// records key that opens it. The caller checks it has no apps and no nodes.
func (s *Store) DeleteOrg(ctx context.Context, id string) error {
	return s.Tx(ctx, func(tx *Store) error {
		res, err := tx.q.ExecContext(ctx, `DELETE FROM orgs WHERE id=?`, id)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrNotFound
		}
		// Grants first: they take their refresh tokens and agent tokens.
		if _, err := tx.revokeGrantsWhere(ctx, `org_id=?`, id); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM role_permissions WHERE role_id IN (SELECT id FROM roles WHERE org_id=?)`, id); err != nil {
			return err
		}
		for _, table := range []string{"settings", "secrets", "members", "invites", "api_tokens",
			"sessions", "agent_grants", "oauth_codes", "approval_holds", "approved_commands",
			"apps", "roles", "role_bindings", "node_grants", "host_assignments", "objects",
			"notify_channels", "notify_rules", "notify_events", "notify_inbox", "notify_deliveries", "notify_mutes",
			"notify_state"} {
			if _, err := tx.q.ExecContext(ctx, `DELETE FROM `+table+` WHERE org_id=?`, id); err != nil {
				return err
			}
		}
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM join_tokens WHERE grant_org=?`, id); err != nil {
			return err
		}
		return tx.deleteOrgKeys(ctx, id)
	})
}

// deleteOrgKeys deletes the keys of a deleted organisation that no value
// needs any more: its vault key, and its records key unless a row is left
// (the audit log, or a deleted app's history).
func (s *Store) deleteOrgKeys(ctx context.Context, org string) error {
	if _, err := s.q.ExecContext(ctx, `DELETE FROM data_keys WHERE org_id=? AND purpose=?`, org, purposeVault); err != nil {
		return err
	}
	for _, c := range SealedColumns {
		if c.Purpose != purposeRecords {
			continue
		}
		var used bool
		if err := s.q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM `+c.Table+` WHERE `+c.Org+`=? AND `+c.New+` IS NOT NULL)`,
			org).Scan(&used); err != nil || used {
			return err
		}
	}
	_, err := s.q.ExecContext(ctx, `DELETE FROM data_keys WHERE org_id=? AND purpose=?`, org, purposeRecords)
	return err
}

// RecordLoginFailure counts a failed sign-in under key and returns the
// count in the current window. A failure more than window after the window
// began starts a new window.
func (s *Store) RecordLoginFailure(ctx context.Context, key string, now time.Time, window time.Duration) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `INSERT INTO login_attempts(key,failures,window_start) VALUES(?,1,?)
		ON CONFLICT(key) DO UPDATE SET
			failures = CASE WHEN login_attempts.window_start + ? > ? THEN login_attempts.failures + 1 ELSE 1 END,
			window_start = CASE WHEN login_attempts.window_start + ? > ? THEN login_attempts.window_start ELSE excluded.window_start END
		RETURNING failures`, key, now.UnixNano(), int64(window), now.UnixNano(), int64(window), now.UnixNano()).Scan(&n)
	return n, err
}

// ClearLoginFailures forgets the failures counted under key.
func (s *Store) ClearLoginFailures(ctx context.Context, key string) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM login_attempts WHERE key=?`, key)
	return err
}

// LoginFailures is how many attempts are counted under key in a window
// that began less than window before now (0 when none is).
func (s *Store) LoginFailures(ctx context.Context, key string, now time.Time, window time.Duration) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT failures FROM login_attempts WHERE key=? AND window_start + ? > ?`,
		key, int64(window), now.UnixNano()).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

// ClearLoginFailuresUnder forgets the failures counted under key and under
// every key that begins with key and "|" (an account's pairs with an
// address or a credential).
func (s *Store) ClearLoginFailuresUnder(ctx context.Context, key string) error {
	p := key + "|"
	_, err := s.q.ExecContext(ctx, `DELETE FROM login_attempts WHERE key=? OR substr(key,1,?)=?`, key, len(p), p)
	return err
}

// Accounts lists every account, by name.
func (s *Store) Accounts(ctx context.Context) ([]Account, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+accountCols+` FROM accounts ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Account
	for rows.Next() {
		a, err := scanAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetAccountTOTP sets an account's TOTP state (0 none, 1 pending, 2
// confirmed); ErrNotFound if there is no such account.
func (s *Store) SetAccountTOTP(ctx context.Context, id string, state int) error {
	return s.updateAccount(ctx, `UPDATE accounts SET totp=? WHERE id=?`, state, id)
}

// UseTOTPStep records step as the account's last accepted TOTP step when
// the account's TOTP state is from and step is above the last one, and
// sets the state to 2 (confirmed). It reports whether it did: false means
// the step was already used (or the state was not from), so the code must
// be refused.
func (s *Store) UseTOTPStep(ctx context.Context, id string, from int, step int64) (bool, error) {
	res, err := s.q.ExecContext(ctx, `UPDATE accounts SET totp=2, totp_last_step=? WHERE id=? AND totp=? AND totp_last_step<?`,
		step, id, from, step)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// SetAccountOperator sets an account's operator flag; ErrNotFound if there
// is no such account.
func (s *Store) SetAccountOperator(ctx context.Context, id string, on bool) error {
	return s.updateAccount(ctx, `UPDATE accounts SET operator=? WHERE id=?`, on, id)
}

// OperatorCount is how many accounts are working operators: the operator
// flag set and TOTP confirmed (they can sign in).
func (s *Store) OperatorCount(ctx context.Context) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts WHERE operator<>0 AND totp=2`).Scan(&n)
	return n, err
}

// RevokeAccountTokens deletes every API token of an account, in every
// organisation and none (platform tokens), and returns how many there were.
func (s *Store) RevokeAccountTokens(ctx context.Context, account string) (int, error) {
	var n int
	err := s.Tx(ctx, func(tx *Store) error {
		// Counted first, as RevokeTokens does: the agent tokens go with the
		// account's grants.
		if err := tx.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE account_id=? AND account_id<>''`, account).Scan(&n); err != nil {
			return err
		}
		if _, err := tx.RevokeAccountGrants(ctx, account); err != nil {
			return err
		}
		_, err := tx.q.ExecContext(ctx, `DELETE FROM api_tokens WHERE account_id=? AND account_id<>''`, account)
		return err
	})
	return n, err
}

// RevokePlatformTokens deletes an account's platform tokens (organisation
// "") and returns how many there were.
func (s *Store) RevokePlatformTokens(ctx context.Context, account string) (int, error) {
	return s.execCount(ctx, `DELETE FROM api_tokens WHERE org_id='' AND account_id=? AND account_id<>''`, account)
}

// RevokeAccountSessions deletes every UI session of an account, in every
// organisation, and returns how many there were.
func (s *Store) RevokeAccountSessions(ctx context.Context, account string) (int, error) {
	if err := s.sessionsEnded(ctx, account); err != nil {
		return 0, err
	}
	return s.execCount(ctx, `DELETE FROM sessions WHERE account_id=? AND account_id<>''`, account)
}

func (s *Store) execCount(ctx context.Context, q string, args ...any) (int, error) {
	res, err := s.q.ExecContext(ctx, q, args...)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// EnrolTOTP moves an account's TOTP state from 0 (none) to 1 (pending).
// It reports whether it did: false when the state was not 0.
func (s *Store) EnrolTOTP(ctx context.Context, id string) (bool, error) {
	n, err := s.execCount(ctx, `UPDATE accounts SET totp=1 WHERE id=? AND totp=0`, id)
	return n == 1, err
}

// LockAccount sets the time until which an account's sign-ins are refused
// (the zero time unlocks it); ErrNotFound if there is no such account.
func (s *Store) LockAccount(ctx context.Context, id string, until time.Time) error {
	return s.updateAccount(ctx, `UPDATE accounts SET locked_until=? WHERE id=?`, ts(until), id)
}

func (s *Store) updateAccount(ctx context.Context, q string, args ...any) error {
	res, err := s.q.ExecContext(ctx, q, args...)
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

// ReserveLoginAttempt counts one attempt under key at now, atomically, and
// reports the count in the current window including it: the attempt may be
// evaluated only when the count is at most limit. The attempt is the
// failure record; a success clears or releases it. A window that began
// window or more before now starts again at 1. The attempt that reaches
// limit restarts the window at now, so a key at its limit is refused for a
// whole window from then; later refused attempts do not extend it.
func (s *Store) ReserveLoginAttempt(ctx context.Context, key string, now time.Time, window time.Duration, limit int) (int, error) {
	var n int
	t, w := now.UnixNano(), int64(window)
	err := s.q.QueryRowContext(ctx, `INSERT INTO login_attempts(key,failures,window_start) VALUES(?,1,?)
		ON CONFLICT(key) DO UPDATE SET
			failures = CASE WHEN login_attempts.window_start + ? > ? THEN login_attempts.failures + 1 ELSE 1 END,
			window_start = CASE
				WHEN login_attempts.window_start + ? <= ? THEN excluded.window_start
				WHEN login_attempts.failures + 1 = ? THEN excluded.window_start
				ELSE login_attempts.window_start END
		RETURNING failures`, key, t, w, t, w, t, limit).Scan(&n)
	return n, err
}

// PruneLoginAttempts deletes the counts whose window began before before:
// no window of a count is longer than a day, so one that began earlier
// counts nothing any more.
func (s *Store) PruneLoginAttempts(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.q.ExecContext(ctx, `DELETE FROM login_attempts WHERE window_start < ?`, before.UnixNano())
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// ReleaseLoginAttempt takes back one attempt counted under key (a success
// that should not count against the key).
func (s *Store) ReleaseLoginAttempt(ctx context.Context, key string) error {
	_, err := s.q.ExecContext(ctx, `UPDATE login_attempts SET failures = failures - 1 WHERE key=? AND failures > 0`, key)
	return err
}

// PeekInvite checks, without taking it, that the invite with hash exists,
// is unused and has not expired at now: ErrInviteInvalid, ErrInviteUsed or
// ErrInviteExpired otherwise. TakeInvite stays the authority.
func (s *Store) PeekInvite(ctx context.Context, hash string, now time.Time) error {
	var exp, used int64
	err := s.q.QueryRowContext(ctx, `SELECT expires_at, used_at FROM invites WHERE hash=?`, hash).Scan(&exp, &used)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ErrInviteInvalid
	case err != nil:
		return err
	case used != 0:
		return ErrInviteUsed
	case exp != 0 && exp <= now.UnixNano():
		return ErrInviteExpired
	}
	return nil
}

// PendingInvites counts the invites that are unused and not expired at now.
func (s *Store) PendingInvites(ctx context.Context, now time.Time) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM invites WHERE used_at=0 AND (expires_at=0 OR expires_at>?)`,
		now.UnixNano()).Scan(&n)
	return n, err
}

// AnyOperator reports whether any account is an operator, whatever its
// TOTP state.
func (s *Store) AnyOperator(ctx context.Context) (bool, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM accounts WHERE operator<>0`).Scan(&n)
	return n > 0, err
}

// LinkLegacyOwnerTokens links every account-less legacy-owner token of the
// handle's organisation to account and returns how many there were.
func (sc *Scoped) LinkLegacyOwnerTokens(ctx context.Context, account string) (int, error) {
	res, err := sc.Q().ExecContext(ctx, `UPDATE api_tokens SET account_id=@account
		WHERE org_id=@sg_org AND kind='legacy-owner' AND account_id=''`, sql.Named("account", account))
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// DeleteTokensOfKind deletes every API token of kind, in every
// organisation and none, and returns how many there were.
func (s *Store) DeleteTokensOfKind(ctx context.Context, kind string) (int, error) {
	return s.execCount(ctx, `DELETE FROM api_tokens WHERE kind=?`, kind)
}

// SetTOTPStep raises the last code step an account used to step, so that
// code is not accepted again (a new seed starts from the step that proved
// it); it never lowers it. It reports whether the account's TOTP is
// confirmed, which is the only state it applies to.
func (s *Store) SetTOTPStep(ctx context.Context, id string, step int64) (bool, error) {
	n, err := s.execCount(ctx, `UPDATE accounts SET totp_last_step=MAX(totp_last_step,?) WHERE id=? AND totp=2`, step, id)
	return n == 1, err
}

// IntegrationTokensBy counts the integration tokens an account (by id)
// created, in every organisation.
func (s *Store) IntegrationTokensBy(ctx context.Context, account string) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM api_tokens WHERE kind='integration' AND created_by=? AND created_by<>''`, account).Scan(&n)
	return n, err
}

// RevokeAccountSessionsExcept deletes every UI session of an account but
// the one whose id hash is keep ("" keeps none), and returns how many there
// were.
func (s *Store) RevokeAccountSessionsExcept(ctx context.Context, account, keep string) (int, error) {
	if err := s.sessionsEnded(ctx, account); err != nil {
		return 0, err
	}
	return s.execCount(ctx, `DELETE FROM sessions WHERE account_id=? AND account_id<>'' AND id_hash<>?`, account, keep)
}

// AccountTokens lists, in every organisation and of none, the tokens that
// act as an account (its personal, linked legacy owner and agent tokens)
// and the integration tokens it created.
func (s *Store) AccountTokens(ctx context.Context, account string) ([]APIToken, error) {
	if account == "" {
		return nil, nil
	}
	rows, err := s.q.QueryContext(ctx, `SELECT hash,`+tokenListColsQ+`
		FROM api_tokens WHERE account_id=? OR (kind='integration' AND created_by=?) ORDER BY created_at, id`, account, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []APIToken
	for rows.Next() {
		var hash string
		t, err := scanTokenRow(hashThen{&hash, rows})
		if err != nil {
			return nil, err
		}
		t.Hash = hash
		out = append(out, t)
	}
	return out, rows.Err()
}

// hashThen scans a token's hash, then the columns scanTokenRow reads.
type hashThen struct {
	hash *string
	r    rowScanner
}

func (h hashThen) Scan(dest ...any) error { return h.r.Scan(append([]any{h.hash}, dest...)...) }

// DeleteAccountTokens deletes the tokens of account (as AccountTokens
// lists them) whose hashes are given, and returns how many there were.
func (s *Store) DeleteAccountTokens(ctx context.Context, account string, hashes []string) (int, error) {
	n := 0
	for _, h := range hashes {
		k, err := s.execCount(ctx, `DELETE FROM api_tokens WHERE hash=? AND (account_id=? AND account_id<>'' OR (kind='integration' AND created_by=? AND created_by<>''))`,
			h, account, account)
		if err != nil {
			return n, err
		}
		n += k
	}
	return n, nil
}

// AccountGrants lists an account's agent grants in every organisation,
// oldest first.
func (s *Store) AccountGrants(ctx context.Context, account string) ([]AgentGrant, error) {
	rows, err := s.q.QueryContext(ctx, `SELECT `+grantCols+` FROM agent_grants WHERE account_id=? AND account_id<>'' ORDER BY created_at, id`, account)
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

// SetAccountPassword replaces an account's password hash, if it is still
// old (the hash that was checked). It reports whether it did: false when
// the hash changed meanwhile or there is no such account.
func (s *Store) SetAccountPassword(ctx context.Context, id, old, hash string) (bool, error) {
	n, err := s.execCount(ctx, `UPDATE accounts SET password=? WHERE id=? AND password=?`, hash, id, old)
	return n == 1, err
}

// RevokePersonalTokensExcept deletes every personal (sign-in) token of an
// account but the one with hash keep ("" keeps none), and returns how many
// there were. Its integration and other kinds of token stay.
func (s *Store) RevokePersonalTokensExcept(ctx context.Context, account, keep string) (int, error) {
	return s.execCount(ctx, `DELETE FROM api_tokens WHERE account_id=? AND account_id<>'' AND kind='personal' AND hash<>?`, account, keep)
}

// maxAccountPlaces is the most places an account keeps (NotePlace): the
// ones used longest ago go first.
const maxAccountPlaces = 32

// placeTTL is how long a place an account no longer signs in from stays
// known.
const placeTTL = 180 * 24 * time.Hour

// placeHash is the unkeyed hash of a place's text, which keyed binds to its
// account.
func placeHash(place string) string {
	sum := sha256.Sum256([]byte(place))
	return hex.EncodeToString(sum[:])
}

// NotePlace records that account signed in from place (a client's address
// as the sign-in limits count it) at now: a keyed hash, bound to the
// account. It keeps maxAccountPlaces of the account's places, the newest.
func (s *Store) NotePlace(ctx context.Context, account, place string, now time.Time) error {
	if account == "" || place == "" {
		return nil
	}
	h, err := s.keyed(ctx, hashPlace, placeHash(place), account)
	if err != nil {
		return err
	}
	hs, err := s.keyedAll(ctx, hashPlace, placeHash(place), account)
	if err != nil {
		return err
	}
	return s.Tx(ctx, func(tx *Store) error {
		// Under an older hash key too: one row per place.
		if _, err := tx.q.ExecContext(ctx, `DELETE FROM account_places WHERE account_id=? AND place IN (SELECT value FROM json_each(?))`,
			account, hs); err != nil {
			return err
		}
		if _, err := tx.q.ExecContext(ctx, `INSERT INTO account_places(account_id, place, seen_at) VALUES(?,?,?)`,
			account, h, now.UnixNano()); err != nil {
			return err
		}
		_, err := tx.q.ExecContext(ctx, `DELETE FROM account_places WHERE account_id=? AND rowid NOT IN
			(SELECT rowid FROM account_places WHERE account_id=? ORDER BY seen_at DESC LIMIT ?)`, account, account, maxAccountPlaces)
		return err
	})
}

// KnownPlace reports whether account signed in from place within placeTTL
// before now (NotePlace).
func (s *Store) KnownPlace(ctx context.Context, account, place string, now time.Time) (bool, error) {
	if account == "" || place == "" {
		return false, nil
	}
	hs, err := s.keyedAll(ctx, hashPlace, placeHash(place), account)
	if err != nil {
		return false, err
	}
	var n int
	err = s.q.QueryRowContext(ctx, `SELECT COUNT(*) FROM account_places WHERE account_id=? AND seen_at>?
		AND place IN (SELECT value FROM json_each(?))`, account, now.Add(-placeTTL).UnixNano(), hs).Scan(&n)
	return n > 0, err
}
