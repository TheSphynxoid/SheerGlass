package api

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// ActorOwner is the audit actor of owner-token requests; nodes are
// "node:<name>".
const ActorOwner = "owner"

// systemActor records actions sheerglassd takes on its own (e.g. init).
const systemActor = "sheerglass"

// errNoSuchNode is CreateReplaceJoinToken's refusal of an unknown node name.
var errNoSuchNode = errors.New("no such node")

// tokenBytes is the random length of every token.
const tokenBytes = 32

// errNoToken is any authentication failure; the reason is not disclosed.
var errNoToken = errors.New("missing or invalid token")

// JoinTokenTTL is how long an unused join token stays valid after it is
// minted. A used token never works again.
const JoinTokenTTL = 24 * time.Hour

// JoinTokenValidity says how long a join token works, for the places that
// show one: "single use; expires 24 hours after it is minted".
var JoinTokenValidity = fmt.Sprintf("single use; expires %d hours after it is minted", int(JoinTokenTTL.Hours()))

// joinTokenExpiredMessage is the register refusal of an expired join token.
var joinTokenExpiredMessage = fmt.Sprintf("join token expired: an unused join token is valid for %d hours after it is minted; "+
	"mint a new one with `sheerglass join-token` (or the Nodes page, or `sheerglassd join-token` on the server)",
	int(JoinTokenTTL.Hours()))

// errJoinTokenExpired is an unused join token older than JoinTokenTTL.
var errJoinTokenExpired = errors.New("join token expired")

// principal is who a request acts as.
type principal struct {
	org      string
	owner    bool
	nodeID   string
	nodeName string
}

func (p principal) actor() string {
	if p.owner {
		return ActorOwner
	}
	return "node:" + p.nodeName
}

// as is p as a service Actor, with the audit source its transport put on
// ctx.
func (p principal) as(ctx context.Context) Actor {
	return Actor{Org: p.org, Name: p.actor(), Source: audit.SourceFrom(ctx)}
}

// newToken returns 32 random bytes, URL-safe base64 without padding.
func newToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("api: generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// hashToken is the stored form of a token: sha256, hex.
func hashToken(tok string) string {
	sum := sha256.Sum256([]byte(tok))
	return hex.EncodeToString(sum[:])
}

// sameHash compares two hex hashes in constant time.
func sameHash(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func bearer(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if tok, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(tok)
	}
	return ""
}

// CreateOwnerToken issues a new owner token for org, stores its hash and
// audits token.owner.create. The token is returned only here.
func CreateOwnerToken(ctx context.Context, st *store.Store, log *audit.Log, org string) (string, error) {
	if org == "" {
		return "", errors.New("api: org required")
	}
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	err = st.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.PutAPIToken(ctx, store.APIToken{Hash: hashToken(tok), OrgID: org, Kind: "legacy-owner", Name: "owner",
			Scopes: []string{"read", "deploy", "write", "secrets", "builds", "admin"}}); err != nil {
			return err
		}
		_, err := log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: systemActor, Action: "token.owner.create", Target: org})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create token: %w", err)
	}
	return tok, nil
}

// CreateJoinToken issues a single-use join token for org, stores its hash and
// audits token.join.create as actor. The token is returned only here and is
// never written to the audit log.
func CreateJoinToken(ctx context.Context, st *store.Store, log *audit.Log, org, actor string) (string, error) {
	return createToken(ctx, st, log, org, actor, "join_tokens", "token.join.create")
}

// CreateReplaceJoinToken issues a single-use join token that may re-bind the
// registered node name node (keeping its id; its old node token stops
// working). Other join tokens are refused for registered names. A name no
// node has fails with errNoSuchNode. The audit entry names actor.
func CreateReplaceJoinToken(ctx context.Context, st *store.Store, log *audit.Log, org, node, actor string) (string, error) {
	if org == "" {
		return "", errors.New("api: org required")
	}
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	err = st.Tx(ctx, func(tx *store.Store) error {
		var id string
		err := tx.Q().QueryRowContext(ctx, `SELECT id FROM nodes WHERE org_id=? AND name=? ORDER BY id LIMIT 1`,
			org, node).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: no node named %q is registered", errNoSuchNode, node)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `INSERT INTO join_tokens(org_id, hash, created_at, replace_node) VALUES(?,?,?,?)`,
			org, hashToken(tok), time.Now().UnixNano(), node); err != nil {
			return err
		}
		_, err = log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: actor, Action: "token.join.create",
			Target: org, Data: map[string]any{"replace": node, "node_id": id}})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create join token: %w", err)
	}
	return tok, nil
}

func createToken(ctx context.Context, st *store.Store, log *audit.Log, org, actor, table, action string) (string, error) {
	if org == "" {
		return "", errors.New("api: org required")
	}
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	err = st.Tx(ctx, func(tx *store.Store) error {
		if _, err := tx.Q().ExecContext(ctx, `INSERT INTO `+table+`(org_id, hash, created_at) VALUES(?,?,?)`,
			org, hashToken(tok), time.Now().UnixNano()); err != nil {
			return err
		}
		_, err := log.In(tx).Append(ctx, audit.Entry{OrgID: org, Actor: actor, Action: action, Target: org})
		return err
	})
	if err != nil {
		return "", fmt.Errorf("api: create token: %w", err)
	}
	return tok, nil
}

// authenticate maps a bearer token to a principal. Every stored owner and
// node hash is compared in constant time, without stopping at a match.
func (s *Service) authenticate(ctx context.Context, tok string) (principal, error) {
	if tok == "" {
		return principal{}, errNoToken
	}
	h := hashToken(tok)
	var found principal
	ok := false
	rows, err := s.st.Q().QueryContext(ctx, `SELECT org_id, hash, '' FROM api_tokens WHERE kind='legacy-owner'
		UNION ALL SELECT org_id, hash, node_id FROM node_tokens`)
	if err != nil {
		return principal{}, err
	}
	defer rows.Close()
	for rows.Next() {
		var org, stored, nodeID string
		if err := rows.Scan(&org, &stored, &nodeID); err != nil {
			return principal{}, err
		}
		if sameHash(h, stored) {
			found, ok = principal{org: org, owner: nodeID == "", nodeID: nodeID}, true
		}
	}
	if err := rows.Err(); err != nil {
		return principal{}, err
	}
	if !ok {
		return principal{}, errNoToken
	}
	if !found.owner {
		if err := s.st.Q().QueryRowContext(ctx, `SELECT name FROM nodes WHERE org_id=? AND id=?`,
			found.org, found.nodeID).Scan(&found.nodeName); err != nil {
			return principal{}, errNoToken
		}
	}
	return found, nil
}

// consumeJoinToken marks an unused join token used and returns its org and
// the node name it may re-bind ("" for none). The caller records which node
// used it. It must run inside a transaction, which the caller rolls back to
// leave a refused token unused. An unused token minted JoinTokenTTL or more
// ago is errJoinTokenExpired and stays unused (created_at counts, so tokens
// minted before expiry existed expire too).
func consumeJoinToken(ctx context.Context, tx *store.Store, tok string) (org, replace string, err error) {
	if tok == "" {
		return "", "", errNoToken
	}
	h := hashToken(tok)
	rows, err := tx.Q().QueryContext(ctx, `SELECT org_id, hash, replace_node, created_at FROM join_tokens WHERE used_at=0`)
	if err != nil {
		return "", "", err
	}
	var match string
	var created int64
	for rows.Next() {
		var o, stored, r string
		var c int64
		if err := rows.Scan(&o, &stored, &r, &c); err != nil {
			rows.Close()
			return "", "", err
		}
		if sameHash(h, stored) {
			org, match, replace, created = o, stored, r, c
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return "", "", err
	}
	if match == "" {
		return "", "", errNoToken
	}
	if time.Since(time.Unix(0, created)) >= JoinTokenTTL {
		return "", "", errJoinTokenExpired
	}
	res, err := tx.Q().ExecContext(ctx, `UPDATE join_tokens SET used_at=? WHERE org_id=? AND hash=? AND used_at=0`,
		time.Now().UnixNano(), org, match)
	if err != nil {
		return "", "", err
	}
	if n, err := res.RowsAffected(); err != nil || n != 1 {
		return "", "", errNoToken
	}
	return org, replace, nil
}

// putNodeToken issues nodeID's token, replacing any previous one.
func putNodeToken(ctx context.Context, tx *store.Store, org, nodeID string) (string, error) {
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	_, err = tx.Q().ExecContext(ctx, `INSERT INTO node_tokens(org_id, node_id, hash, created_at) VALUES(?,?,?,?)
		ON CONFLICT(org_id, node_id) DO UPDATE SET hash=excluded.hash, created_at=excluded.created_at`,
		org, nodeID, hashToken(tok), time.Now().UnixNano())
	if err != nil {
		return "", err
	}
	return tok, nil
}
