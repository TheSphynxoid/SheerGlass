package store

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

// An account's email address, for notifications. Accounts belong to no
// organisation: these are box-wide, as the account itself is.

// SetAccountEmail sets an account's email address ("" removes it) and
// marks it unverified; ErrNotFound if there is no such account.
func (s *Store) SetAccountEmail(ctx context.Context, id, email string) error {
	return s.updateAccount(ctx, `UPDATE accounts SET email=?, email_verified_at=0 WHERE id=?`, email, id)
}

// MarkEmailVerified records that the account's address was verified at
// at; ErrNotFound if there is no such account.
func (s *Store) MarkEmailVerified(ctx context.Context, id string, at time.Time) error {
	return s.updateAccount(ctx, `UPDATE accounts SET email_verified_at=? WHERE id=?`, ts(at), id)
}

// DismissEmailPrompt records that the account's person put off adding an
// address: the prompt to add one is not shown again. ErrNotFound if there
// is no such account.
func (s *Store) DismissEmailPrompt(ctx context.Context, id string) error {
	return s.updateAccount(ctx, `UPDATE accounts SET email_prompt_dismissed=1 WHERE id=?`, id)
}

// EmailVerification is an account's pending address check: the address it
// checks, the hashes of the link's token and of the 6-digit code (never the
// values; the server's own to PutEmailVerification, keyed as stored, for
// EmailHashMatches), the wrong codes given so far and when it ends.
type EmailVerification struct {
	AccountID, Email, TokenHash, CodeHash string
	Attempts                              int
	ExpiresAt                             time.Time
}

// PutEmailVerification stores v as its account's pending check, replacing
// any earlier one (its attempts start again at v.Attempts). It returns v as
// stored.
func (s *Store) PutEmailVerification(ctx context.Context, v EmailVerification) (EmailVerification, error) {
	for _, h := range []*string{&v.TokenHash, &v.CodeHash} {
		k, err := s.keyed(ctx, hashEmailCode, *h)
		if err != nil {
			return EmailVerification{}, err
		}
		*h = k
	}
	_, err := s.q.ExecContext(ctx, `INSERT INTO email_verifications(account_id,email,token_hash,code_hash,attempts,expires_at)
		VALUES(?,?,?,?,?,?)
		ON CONFLICT(account_id) DO UPDATE SET email=excluded.email, token_hash=excluded.token_hash,
			code_hash=excluded.code_hash, attempts=excluded.attempts, expires_at=excluded.expires_at`,
		v.AccountID, v.Email, v.TokenHash, v.CodeHash, v.Attempts, ts(v.ExpiresAt))
	return v, err
}

// EmailHashMatches reports whether stored, a hash of EmailVerificationOf's, is
// of hash, which the server has just computed.
func (s *Store) EmailHashMatches(ctx context.Context, stored, hash string) (bool, error) {
	ks, err := s.HashKeys(ctx)
	if err != nil {
		return false, err
	}
	return hash != "" && ks.HashMatches(hashEmailCode, stored, hash), nil
}

// EmailVerificationOf is accountID's pending check; ErrNotFound if there
// is none.
func (s *Store) EmailVerificationOf(ctx context.Context, accountID string) (EmailVerification, error) {
	v := EmailVerification{AccountID: accountID}
	var exp int64
	err := s.q.QueryRowContext(ctx, `SELECT email,token_hash,code_hash,attempts,expires_at FROM email_verifications
		WHERE account_id=?`, accountID).Scan(&v.Email, &v.TokenHash, &v.CodeHash, &v.Attempts, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return EmailVerification{}, ErrNotFound
	}
	if err != nil {
		return EmailVerification{}, err
	}
	v.ExpiresAt = fromTS(exp)
	return v, nil
}

// BumpEmailAttempts counts one more wrong code against accountID's pending
// check, atomically, and returns the count; ErrNotFound if there is none.
func (s *Store) BumpEmailAttempts(ctx context.Context, accountID string) (int, error) {
	var n int
	err := s.q.QueryRowContext(ctx, `UPDATE email_verifications SET attempts=attempts+1 WHERE account_id=?
		RETURNING attempts`, accountID).Scan(&n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	return n, err
}

// DropEmailVerification removes accountID's pending check only if it is
// still the one whose stored code hash is codeHash: a newer check, made by a
// change meanwhile, stays.
func (s *Store) DropEmailVerification(ctx context.Context, accountID, codeHash string) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM email_verifications WHERE account_id=? AND code_hash=?`, accountID, codeHash)
	return err
}

// DeleteEmailVerification removes accountID's pending check, if any.
func (s *Store) DeleteEmailVerification(ctx context.Context, accountID string) error {
	_, err := s.q.ExecContext(ctx, `DELETE FROM email_verifications WHERE account_id=?`, accountID)
	return err
}
