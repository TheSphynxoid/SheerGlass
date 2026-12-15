package store

import (
	"context"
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
