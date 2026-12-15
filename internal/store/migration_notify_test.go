package store

import (
	"context"
	"database/sql"
	"testing"
	"time"
)

// TestMigration0023SeedsDefaultRules: a database at 0022 with
// organisations o1 and o2 and an account gets, after 0023, the two
// default rules in each organisation, and the account's new columns at
// their defaults (empty and 0).
func TestMigration0023SeedsDefaultRules(t *testing.T) {
	s := openAtVersion(t, 22, func(db *sql.DB) {
		for _, q := range []string{
			`INSERT INTO orgs(id,slug,name,created_at) VALUES('o1','one','one',1),('o2','two','two',1)`,
			`INSERT INTO accounts(id,name,password,created_at) VALUES('acc1','ana','hash',1)`,
		} {
			if _, err := db.Exec(q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
	})
	ctx := context.Background()
	for _, org := range []string{"o1", "o2"} {
		wantDefaultRules(t, scopeAll(s, org))
	}
	a, err := s.Account(ctx, "acc1")
	if err != nil {
		t.Fatal(err)
	}
	if a.Email != "" || !a.EmailVerifiedAt.IsZero() || a.EmailPromptDismissed {
		t.Errorf("account after 0023 = %+v; want no email, unverified, prompt not dismissed", a)
	}
	var email string
	var verified, dismissed int64
	if err := s.db.QueryRowContext(ctx, `SELECT email,email_verified_at,email_prompt_dismissed FROM accounts WHERE id='acc1'`).
		Scan(&email, &verified, &dismissed); err != nil || email != "" || verified != 0 || dismissed != 0 {
		t.Errorf("columns = %q, %d, %d, %v; want '', 0, 0", email, verified, dismissed, err)
	}
	// The account columns are read back.
	if _, err := s.db.ExecContext(ctx, `UPDATE accounts SET email='ana@example.net',email_verified_at=7,email_prompt_dismissed=1 WHERE id='acc1'`); err != nil {
		t.Fatal(err)
	}
	if a, err := s.Account(ctx, "acc1"); err != nil || a.Email != "ana@example.net" || a.EmailVerifiedAt != time.Unix(0, 7).UTC() || !a.EmailPromptDismissed {
		t.Errorf("account = %+v, %v", a, err)
	}
	for _, table := range []string{"email_verifications", "notify_channels", "notify_events", "notify_inbox", "notify_deliveries",
		"notify_mutes", "notify_state", "cleanup_requests", "cleanup_runs"} {
		var n int
		if err := s.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM `+table).Scan(&n); err != nil || n != 0 {
			t.Errorf("%s after 0023 = %d rows, %v; want an empty table", table, n, err)
		}
	}
}
