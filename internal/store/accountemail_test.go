package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Setting an address marks it unverified; verifying it records the time.
func TestAccountEmail(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	a, err := st.CreateAccount(ctx, "ada", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1_800_000_000, 0)
	if err := st.SetAccountEmail(ctx, a.ID, "ada@example.net"); err != nil {
		t.Fatal(err)
	}
	if err := st.MarkEmailVerified(ctx, a.ID, at); err != nil {
		t.Fatal(err)
	}
	got, err := st.Account(ctx, a.ID)
	if err != nil || got.Email != "ada@example.net" || !got.EmailVerifiedAt.Equal(at) {
		t.Fatalf("account = %+v, %v", got, err)
	}
	if err := st.SetAccountEmail(ctx, a.ID, "ada2@example.net"); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Account(ctx, a.ID); got.Email != "ada2@example.net" || !got.EmailVerifiedAt.IsZero() {
		t.Errorf("after a new address = %+v", got)
	}
	if err := st.MarkEmailVerified(ctx, "nosuch", at); err == nil {
		t.Error("verified an unknown account")
	}
}

// A pending check is one per account: a new one replaces the old, wrong
// codes count atomically, and it can be removed.
func TestEmailVerification(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"), testOptions)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()
	a, err := st.CreateAccount(ctx, "ada", "hash", false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.EmailVerificationOf(ctx, a.ID); err != ErrNotFound {
		t.Fatalf("no check: %v", err)
	}
	if _, err := st.BumpEmailAttempts(ctx, a.ID); err != ErrNotFound {
		t.Fatalf("bump without a check: %v", err)
	}
	exp := time.Unix(1_800_000_000, 0).UTC()
	v := EmailVerification{AccountID: a.ID, Email: "ada@example.net", TokenHash: "t1", CodeHash: "c1", ExpiresAt: exp}
	v, err = st.PutEmailVerification(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	for want := 1; want <= 2; want++ {
		if n, err := st.BumpEmailAttempts(ctx, a.ID); err != nil || n != want {
			t.Fatalf("bump %d = %d, %v", want, n, err)
		}
	}
	v2 := EmailVerification{AccountID: a.ID, Email: "ada2@example.net", TokenHash: "t2", CodeHash: "c2", ExpiresAt: exp.Add(time.Hour)}
	v2, err = st.PutEmailVerification(ctx, v2)
	if err != nil {
		t.Fatal(err)
	}
	got, err := st.EmailVerificationOf(ctx, a.ID)
	if err != nil || got != v2 {
		t.Fatalf("after replacing = %+v, %v; want %+v", got, err, v2)
	}
	// Dropping by an older check's code hash leaves the newer one.
	if err := st.DropEmailVerification(ctx, a.ID, v.CodeHash); err != nil {
		t.Fatal(err)
	}
	if got, err := st.EmailVerificationOf(ctx, a.ID); err != nil || got != v2 {
		t.Fatalf("after dropping the old check = %+v, %v", got, err)
	}
	if err := st.DropEmailVerification(ctx, a.ID, v2.CodeHash); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EmailVerificationOf(ctx, a.ID); err != ErrNotFound {
		t.Fatalf("after dropping its own check: %v", err)
	}
	if _, err := st.PutEmailVerification(ctx, v2); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteEmailVerification(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.EmailVerificationOf(ctx, a.ID); err != ErrNotFound {
		t.Errorf("after delete: %v", err)
	}
	if err := st.DismissEmailPrompt(ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	if got, _ := st.Account(ctx, a.ID); !got.EmailPromptDismissed {
		t.Error("prompt not dismissed")
	}
	if err := st.DismissEmailPrompt(ctx, "nosuch"); err != ErrNotFound {
		t.Errorf("dismiss of an unknown account: %v", err)
	}
}
