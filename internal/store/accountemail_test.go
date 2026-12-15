package store

import (
	"context"
	"path/filepath"
	"testing"
	"time"
)

// Setting an address marks it unverified; verifying it records the time.
func TestAccountEmail(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "state.db"))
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
