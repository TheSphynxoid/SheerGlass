package store

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTakeInviteSingleUse(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	if err := s.PutInvite(ctx, Invite{Hash: "h1", OrgID: "o", Role: "admin", CreatedBy: "a", ExpiresAt: now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	inv, err := s.TakeInvite(ctx, "h1", now)
	if err != nil || inv.Role != "admin" || inv.OrgID != "o" {
		t.Fatalf("take = %+v, %v", inv, err)
	}
	_, err = s.TakeInvite(ctx, "h1", now)
	if !errors.Is(err, ErrInviteUsed) {
		t.Errorf("second take = %v, want ErrInviteUsed", err)
	}
	if err := s.PutInvite(ctx, Invite{Hash: "h2", OrgID: "", Operator: true, CreatedBy: "a", ExpiresAt: now.Add(-time.Minute)}); err != nil {
		t.Fatal(err)
	}
	_, err = s.TakeInvite(ctx, "h2", now)
	if !errors.Is(err, ErrInviteExpired) {
		t.Errorf("expired take = %v, want ErrInviteExpired", err)
	}
	_, err = s.TakeInvite(ctx, "nope", now)
	if !errors.Is(err, ErrInviteInvalid) {
		t.Errorf("unknown take = %v, want ErrInviteInvalid", err)
	}
	for _, e := range []error{ErrInviteUsed, ErrInviteExpired, ErrInviteInvalid} {
		if strings.Contains(e.Error(), "h1") {
			t.Errorf("error %q names a code", e)
		}
	}
}

func TestRevokeTokensScopedToOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for i, org := range []string{"a", "b"} {
		_, err := s.PutAPIToken(ctx, APIToken{Hash: "hash" + org, OrgID: org, AccountID: "acc", Kind: "personal",
			Scopes: []string{"read"}, CreatedAt: time.Unix(int64(i+1), 0)})
		if err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.RevokeTokens(ctx, "a", "acc")
	if err != nil || n != 1 {
		t.Fatalf("revoke = %d, %v", n, err)
	}
	if _, err := s.APIToken(ctx, "hasha"); !errors.Is(err, ErrNotFound) {
		t.Errorf("org a token: %v", err)
	}
	if _, err := s.APIToken(ctx, "hashb"); err != nil {
		t.Errorf("org b token: %v", err)
	}
}

func TestAccountsOrgsAndMembers(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o, err := s.CreateOrg(ctx, "acme", "Acme")
	if err != nil || len(o.Prefix) != 6 || len(o.ID) != 16 {
		t.Fatalf("org = %+v, %v", o, err)
	}
	if _, err := s.CreateOrg(ctx, "acme", "Again"); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate slug = %v", err)
	}
	if g, err := s.Org(ctx, o.ID); err != nil || g != o {
		t.Errorf("Org = %+v, %v", g, err)
	}
	a, err := s.CreateAccount(ctx, "ann", "pwhash", true)
	if err != nil || len(a.ID) != 16 || !a.Operator || a.TOTP != 0 {
		t.Fatalf("account = %+v, %v", a, err)
	}
	if _, err := s.CreateAccount(ctx, "ann", "x", false); !errors.Is(err, ErrExists) {
		t.Errorf("duplicate name = %v", err)
	}
	if g, err := s.AccountByName(ctx, "ann"); err != nil || g.ID != a.ID || g.Password != "pwhash" {
		t.Errorf("AccountByName = %+v, %v", g, err)
	}
	if _, err := s.Account(ctx, "zzz"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing account = %v", err)
	}
	if err := s.SetMember(ctx, o.ID, a.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if err := s.SetMember(ctx, o.ID, a.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	ms, err := s.Members(ctx, o.ID)
	if err != nil || len(ms) != 1 || ms[0].Role != "viewer" {
		t.Errorf("members = %+v, %v", ms, err)
	}
	if ms, err := s.Memberships(ctx, a.ID); err != nil || len(ms) != 1 || ms[0].OrgID != o.ID {
		t.Errorf("memberships = %+v, %v", ms, err)
	}
	if err := s.RemoveMember(ctx, o.ID, a.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveMember(ctx, o.ID, a.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("second remove = %v", err)
	}
}

func TestLoginFailures(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	now := time.Now()
	for want := 1; want <= 3; want++ {
		n, err := s.RecordLoginFailure(ctx, "k", now, time.Minute)
		if err != nil || n != want {
			t.Fatalf("failure = %d, %v, want %d", n, err, want)
		}
	}
	if n, _ := s.RecordLoginFailure(ctx, "k", now.Add(2*time.Minute), time.Minute); n != 1 {
		t.Errorf("after window = %d, want 1", n)
	}
	if err := s.ClearLoginFailures(ctx, "k"); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.RecordLoginFailure(ctx, "k", now, time.Minute); n != 1 {
		t.Errorf("after clear = %d, want 1", n)
	}
}

func TestEnsureOrg(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	o, err := s.EnsureOrg(ctx, "default")
	if err != nil || o.ID != "default" || o.Slug != "default" || o.Name != "default" || len(o.Prefix) != 6 {
		t.Fatalf("ensure = %+v, %v", o, err)
	}
	again, err := s.EnsureOrg(ctx, "default")
	if err != nil || again.Prefix != o.Prefix || !again.CreatedAt.Equal(o.CreatedAt) {
		t.Errorf("second ensure = %+v, %v; want %+v", again, err, o)
	}
	err = s.Tx(ctx, func(tx *Store) error {
		_, err := tx.EnsureOrg(ctx, "other")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Org(ctx, "other"); err != nil {
		t.Errorf("org created in a transaction: %v", err)
	}
}

func TestMember(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if err := s.SetMember(ctx, "o", "a", "deployer"); err != nil {
		t.Fatal(err)
	}
	m, err := s.Member(ctx, "o", "a")
	if err != nil || m != (Member{OrgID: "o", AccountID: "a", Role: "deployer"}) {
		t.Errorf("member = %+v, %v", m, err)
	}
	if _, err := s.Member(ctx, "p", "a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("not a member: %v", err)
	}
}
