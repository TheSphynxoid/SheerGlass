package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

const claimPassword = "correct horse battery staple"

// box is an initialised box in a temporary directory: its config, the
// files init wrote and its open state.
type box struct {
	dir, cfg, invite, boxToken string
	initOut                    string
	st                         *store.Store
	svc                        *api.Service
}

func newBox(t *testing.T) *box {
	t.Helper()
	dir := t.TempDir()
	b := &box{dir: dir, cfg: writeConfig(t, dir), invite: filepath.Join(dir, "invite"), boxToken: filepath.Join(dir, "box.token")}
	var out bytes.Buffer
	if err := run([]string{"init", "-config", b.cfg, "-invite-file", b.invite, "-box-token-file", b.boxToken}, &out); err != nil {
		t.Fatal(err)
	}
	b.initOut = out.String()
	cfg, err := config.LoadServer(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	b.st, err = store.Open(filepath.Join(cfg.StateDir, stateDB))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { b.st.Close() })
	master, err := secrets.LoadMasterKey(filepath.Join(cfg.StateDir, masterKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	log := audit.New(b.st)
	vault := secrets.New(log, master)
	b.svc = api.NewService(api.Options{Store: b.st, Audit: log, Vault: vault})
	return b
}

// legacyOwner gives the box an older box's owner token and returns it.
func (b *box) legacyOwner(t *testing.T) string {
	t.Helper()
	tok, err := api.CreateLegacyOwnerToken(context.Background(), b.st, audit.New(b.st), "default")
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (b *box) readFile(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(raw))
}

// withStdin makes the commands read in (not a terminal) for the test.
func withStdin(t *testing.T, in string) {
	t.Helper()
	old := stdin
	oldOut := promptOut
	promptOut = io.Discard
	stdin = strings.NewReader(in)
	t.Cleanup(func() { stdin, promptOut = old, oldOut })
}

// asRoot makes the root check answer root for the test.
func asRoot(t *testing.T, root bool) {
	t.Helper()
	old := isRoot
	isRoot = func() bool { return root }
	t.Cleanup(func() { isRoot = old })
}

func checkMode(t *testing.T, path string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		return
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Errorf("%s mode = %v, want 0600", path, fi.Mode().Perm())
	}
}

// init on a new box writes and prints a platform invite (an operator who
// owns the default org) and the box token (never printed); no owner token.
func TestInitWritesInviteNotOwnerToken(t *testing.T) {
	b := newBox(t)
	out := b.initOut
	code := b.readFile(t, b.invite)
	if code == "" || !strings.Contains(out, code) || !strings.Contains(out, "sheerglass accept-invite") {
		t.Errorf("invite not printed with how to accept it:\n%s", out)
	}
	checkMode(t, b.invite)
	checkMode(t, b.boxToken)
	boxTok := b.readFile(t, b.boxToken)
	if strings.Contains(out, boxTok) {
		t.Error("init printed the box token")
	}
	if strings.Contains(strings.ToLower(out), "owner token") {
		t.Errorf("init still speaks of an owner token:\n%s", out)
	}
	if !strings.Contains(strings.ToLower(out), "recovery key") || !strings.Contains(strings.ToLower(out), "outside") {
		t.Errorf("no recovery key instruction: %s", out)
	}
	if !strings.Contains(out, "state.db") || !strings.Contains(out, "0600") || !strings.Contains(out, "alone does not protect") {
		t.Errorf("init does not say the state database is secret-bearing: %s", out)
	}
	if _, err := os.Stat(filepath.Join(b.dir, "owner.token")); err == nil {
		t.Error("init wrote an owner token")
	}
	ctx := context.Background()
	ts, err := allApps(b.st, "default").APITokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, tk := range ts {
		if tk.Kind == "legacy-owner" {
			t.Errorf("init stored a legacy owner token: %+v", tk)
		}
	}
	if ok, err := api.BoxTokenWorks(ctx, b.st, boxTok); err != nil || !ok {
		t.Errorf("box token does not work: %v %v", ok, err)
	}
	// The invite makes an operator who owns the default org.
	id, _, err := b.svc.AcceptInvite(ctx, code, "opal", claimPassword, "")
	if err != nil {
		t.Fatal(err)
	}
	acc, err := b.st.Account(ctx, id)
	if err != nil || !acc.Operator {
		t.Errorf("account = %+v, %v", acc, err)
	}
	if got := orgRoles(t, b.st, "default", id); !slices.Equal(got, []string{"owner"}) {
		t.Errorf("member = %v", got)
	}
	// A second init refuses, names what to remove for a retry (no
	// secrets), and leaves the files.
	err = run([]string{"init", "-config", b.cfg, "-invite-file", b.invite, "-box-token-file", b.boxToken}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "state.db") || !strings.Contains(err.Error(), b.invite) ||
		!strings.Contains(err.Error(), b.boxToken) || strings.Contains(err.Error(), boxTok) || strings.Contains(err.Error(), code) {
		t.Errorf("second init: %v", err)
	}
	if b.readFile(t, b.boxToken) != boxTok {
		t.Error("second init changed the box token")
	}
}

// claim-owner makes the operator account, owner of the default org, links
// the legacy owner token to it and prints the TOTP URI once.
func TestClaimOwnerLinksLegacyTokens(t *testing.T) {
	b := newBox(t)
	owner := b.legacyOwner(t)
	withStdin(t, claimPassword+"\n")
	var out bytes.Buffer
	if err := run([]string{"claim-owner", "-config", b.cfg, "-name", "opal", "-box-token-file", b.boxToken}, &out); err != nil {
		t.Fatal(err)
	}
	o := out.String()
	if strings.Count(o, "otpauth://") != 1 || !strings.Contains(o, "sheerglass login --confirm") {
		t.Errorf("claim-owner output:\n%s", o)
	}
	if strings.Contains(o, claimPassword) {
		t.Error("claim-owner printed the password")
	}
	if !strings.Contains(o, "Setup key: ") || !strings.Contains(o, "Done: the box already has its own token") {
		t.Errorf("no setup key, or no note that the box token exists:\n%s", o)
	}
	ctx := context.Background()
	a, err := b.svc.Authenticate(ctx, owner)
	if err != nil {
		t.Fatal(err)
	}
	if a.Name != "opal" || a.Account == "" || !a.Operator {
		t.Errorf("the owner token acts as %+v", a)
	}
	acc, err := b.st.AccountByName(ctx, "opal")
	if err != nil || !acc.Operator || acc.TOTP != 1 {
		t.Errorf("account = %+v, %v", acc, err)
	}
	if got := orgRoles(t, b.st, "default", acc.ID); !slices.Equal(got, []string{"owner"}) {
		t.Errorf("member = %v", got)
	}
}

// claim-owner refuses once an operator exists; it reminds to mint the box
// token when there is none.
func TestClaimOwnerRefusedTwice(t *testing.T) {
	b := newBox(t)
	b.legacyOwner(t)
	if err := os.Remove(b.boxToken); err != nil {
		t.Fatal(err)
	}
	withStdin(t, claimPassword+"\n")
	var out bytes.Buffer
	if err := run([]string{"claim-owner", "-config", b.cfg, "-name", "opal", "-box-token-file", b.boxToken}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "sheerglassd box-token") {
		t.Errorf("no box-token reminder:\n%s", out.String())
	}
	withStdin(t, claimPassword+"\n")
	err := run([]string{"claim-owner", "-config", b.cfg, "-name", "pearl", "-box-token-file", b.boxToken}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "operator") {
		t.Errorf("second claim-owner: %v", err)
	}
	if _, err := b.st.AccountByName(context.Background(), "pearl"); err == nil {
		t.Error("refused claim made an account")
	}
	// No name, or no password on stdin, is refused.
	if err := run([]string{"claim-owner", "-config", b.cfg}, &bytes.Buffer{}); err == nil {
		t.Error("claim-owner without --name succeeded")
	}
	fresh := newBox(t)
	withStdin(t, "")
	if err := run([]string{"claim-owner", "-config", fresh.cfg, "-name", "opal"}, &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "no answer on stdin") {
		t.Errorf("claim-owner with empty stdin: %v", err)
	}
	if _, err := fresh.st.AccountByName(context.Background(), "opal"); err == nil {
		t.Error("claim-owner with empty stdin made an account")
	}
}

// box-token runs as root only, replaces the box token and never prints it.
func TestBoxTokenCommand(t *testing.T) {
	b := newBox(t)
	first := b.readFile(t, b.boxToken)
	asRoot(t, false)
	if err := run([]string{"box-token", "-config", b.cfg, "-box-token-file", b.boxToken}, &bytes.Buffer{}); err == nil ||
		!strings.Contains(err.Error(), "root") {
		t.Errorf("box-token not as root: %v", err)
	}
	asRoot(t, true)
	var out bytes.Buffer
	if err := run([]string{"box-token", "-config", b.cfg, "-box-token-file", b.boxToken}, &out); err != nil {
		t.Fatal(err)
	}
	second := b.readFile(t, b.boxToken)
	if second == first || strings.Contains(out.String(), second) || strings.Contains(out.String(), first) {
		t.Errorf("box-token output %q (or token not replaced)", out.String())
	}
	checkMode(t, b.boxToken)
	ctx := context.Background()
	if ok, _ := api.BoxTokenWorks(ctx, b.st, first); ok {
		t.Error("the replaced box token works")
	}
	if ok, _ := api.BoxTokenWorks(ctx, b.st, second); !ok {
		t.Error("the new box token does not work")
	}
	if left, _ := filepath.Glob(filepath.Join(b.dir, ".box.token*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}

// revoke-legacy-tokens refuses while box.token is missing or dead, then
// revokes and leaves owner.token for the operator to delete.
func TestRevokeLegacyTokens(t *testing.T) {
	b := newBox(t)
	owner := b.legacyOwner(t)
	ownerFile := filepath.Join(b.dir, "owner.token")
	if err := os.WriteFile(ownerFile, []byte(owner+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	revoke := func() (string, error) {
		var out bytes.Buffer
		err := run([]string{"revoke-legacy-tokens", "-config", b.cfg, "-box-token-file", b.boxToken, "-owner-token-file", ownerFile}, &out)
		return out.String(), err
	}
	boxTok := b.readFile(t, b.boxToken)
	ctx := context.Background()
	stillWorks := func() {
		t.Helper()
		if _, err := b.svc.Authenticate(ctx, owner); err != nil {
			t.Errorf("a refused revoke revoked: %v", err)
		}
	}
	if err := os.Rename(b.boxToken, b.boxToken+".aside"); err != nil {
		t.Fatal(err)
	}
	if _, err := revoke(); err == nil || !strings.Contains(err.Error(), "box-token") {
		t.Errorf("revoke without box.token: %v", err)
	}
	stillWorks()
	// A box.token whose token no longer authenticates.
	if err := os.WriteFile(b.boxToken, []byte("stale-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := revoke(); err == nil || !strings.Contains(err.Error(), "box-token") || strings.Contains(err.Error(), "stale-token") {
		t.Errorf("revoke with a dead box token: %v", err)
	}
	stillWorks()
	if err := os.Rename(b.boxToken+".aside", b.boxToken); err != nil {
		t.Fatal(err)
	}
	out, err := revoke()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, ownerFile) || !strings.Contains(out, "delete") || strings.Contains(out, boxTok) || strings.Contains(out, owner) {
		t.Errorf("revoke output:\n%s", out)
	}
	if _, err := b.svc.Authenticate(ctx, owner); err == nil {
		t.Error("legacy owner token still works")
	}
	if _, err := os.Stat(ownerFile); err != nil {
		t.Error("revoke deleted owner.token")
	}
}

// The upgrade commands use box.token when it exists, else owner.token.
func TestUpgradeTokenFileDefault(t *testing.T) {
	dir := t.TempDir()
	boxF, ownerF := filepath.Join(dir, "box.token"), filepath.Join(dir, "owner.token")
	if got := upgradeTokenFile(boxF, ownerF); got != ownerF {
		t.Errorf("without box.token: %s", got)
	}
	if err := os.WriteFile(boxF, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := upgradeTokenFile(boxF, ownerF); got != boxF {
		t.Errorf("with box.token: %s", got)
	}
}

// box-token and revoke-legacy-tokens never migrate the database: on a box
// rolled back to a release before accounts (a schema-15 database) they
// refuse and leave it, and box.token, as they were.
func TestBoxCommandsRefuseAnOlderSchema(t *testing.T) {
	b := newBox(t)
	owner := b.legacyOwner(t)
	ctx := context.Background()
	db := store.Unscoped(b.st, "test")
	if _, err := db.ExecContext(context.Background(), `DELETE FROM schema_migrations WHERE version > 15`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(context.Background(), `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadServer(b.cfg)
	if err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(cfg.StateDir, stateDB)
	before, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	boxBefore := b.readFile(t, b.boxToken)
	asRoot(t, true)
	for _, args := range [][]string{
		{"box-token", "-config", b.cfg, "-box-token-file", b.boxToken},
		{"revoke-legacy-tokens", "-config", b.cfg, "-box-token-file", b.boxToken},
	} {
		var out bytes.Buffer
		err := run(args, &out)
		if err == nil || !strings.Contains(err.Error(), "schema 15") || !strings.Contains(err.Error(), "matching sheerglassd") {
			t.Errorf("%s on a schema-15 database: %v", args[0], err)
		}
		if err != nil && (strings.Contains(err.Error(), boxBefore) || strings.Contains(err.Error(), owner)) {
			t.Errorf("%s error carries a token", args[0])
		}
	}
	if v, err := store.SchemaVersion(ctx, dbPath); err != nil || v != 15 {
		t.Errorf("schema after the refusals = %d, %v; want 15", v, err)
	}
	after, err := os.ReadFile(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Error("a refused command changed the database file")
	}
	if got := b.readFile(t, b.boxToken); got != boxBefore {
		t.Error("a refused box-token replaced box.token")
	}
	if _, err := b.svc.Authenticate(ctx, owner); err != nil {
		t.Errorf("a refused revoke revoked: %v", err)
	}
}

// A database newer than the binary is refused the same way.
func TestBoxTokenRefusesANewerSchema(t *testing.T) {
	b := newBox(t)
	if _, err := store.Unscoped(b.st, "test").ExecContext(context.Background(), `INSERT INTO schema_migrations(version,name,applied_at) VALUES(999,'999_future.sql',0)`); err != nil {
		t.Fatal(err)
	}
	asRoot(t, true)
	err := run([]string{"box-token", "-config", b.cfg, "-box-token-file", b.boxToken}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "schema 999") {
		t.Errorf("box-token on a newer database: %v", err)
	}
}

// allApps is a test's handle on every app of org.
func allApps(st *store.Store, org string) *store.Scoped {
	return st.For(store.NewScope(org, store.AppSet{All: true}))
}

// orgRoles is account's organisation-scope roles in org, sorted: its
// access since members.role is no longer written.
func orgRoles(t *testing.T, st *store.Store, org, account string) []string {
	t.Helper()
	bs, err := allApps(st, org).Bindings(context.Background(), account)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, b := range bs {
		if b.ScopeKind == store.ScopeKindOrg {
			out = append(out, b.RoleID)
		}
	}
	slices.Sort(out)
	return out
}
