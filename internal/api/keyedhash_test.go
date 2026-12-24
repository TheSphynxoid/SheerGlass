package api

import (
	"context"
	"errors"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// The hashes that someone with the database could test a guess against are
// keyed, and nothing that waited at the upgrade is lost by it.

const (
	fixtureDana  = "4601125dfac8701e" // a person of the v0.18.0 fixture
	fixtureAgent = "sga_fixture"      // the token of dana's agent
	oldCode      = "135790"
	oldLink      = "a-link-token-of-v0-18-0"
	oldUserCode  = "BCDF-GHJK"
)

// heldRun is the fixture's held request.
var heldRun = RunRequest{Service: "api", Command: []string{"sh", "-c", "echo marker-held-command"}}

// keyedColumns are the columns of keyed hashes.
var keyedColumns = [][2]string{{"approval_holds", "request_hash"}, {"approved_commands", "argv_hash"},
	{"email_verifications", "token_hash"}, {"email_verifications", "code_hash"}, {"oauth_codes", "user_code_hash"}}

// upgradedServer is a server on a v0.18.0 database taken through the upgrade,
// in which dana has a command that she ran, an email check and a device code
// waits, each with a hash as v0.18.0 stored it. old is those hashes.
func upgradedServer(t *testing.T) (f *fixture, dana Actor, old map[string]string) {
	t.Helper()
	old = map[string]string{
		"request": "94a1e7c9953417da499b421a78f281e7e012a20d514c00af65dde0b316825ade",
		"command": commandKey("api", []string{"true"}, nil, nil), "code": emailHash(fixtureDana, "code", oldCode),
		"link": emailHash(fixtureDana, "token", oldLink), "user code": userCodeHash(oldUserCode),
	}
	path := oldDB(t, "v0_18_0", func(exec func(string, ...any), _ int64) {
		exec(`INSERT INTO approved_commands(org_id,account_id,app,argv_hash) VALUES('default',?,'galerie',?)`, fixtureDana, old["command"])
		exec(`UPDATE email_verifications SET code_hash=?, token_hash=?, expires_at=? WHERE account_id=?`, old["code"], old["link"], time.Now().Add(time.Hour).UnixNano(), fixtureDana)
		exec(`UPDATE accounts SET email='dana@example.net' WHERE id=?`, fixtureDana)
		exec(`UPDATE oauth_codes SET user_code_hash=? WHERE kind='device'`, old["user code"])
	})
	st := upgraded(t, path)
	log := audit.New(st)
	vault := secrets.New(log)
	ss := settings.NewStore(vault, log)
	srv := New(Options{Store: st, Audit: log, Vault: vault, Data: fakeDriver{}, PollTimeout: time.Second,
		Settings: settings.NewHolder(org, settingsLoad(ss, st)), SettingsStore: ss, Cloudflare: newFakeCloudflare()})
	hs := httptest.NewServer(srv.Handler())
	t.Cleanup(hs.Close)
	dana = Actor{Org: org, Name: "dana", Account: fixtureDana, Source: SourceUI, SessionHash: "a-session", Access: adminOf(org).Access}
	return &fixture{st: st, log: log, vault: vault, settings: ss, srv: srv, http: hs}, dana, old
}

func storedHash(t *testing.T, st *store.Store, table, column, where string, args ...any) string {
	t.Helper()
	var h string
	if err := store.Unscoped(st, "read a hash").QueryRowContext(context.Background(), `SELECT `+column+` FROM `+table+` WHERE `+where, args...).Scan(&h); err != nil {
		t.Fatal(err)
	}
	return h
}

func TestPendingApprovalSurvivesTheUpgrade(t *testing.T) {
	f, _, _ := upgradedServer(t)
	ctx := context.Background()
	id := storedHash(t, f.st, "approval_holds", "id", "state='pending'")
	if err := allApps(f.st, org).DecideHold(ctx, id, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	run := func(req RunRequest) (int, string) {
		code, _, body := f.call(t, fixtureAgent, "POST", "/v1/apps/galerie/runs", toJSON(t, req), map[string]string{"Approval": id})
		return code, body
	}
	other := heldRun
	other.Command = []string{"sh", "-c", "echo something-else"}
	if code, body := run(other); code != 403 {
		t.Errorf("a changed request = %d %s, want 403", code, body)
	}
	if code, body := run(heldRun); code != 200 {
		t.Errorf("the approved request = %d %s", code, body)
	}
	// It is known now, so it is the ticket that is asked about.
	if h, err := f.st.Hold(ctx, id); err != nil || h.State != "used" {
		t.Errorf("the hold is %s, %v", h.State, err)
	}
	if code, body := run(other); code != 403 {
		t.Errorf("the spent ticket = %d %s, want 403", code, body)
	}
}

func TestKnownCommandSurvivesTheUpgrade(t *testing.T) {
	f, _, _ := upgradedServer(t)
	if code, _, body := f.call(t, fixtureAgent, "POST", "/v1/apps/galerie/runs", `{"service":"api","command":["true"]}`, nil); code != 200 {
		t.Errorf("a command that dana ran before the upgrade = %d %s, want it to run", code, body)
	}
	if code, _, body := f.call(t, fixtureAgent, "POST", "/v1/apps/galerie/runs", `{"service":"api","command":["false"]}`, nil); code != 403 {
		t.Errorf("another command = %d %s, want 403", code, body)
	}
}

func TestPendingCodesSurviveTheUpgrade(t *testing.T) {
	for what, req := range map[string]EmailVerifyRequest{"code": {Code: oldCode}, "link": {Token: oldLink}} {
		f, dana, _ := upgradedServer(t)
		if err := f.srv.Service().VerifyAccountEmail(context.Background(), dana, req); err != nil {
			t.Errorf("the mail's %s: %v", what, err)
		}
	}
	f, dana, _ := upgradedServer(t)
	ctx := context.WithValue(context.Background(), clientAddrKey{}, netip.MustParseAddr("3ffe::1"))
	if c, err := f.srv.Service().deviceCode(ctx, dana, oldUserCode); err != nil || c.Kind != "device" {
		t.Errorf("the device's code: %+v, %v", c, err)
	}
}

// A stored hash is no password: neither as it is stored now, nor as it was.
func TestStoredHashIsNoPassword(t *testing.T) {
	f, dana, old := upgradedServer(t)
	ctx := context.WithValue(context.Background(), clientAddrKey{}, netip.MustParseAddr("3ffe::1"))
	svc := f.srv.Service()
	id := storedHash(t, f.st, "approval_holds", "id", "state='pending'")
	if err := allApps(f.st, org).DecideHold(ctx, id, "approved", time.Now().Add(5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	stored := map[string]string{
		"request": storedHash(t, f.st, "approval_holds", "request_hash", "id=?", id),
		"code":    storedHash(t, f.st, "email_verifications", "code_hash", "1"), "link": storedHash(t, f.st, "email_verifications", "token_hash", "1"),
		"user code": storedHash(t, f.st, "oauth_codes", "user_code_hash", "kind='device'"),
	}
	for how, h := range map[string]map[string]string{"stored": stored, "old": old} {
		if err := svc.VerifyAccountEmail(ctx, dana, EmailVerifyRequest{Code: h["code"]}); !errors.Is(err, errEmailWrong) {
			t.Errorf("%s hash as the mail's code: %v", how, err)
		}
		if err := svc.VerifyAccountEmail(ctx, dana, EmailVerifyRequest{Token: h["link"]}); !errors.Is(err, errEmailWrong) {
			t.Errorf("%s hash as the link's token: %v", how, err)
		}
		if _, err := svc.deviceCode(ctx, dana, h["user code"]); err != errWrongUserCode {
			t.Errorf("%s hash as the device's code: %v", how, err)
		}
	}
	// The store's own methods, given what is stored in place of what the
	// server computes.
	if _, err := f.st.UseTicket(ctx, id, stored["request"], time.Now()); !errors.Is(err, store.ErrTicketRefused) {
		t.Errorf("the stored hash as a request: %v", err)
	}
	for _, k := range []string{"code", "link"} {
		if ok, err := f.st.EmailHashMatches(ctx, stored[k], stored[k]); err != nil || ok {
			t.Errorf("the stored hash as the mail's %s = %v, %v", k, ok, err)
		}
	}
	// A request cannot name a hash: one in its command is a command.
	command := storedHash(t, f.st, "approved_commands", "argv_hash", "app='galerie' ORDER BY rowid DESC LIMIT 1")
	for _, h := range []string{command, old["command"]} {
		if code, _, _ := f.call(t, fixtureAgent, "POST", "/v1/apps/galerie/runs", toJSON(t, RunRequest{Service: "api", Command: []string{h}}), nil); code != 403 {
			t.Errorf("a hash as a command = %d, want 403", code)
		}
	}
	if ok, err := allApps(f.st, org).KnownCommand(ctx, fixtureDana, "galerie", command); err != nil || ok {
		t.Errorf("the stored hash as a known command = %v, %v", ok, err)
	}
	if _, err := f.st.CodeByUserCode(ctx, stored["user code"]); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the stored hash as a user code's: %v", err)
	}
}

// noUnkeyed wants every row of the five columns keyed.
func noUnkeyed(t *testing.T, st *store.Store, want bool) {
	t.Helper()
	for _, c := range keyedColumns {
		var all, keyed int
		if err := store.Unscoped(st, "count hashes").QueryRowContext(context.Background(), `SELECT COUNT(*), COALESCE(SUM(`+c[1]+` LIKE 'h1.%'),0) FROM `+c[0]+` WHERE `+c[1]+`<>''`).Scan(&all, &keyed); err != nil {
			t.Fatal(err)
		}
		if keyed != all || want && all == 0 {
			t.Errorf("%s.%s: %d of %d rows are keyed", c[0], c[1], keyed, all)
		}
	}
}

func TestEveryOldHashConverted(t *testing.T) {
	f, _, old := upgradedServer(t)
	noUnkeyed(t, f.st, true)
	text := storetest.Text(t, f.st)
	for what, h := range old {
		if strings.Contains(text, h) {
			t.Errorf("the old hash of the %s is left", what)
		}
	}
}

// Each flow of today stores its hash keyed, and neither the unkeyed one nor
// the hash of a part of the request.
func TestNoUnkeyedHashStored(t *testing.T) {
	w := newEmailWorld(t, nil)
	ctx := context.Background()
	f := w.f
	code, token := w.set(t, "dana@example.net")
	device, err := w.svc.StartDevice(ctx, "3ffe::1", CLIClientID, "read", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieSpec(t), galerieImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	person := putMember(t, f.st, org, "olga", RoleAdmin, false)
	agent := putAgent(t, f.st, org, person.ID, []string{"read", "deploy", "secrets", "write"}, time.Time{})
	own := putToken(t, f.st, org, person.ID, kindPersonal, "laptop", []string{"read", "deploy", "secrets", "write"}, time.Time{})

	ran := RunRequest{Service: "api", Command: []string{"true"}, Env: map[string]string{"PIN": "4711"}}
	if code, _, body := f.call(t, own, "POST", "/v1/apps/galerie/runs", toJSON(t, ran), nil); code != 200 {
		t.Fatalf("olga's run = %d %s", code, body)
	}
	held := RunRequest{Service: "api", Command: []string{"false"}, Env: map[string]string{"PIN": "0815"}}
	if code, _, body := f.call(t, agent.Token, "POST", "/v1/apps/galerie/runs", toJSON(t, held), nil); code != 403 {
		t.Fatalf("the agent's run = %d %s", code, body)
	}
	// A body that is no JSON: neither what is stored nor what a person is
	// shown has its hash.
	raw := HeldRequest{Method: "POST", Pattern: "POST /v1/x", Body: []byte("no JSON, with the PIN 1234")}
	masked, _, err := canonicalRequest(raw, nil)
	if err != nil || strings.Contains(string(masked), hashToken(string(raw.Body))) {
		t.Errorf("the masked request = %s, %v", masked, err)
	}

	noUnkeyed(t, f.st, true)
	_, request, err := canonicalRequest(HeldRequest{Method: "POST", Pattern: "POST /v1/apps/{app}/runs", Path: map[string]string{"app": "galerie"}, Body: []byte(toJSON(t, held))}, []string{"env.PIN"})
	if err != nil {
		t.Fatal(err)
	}
	text := storetest.Text(t, f.st)
	for what, h := range map[string]string{
		"the request": request, "the held env value": hashToken("0815"), "the held env value as JSON": hashToken(`"0815"`),
		"the command": reqKey(ran), "the known env value": hashToken("4711"),
		"the code": emailHash(w.id, "code", code), "the plain code": hashToken(code), "the link": emailHash(w.id, "token", token),
		"the user code": userCodeHash(device.UserCode),
	} {
		if strings.Contains(text, h) {
			t.Errorf("the database holds the unkeyed hash of %s", what)
		}
	}
	views, err := w.svc.Approvals(ctx, Actor{Org: org, Name: "olga", Account: person.ID, Source: SourceUI, Access: adminOf(org).Access})
	if err != nil || len(views) != 1 {
		t.Fatalf("approvals = %+v, %v", views, err)
	}
	if shown := toJSON(t, views); strings.Contains(shown, request) || strings.Contains(shown, hashToken(`"0815"`)) {
		t.Error("an answer holds an unkeyed hash")
	}
}
