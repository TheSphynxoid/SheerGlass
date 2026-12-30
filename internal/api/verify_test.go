package api

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/seal"
	"github.com/TheSphynxoid/sheerglass/internal/spec"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/sweep"
)

// The gate tokens of the tests: long enough, each a whole header value.
const (
	gateValue = "gate-t0ken-0123456789abcdef0123456789abcdef"
	opsValue  = "ops-t0ken-0123456789abcdef0123456789abcdef"
)

// gateEdge is the sg-edge gateway the fixture's node reports, where its
// verifier listens.
const gateEdge = "10.254.254.1"

// gatedSpec is app name with one service exposed at domain behind a list
// of three entries: an office's addresses, a Bearer token (GATE), and a
// token in a header of its own from a range (OPS).
func gatedSpec(name, domain string) string {
	return `version: 2
name: ` + name + `
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: ` + domain + `
      allow:
        - ips: [203.0.113.0/24]
        - token: GATE
        - token: OPS
          header: X-Ops-Token
          ips: [198.51.100.0/24]
`
}

// ipsSpec is app name exposed at domain behind a list of addresses alone.
func ipsSpec(name, domain string) string {
	return `version: 2
name: ` + name + `
services:
  web:
    image: nginx:1.27
    expose:
      port: 8080
      domain: ` + domain + `
      allow:
        - ips: [203.0.113.0/24]
`
}

// gateBox is a fixture in tunnel mode (Cloudflare on, so cloudflared runs)
// whose node is keyed, announced the verifier and reported sg-edge's
// gateway, with app gate's tokens in the vault. opt changes the fixture
// before it starts.
func gateBox(t *testing.T, opt func(*fixtureConf)) (*fixture, *seal.KeyPair) {
	t.Helper()
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Cloudflare = newFakeCloudflare()
		if opt != nil {
			opt(o)
		}
	})
	k := f.keyNode(t)
	announceVerifier(t, f)
	setGateTokens(t, f, org, "gate")
	return f, k
}

// announceVerifier is the node's poll saying verify=1, and its report of
// sg-edge's gateway.
func announceVerifier(t *testing.T, f *fixture) {
	t.Helper()
	if err := f.srv.noteVerify(context.Background(), f.nodeID, "node", true); err != nil {
		t.Fatal(err)
	}
	f.srv.Service().noteEdgeGateway(context.Background(), f.nodeID, gateEdge)
}

func setGateTokens(t *testing.T, f *fixture, orgID, app string) {
	t.Helper()
	for n, v := range map[string]string{"GATE": gateValue, "OPS": opsValue} {
		if err := f.vault.Set(context.Background(), allApps(f.st, orgID), app, n, v, "owner"); err != nil {
			t.Fatal(err)
		}
	}
}

// caddyOf is the stored sg-caddy of a and its config.
func caddyOf(t *testing.T, a *model.Assignment) (model.Container, string) {
	t.Helper()
	c, ok := container(a, ingress.CaddyName)
	if !ok {
		t.Fatalf("no sg-caddy in %v", containerNames(a))
	}
	for _, fl := range c.Files {
		if fl.Path == ingress.CaddyConfigPath {
			return c, string(fl.Content)
		}
	}
	t.Fatal("sg-caddy has no config")
	return c, ""
}

// openVerifyKey opens t's key with the node's key pair k.
func openVerifyKey(t *testing.T, k *seal.KeyPair, vt *model.VerifyTable) []byte {
	t.Helper()
	if !vt.KeySealed || !seal.IsSealed(vt.Key) {
		t.Fatalf("the verifier's key is not sealed (%d bytes)", len(vt.Key))
	}
	v, err := (&seal.KeyRing{Current: k}).Open(seal.VerifierBinding, seal.VerifierKeyName, vt.Key)
	if err != nil {
		t.Fatalf("the verifier's key does not open with the node's key: %v", err)
	}
	key, err := hex.DecodeString(v)
	if err != nil || len(key) != 32 {
		t.Fatalf("the verifier's key is not the hex of 32 bytes")
	}
	return key
}

func macOf(key []byte, route, header, token string) string {
	return hex.EncodeToString(model.VerifyMAC(key, route, header, token))
}

// A list of addresses and tokens, deployed: sg-caddy routes the domain
// with the list and asks the verifier on sg-edge's gateway at
// ingress.verify_port; the node's verifier table holds the MAC of each
// token for that route and header (under its key, sealed to the node),
// the Caddy that asks, and cloudflared's slots, which are never a client.
func TestAllowListServedEndToEnd(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)

	a, _ := nodeAssignment(t, f, f.nodeID)
	c, conf := caddyOf(t, a)
	if !strings.Contains(conf, `"dial": "`+gateEdge+`:702"`) {
		t.Errorf("sg-caddy does not ask the verifier at %s:702:\n%s", gateEdge, conf)
	}
	rs, err := ingress.StoredRoutes(c)
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(rs, func(r ingress.Route) bool { return r.Domain == domain })
	if i < 0 {
		t.Fatalf("no route of %s in %+v", domain, rs)
	}
	r := rs[i]
	if r.Closed || r.Allow == nil || len(r.Allow.Entries) != 3 || !slices.Equal(r.Allow.TokenHeaders, []string{"Authorization", "X-Ops-Token"}) {
		t.Fatalf("the route's list is %+v, closed %v", r.Allow, r.Closed)
	}
	vt := a.Verify
	if vt == nil {
		t.Fatal("the ingress node has no verifier table")
	}
	if vt.Port != 702 {
		t.Errorf("the verifier's port is %d, want 702", vt.Port)
	}
	key := openVerifyKey(t, k, vt)
	stored, err := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, verifierKeyName(f.nodeID))
	if err != nil {
		t.Fatalf("no verifier key in the default organisation's vault: %v", err)
	}
	if k2, err := decodeVerifierKey(stored); err != nil || !bytes.Equal(k2, key) {
		t.Error("the sealed key is not the vault's")
	}
	want := []model.VerifyEntry{
		{Header: "Authorization", Bearer: true, MAC: macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue)},
		{Prefixes: []string{"198.51.100.0/24"}, Header: "X-Ops-Token", MAC: macOf(key, routeKey(t, f, org, "gate", domain), "X-Ops-Token", opsValue)},
	}
	got := onNode(vt, domain)
	if len(got) != len(want) {
		t.Fatalf("the verifier's entries of %s are %+v, want %+v", domain, got, want)
	}
	for i := range want {
		if got[i].Header != want[i].Header || got[i].Bearer != want[i].Bearer || got[i].MAC != want[i].MAC || !slices.Equal(got[i].Prefixes, want[i].Prefixes) {
			t.Errorf("entry %d is %+v, want %+v", i, got[i], want[i])
		}
	}
	if len(vt.Routes) != 1 {
		t.Errorf("the verifier has routes %v, want %s alone", vt.Routes, domain)
	}
	if !slices.Equal(vt.Peers, []string{ingress.CaddyName}) {
		t.Errorf("peers %v, want sg-caddy", vt.Peers)
	}
	cfd, _, _, err := ingress.ConnectorAddresses("10.254.254.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(vt.Proxies, cfd.String()) {
		t.Errorf("proxies %v do not hold cloudflared's address %s", vt.Proxies, cfd)
	}
	if _, ok := container(a, ingress.CloudflaredName); !ok {
		t.Errorf("no cloudflared: the box is not in tunnel mode")
	}
	// The node is served the table as stored, sealed to its key.
	served := gateServed(t, f)
	if served.Verify == nil || !bytes.Equal(openVerifyKey(t, k, served.Verify), key) || len(onNode(served.Verify, domain)) != 2 {
		t.Errorf("the node is served %+v", served.Verify)
	}
}

// A marked gate token is nowhere but the vault: not in the composed
// assignment, sg-caddy's config, the server's log, the audit log, the
// answers, nor in any form in the database.
func TestTokenNeverInTheClear(t *testing.T) {
	m := sweep.New()
	tok := m.Value + "-gate-padding-to-32-bytes"
	// The token's own SHA-256 is one of its forms too.
	m.Contain("the gate token", []byte(tok))
	logs := captureLog(t)
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	if err := f.vault.Set(ctx, allApps(f.st, org), "gate", "GATE", tok, "owner"); err != nil {
		t.Fatal(err)
	}
	var answers []string
	res := deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	b, _ := json.Marshal(res)
	answers = append(answers, string(b))
	// A second deploy, and a compose for another reason.
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	notice, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", tok)
	if err != nil {
		t.Fatal(err)
	}
	answers = append(answers, notice)
	p, err := f.srv.Service().PlanDeleteSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE")
	if err != nil {
		t.Fatal(err)
	}
	b, _ = json.Marshal(p)
	answers = append(answers, string(b))
	b, _ = json.Marshal(gateServed(t, f))
	answers = append(answers, string(b))

	body, _ := f.storedBody(t)
	a, _ := nodeAssignment(t, f, f.nodeID)
	_, conf := caddyOf(t, a)
	// The app's fragments as they are opened, the hashes' place.
	frags, err := appFragments(ctx, allApps(f.st, org), "gate")
	if err != nil || len(frags) == 0 {
		t.Fatalf("the app's fragments: %d, %v", len(frags), err)
	}
	var opened []string
	for _, r := range frags {
		opened = append(opened, r.fragment)
	}
	if !strings.Contains(strings.Join(opened, "\n"), `"mac":`) {
		t.Fatal("no opened fragment holds a hash: the search below proves nothing")
	}
	for what, text := range map[string]string{"the stored assignment": body, "sg-caddy's config": conf, "the log": logs.String(),
		"the answers": strings.Join(answers, "\n"), "the opened fragments": strings.Join(opened, "\n")} {
		if fs := m.Find(what, []byte(text)); len(fs) > 0 {
			t.Errorf("%s holds the token: %v", what, fs)
		}
	}
	for _, o := range []string{org, platformOrg} {
		es, err := f.log.List(ctx, allApps(f.st, o), audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(es)
		if fs := m.Find("the audit log of "+o, b); len(fs) > 0 {
			t.Errorf("the audit log of %s holds the token: %v", o, fs)
		}
	}
	path := dbPathOf(t, f)
	fs, err := m.SearchDB(path)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := m.Search(path, path+"-wal")
	if err != nil {
		t.Fatal(err)
	}
	if fs = append(fs, raw...); len(fs) > 0 {
		t.Errorf("the database holds the token: %+v", fs)
	}
}

// dbPathOf is the file of f's database.
func dbPathOf(t *testing.T, f *fixture) string {
	t.Helper()
	var path string
	if err := store.Unscoped(f.st, "the database's file, for a search").QueryRowContext(context.Background(),
		`SELECT file FROM pragma_database_list WHERE name='main'`).Scan(&path); err != nil || path == "" {
		t.Fatalf("the database's file: %q %v", path, err)
	}
	return path
}

// The verifier's key is sealed to the node, bound to the verifier: it does
// not open as anything else, nor with another key, and is in the stored
// assignment in no other form.
func TestVerifierKeySealedToTheNode(t *testing.T) {
	f, k := gateBox(t, nil)
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	if a.Verify == nil {
		t.Fatal("no verifier table")
	}
	key := openVerifyKey(t, k, a.Verify)
	if a.SealedTo != k.KeyID() {
		t.Errorf("the assignment is sealed to %q, want %q", a.SealedTo, k.KeyID())
	}
	other, err := seal.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&seal.KeyRing{Current: other}).Open(seal.VerifierBinding, seal.VerifierKeyName, a.Verify.Key); err == nil {
		t.Error("the key opens with another node's key")
	}
	if _, err := (&seal.KeyRing{Current: k}).Open(seal.BackupBinding("x"), seal.VerifierKeyName, a.Verify.Key); err == nil {
		t.Error("the key opens under another binding")
	}
	body, _ := f.storedBody(t)
	for _, form := range []string{hex.EncodeToString(key), strings.ToUpper(hex.EncodeToString(key))} {
		if strings.Contains(body, form) {
			t.Error("the stored assignment holds the key in the clear")
		}
	}
	// A recompose for another reason seals it again, and changes nothing
	// else: the generation stays.
	_, g := nodeAssignment(t, f, f.nodeID)
	if _, err := f.srv.Service().recompose(context.Background(), []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	if _, g2 := nodeAssignment(t, f, f.nodeID); g2 != g {
		t.Errorf("a recompose that changed nothing raised the generation from %d to %d", g, g2)
	}
}

// gateServed is the node's assignment as its poll is answered, the poll
// saying what an agent of v0.21.0 says (verify=1 with seal=1).
func gateServed(t *testing.T, f *fixture) *model.Assignment {
	t.Helper()
	code, body := f.nodeCall(t, http.MethodGet, "/v1/nodes/"+f.nodeID+"/assignment?after=0&"+verifyCapability+"=1", true)
	if code != http.StatusOK {
		t.Fatalf("assignment: %d %s", code, body)
	}
	var a model.Assignment
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatal(err)
	}
	return &a
}

// gateCall is one request to the fixture's API, with tok.
func gateCall(t *testing.T, f *fixture, method, path, tok, body string) (int, string) {
	t.Helper()
	var r io.Reader
	if body != "" {
		r = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, f.http.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

// No secrets route sets, shows, copies or deletes a verifier's key, for an
// operator neither: the key stays as it was made.
func TestVerifierKeyOffEverySecretsRoute(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	name := verifierKeyName(f.nodeID)
	sc := allApps(f.st, org)
	was, err := f.vault.Resolve(ctx, sc, backup.PlatformApp, name)
	if err != nil {
		t.Fatal(err)
	}
	// The digests the plans of its deletion would have, were it a secret
	// of the box's or of the organisation's own: a refusal is the key's,
	// not a stale plan's.
	boxPlan, ownPlan := ownDeletePlans(t, f, name)
	admin := adminToken(t, f, org, "ann")
	val := `{"value":"0verwritten-0123456789abcdef0123456789"}`
	for _, tok := range []struct{ who, tok string }{{"the operator", f.owner.Token}, {"an admin", admin}} {
		for _, c := range []struct{ method, path, body string }{
			{"PUT", "/v1/platform/secrets/" + name, val},
			{"PUT", "/v1/backups/secrets/" + name, val},
			{"PUT", "/v1/apps/_platform/secrets/" + name, val},
			{"GET", "/v1/platform/secrets/" + name + "/delete", ""},
			{"GET", "/v1/backups/secrets/" + name + "/delete", ""},
			{"GET", "/v1/apps/_platform/secrets/" + name + "/delete", ""},
			{"DELETE", "/v1/platform/secrets/" + name + "?plan=" + boxPlan, ""},
			{"DELETE", "/v1/platform/secrets/" + name + "?plan=" + ownPlan, ""},
			{"DELETE", "/v1/backups/secrets/" + name + "?plan=" + boxPlan, ""},
			{"DELETE", "/v1/backups/secrets/" + name + "?plan=" + ownPlan, ""},
			{"DELETE", "/v1/apps/_platform/secrets/" + name + "?plan=" + boxPlan, ""},
			{"DELETE", "/v1/apps/_platform/secrets/" + name + "?plan=" + ownPlan, ""},
			{"POST", "/v1/apps/_platform/secrets/" + name + "/fill", ""},
			{"POST", "/v1/apps/_platform/secrets/" + name + "/reveal", ""},
			{"POST", "/v1/apps/_platform/secrets/export", ""},
			{"PUT", "/v1/apps/gate/secrets/STOLEN", `{"from":"_platform/` + name + `"}`},
		} {
			code, body := gateCall(t, f, c.method, c.path, tok.tok, c.body)
			if code/100 == 2 {
				t.Errorf("%s: %s %s = %d %s, want refused", tok.who, c.method, c.path, code, body)
			}
			if strings.Contains(body, was) {
				t.Errorf("%s: %s %s answers the key", tok.who, c.method, c.path)
			}
		}
	}
	// The services' own refusals, whatever route reaches them.
	op := OwnerActor(org, SourceCLI)
	op.Operator = true
	svc := f.srv.Service()
	if _, err := svc.SetPlatformSecret(ctx, op, name, "x"); err == nil {
		t.Error("SetPlatformSecret set the key")
	}
	if _, err := svc.SetBackupSecret(ctx, op, name, "x"); err == nil {
		t.Error("SetBackupSecret set the key")
	}
	if _, err := svc.PlanDeletePlatformSecret(ctx, op, name); err == nil {
		t.Error("PlanDeletePlatformSecret planned the key's deletion")
	}
	if _, err := svc.PlanDeleteBackupSecret(ctx, op, name); err == nil {
		t.Error("PlanDeleteBackupSecret planned the key's deletion")
	}
	if now, err := f.vault.Resolve(ctx, sc, backup.PlatformApp, name); err != nil || now != was {
		t.Errorf("the key changed or went: %v", err)
	}
}

// ownDeletePlans are the digests of the plans that would delete name were
// it a secret like any other in the default organisation's own vault: as
// the box's (PlanDeletePlatformSecret) and as the organisation's
// (PlanDeleteBackupSecret). They are made as those plans make theirs, which
// a secret of the organisation's own checks (a box secret is one of a
// fixed few, each with uses of its own; its plan, with none, is made by
// the same newDeletePlan).
func ownDeletePlans(t *testing.T, f *fixture, name string) (box, own string) {
	t.Helper()
	ctx := context.Background()
	svc := f.srv.Service()
	sc := allApps(f.st, org)
	plan := func(n string, b bool) string {
		m, err := svc.maskedOf(ctx, sc, backup.PlatformApp, n)
		if err != nil {
			t.Fatal(err)
		}
		var u secretUses
		if !b {
			u.lost = append(u.lost, "If a backup target used it before, the backups there can't be opened without it.")
		}
		p, err := newDeletePlan(backup.PlatformApp, "", m, u)
		if err != nil {
			t.Fatal(err)
		}
		return p.Digest
	}
	const other = "SOME_OTHER_KEY"
	if err := f.vault.Set(ctx, sc, backup.PlatformApp, other, "0ther-value-0123456789abcdef0123456789", "owner"); err != nil {
		t.Fatal(err)
	}
	op := OwnerActor(org, SourceCLI)
	op.Operator = true
	po, err := svc.PlanDeleteBackupSecret(ctx, op, other)
	if err != nil {
		t.Fatal(err)
	}
	if po.Digest != plan(other, false) || plan(other, true) == po.Digest {
		t.Fatal("the plans are not made as ownDeletePlans makes them")
	}
	return plan(name, true), plan(name, false)
}

// A token list on a node whose agent can't check tokens is refused before
// anything is stored, saying what to do.
func TestOlderAgentRefusesTokenList(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	if err := f.srv.noteVerify(ctx, f.nodeID, "node", false); err != nil {
		t.Fatal(err)
	}
	wantGateRefused(t, f, "gate", gatedSpec("gate", "gate.example.test"),
		`service "web": expose.allow has a token, and the ingress node box runs an agent older than v0.21.0, which can't check tokens; upgrade it (see "Upgrading" in docs/install.md)`)
}

// A token list on a node without a key is refused: its verifier key can't
// be sealed, and is never sent in the clear.
func TestUnkeyedNodeRefusesTokenList(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	announceVerifier(t, f)
	setGateTokens(t, f, org, "gate")
	wantGateRefused(t, f, "gate", gatedSpec("gate", "gate.example.test"),
		`service "web": expose.allow has a token, and the ingress node box has no node key, so its verifier key can't be sealed`)
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil {
		t.Errorf("an unkeyed node has a verifier table: %+v", a.Verify)
	}
}

// wantRefused deploys spec as app and wants it refused with an error that
// holds want, nothing stored, and neither token's value said.
func wantGateRefused(t *testing.T, f *fixture, app, sp, want string) {
	t.Helper()
	ctx := context.Background()
	_, err := f.srv.Service().Deploy(ctx, OwnerActor(org, SourceCLI), app, DeployRequest{Spec: sp})
	if err == nil {
		t.Fatalf("the deploy of %s went through; want it refused with %q", app, want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Errorf("refusal %q, want it to hold %q", err, want)
	}
	for _, v := range []string{gateValue, opsValue} {
		if strings.Contains(err.Error(), v) || strings.Contains(err.Error(), v[:12]) {
			t.Errorf("the refusal holds a token's value: %v", err)
		}
	}
	if _, _, err := allApps(f.st, org).LatestSpec(ctx, app); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a refused deploy stored a spec: %v", err)
	}
}

// A list of addresses alone is Caddy's: it needs no verifier, no key and
// no agent that runs one.
func TestIPsListNeedsNoVerifier(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	ctx := context.Background()
	deployAs(t, f, org, "office", ipsSpec("office", "office.example.test"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	rs := ingressRoutes(t, f)
	r, ok := rs["office.example.test"]
	if !ok || r.Closed || r.Allow == nil || r.Allow.NeedsVerifier() || r.Upstream == "" {
		t.Errorf("the route is %+v", r)
	}
	if a.Verify != nil {
		t.Errorf("an address list made a verifier table: %+v", a.Verify)
	}
	if _, err := f.vault.Resolve(ctx, allApps(f.st, org), backup.PlatformApp, verifierKeyName(f.nodeID)); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("an address list made a verifier key: %v", err)
	}
}

// A token shorter than 32 bytes is refused, by its size, never its value.
func TestShortTokenRefused(t *testing.T) {
	f, _ := gateBox(t, nil)
	if err := f.vault.Set(context.Background(), allApps(f.st, org), "gate", "GATE", "sh0rt-gate-value", "owner"); err != nil {
		t.Fatal(err)
	}
	wantGateRefused(t, f, "gate", gatedSpec("gate", "gate.example.test"),
		"service \"web\": expose.allow names the secret GATE, which is 16 bytes; a gate token needs 32 or more (`openssl rand -base64 32`)")
	for _, v := range []string{"0123456789abcdef0123456789abcdef, second", " 0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef\t"} {
		if err := f.vault.Set(context.Background(), allApps(f.st, org), "gate", "GATE", v, "owner"); err != nil {
			t.Fatal(err)
		}
		wantGateRefused(t, f, "gate", gatedSpec("gate", "gate.example.test"), "expose.allow names the secret GATE, whose value has a comma")
	}
}

// A token the app's vault lacks is refused by its entry's place, never by
// what was written there, with the command that sets a secret.
func TestMissingTokenRefused(t *testing.T) {
	f, _ := gateBox(t, nil)
	if _, err := f.vault.Delete(context.Background(), allApps(f.st, org), "gate", "OPS", "owner"); err != nil {
		t.Fatal(err)
	}
	wantGateRefused(t, f, "gate", gatedSpec("gate", "gate.example.test"),
		"the token of entry 3 of service web names no secret of app gate: set the secret it means first (`sheerglass secret set gate <NAME>`)")
}

// gateMAC is the MAC the verifier holds for route's Bearer token.
func gateMAC(t *testing.T, f *fixture, route string) string {
	t.Helper()
	a, _ := nodeAssignment(t, f, f.nodeID)
	if a.Verify == nil {
		t.Fatal("no verifier table")
	}
	for _, e := range onNode(a.Verify, route) {
		if e.Header == "Authorization" {
			return e.MAC
		}
	}
	t.Fatalf("no Bearer entry of %s in %+v", route, a.Verify.Routes)
	return ""
}

// A token's new value replaces the old in the verifier at once: setting it
// rewrites its app's entry and recomposes the ingress node, with no deploy
// and nothing recreated; another organisation's app of the same name keeps
// its own entry, and deploys keep the new one.
func TestTokenSetReplacesTheOldAtOnce(t *testing.T) {
	f, acme := twoOrgs(t, true)
	k := f.keyNode(t)
	announceVerifier(t, f)
	setGateTokens(t, f, org, "gate")
	setGateTokens(t, f, acme.ID, "gate")
	ctx := context.Background()
	const domain, acmeDomain = "gate.example.test", "gate.acme.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	deployAs(t, f, acme.ID, "gate", gatedSpec("gate", acmeDomain), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	hashes := map[string]string{}
	for _, c := range a.Containers {
		hashes[c.Name] = c.ConfigHash
	}
	if gateMAC(t, f, domain) != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue) {
		t.Fatal("the first MAC is not the token's")
	}
	const next = "n3w-gate-t0ken-0123456789abcdef0123456789"
	if _, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next); err != nil {
		t.Fatal(err)
	}
	if got := gateMAC(t, f, domain); got != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next) {
		t.Error("setting the token did not replace its MAC at once")
	}
	if got := gateMAC(t, f, acmeDomain); got != macOf(key, routeKey(t, f, acme.ID, "gate", acmeDomain), "Authorization", gateValue) {
		t.Error("another organisation's app of the same name lost its MAC")
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	for _, c := range a.Containers {
		if h, ok := hashes[c.Name]; !ok || h != c.ConfigHash {
			t.Errorf("%s was changed by a token's set", c.Name)
		}
	}
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	if _, err := f.srv.Service().recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	if got := gateMAC(t, f, domain); got != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next) {
		t.Error("a compose for another reason took the old MAC back")
	}
	// A value that can't be a token is refused, and the entry keeps the
	// value it had.
	if _, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", "sh0rt"); kindOf(err) != KindInvalid {
		t.Errorf("a value too short to be a token: %v", err)
	}
	if got := gateMAC(t, f, domain); got != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next) {
		t.Error("a refused set changed the token's MAC")
	}
}

// deleteSecretNow deletes app's secret name as its owner, by its plan.
func deleteSecretNow(t *testing.T, f *fixture, app, name string) {
	t.Helper()
	ctx := context.Background()
	svc := f.srv.Service()
	p, err := svc.PlanDeleteSecret(ctx, OwnerActor(org, SourceCLI), app, name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteSecret(ctx, OwnerActor(org, SourceCLI), app, name, p.Digest); err != nil {
		t.Fatal(err)
	}
}

// A deleted token is refused from the moment it is deleted: its entry
// goes, the node is recomposed, and the other entries stay.
func TestTokenDeleteRefusesAtOnce(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	svc := f.srv.Service()
	p, err := svc.PlanDeleteSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.DeleteSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", p.Digest); err != nil {
		t.Fatal(err)
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	es := onNode(a.Verify, domain)
	if len(es) != 1 || es[0].Header != "X-Ops-Token" || es[0].MAC != macOf(key, routeKey(t, f, org, "gate", domain), "X-Ops-Token", opsValue) {
		t.Errorf("after the deletion the entries are %+v, want OPS's alone", es)
	}
	for _, e := range es {
		if e.MAC == macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue) {
			t.Error("the deleted token is still admitted")
		}
	}
}

// A token set while a deploy of its app is under way is not lost: the
// deploy read the old value, and is refused for it, as for a deletion.
func TestTokenSetDuringADeployIsNotLost(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	svc := f.srv.Service()
	const next = "s3t-meanwhile-0123456789abcdef0123456789"
	hook := func() {
		svc.beforeDeployTx.Store(nil)
		if _, err := svc.SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", next); err != nil {
			t.Error(err)
		}
	}
	svc.beforeDeployTx.Store(&hook)
	_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "gate", DeployRequest{Spec: gatedSpec("gate", domain)})
	svc.beforeDeployTx.Store(nil)
	if err == nil || !strings.Contains(err.Error(), "the secret GATE of app gate was set while it was deploying") {
		t.Errorf("the deploy over a token set meanwhile: %v", err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	if got := gateMAC(t, f, domain); got != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next) {
		t.Error("the value set during the deploy is not the one admitted")
	}
}

// A value typed in for an agent's fill-in request replaces a gate token's
// old one at once, as a set does.
func TestTokenFilledInReplacesTheOldAtOnce(t *testing.T) {
	h := newHoldFixture(t)
	f := h.fixture
	k := f.keyNode(t)
	announceVerifier(t, f)
	setGateTokens(t, f, org, "gate")
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	id := h.heldID(t, "POST", "/v1/apps/gate/secrets/GATE/fill", "")
	if _, err := store.Unscoped(h.st, "test").ExecContext(ctx, `INSERT INTO sessions(org_id, id_hash, created_at, last_seen, account_id) VALUES(?,?,?,?,?)`,
		org, "sh", 1, 1, h.person.ID); err != nil {
		t.Fatal(err)
	}
	if err := h.st.SetReauth(ctx, "sh", time.Now()); err != nil {
		t.Fatal(err)
	}
	person := Actor{Org: org, Name: "dana", Account: h.person.ID, Source: "ui", SessionHash: "sh", Access: testAccess(org, h.person.ID, RoleAdmin, "read", "secrets")}
	const next = "f1lled-gate-t0ken-0123456789abcdef012345"
	if _, err := f.srv.Service().FillSecret(ctx, person, "sh", id, next); err != nil {
		t.Fatal(err)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	if got := gateMAC(t, f, domain); got != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", next) {
		t.Error("the filled-in value is not admitted at once")
	}
}

// The verifier is given only the entries the route's list names, by its
// token's name too: a list changed from one token to another of the same
// header and ranges keeps no hash of the old one.
func TestMatchEntriesByTokenName(t *testing.T) {
	list := []spec.AllowEntry{{IPs: []string{"203.0.113.0/24"}}, {Token: "B"}}
	l, err := ingress.NewAllow("gate.example.test", list)
	if err != nil {
		t.Fatal(err)
	}
	es := []model.VerifyEntry{{Header: "Authorization", Bearer: true, MAC: "aa", Secret: "A", Public: true}, {Header: "Authorization", Bearer: true, MAC: "bb", Secret: "B", Public: true},
		{Header: "Authorization", Bearer: true, MAC: "cc", Secret: "C"}}
	got := matchEntries(l, es)
	if len(got) != 1 || got[0].MAC != "bb" || got[0].Secret != "" || got[0].Public {
		t.Errorf("matched %+v, want B's entry alone, without its name or mark", got)
	}
	// A route whose list is read back from sg-caddy (its spec can't be
	// read) has no names: matched by its header and ranges, and only an
	// entry marked public.
	l.Entries[1].Token = ""
	if got := matchEntries(l, es); len(got) != 2 || slices.ContainsFunc(got, func(e model.VerifyEntry) bool { return e.MAC == "cc" }) {
		t.Errorf("without names matched %+v", got)
	}
	// A fragment's table from before the mark: each of its entries is public.
	old := &model.VerifyTable{Routes: map[string][]model.VerifyEntry{"r": {{Header: "Authorization", Bearer: true, MAC: "dd"}}}}
	markPublic(old)
	if !old.PublicMarked || !old.Routes["r"][0].Public {
		t.Errorf("an older table marked: %+v", old)
	}
	marked := &model.VerifyTable{PublicMarked: true, Routes: map[string][]model.VerifyEntry{"r": {{Header: "Authorization", Bearer: true, MAC: "ee"}}}}
	if markPublic(marked); marked.Routes["r"][0].Public {
		t.Error("a marked table's unmarked entry was made public")
	}
}

// Another organisation's deploy keeps every MAC of both: each comes from
// its own app's fragment.
func TestOtherOrgDeployKeepsMACs(t *testing.T) {
	f, acme := twoOrgs(t, true)
	f.keyNode(t)
	announceVerifier(t, f)
	setGateTokens(t, f, org, "gate")
	setGateTokens(t, f, acme.ID, "gate")
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	deployAs(t, f, acme.ID, "gate", gatedSpec("gate", "gate.acme.test"), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	before := a.Verify.Routes
	if len(onNode(a.Verify, "gate.example.test")) != 2 || len(onNode(a.Verify, "gate.acme.test")) != 2 {
		t.Fatalf("the table is %+v", before)
	}
	deployAs(t, f, acme.ID, "shop", acmeShopSpec, nil)
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	a, _ = nodeAssignment(t, f, f.nodeID)
	b1, _ := json.Marshal(before)
	b2, _ := json.Marshal(a.Verify.Routes)
	if !bytes.Equal(b1, b2) {
		t.Errorf("the table changed:\n%s\n%s", b1, b2)
	}
}

// An app whose latest spec can't be opened keeps the list its route has
// in the stored sg-caddy, and the verifier keeps its entries: neither is
// ever served without the other.
func TestCarriedRouteKeepsItsAllow(t *testing.T) {
	f, _ := gateBox(t, nil)
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	a, _ := nodeAssignment(t, f, f.nodeID)
	was := onNode(a.Verify, domain)
	damageSpecOf(t, f, org, "gate")
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	r := ingressRoutes(t, f)[domain]
	if r.Closed || r.Allow == nil || len(r.Allow.Entries) != 3 || !r.Allow.NeedsVerifier() {
		t.Errorf("the carried route is %+v", r)
	}
	a, _ = nodeAssignment(t, f, f.nodeID)
	if a.Verify == nil || !slices.EqualFunc(onNode(a.Verify, domain), was, func(x, y model.VerifyEntry) bool {
		return x.MAC == y.MAC && x.Header == y.Header && slices.Equal(x.Prefixes, y.Prefixes)
	}) {
		t.Errorf("the verifier's entries of the carried route are %+v, want %+v", a.Verify, was)
	}
	// The fragment damaged too: its part comes from the stored assignment,
	// the entries with it.
	damageFragmentOf(t, f, org, "gate")
	deployAs(t, f, org, "shop", exposedSpec("shop", "shop.example.test"), nil)
	a, _ = nodeAssignment(t, f, f.nodeID)
	if a.Verify == nil || len(onNode(a.Verify, domain)) != len(was) {
		t.Errorf("the verifier's entries of an app carried whole are %+v", a.Verify)
	}
	if r := ingressRoutes(t, f)[domain]; r.Closed || r.Allow == nil || !r.Allow.NeedsVerifier() {
		t.Errorf("the route of an app carried whole is %+v", r)
	}
}

// Turning a list on, changing it and taking it off recreates no
// container: every config hash stays.
func TestAllowChangeRecreatesNothing(t *testing.T) {
	f, _ := gateBox(t, nil)
	const domain = "gate.example.test"
	hashes := func() map[string]string {
		a, _ := nodeAssignment(t, f, f.nodeID)
		out := map[string]string{}
		for _, c := range a.Containers {
			out[c.Name] = c.ConfigHash
		}
		return out
	}
	deployAs(t, f, org, "gate", exposedSpec("gate", domain), nil)
	was := hashes()
	changed := strings.Replace(gatedSpec("gate", domain), "203.0.113.0/24", "192.0.2.0/24", 1)
	for i, sp := range []string{gatedSpec("gate", domain), changed, ipsSpec("gate", domain), exposedSpec("gate", domain)} {
		deployAs(t, f, org, "gate", sp, nil)
		now := hashes()
		for n, h := range was {
			if now[n] != h {
				t.Errorf("step %d: %s's config hash changed", i, n)
			}
		}
		if len(now) != len(was) {
			t.Errorf("step %d: containers %v, were %v", i, now, was)
		}
	}
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil {
		t.Errorf("with no list left the node keeps a verifier table: %+v", a.Verify)
	}
}

// Setting a gate token says that the gate takes it at once, naming the
// list it is in; through the API too.
func TestSecretSetSaysWhenATokenTakesEffect(t *testing.T) {
	f, _ := gateBox(t, nil)
	ctx := context.Background()
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	notice, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "GATE", gateValue+"x")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"web.expose.allow", "the gate admits the new value from now on, and no longer the old one"} {
		if !strings.Contains(notice, want) {
			t.Errorf("notice %q does not say %q", notice, want)
		}
	}
	if strings.Contains(notice, gateValue) {
		t.Error("the notice holds the value")
	}
	_, header, _ := putSecret(t, f, "/v1/apps/gate/secrets/GATE", f.owner.Token, gateValue+"y")
	if !strings.Contains(header, "the gate admits the new value from now on") {
		t.Errorf("the API's notice is %q", header)
	}
	// A secret no list names says nothing.
	if n, err := f.srv.Service().SetSecret(ctx, OwnerActor(org, SourceCLI), "gate", "OTHER", "v"); err != nil || n != "" {
		t.Errorf("an unused secret's notice %q, %v", n, err)
	}
}

// Deleting a gate token says that the list uses it, and that the next
// deploy is refused until it is set again or the entry is removed.
func TestDeleteSecretNamesItsGateUse(t *testing.T) {
	f, _ := gateBox(t, nil)
	deployAs(t, f, org, "gate", gatedSpec("gate", "gate.example.test"), nil)
	p, err := f.srv.Service().PlanDeleteSecret(context.Background(), OwnerActor(org, SourceCLI), "gate", "OPS")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(p.Uses, func(u SecretUse) bool { return u.Kind == UseGate })
	if i < 0 || p.Uses[i].Name != "web" || !strings.Contains(p.Uses[i].Text, "web.expose.allow") {
		t.Fatalf("the plan's uses %+v name no gate", p.Uses)
	}
	if !slices.ContainsFunc(p.After, func(s string) bool {
		return strings.Contains(s, "refuses the token from the moment it is deleted") &&
			strings.Contains(s, "The next deploy is refused until the token is set again or the entry is removed from the list.")
	}) {
		t.Errorf("the plan says after %q", p.After)
	}
}

// A verifier port that is a listener's of SheerGlass's own is refused at
// deploy, naming whose.
func TestVerifyPortClashRefused(t *testing.T) {
	for _, c := range []struct {
		what string
		opt  func(*fixtureConf)
	}{
		{"listen", func(o *fixtureConf) { o.Listen = "127.0.0.1:702" }},
		{"public_listen", func(o *fixtureConf) { o.Settings["ingress.verify_port"] = 7; o.PublicListen = gateEdge + ":7" }},
		{"ingress.local_port", func(o *fixtureConf) { o.Settings["ingress.local_port"] = 702 }},
	} {
		t.Run(c.what, func(t *testing.T) {
			f, _ := gateBox(t, c.opt)
			wantGateRefused(t, f, "gate", gatedSpec("gate", "gate.example.test"), "set ingress.verify_port to a free port")
		})
	}
}

// A save of ingress.verify_port or ingress.local_port that would make the
// verifier's port another's is refused, naming whose, and stores nothing.
func TestVerifyPortSaveClashRefused(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		o.Listen = "127.0.0.1:703"
		o.PublicListen = gateEdge + ":704"
	})
	ctx := context.Background()
	for _, c := range []struct {
		values map[string]any
		whose  string
	}{
		{map[string]any{"ingress.verify_port": 703}, "the port of listen"},
		{map[string]any{"ingress.verify_port": 704}, "the port of public_listen"},
		{map[string]any{"ingress.local_port": 702}, "the port of ingress.local_port"},
		{map[string]any{"ingress.verify_port": 705, "ingress.local_port": 705}, "the port of ingress.local_port"},
	} {
		_, err := f.owner.PutSettings(ctx, rawValues(t, c.values), false)
		if err == nil || !strings.Contains(err.Error(), c.whose) {
			t.Errorf("save %v = %v, want refused as %s", c.values, err, c.whose)
		}
	}
	snap, err := f.srv.Service().snapshot(ctx, org)
	if err != nil {
		t.Fatal(err)
	}
	if snap.Ingress.VerifyPort != config.DefaultVerifyPort || snap.Ingress.LocalPort == 702 {
		t.Errorf("a refused save was kept: %+v", snap.Ingress)
	}
	if _, err := f.owner.PutSettings(ctx, rawValues(t, map[string]any{"ingress.verify_port": 705}), false); err != nil {
		t.Errorf("a free port: %v", err)
	}
}

// wantGateClosed checks that Status and the app's own page say, in the
// fixed word, why app's gated services answer 403 on the ingress node,
// and that the route is the fixed 403.
func wantGateClosed(t *testing.T, f *fixture, app, domain, word string) {
	t.Helper()
	if r := ingressRoutes(t, f)[domain]; !r.Closed {
		t.Errorf("the route is %+v, want it closed", r)
	}
	wantGateWord(t, f, app, word)
}

// wantGateWord checks that Status and the app's own page say word of
// app's gate, and the node's status carries it.
func wantGateWord(t *testing.T, f *fixture, app, word string) {
	t.Helper()
	ctx := context.Background()
	st, err := f.srv.Service().Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(st.Nodes, func(n NodeStatus) bool { return n.ID == f.nodeID })
	if i < 0 || st.Nodes[i].Gate != word {
		t.Errorf("the node's status says %+v, want gate %q", st.Nodes, word)
	}
	gate := func(ws []Warning) bool {
		return slices.ContainsFunc(ws, func(w Warning) bool {
			return w.Kind == WarnGateClosed && w.Key == app && strings.Contains(w.Message, "("+word+")")
		})
	}
	if !gate(st.Warnings) {
		t.Errorf("Status warns %+v, want %s for %s", st.Warnings, WarnGateClosed, app)
	}
	d, err := f.srv.Service().App(ctx, OwnerActor(org, SourceCLI), app)
	if err != nil {
		t.Fatal(err)
	}
	if !gate(d.Warnings) {
		t.Errorf("the app's page warns %+v, want %s", d.Warnings, WarnGateClosed)
	}
}

// When a gated route is composed closed after its deploy, Status and the
// app's page say why, in a word of SheerGlass's own, and the node's status
// carries it; once the cause is gone, neither does.
func TestGateClosedIsSaid(t *testing.T) {
	const domain = "gate.example.test"
	t.Run("agent-too-old", func(t *testing.T) {
		f, _ := gateBox(t, nil)
		deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
		if err := f.srv.noteVerify(context.Background(), f.nodeID, "node", false); err != nil {
			t.Fatal(err)
		}
		wantGateClosed(t, f, "gate", domain, GateAgentTooOld)
		if err := f.srv.noteVerify(context.Background(), f.nodeID, "node", true); err != nil {
			t.Fatal(err)
		}
		st, _ := f.srv.Service().Status(context.Background(), OwnerActor(org, SourceCLI))
		if slices.ContainsFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnGateClosed }) ||
			slices.ContainsFunc(st.Nodes, func(n NodeStatus) bool { return n.Gate != "" }) {
			t.Errorf("after the agent says verify=1 again, Status says %+v %+v", st.Warnings, st.Nodes)
		}
	})
	t.Run("no-node-key", func(t *testing.T) {
		f, _ := gateBox(t, nil)
		deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
		if _, err := store.Unscoped(f.st, "take the node's key").ExecContext(context.Background(),
			`UPDATE nodes SET public_key='', key_id='' WHERE id=?`, f.nodeID); err != nil {
			t.Fatal(err)
		}
		if _, err := f.srv.Service().recompose(context.Background(), []string{f.nodeID}, nil, false); err != nil {
			t.Fatal(err)
		}
		wantGateClosed(t, f, "gate", domain, GateNoNodeKey)
	})
	t.Run("verifier-key-unreadable", func(t *testing.T) {
		f, _ := gateBox(t, nil)
		deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
		damageCell(t, f, "secrets", "value_enc", "app=? AND name=?", backup.PlatformApp, verifierKeyName(f.nodeID))
		if _, err := f.srv.Service().recompose(context.Background(), []string{f.nodeID}, nil, false); err != nil {
			t.Fatal(err)
		}
		wantGateClosed(t, f, "gate", domain, GateKeyUnreadable)
	})
	t.Run("verify-port-clash", func(t *testing.T) {
		f, _ := gateBox(t, nil)
		deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
		// sheerglassd started again with listen on the verifier's port.
		f.srv.Service().listen = "127.0.0.1:702"
		if _, err := f.srv.Service().recompose(context.Background(), []string{f.nodeID}, nil, false); err != nil {
			t.Fatal(err)
		}
		wantGateClosed(t, f, "gate", domain, GatePortClash)
	})
	// The node's report that its verifier can't listen: the word, while the
	// table stands (closing it would stop the listener being tried); its
	// report that it listens again takes the word away.
	t.Run("verifier-not-listening", func(t *testing.T) {
		f, _ := gateBox(t, nil)
		deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
		report := func(down bool) {
			t.Helper()
			if err := f.node.Report(context.Background(), f.nodeID, Report{EdgeGateway: gateEdge, VerifierNotListening: down}); err != nil {
				t.Fatal(err)
			}
		}
		report(true)
		wantGateWord(t, f, "gate", GateNotListening)
		if r := ingressRoutes(t, f)[domain]; r.Closed {
			t.Errorf("the route is %+v, want it served", r)
		}
		if _, err := f.srv.Service().recompose(context.Background(), []string{f.nodeID}, nil, false); err != nil {
			t.Fatal(err)
		}
		if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify == nil {
			t.Error("the verifier's table went with the word: its listener would not be tried again")
		}
		report(false)
		st, err := f.srv.Service().Status(context.Background(), OwnerActor(org, SourceCLI))
		if err != nil {
			t.Fatal(err)
		}
		if slices.ContainsFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnGateClosed }) {
			t.Errorf("Status warns %+v once the verifier listens", st.Warnings)
		}
	})
	t.Run("gateway-unknown", func(t *testing.T) {
		f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
		f.keyNode(t)
		if err := f.srv.noteVerify(context.Background(), f.nodeID, "node", true); err != nil {
			t.Fatal(err)
		}
		setGateTokens(t, f, org, "gate")
		deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
		wantGateClosed(t, f, "gate", domain, GateGatewayUnknown)
	})
}

// keyCell is the verifier key's stored cell, as it is.
func keyCell(t *testing.T, f *fixture) []byte {
	t.Helper()
	var b []byte
	if err := store.Unscoped(f.st, "read the key's cell").QueryRowContext(context.Background(),
		`SELECT value_enc FROM secrets WHERE app=? AND name=?`, backup.PlatformApp, verifierKeyName(f.nodeID)).Scan(&b); err != nil {
		t.Fatal(err)
	}
	return b
}

// A verifier key that can't be read is said, and kept as it is: no deploy
// or compose makes another. An operator replaces it, which is audited and
// makes every app's entries on the node again from its tokens; the routes
// are served again. A key that can be read is never replaced, and nobody
// but an operator replaces one.
func TestVerifierKeyReplace(t *testing.T) {
	f, k := gateBox(t, nil)
	ctx := context.Background()
	const domain = "gate.example.test"
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	svc := f.srv.Service()
	op := OwnerActor(org, SourceCLI)
	node := "box"
	if _, err := svc.ReplaceVerifierKey(ctx, op, node); err == nil || !strings.Contains(err.Error(), "can be read") {
		t.Errorf("replacing a key that can be read = %v", err)
	}
	damageCell(t, f, "secrets", "value_enc", "app=? AND name=?", backup.PlatformApp, verifierKeyName(f.nodeID))
	damaged := keyCell(t, f)
	if _, err := svc.recompose(ctx, []string{f.nodeID}, nil, false); err != nil {
		t.Fatal(err)
	}
	wantGateClosed(t, f, "gate", domain, GateKeyUnreadable)
	_, err := svc.Deploy(ctx, OwnerActor(org, SourceCLI), "gate", DeployRequest{Spec: gatedSpec("gate", domain)})
	if err == nil || !strings.Contains(err.Error(), "sheerglass platform verifier-key replace") {
		t.Errorf("a deploy over an unreadable key = %v, want refused saying what to run", err)
	}
	if !bytes.Equal(keyCell(t, f), damaged) {
		t.Fatal("the unreadable key was replaced without an operator")
	}
	member := OwnerActor(org, SourceCLI)
	member.Operator = false
	if _, err := svc.ReplaceVerifierKey(ctx, member, node); err == nil {
		t.Error("an owner who is no operator replaced the key")
	}
	if code, body := gateCall(t, f, "POST", "/v1/platform/nodes/"+node+"/verifier-key", adminToken(t, f, org, "ann"), ""); code/100 == 2 {
		t.Errorf("an admin's POST = %d %s", code, body)
	}
	if !bytes.Equal(keyCell(t, f), damaged) {
		t.Fatal("a refused replacement changed the key")
	}
	code, body := gateCall(t, f, "POST", "/v1/platform/nodes/"+node+"/verifier-key", f.owner.Token, "")
	var res VerifierKeyReplaced
	if code != 200 || json.Unmarshal([]byte(body), &res) != nil {
		t.Fatalf("the operator's POST = %d %s", code, body)
	}
	if res.Node != node || res.Was != GateKeyUnreadable || res.Apps != 1 || res.Entries != 2 || res.Left != 0 {
		t.Errorf("the replacement says %+v", res)
	}
	a, _ := nodeAssignment(t, f, f.nodeID)
	key := openVerifyKey(t, k, a.Verify)
	if r := ingressRoutes(t, f)[domain]; r.Closed || r.Allow == nil {
		t.Errorf("after the replacement the route is %+v", r)
	}
	if got := gateMAC(t, f, domain); got != macOf(key, routeKey(t, f, org, "gate", domain), "Authorization", gateValue) {
		t.Error("the token's entry is not made again under the new key")
	}
	st, err := svc.Status(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(st.Warnings, func(w Warning) bool { return w.Kind == WarnGateClosed }) {
		t.Errorf("after the replacement Status warns %+v", st.Warnings)
	}
	es, err := f.log.List(ctx, allApps(f.st, platformOrg), audit.Filter{Action: "node.verifier_key_replace"})
	if err != nil || len(es) != 1 || es[0].Target != f.nodeID {
		t.Errorf("the platform log has %+v, %v", es, err)
	}
	if _, err := svc.ReplaceVerifierKey(ctx, op, node); err == nil {
		t.Error("the new key, which can be read, was replaced")
	}
	deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
}

// verifierKeyName is a valid secret name, one per node.
func TestVerifierKeyName(t *testing.T) {
	a, b := verifierKeyName("n-1"), verifierKeyName("n-2")
	if a == b || checkSecretName(a) != nil || len(a) != len(verifierKeyPrefix)+16 || strings.ToUpper(a) != a {
		t.Errorf("names %q and %q", a, b)
	}
	if _, err := spec.ParseAllowEntry("token=" + a); err != nil {
		t.Errorf("%s is no secret name a list could name: %v", a, err)
	}
}

// Until the ingress node reports sg-edge's gateway, where its verifier
// listens, a token list is the fixed 403 and the deploy says so; the
// report brings the verifier in.
func TestGatedRouteWaitsForTheGateway(t *testing.T) {
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) { o.Cloudflare = newFakeCloudflare() })
	f.keyNode(t)
	if err := f.srv.noteVerify(context.Background(), f.nodeID, "node", true); err != nil {
		t.Fatal(err)
	}
	setGateTokens(t, f, org, "gate")
	const domain = "gate.example.test"
	res := deployAs(t, f, org, "gate", gatedSpec("gate", domain), nil)
	if !slices.ContainsFunc(res.Warnings, func(w string) bool { return strings.Contains(w, "has not reported sg-edge's gateway yet") }) {
		t.Errorf("the deploy's warnings %q do not say the gated services answer 403", res.Warnings)
	}
	if r := ingressRoutes(t, f)[domain]; !r.Closed {
		t.Errorf("without a verifier the route is %+v, want it closed", r)
	}
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify != nil {
		t.Errorf("a verifier table with no gateway: %+v", a.Verify)
	}
	f.srv.Service().noteEdgeGateway(context.Background(), f.nodeID, gateEdge)
	if r := ingressRoutes(t, f)[domain]; r.Closed || r.Allow == nil {
		t.Errorf("after the report the route is %+v", r)
	}
	if a, _ := nodeAssignment(t, f, f.nodeID); a.Verify == nil || len(onNode(a.Verify, domain)) != 2 {
		t.Errorf("after the report the table is %+v", a.Verify)
	}
}
