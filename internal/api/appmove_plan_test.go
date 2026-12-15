package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/config"
	"github.com/TheSphynxoid/sheerglass/internal/model"
	"github.com/TheSphynxoid/sheerglass/internal/names"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/store/storetest"
)

// PlanMove (Task 9): what moving the default organisation's galerie into
// acme would do, computed in the move's own transaction and rolled back.

// moveRigConf is what a test changes in the move rig.
type moveRigConf struct {
	noCloudflare   bool // the default organisation's Cloudflare off
	acmeNoToken    bool // acme without a registry pull login
	acmeNoB2       bool // acme without the b2 target
	dOffboxDefault bool // the default organisation backs up to b2 by default
	rolling        bool // the node rolls (Task 10)
	// fixture changes the fixture's options (Task 10: the postgres
	// driver, MoveFault).
	fixture func(*fixtureConf)
}

// moveRig is the default organisation (Cloudflare on, zone example.net,
// node box granted to it, a pull token for ghcr.io, the b2 target with
// its password) running galerie (web on galerie.example.net; api with the
// volume media; db, a postgres backed up to b2; ghcr.io images), and
// acme, which has the same registry with its own token and its own b2
// with its password. olga is an operator and the owner of both.
type moveRig struct {
	*fixture
	svc  *Service
	acme store.Org
	olga store.Account
	cf   *fakeCloudflare // the default organisation's Cloudflare (nil when off)
	op   Actor           // olga in the default organisation
}

const (
	dPullToken     = "d-pull-token-canary"
	acmePullToken  = "acme-pull-token-canary"
	acmeB2Password = "acme-b2-password-canary"
)

// acmeB2 is acme's own b2 target: the name galerie's spec gives, another
// repository.
var acmeB2 = config.TargetConf{Name: "b2", Repo: "s3:https://s3.example.com/acme", PasswordSecret: "B2_RESTIC_PASSWORD", Offbox: true}

// moveImages are galerie's images as a build pushes them to ghcr.io (by
// digest): the source pulls them with its own login.
var moveImages = map[string]string{
	"api":   "ghcr.io/x/galerie-api@sha256:" + strings.Repeat("a", 64),
	"web":   "ghcr.io/x/galerie-web@sha256:" + strings.Repeat("b", 64),
	"caddy": "ghcr.io/x/galerie-caddy@sha256:" + strings.Repeat("c", 64),
}

// galerieOffboxSpec is galerie with its db backed up to b2.
func galerieOffboxSpec(t *testing.T) string {
	t.Helper()
	s := galerieSpec(t)
	const anchor = "    postgres: \"17\"\n"
	if !strings.Contains(s, anchor) {
		t.Fatal("galerie spec changed: db's postgres line not found")
	}
	return strings.Replace(s, anchor, anchor+"    backup:\n      offbox: b2\n", 1)
}

func newMoveRig(t *testing.T, opt func(*moveRigConf)) *moveRig {
	t.Helper()
	var c moveRigConf
	if opt != nil {
		opt(&c)
	}
	ctx := context.Background()
	var cf *fakeCloudflare
	f := newFixtureWith(t, time.Second, func(o *fixtureConf) {
		if !c.noCloudflare {
			cf = newFakeCloudflare()
			o.Cloudflare = cf
		}
		o.Settings["backup.targets"] = b2Conf.Targets
		if c.dOffboxDefault {
			o.Settings["backup.offbox_default"] = "b2"
		}
		if c.fixture != nil {
			c.fixture(o)
		}
	})
	svc := f.srv.Service()
	if err := f.vault.Set(ctx, allApps(f.st, org), backup.PlatformApp, "B2_RESTIC_PASSWORD", b2Password, "owner"); err != nil {
		t.Fatal(err)
	}
	if err := saveAs(t, f, operatorOf(org), map[string]any{"registry.pull_token": dPullToken}, false); err != nil {
		t.Fatal(err)
	}
	// The agent on box renames (rename=1 on its poll): it may serve a
	// second organisation.
	if _, err := f.st.SetNodeRenames(ctx, f.nodeID, true); err != nil {
		t.Fatal(err)
	}
	acme, err := f.st.CreateOrg(ctx, "acme", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "acme.test", "registry": "ghcr.io/acme"}), false); err != nil {
		t.Fatal(err)
	}
	if !c.acmeNoB2 {
		if _, err := svc.SaveSettings(ctx, OwnerActor(acme.ID, SourceCLI), settingsRequest(t, map[string]any{
			"backup.targets": []config.TargetConf{acmeB2}}), false); err != nil {
			t.Fatal(err)
		}
		if err := f.vault.Set(ctx, allApps(f.st, acme.ID), backup.PlatformApp, acmeB2.PasswordSecret, acmeB2Password, "owner"); err != nil {
			t.Fatal(err)
		}
	}
	if !c.acmeNoToken {
		if err := saveAs(t, f, operatorOf(acme.ID), map[string]any{"registry.pull_token": acmePullToken}, false); err != nil {
			t.Fatal(err)
		}
	}
	if c.rolling {
		if _, err := f.st.SetNodeRolling(ctx, f.nodeID, true); err != nil {
			t.Fatal(err)
		}
	}
	olga := putMember(t, f.st, org, "olga", RoleOwner, true)
	if err := allApps(f.st, acme.ID).SetMember(ctx, olga.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	if _, err := f.owner.Deploy(ctx, "galerie", galerieOffboxSpec(t), moveImages); err != nil {
		t.Fatal(err)
	}
	markDone(t, f, "galerie")
	r := &moveRig{fixture: f, svc: svc, acme: acme, olga: olga, cf: cf}
	r.op = r.actor(t, org, olga.ID, "olga", true)
	return r
}

// actor is account (named name) acting in orgID with its bindings there,
// and the operator flag when operator.
func (r *moveRig) actor(t *testing.T, orgID, account, name string, operator bool) Actor {
	t.Helper()
	p, err := r.svc.loadAccess(context.Background(), orgID, account)
	if err != nil {
		t.Fatal(err)
	}
	return Actor{Org: orgID, Name: name, Account: account, Source: SourceCLI, Access: p, Operator: operator}
}

// plan is olga's plan of moving galerie into acme (as name; "" keeps it).
func (r *moveRig) plan(t *testing.T, name string) MovePlan {
	t.Helper()
	p, err := r.svc.PlanMove(context.Background(), r.op, "galerie", MoveRequest{To: "acme", Name: name})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// planErr is the refusal of a's plan of moving app into to.
func (r *moveRig) planErr(t *testing.T, a Actor, app, to string) *ServiceError {
	t.Helper()
	p, err := r.svc.PlanMove(context.Background(), a, app, MoveRequest{To: to})
	var se *ServiceError
	if !errors.As(err, &se) {
		t.Fatalf("plan of %s into %s = %+v, %v; want refused", app, to, p, err)
	}
	return se
}

// slugOfOrg is the slug of orgID.
func (r *moveRig) slugOfOrg(t *testing.T, orgID string) string {
	t.Helper()
	o, err := r.st.Org(context.Background(), orgID)
	if err != nil {
		t.Fatal(err)
	}
	return o.Slug
}

// dumpDB is every row of every table of st, as text, sorted by table and
// row: what "nothing changed" compares.
func dumpDB(t *testing.T, st *store.Store) map[string][]string {
	t.Helper()
	ctx := context.Background()
	q := store.Unscoped(st, "test: every row of the database, to show a plan wrote nothing")
	rows, err := q.QueryContext(ctx, `SELECT name FROM sqlite_master WHERE type='table' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	var tables []string
	for rows.Next() {
		var n string
		if err := rows.Scan(&n); err != nil {
			t.Fatal(err)
		}
		tables = append(tables, n)
	}
	rows.Close()
	out := map[string][]string{}
	for _, table := range tables {
		rs, err := q.QueryContext(ctx, `SELECT * FROM "`+table+`"`)
		if err != nil {
			t.Fatal(err)
		}
		cols, err := rs.Columns()
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for rs.Next() {
			vals := make([]any, len(cols))
			ptrs := make([]any, len(cols))
			for i := range vals {
				ptrs[i] = &vals[i]
			}
			if err := rs.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, fmt.Sprintf("%q", vals))
		}
		rs.Close()
		slices.Sort(lines)
		out[table] = lines
	}
	return out
}

// sameDB fails t with the tables whose rows differ from before.
func sameDB(t *testing.T, what string, before, after map[string][]string) {
	t.Helper()
	for table, rows := range before {
		if !slices.Equal(rows, after[table]) {
			t.Errorf("%s: table %s changed:\nbefore %v\nafter  %v", what, table, rows, after[table])
		}
	}
	for table := range after {
		if _, ok := before[table]; !ok {
			t.Errorf("%s: a table %s appeared", what, table)
		}
	}
}

// moveAccess gives the default organisation access limited to galerie (as
// Task 8's fixture does): dee is a deployer on galerie alone, eve a viewer
// of the organisation and a deployer on galerie, ada's token ci-deploy and
// her agent's grant are limited to galerie, an invite is limited to it,
// and an approval of galerie is pending. It returns the agent's token id
// and the invite's listing ref.
func (r *moveRig) moveAccess(t *testing.T) (agentToken, inviteRef string) {
	t.Helper()
	ctx := context.Background()
	all := allApps(r.st, org)
	id := appIDOf(t, r.st, org, "galerie")
	dee := putMember(t, r.st, org, "dee", RoleViewer, false)
	if err := all.SetBindings(ctx, dee.ID, []store.RoleBinding{{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: id}}); err != nil {
		t.Fatal(err)
	}
	eve := putMember(t, r.st, org, "eve", RoleViewer, false)
	if err := all.SetBindings(ctx, eve.ID, []store.RoleBinding{{RoleID: string(RoleViewer), ScopeKind: store.ScopeKindOrg},
		{RoleID: string(RoleDeployer), ScopeKind: store.ScopeKindApp, ScopeID: id}}); err != nil {
		t.Fatal(err)
	}
	ada := putMember(t, r.st, org, "ada", RoleAdmin, false)
	if _, err := all.PutAPIToken(ctx, store.APIToken{Hash: hashToken("ci-deploy-token"), OrgID: org, AccountID: ada.ID, Kind: kindPersonal,
		Name: "ci-deploy", Scopes: []string{"read", "deploy"}, Apps: []string{id}}); err != nil {
		t.Fatal(err)
	}
	agent := putAgent(t, r.st, org, ada.ID, []string{"read"}, time.Time{})
	db := store.Unscoped(r.st, "test: an agent grant limited to galerie")
	if _, err := db.ExecContext(ctx, `UPDATE agent_grants SET apps=? WHERE id=?`, `["`+id+`"]`, agent.GrantID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRowContext(ctx, `SELECT id FROM api_tokens WHERE grant_id=?`, agent.GrantID).Scan(&agentToken); err != nil {
		t.Fatal(err)
	}
	const invite = "invite-hash-galerie"
	if err := all.PutInvite(ctx, store.Invite{Hash: invite, Role: string(RoleViewer), CreatedBy: "olga", Apps: []string{id},
		ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(invite))
	now := time.Now()
	if err := all.PutHold(ctx, store.ApprovalHold{ID: "hold-galerie", OrgID: org, GrantID: agent.GrantID, AccountID: ada.ID, Method: "RevealSecret",
		RequestHash: "x", State: "pending", CreatedAt: now, ExpiresAt: now.Add(time.Hour), AppID: id}); err != nil {
		t.Fatal(err)
	}
	return agentToken, hex.EncodeToString(sum[:])[:12]
}

// TestPlanMoveListsEverything: the plan grants box to acme, assigns
// galerie.example.net to it, lists the access the default organisation
// drops, the secrets that follow the app (names), the backups left in the
// default organisation's repositories, and the warnings; its digest is
// stable, and the same over HTTP.
func TestPlanMoveListsEverything(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	agentToken, invite := r.moveAccess(t)
	if err := r.st.ForNode(r.nodeID).PutBackupRun(ctx, org, store.BackupRun{App: "galerie", Resource: "db", Target: "b2",
		Kind: backup.KindBackup, OK: true, At: time.Now()}); err != nil {
		t.Fatal(err)
	}
	secrets, err := r.vault.List(ctx, allApps(r.st, org), "galerie")
	if err != nil {
		t.Fatal(err)
	}
	var secretNames []string
	for _, s := range secrets {
		secretNames = append(secretNames, s.Name)
	}
	slices.Sort(secretNames)
	d := r.slugOfOrg(t, org)

	p := r.plan(t, "perline")
	want := MovePlan{App: "galerie", To: "acme", Name: "perline",
		GrantNodes: []string{"box"},
		Hosts:      []HostChange{{Host: "galerie.example.net", Action: HostAssign}},
		Dropped: []string{"1 approvals expired", "agent grant Claude Code", "agent token " + agentToken,
			"dee: deployer on galerie", "dee: removed from " + d, "eve: deployer on galerie", "invite " + invite, "token ci-deploy"},
		Secrets:          secretNames,
		PreMoveSnapshots: 1,
		Warnings: []string{"a local backup password will be made in acme",
			"backups taken before the move stay in " + d + "'s repositories: an operator can restore one held in an off-box target by hand " +
				"(see \"Restoring a backup from before a move\" in docs/install.md), but not one held only in the node's local repository, " +
				"whose password SheerGlass never shows; take a backup in the target right after the move"},
	}
	got := p
	got.Digest = ""
	if !reflect.DeepEqual(got, want) {
		t.Errorf("plan\n%+v\nwant\n%+v", got, want)
	}
	if !slices.Contains(p.Secrets, "SESSION_SECRET") {
		t.Errorf("secrets %v, want SESSION_SECRET among them", p.Secrets)
	}
	if !strings.HasPrefix(p.Digest, "sha256:") || len(p.Digest) != len("sha256:")+64 {
		t.Errorf("digest %q", p.Digest)
	}
	if again := r.plan(t, "perline"); !reflect.DeepEqual(again, p) {
		t.Errorf("a second plan\n%+v\nwant the first\n%+v", again, p)
	}
	// The digest covers every field: another name is another plan.
	if other := r.plan(t, ""); other.Digest == p.Digest || other.Name != "galerie" {
		t.Errorf("the plan under the same name has digest %s (name %q), the renamed one's %s", other.Digest, other.Name, p.Digest)
	}
	// Names only: no secret value, token or password of either
	// organisation is in the plan.
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{sessionSecret, dbPassword, b2Password, acmeB2Password, dPullToken, acmePullToken, "ci-deploy-token", "invite-hash-galerie"} {
		if strings.Contains(string(raw), canary) {
			t.Errorf("the plan carries %q", canary)
		}
	}
	c := testClient(t, r.http.URL, putToken(t, r.st, org, r.olga.ID, kindPersonal, "laptop", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{}))
	hp, err := c.PlanMove(ctx, "galerie", "acme", "perline")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(*hp, p) {
		t.Errorf("over HTTP\n%+v\nwant\n%+v", *hp, p)
	}
}

// TestPlanMoveChangesNothing: after a plan every row of the database is
// as it was: both organisations' rows, the platform log, the host
// assignments, the node grants and acme's vault (no data key, no local
// backup password).
func TestPlanMoveChangesNothing(t *testing.T) {
	r := newMoveRig(t, nil)
	r.moveAccess(t)
	before := dumpDB(t, r.st)
	r.plan(t, "perline")
	r.plan(t, "")
	sameDB(t, "after two plans", before, dumpDB(t, r.st))
	if _, err := r.vault.Resolve(context.Background(), allApps(r.st, r.acme.ID), backup.PlatformApp, backup.LocalPasswordSecret); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("acme's local backup password after a plan: %v, want none", err)
	}
}

// TestMoveNeedsOwnerOfBoth: an operator who owns the source and is only an
// admin of the target, one who is not a member of it, an owner of both
// who is not an operator, an integration token and an owner of the app
// alone are each refused.
func TestMoveNeedsOwnerOfBoth(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	acme := allApps(r.st, r.acme.ID)

	adam := putMember(t, r.st, org, "adam", RoleOwner, true)
	if err := acme.SetMember(ctx, adam.ID, string(RoleAdmin), ""); err != nil {
		t.Fatal(err)
	}
	nora := putMember(t, r.st, org, "nora", RoleOwner, true)
	otto := putMember(t, r.st, org, "otto", RoleOwner, false)
	if err := acme.SetMember(ctx, otto.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	apo := putMember(t, r.st, org, "apo", RoleViewer, true)
	if err := allApps(r.st, org).SetBindings(ctx, apo.ID, []store.RoleBinding{{RoleID: string(RoleOwner), ScopeKind: store.ScopeKindApp,
		ScopeID: appIDOf(t, r.st, org, "galerie")}}); err != nil {
		t.Fatal(err)
	}
	if err := acme.SetMember(ctx, apo.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		what string
		a    Actor
		to   string
		kind Kind
		want string
	}{
		{"an admin of acme", r.actor(t, org, adam.ID, "adam", true), "acme", KindForbidden,
			"forbidden: moving an app needs the owner role (app.move) in organisation acme too"},
		{"not a member of acme", r.actor(t, org, nora.ID, "nora", true), "acme", KindNotFound, `organisation "acme" not found`},
		{"an unknown organisation", r.op, "nope", KindNotFound, `organisation "nope" not found`},
		{"not an operator", r.actor(t, org, otto.ID, "otto", false), "acme", KindForbidden,
			"forbidden: moving an app between organisations needs an operator"},
		{"an owner of the app alone", r.actor(t, org, apo.ID, "apo", true), "acme", KindForbidden, "forbidden: this needs the app.move permission at organisation scope"},
		{"the legacy owner (no account)", OwnerActor(org, SourceCLI), "acme", KindNotFound, `organisation "acme" not found`},
		{"its own organisation", r.op, r.slugOfOrg(t, org), KindInvalid, fmt.Sprintf("app %q is already in organisation %s", "galerie", r.slugOfOrg(t, org))},
	} {
		se := r.planErr(t, c.a, "galerie", c.to)
		if se.Kind != c.kind || (c.want != "" && se.Message != c.want) {
			t.Errorf("%s: %v %q, want %v %q", c.what, se.Kind, se.Message, c.kind, c.want)
		}
	}
	// Over HTTP: an integration token of the default organisation, and
	// the operator's token limited to galerie.
	integ := putToken(t, r.st, org, "", kindIntegration, "ci", []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	limited := "limited-olga-token"
	if _, err := allApps(r.st, org).PutAPIToken(ctx, store.APIToken{Hash: hashToken(limited), OrgID: org, AccountID: r.olga.ID, Kind: kindPersonal,
		Name: "limited", Scopes: []string{"read", "deploy", "write", "secrets", "admin"}, Apps: []string{appIDOf(t, r.st, org, "galerie")}}); err != nil {
		t.Fatal(err)
	}
	for who, tok := range map[string]string{"an integration token": integ, "a token limited to galerie": limited} {
		if code, _, body := r.call(t, tok, http.MethodGet, "/v1/apps/galerie/move?to=acme", "", nil); code != http.StatusForbidden {
			t.Errorf("%s: GET move = %d %s, want 403", who, code, body)
		}
	}
}

// TestMoveFromTheWrongOrganisationSaysWhatToDo: olga, signed in to acme
// (the target) or naming an app acme does not have, is told the app is
// not in the organisation she is signed in to and to switch to its own,
// with the refusal's kind and code as before; an app that is in the
// organisation and named as its own target keeps its text. Neither names
// the organisation galerie is in.
func TestMoveFromTheWrongOrganisationSaysWhatToDo(t *testing.T) {
	r := newMoveRig(t, nil)
	inAcme := r.actor(t, r.acme.ID, r.olga.ID, "olga", true)
	defSlug := r.slugOfOrg(t, org)
	hint := "galerie is not in organisation acme, the one you are signed in to: " +
		"switch to the organisation the app is in (sheerglass org use <org>), then move it"
	for _, c := range []struct {
		what string
		a    Actor
		app  string
		to   string
		kind Kind
		code string
		want string
	}{
		{"signed in to the target", inAcme, "galerie", "acme", KindInvalid, "", hint},
		{"an app acme does not have, moved out of acme", inAcme, "nope", defSlug, KindNotFound, "", `app "nope" not found: ` + strings.ReplaceAll(hint, "galerie", "nope")},
		{"in its own organisation", r.op, "galerie", defSlug, KindInvalid, "", fmt.Sprintf("app %q is already in organisation %s", "galerie", defSlug)},
	} {
		se := r.planErr(t, c.a, c.app, c.to)
		if se.Kind != c.kind || se.Code != c.code || se.Message != c.want {
			t.Errorf("%s: %v %q %q, want %v %q %q", c.what, se.Kind, se.Code, se.Message, c.kind, c.code, c.want)
		}
		if c.a.Org == r.acme.ID && strings.Contains(se.Message, defSlug) && c.to != defSlug {
			t.Errorf("%s: the refusal names the organisation galerie is in: %q", c.what, se.Message)
		}
	}
	// An app that is nowhere reads the same as galerie, but for its name.
	se := r.planErr(t, inAcme, "nope", "acme")
	if want := strings.ReplaceAll(hint, "galerie", "nope"); se.Kind != KindInvalid || se.Message != want {
		t.Errorf("an unknown app, signed in to the target: %v %q, want %v %q", se.Kind, se.Message, KindInvalid, want)
	}
	// The move itself (not only its plan) answers the same.
	_, err := r.svc.MoveApp(context.Background(), inAcme, "galerie", MoveRequest{To: "acme", Plan: "x"})
	var me *ServiceError
	if !errors.As(err, &me) || me.Kind != KindInvalid || me.Message != hint {
		t.Errorf("move signed in to the target: %v, want %v %q", err, KindInvalid, hint)
	}
}

// TestMoveRefusedWhenTheNameIsTaken: an app of acme called galerie, or
// one whose data is named galerie, refuses the plan with its text.
func TestMoveRefusedWhenTheNameIsTaken(t *testing.T) {
	for name, c := range map[string]struct {
		row, as, want string
	}{
		"the name": {`('id-acme-galerie', @org, 'galerie', 1, 'prefixed', @acme, 'galerie')`, "",
			`app "galerie" already exists in organisation acme`},
		"the data name": {`('id-acme-other', @org, 'other', 1, 'prefixed', @acme, 'galerie')`, "perline",
			`organisation acme already has an app whose data is named "galerie", so this app cannot be moved there`},
		// Review I-1: an app made in acme as galerie and moved to beta
		// since; its snapshots in acme's repositories carry acme's tags
		// for galerie, so galerie of the default organisation may not
		// take that data name in acme.
		"the data name of an app moved away": {`('id-beta-old', @beta, 'old', 1, 'prefixed', @acme, 'galerie')`, "perline",
			`organisation acme already has an app whose data is named "galerie", so this app cannot be moved there`},
	} {
		t.Run(name, func(t *testing.T) {
			r := newMoveRig(t, nil)
			ctx := context.Background()
			beta, err := r.st.CreateOrg(ctx, "beta", "Beta")
			if err != nil {
				t.Fatal(err)
			}
			holder := r.acme.ID
			if name != "the name" && name != "the data name" {
				holder = beta.ID
			}
			if _, err := store.Unscoped(r.st, "test: an app holding galerie's data name").ExecContext(ctx,
				`INSERT INTO apps(id, org_id, name, created_at, names, data_org, data_name) VALUES`+c.row,
				sql.Named("org", holder), sql.Named("acme", r.acme.ID), sql.Named("beta", beta.ID)); err != nil {
				t.Fatal(err)
			}
			before := dumpDB(t, r.st)
			_, err = r.svc.PlanMove(ctx, r.op, "galerie", MoveRequest{To: "acme", Name: c.as})
			var se *ServiceError
			if !errors.As(err, &se) || se.Kind != KindConflict || se.Message != c.want {
				t.Errorf("= %v\nwant %q", err, c.want)
			}
			sameDB(t, name, before, dumpDB(t, r.st))
		})
	}
}

// galerieNetwork is the name of galerie's default network on the node.
func galerieNetwork(t *testing.T, f *fixture) string {
	t.Helper()
	var a model.Assignment
	if err := json.Unmarshal([]byte(rawFragments(t, f, "galerie")[f.nodeID]), &a); err != nil {
		t.Fatal(err)
	}
	for _, n := range a.Networks {
		if strings.HasSuffix(n.Name, "-default") {
			return n.Name
		}
	}
	t.Fatalf("galerie has no default network: %+v", a.Networks)
	return ""
}

// putFragment stores a fragment of orgID's app on node, as a deploy would.
func putFragment(t *testing.T, st *store.Store, orgID, app, node string, a model.Assignment) {
	t.Helper()
	b, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := storetest.Exec(context.Background(), st,
		`INSERT INTO app_fragments(org_id, app, node_id, fragment, deployment, generation) VALUES(?,?,?,?,?,1)`,
		orgID, app, node, string(b), "dep-"+app); err != nil {
		t.Fatal(err)
	}
}

// TestMoveRefusedWhileNamesUnsettled (Review Focus 5): a pending prefix
// rename, a fragment name never recorded, a network name galerie shares
// with another app of the default organisation on box (F-4, F3), and a
// legacy fragment never checked each refuse the plan with its text, and
// nothing changes: no grant, no assignment, no row.
func TestMoveRefusedWhileNamesUnsettled(t *testing.T) {
	exec := func(t *testing.T, r *moveRig, q string, args ...any) {
		t.Helper()
		if _, err := store.Unscoped(r.st, "test: a refusal's state").ExecContext(context.Background(), q, args...); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]struct {
		setup func(t *testing.T, r *moveRig) string // returns the refusal
	}{
		"prefix rename": {func(t *testing.T, r *moveRig) string {
			exec(t, r, `UPDATE objects SET next_name='sg-next-web' WHERE org_id=? AND ref='web' AND kind='container'`, org)
			return `app "galerie" has containers being renamed to the organisation's prefix; try again once sheerglass ps --app galerie shows none pending`
		}},
		"unrecorded": {func(t *testing.T, r *moveRig) string {
			exec(t, r, `DELETE FROM objects WHERE org_id=? AND ref='web' AND kind='container'`, org)
			return `app "galerie" runs objects whose names were never recorded (container ` + names.Object(orgPrefix(t, r.fixture), "galerie", "web") +
				`), so it cannot be moved; see "Containers on a node" in docs/install.md`
		}},
		"a network shared on box": {func(t *testing.T, r *moveRig) string {
			net := galerieNetwork(t, r.fixture)
			putFragment(t, r.st, org, "shop", r.nodeID, model.Assignment{Networks: []model.NetworkSpec{{Name: net}}})
			return `app "galerie" shares the Docker network name ` + net +
				` with another app of this organisation on node box; it cannot be moved until one of them is deployed under another name`
		}},
		"unsealed": {func(t *testing.T, r *moveRig) string {
			legacyFragmentOf(t, r.fixture, r.nodeID)
			var dep string
			if err := store.Unscoped(r.st, "test").QueryRowContext(context.Background(),
				`SELECT deployment FROM app_fragments WHERE org_id=? AND app='galerie'`, org).Scan(&dep); err != nil {
				t.Fatal(err)
			}
			if _, err := r.log.Append(context.Background(), audit.Entry{OrgID: org, Actor: ActorSystem, Action: legacyUncheckedAction,
				Target: "galerie", App: "galerie", Data: map[string]any{"deployment": dep, "node": r.nodeID}}); err != nil {
				t.Fatal(err)
			}
			return `app "galerie" has a deployment from before sealed secrets that is not yet checked; deploy it once, then move it`
		}},
		"moved before": {func(t *testing.T, r *moveRig) string {
			exec(t, r, `UPDATE apps SET data_org='elsewhere' WHERE org_id=? AND name='galerie'`, org)
			return `app "galerie" was moved into this organisation already; an app moves at most once in this release`
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			r := newMoveRig(t, nil)
			want := c.setup(t, r)
			before := dumpDB(t, r.st)
			se := r.planErr(t, r.op, "galerie", "acme")
			if se.Kind != KindConflict || se.Message != want {
				t.Errorf("= %v %q\nwant %q", se.Kind, se.Message, want)
			}
			sameDB(t, name, before, dumpDB(t, r.st))
		})
	}
}

// beta is a third organisation olga owns, granted box, whose app shop
// serves host, assigned to beta (as a subtree, assigned, when not "").
func (r *moveRig) beta(t *testing.T, host, assigned string, subtree bool) (store.Org, Actor) {
	t.Helper()
	ctx := context.Background()
	beta, err := r.st.CreateOrg(ctx, "beta", "Beta")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.svc.SaveSettings(ctx, OwnerActor(beta.ID, SourceCLI), settingsRequest(t, map[string]any{
		"domain": "beta.test", "registry": "ghcr.io/beta"}), false); err != nil {
		t.Fatal(err)
	}
	if err := r.st.GrantNode(ctx, r.nodeID, beta.ID, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := allApps(r.st, beta.ID).SetMember(ctx, r.olga.ID, string(RoleOwner), ""); err != nil {
		t.Fatal(err)
	}
	if assigned != "" {
		if err := assignOp(r.fixture, assigned, "beta", subtree); err != nil {
			t.Fatal(err)
		}
	}
	deployAs(t, r.fixture, beta.ID, "shop", exposedSpec("shop", host), nil)
	markDoneIn(t, r.fixture, beta.ID, "shop")
	return beta, r.actor(t, beta.ID, r.olga.ID, "olga", true)
}

// TestMoveHostChanges (Review Focus 5): each row of the host table. The
// app's host is assigned to the target out of the default organisation,
// reassigned from another organisation, unassigned back into the default
// one, and left alone when the target holds it. A host under a subtree
// the source holds, one assigned to a third organisation, a zone, the
// public entry's hostname, one another app of the source serves, and any
// host while Cloudflare is off are refused, changing nothing.
func TestMoveHostChanges(t *testing.T) {
	ctx := context.Background()
	t.Run("assign", func(t *testing.T) {
		r := newMoveRig(t, nil)
		if p := r.plan(t, ""); !reflect.DeepEqual(p.Hosts, []HostChange{{Host: "galerie.example.net", Action: HostAssign}}) {
			t.Errorf("hosts %+v", p.Hosts)
		}
	})
	t.Run("reassign and unassign", func(t *testing.T) {
		r := newMoveRig(t, nil)
		_, op := r.beta(t, "shop.example.net", "shop.example.net", false)
		p, err := r.svc.PlanMove(ctx, op, "shop", MoveRequest{To: "acme"})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(p.Hosts, []HostChange{{Host: "shop.example.net", Action: HostReassign}}) || len(p.GrantNodes) != 1 {
			t.Errorf("to acme: hosts %+v, grants %v", p.Hosts, p.GrantNodes)
		}
		p, err = r.svc.PlanMove(ctx, op, "shop", MoveRequest{To: r.slugOfOrg(t, org)})
		if err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(p.Hosts, []HostChange{{Host: "shop.example.net", Action: HostUnassign}}) || len(p.GrantNodes) != 0 {
			t.Errorf("to the default organisation: hosts %+v, grants %v", p.Hosts, p.GrantNodes)
		}
	})
	t.Run("the target's already", func(t *testing.T) {
		r := newMoveRig(t, nil)
		if err := r.st.PutHostAssignment(ctx, store.HostAssignment{Host: "galerie.example.net", Org: r.acme.ID, CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
			t.Fatal(err)
		}
		if p := r.plan(t, ""); len(p.Hosts) != 0 {
			t.Errorf("hosts %+v, want none", p.Hosts)
		}
	})

	refused := map[string]struct {
		conf  func(*moveRigConf)
		setup func(t *testing.T, r *moveRig) (Actor, string, string) // the actor, the app, the refusal
	}{
		"a subtree of the source": {setup: func(t *testing.T, r *moveRig) (Actor, string, string) {
			_, op := r.beta(t, "shop.beta.example.net", "beta.example.net", true)
			return op, "shop", "domain shop.beta.example.net is under beta.example.net assigned to beta as a whole; an operator changes that assignment first (sheerglass platform hosts)"
		}},
		"a third organisation's": {setup: func(t *testing.T, r *moveRig) (Actor, string, string) {
			third, err := r.st.CreateOrg(ctx, "third", "Third")
			if err != nil {
				t.Fatal(err)
			}
			if err := r.st.PutHostAssignment(ctx, store.HostAssignment{Host: "galerie.example.net", Org: third.ID, CreatedAt: time.Now(), CreatedBy: "test"}); err != nil {
				t.Fatal(err)
			}
			return r.op, "galerie", "domain galerie.example.net is assigned to another organisation"
		}},
		"a zone": {setup: func(t *testing.T, r *moveRig) (Actor, string, string) {
			deployAs(t, r.fixture, org, "apex", exposedSpec("apex", "example.net"), nil)
			markDone(t, r.fixture, "apex")
			return r.op, "apex", "domain example.net is a zone the box manages, not a host in it, so it cannot be assigned"
		}},
		"the public hostname": {setup: func(t *testing.T, r *moveRig) (Actor, string, string) {
			deployAs(t, r.fixture, org, "pub", exposedSpec("pub", "sg.example.net"), nil)
			markDone(t, r.fixture, "pub")
			snap, _, err := r.settings.Commit(ctx, "owner", allApps(r.st, org), map[string]json.RawMessage{"public.hostname": json.RawMessage(`"sg.example.net"`)})
			if err != nil {
				t.Fatal(err)
			}
			r.holder.Set(org, snap)
			return r.op, "pub", "domain sg.example.net is the public entry's hostname (public.hostname): the box serves it"
		}},
		"served by another app of the source": {setup: func(t *testing.T, r *moveRig) (Actor, string, string) {
			raw := []byte(exposedSpec("other", "galerie.example.net"))
			if _, err := allApps(r.st, org).PutSpec(ctx, "other", raw, "sha256:other"); err != nil {
				t.Fatal(err)
			}
			return r.op, "galerie", "domain galerie.example.net is also served by app other of this organisation; change its domain first"
		}},
		"Cloudflare off": {conf: func(c *moveRigConf) { c.noCloudflare = true }, setup: func(t *testing.T, r *moveRig) (Actor, string, string) {
			return r.op, "galerie", "domain galerie.example.net cannot be assigned: Cloudflare is off on this box (the default organisation's cloudflare.enabled), and a host is assigned only in a zone the box manages"
		}},
	}
	for name, c := range refused {
		t.Run(name, func(t *testing.T) {
			r := newMoveRig(t, c.conf)
			a, app, want := c.setup(t, r)
			before := dumpDB(t, r.st)
			se := r.planErr(t, a, app, "acme")
			if se.Message != want {
				t.Errorf("= %v %q\nwant %q", se.Kind, se.Message, want)
			}
			sameDB(t, name, before, dumpDB(t, r.st))
		})
	}
}

// TestMoveNodeGrantChecks: a node granted by the move gets GrantNode's
// checks and texts: an agent that cannot rename, and a name acme's app
// already uses that galerie uses on box.
func TestMoveNodeGrantChecks(t *testing.T) {
	ctx := context.Background()
	t.Run("an agent that does not rename", func(t *testing.T) {
		r := newMoveRig(t, nil)
		if _, err := r.st.SetNodeRenames(ctx, r.nodeID, false); err != nil {
			t.Fatal(err)
		}
		before := dumpDB(t, r.st)
		se := r.planErr(t, r.op, "galerie", "acme")
		want := "node box already serves an organisation and its agent is older than this release: an older agent cannot keep two organisations' backups apart; upgrade the agent on box first, then grant it again"
		if se.Kind != KindConflict || se.Message != want {
			t.Errorf("= %v %q\nwant %q", se.Kind, se.Message, want)
		}
		sameDB(t, "renames", before, dumpDB(t, r.st))
	})
	t.Run("a name clash", func(t *testing.T) {
		r := newMoveRig(t, nil)
		web := names.Object(orgPrefix(t, r.fixture), "galerie", "web")
		putFragment(t, r.st, r.acme.ID, "clash", "elsewhere", model.Assignment{Containers: []model.Container{{Name: web, Image: "nginx:1.27"}}})
		before := dumpDB(t, r.st)
		se := r.planErr(t, r.op, "galerie", "acme")
		want := "app clash of acme uses the Docker container name " + web + ", which an app already on node box uses: " +
			"two objects of one name on a node would replace each other; remove app clash from acme (or deploy it under another name) first, then grant it again"
		if se.Kind != KindConflict || se.Message != want {
			t.Errorf("= %v %q\nwant %q", se.Kind, se.Message, want)
		}
		sameDB(t, "clash", before, dumpDB(t, r.st))
	})
}

// TestMoveRegistryAndBackupChecks: acme without a pull login for ghcr.io,
// and acme without the b2 target, refuse; the default organisation's
// backup.offbox_default, unset in acme, is a warning.
func TestMoveRegistryAndBackupChecks(t *testing.T) {
	for name, c := range map[string]struct {
		conf func(*moveRigConf)
		want string
	}{
		"no pull login": {func(c *moveRigConf) { c.acmeNoToken = true },
			"the app's images come from ghcr.io, and acme has no pull login for it: set registry, registry.username and registry.pull_token there first"},
		"no b2": {func(c *moveRigConf) { c.acmeNoB2 = true },
			"resource db is backed up to b2, which acme has no target or password for: set backup.targets and its password there first (sheerglass backup secret set)"},
	} {
		t.Run(name, func(t *testing.T) {
			r := newMoveRig(t, c.conf)
			before := dumpDB(t, r.st)
			se := r.planErr(t, r.op, "galerie", "acme")
			if se.Kind != KindConflict || se.Message != c.want {
				t.Errorf("= %v %q\nwant %q", se.Kind, se.Message, c.want)
			}
			sameDB(t, name, before, dumpDB(t, r.st))
		})
	}
	t.Run("offbox_default only in the source", func(t *testing.T) {
		r := newMoveRig(t, func(c *moveRigConf) { c.dOffboxDefault = true })
		p := r.plan(t, "")
		const want = "resource media will be backed up only to acme's local repository until backup.offbox_default is set there"
		if !slices.Contains(p.Warnings, want) {
			t.Errorf("warnings %q, want %q among them", p.Warnings, want)
		}
		for _, w := range p.Warnings {
			if strings.Contains(w, "resource db ") {
				t.Errorf("db names its own off-box target, yet: %q", w)
			}
		}
	})
}

// TestPlanMoveNeverForAgents: an operator's agent, holding every scope, is
// refused a plan, through the service and over HTTP, and nothing is held.
func TestPlanMoveNeverForAgents(t *testing.T) {
	r := newMoveRig(t, nil)
	agent := putAgent(t, r.st, org, r.olga.ID, []string{"read", "deploy", "write", "secrets", "admin"}, time.Time{})
	code, _, body := r.call(t, agent.Token, http.MethodGet, "/v1/apps/galerie/move?to=acme", "", nil)
	if code != http.StatusForbidden || strings.Contains(body, "approval_required") {
		t.Errorf("an agent's plan = %d %s, want 403", code, body)
	}
	a := r.op
	a.GrantID, a.ClientID, a.ClientName = agent.GrantID, "client-1", "Claude Code"
	a.Access.Agent = true
	_, err := r.svc.PlanMove(context.Background(), a, "galerie", MoveRequest{To: "acme"})
	if kindOf(err) != KindForbidden || !strings.Contains(err.Error(), "agents cannot move apps between organisations") {
		t.Errorf("an agent's plan: %v", err)
	}
	if hs, _ := allApps(r.st, org).Holds(context.Background(), ""); len(hs) != 0 {
		t.Errorf("%d holds made", len(hs))
	}
}

// preMoveRun stores a successful backup of galerie/db on target, from
// before a move (its snapshot in organisation repo's repository) when
// repo is not "".
func preMoveRun(t *testing.T, r *moveRig, target, repo string, at time.Time) {
	t.Helper()
	if err := r.st.ForNode(r.nodeID).PutBackupRun(context.Background(), org, store.BackupRun{App: "galerie", Resource: "db", Target: target,
		Kind: backup.KindBackup, OK: true, At: at}); err != nil {
		t.Fatal(err)
	}
	if repo != "" {
		if _, err := store.Unscoped(r.st, "test: a run from before a move").ExecContext(context.Background(),
			`UPDATE backup_runs SET repo_org=? WHERE org_id=? AND seq=(SELECT MAX(seq) FROM backup_runs WHERE org_id=?)`, repo, org, org); err != nil {
			t.Fatal(err)
		}
	}
}

// TestPreMoveSnapshotRestoreRefused (Ruling T4-1): a restore of a moved
// app's resource from a target holding only backups taken before the move
// is refused with the manual-restore pointer, naming no organisation; once
// a backup is taken there since, it is queued. A run whose repo_org is its
// own organisation counts as its own.
func TestPreMoveSnapshotRestoreRefused(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	preMoveRun(t, r, "b2", "o-source", time.Now().Add(-time.Hour))
	_, err := r.svc.Import(ctx, OwnerActor(org, SourceCLI), "galerie", "db", ImportRequest{FromBackup: "b2"})
	want := `galerie/db was moved here from another organisation, and every backup of it on b2 was taken before the move: ` +
		`those snapshots stay in that organisation's repository, and an operator restores one by hand ` +
		`(see "Restoring a backup from before a move" in docs/install.md)`
	var se *ServiceError
	if !errors.As(err, &se) || se.Kind != KindConflict || se.Message != want {
		t.Fatalf("restore of a pre-move snapshot: %v\nwant %q", err, want)
	}
	if strings.Contains(err.Error(), "o-source") {
		t.Error("the refusal names the source organisation")
	}
	preMoveRun(t, r, "b2", org, time.Now())
	if _, err := r.svc.Import(ctx, OwnerActor(org, SourceCLI), "galerie", "db", ImportRequest{FromBackup: "b2"}); err != nil {
		t.Errorf("restore once a backup was taken since: %v", err)
	}

	// Only in the local repository: its password is never shown, so the
	// refusal promises no restore by hand.
	preMoveRun(t, r, "local", "o-source", time.Now().Add(-time.Hour))
	_, err = r.svc.Import(ctx, OwnerActor(org, SourceCLI), "galerie", "db", ImportRequest{FromBackup: "local"})
	want = `galerie/db was moved here from another organisation, and every backup of it on local was taken before the move: ` +
		`those snapshots stay in that organisation's repository, and they cannot be restored in this release: ` +
		`the node's local repository has a password SheerGlass never shows ` +
		`(see "Restoring a backup from before a move" in docs/install.md)`
	if !errors.As(err, &se) || se.Kind != KindConflict || se.Message != want {
		t.Fatalf("restore of a local pre-move snapshot: %v\nwant %q", err, want)
	}
}

// TestBackupListShowsPreMoveRuns: the backup list counts a resource's
// backups from before its move apart, leaving them out of its state.
func TestBackupListShowsPreMoveRuns(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	pre := time.Now().Add(-time.Hour).UTC().Truncate(time.Microsecond)
	preMoveRun(t, r, "b2", "o-source", pre)
	preMoveRun(t, r, "local", "o-source", pre.Add(-time.Minute))
	st, err := r.svc.Backups(ctx, OwnerActor(org, SourceCLI))
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(st, func(s BackupStatus) bool { return s.Resource == "galerie/db" })
	if i < 0 {
		t.Fatalf("no galerie/db in %+v", st)
	}
	if got := st[i]; got.PreMoveSnapshots != 2 || !got.PreMoveLastOK.Equal(pre) || !got.LastOK.IsZero() {
		t.Errorf("galerie/db = %+v, want 2 pre-move snapshots, the latest at %v, and no LastOK", got, pre)
	}
}

// TestPreMoveRestoreNotFoundAnswered (Ruling T9-1): a restore of a moved
// app's resource that the node did not find (a snapshot from before the
// move, named by id) shows the manual-restore pointer, never the node's
// error; a restore of a resource with no pre-move backups that fails the
// same way shows the node's error.
func TestPreMoveRestoreNotFoundAnswered(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	owner := OwnerActor(org, SourceCLI)
	preMoveRun(t, r, "b2", "o-source", time.Now().Add(-time.Hour))
	preMoveRun(t, r, "b2", "", time.Now())
	fail := func(resource, kind, target string) ImportStatus {
		t.Helper()
		id, err := r.svc.Import(ctx, owner, "galerie", resource, ImportRequest{FromBackup: target, Snapshot: "1a2b3c4d"})
		if err != nil {
			t.Fatal(err)
		}
		nodeErr := "no snapshot 1a2b3c4d of org=o-source,app=galerie,resource=" + resource + " on " + target
		if err := r.node.ReportImport(ctx, r.nodeID, ImportResult{RequestID: id.RequestID, App: "galerie", Resource: resource, Kind: kind,
			Error: nodeErr, At: time.Now()}); err != nil {
			t.Fatal(err)
		}
		st, err := r.svc.ImportStatus(ctx, owner, id.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if st.State != ImportFailed {
			t.Fatalf("state %s", st.State)
		}
		return st
	}
	st := fail("db", backup.ImportPostgres, "b2")
	want := `galerie/db was moved here from another organisation, and the snapshot asked for is not in this organisation's repository on b2: ` +
		`backups taken before the move stay in that organisation's repository, and an operator restores one by hand ` +
		`(see "Restoring a backup from before a move" in docs/install.md)`
	if st.Error != want || st.Result == nil || st.Result.Error != want {
		t.Errorf("status error %q (result %+v)\nwant %q", st.Error, st.Result, want)
	}
	if strings.Contains(st.Error, "o-source") {
		t.Error("the answer names the source organisation")
	}
	if st := fail("media", backup.ImportVolume, backup.LocalTarget); !strings.HasPrefix(st.Error, "no snapshot 1a2b3c4d") {
		t.Errorf("media (no pre-move backups): %q, want the node's error", st.Error)
	}
}

// TestPreMoveQueriesStayInScope: the pre-move counts (restore refusal,
// backup list, plan) read through a handle count only its organisation's
// rows of its apps: two organisations of two apps each, every one with
// pre-move runs, a different number for each.
func TestPreMoveQueriesStayInScope(t *testing.T) {
	r := newMoveRig(t, nil)
	ctx := context.Background()
	raw := store.Unscoped(r.st, "test: apps and pre-move runs in two organisations")
	for _, a := range []struct{ id, org, name string }{
		{"id-d-blog", org, "blog"}, {"id-acme-galerie", r.acme.ID, "galerie"}, {"id-acme-blog", r.acme.ID, "blog"},
	} {
		if _, err := raw.ExecContext(ctx, `INSERT INTO apps(id, org_id, name, created_at, names, data_org, data_name) VALUES(?,?,?,1,'prefixed',?,?)`,
			a.id, a.org, a.name, a.org, a.name); err != nil {
			t.Fatal(err)
		}
	}
	seq := 1000
	for _, c := range []struct {
		org, app string
		n        int
	}{{org, "galerie", 1}, {org, "blog", 2}, {r.acme.ID, "galerie", 4}, {r.acme.ID, "blog", 8}} {
		for range c.n {
			seq++
			if err := storetest.Exec(ctx, r.st, `INSERT INTO backup_runs(org_id,seq,node_id,app,resource,target,kind,ok,error,size_bytes,at,repo_org)
				VALUES(?,?,?,?,'db','b2',?,1,'',0,?,'o-source')`, c.org, seq, r.nodeID, c.app, backup.KindBackup, time.Now().UnixNano()); err != nil {
				t.Fatal(err)
			}
		}
	}
	galerieOnly := r.st.For(store.NewScope(org, store.AppSet{IDs: []string{appIDOf(t, r.st, org, "galerie")}}))
	for what, sc := range map[string]*store.Scoped{"every app": allApps(r.st, org), "galerie only": galerieOnly} {
		pre, own, err := preMoveRestoreCounts(ctx, sc, "galerie", "db", "b2")
		if err != nil || pre != 1 || own != 0 {
			t.Errorf("%s: restore counts %d %d %v, want 1 0", what, pre, own, err)
		}
		if n, _, err := preMoveRuns(ctx, sc, "galerie", "db"); err != nil || n != 1 {
			t.Errorf("%s: pre-move runs %d %v, want 1", what, n, err)
		}
		if n, err := preMoveSnapshots(ctx, sc, "galerie"); err != nil || n != 0 {
			t.Errorf("%s: own-repository runs %d %v, want 0", what, n, err)
		}
	}
	// The other app, through the handle on galerie alone: none.
	if pre, _, err := preMoveRestoreCounts(ctx, galerieOnly, "blog", "db", "b2"); err != nil || pre != 0 {
		t.Errorf("blog through galerie's handle: %d %v, want 0", pre, err)
	}
	if n, _, err := preMoveRuns(ctx, galerieOnly, "blog", "db"); err != nil || n != 0 {
		t.Errorf("blog's runs through galerie's handle: %d %v, want 0", n, err)
	}
}
