package store

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"testing"
	"time"
)

func ciRule(id, name string) CIRule {
	at := time.Unix(0, 100).UTC()
	return CIRule{
		ID: id, Name: name, Issuer: "https://token.actions.githubusercontent.com", Repository: "acme/shop",
		Refs: []string{"refs/heads/main"}, Workflow: ".github/workflows/deploy.yml", Environment: "production",
		Events: []string{"push"}, AppIDs: []string{"id-shop"}, Mode: CIModeImages, ImageSources: []string{"ghcr.io/acme/"},
		MaxPerHour: 30, Enabled: true, CreatedBy: "alice", CreatedAt: at, UpdatedAt: at,
	}
}

// TestCIRuleVersionBumps: a rule is stored at version 1, and each put of
// the same id raises it; every field round-trips. A second rule under a
// taken name is ErrExists, and changes nothing.
func TestCIRuleVersionBumps(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	r := ciRule("r1", "deploy-shop")
	r.ExpiresAt = time.Unix(0, 9_000).UTC()
	r.JobWorkflowRef, r.JobWorkflowSHA = "acme/shared/.github/workflows/build.yml@refs/heads/main", "abc"
	r.SelfHosted = true
	got, err := sc.PutCIRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 {
		t.Fatalf("first put: Version = %d, want 1", got.Version)
	}
	want := r
	want.Version = 1
	if !reflect.DeepEqual(got, want) {
		t.Errorf("stored rule = %+v\nwant %+v", got, want)
	}
	r.Refs = []string{"refs/heads/main", "refs/tags/v*"}
	r.UpdatedAt = time.Unix(0, 200).UTC()
	got, err = sc.PutCIRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 2 || !slices.Equal(got.Refs, r.Refs) || !got.UpdatedAt.Equal(r.UpdatedAt) || !got.CreatedAt.Equal(r.CreatedAt) {
		t.Errorf("second put = %+v; want version 2 with the new refs", got)
	}
	if _, err := sc.PutCIRule(ctx, ciRule("r2", "deploy-shop")); !errors.Is(err, ErrExists) {
		t.Errorf("a second rule named deploy-shop: %v, want ErrExists", err)
	}
	// Renaming r1 onto another rule's name is refused alike.
	if _, err := sc.PutCIRule(ctx, ciRule("r3", "other")); err != nil {
		t.Fatal(err)
	}
	r.Name = "other"
	if _, err := sc.PutCIRule(ctx, r); !errors.Is(err, ErrExists) {
		t.Errorf("r1 renamed onto other: %v, want ErrExists", err)
	}
	if got, err := sc.CIRule(ctx, "r1"); err != nil || got.Version != 2 || got.Name != "deploy-shop" {
		t.Errorf("r1 after the refused put = %+v, %v; want version 2, deploy-shop", got, err)
	}
	// The same name in another organisation is another rule.
	if _, err := scopeAll(s, "o2").PutCIRule(ctx, ciRule("r1", "deploy-shop")); err != nil {
		t.Errorf("o2's deploy-shop: %v", err)
	}
	rules, err := sc.CIRules(ctx)
	if err != nil || len(rules) != 2 || rules[0].Name != "deploy-shop" || rules[1].Name != "other" {
		t.Errorf("CIRules = %+v, %v; want deploy-shop then other", rules, err)
	}
	if _, err := sc.CIRule(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CIRule(nope) = %v, want ErrNotFound", err)
	}
	if err := sc.TouchCIRule(ctx, "r1", time.Unix(0, 300)); err != nil {
		t.Fatal(err)
	}
	if got, _ := sc.CIRule(ctx, "r1"); !got.LastUsedAt.Equal(time.Unix(0, 300)) || got.Version != 2 {
		t.Errorf("after TouchCIRule: %+v; want last used at 300, version 2", got)
	}
	if err := sc.DeleteCIRule(ctx, "r1"); err != nil {
		t.Fatal(err)
	}
	if err := sc.DeleteCIRule(ctx, "r1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a second delete: %v, want ErrNotFound", err)
	}
	if _, err := scopeAll(s, "o2").CIRule(ctx, "r1"); err != nil {
		t.Errorf("o2's r1 after o1's delete: %v", err)
	}
}

// TestPinOnlyWhileUnpinned: PinCIRule sets an unpinned rule's IDs (and
// its shown name) and raises its version; a second pin with other IDs
// changes nothing and returns nil. RenameCIRuleRepo changes the shown
// name and the owner id only.
func TestPinOnlyWhileUnpinned(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	if _, err := sc.PutCIRule(ctx, ciRule("r1", "deploy-shop")); err != nil {
		t.Fatal(err)
	}
	if err := sc.PinCIRule(ctx, "r1", "acme/shop", "111", "222"); err != nil {
		t.Fatal(err)
	}
	got, err := sc.CIRule(ctx, "r1")
	if err != nil || got.RepositoryID != "111" || got.OwnerID != "222" || got.Version != 2 {
		t.Fatalf("after the pin: %+v, %v; want IDs 111/222, version 2", got, err)
	}
	if err := sc.PinCIRule(ctx, "r1", "evil/shop", "333", "444"); err != nil {
		t.Fatalf("a second pin: %v, want nil", err)
	}
	if again, _ := sc.CIRule(ctx, "r1"); !reflect.DeepEqual(again, got) {
		t.Errorf("a second pin changed the rule: %+v, was %+v", again, got)
	}
	if err := sc.PinCIRule(ctx, "nope", "acme/shop", "1", "2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("pin of an unknown rule: %v, want ErrNotFound", err)
	}
	if err := sc.RenameCIRuleRepo(ctx, "r1", "acme/store", "222"); err != nil {
		t.Fatal(err)
	}
	renamed, _ := sc.CIRule(ctx, "r1")
	if renamed.Repository != "acme/store" || renamed.RepositoryID != "111" || renamed.OwnerID != "222" || renamed.Version != 2 {
		t.Errorf("after the rename: %+v; want acme/store, IDs kept, version 2", renamed)
	}
	// A transfer: the repository's id stays, its owner's changes.
	if err := sc.RenameCIRuleRepo(ctx, "r1", "beta/store", "555"); err != nil {
		t.Fatal(err)
	}
	moved, _ := sc.CIRule(ctx, "r1")
	if moved.Repository != "beta/store" || moved.RepositoryID != "111" || moved.OwnerID != "555" || moved.Version != 2 {
		t.Errorf("after the transfer: %+v; want beta/store, repository id 111, owner id 555, version 2", moved)
	}
	if err := sc.RenameCIRuleRepo(ctx, "r1", "beta/store", ""); err == nil {
		t.Error("a rename with no owner id: nil, want a refusal")
	}
	if again, _ := sc.CIRule(ctx, "r1"); !reflect.DeepEqual(again, moved) {
		t.Errorf("a refused rename changed the rule: %+v, was %+v", again, moved)
	}
	if err := sc.RenameCIRuleRepo(ctx, "nope", "x/y", "1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("rename of an unknown rule: %v, want ErrNotFound", err)
	}
	// Another organisation's rule of the same id is not pinned.
	if _, err := scopeAll(s, "o2").PutCIRule(ctx, ciRule("r2", "x")); err != nil {
		t.Fatal(err)
	}
	if err := sc.PinCIRule(ctx, "r2", "acme/shop", "1", "2"); !errors.Is(err, ErrNotFound) {
		t.Errorf("o1 pinning o2's rule: %v, want ErrNotFound", err)
	}
}

// TestSpendJTIOnce: a token id is spent once; after it is swept (past its
// expiry) it can be spent again.
func TestSpendJTIOnce(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	exp := time.Unix(1_000, 0)
	if spent, err := s.JTISpent(ctx, "h1"); err != nil || spent {
		t.Errorf("JTISpent before the spend = %v, %v; want false", spent, err)
	}
	if err := s.SpendJTI(ctx, "h1", exp); err != nil {
		t.Fatal(err)
	}
	if spent, err := s.JTISpent(ctx, "h1"); err != nil || !spent {
		t.Errorf("JTISpent after the spend = %v, %v; want true", spent, err)
	}
	if spent, err := s.JTISpent(ctx, "h2"); err != nil || spent {
		t.Errorf("JTISpent of another id = %v, %v; want false", spent, err)
	}
	if err := s.SpendJTI(ctx, "h1", exp); !errors.Is(err, ErrExists) {
		t.Fatalf("a second spend: %v, want ErrExists", err)
	}
	if n, err := s.SweepJTI(ctx, exp); err != nil || n != 0 {
		t.Errorf("sweep at the expiry = %d, %v; want 0", n, err)
	}
	if n, err := s.SweepJTI(ctx, exp.Add(time.Second)); err != nil || n != 1 {
		t.Errorf("sweep after the expiry = %d, %v; want 1", n, err)
	}
	if err := s.SpendJTI(ctx, "h1", exp.Add(time.Hour)); err != nil {
		t.Errorf("a spend after the sweep: %v", err)
	}
}

func ciDeploy(id, appID, state string, at int64) CIDeploy {
	return CIDeploy{ID: id, AppID: appID, App: "app-" + appID, RuleID: "r1", RuleName: "deploy-shop", State: state,
		Request: []byte(`{"mode":"images"}`), Provenance: []byte(`{"sha":"abc"}`), FollowHash: "fh-" + id,
		FollowUntil: time.Unix(0, at+1_000), CreatedAt: time.Unix(0, at), UpdatedAt: time.Unix(0, at)}
}

// TestSupersedeQueued: superseding an app's queued deploys marks its own
// two (not the new one, nor another app's), and the queue lists only what
// is left, oldest first.
func TestSupersedeQueued(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	shop, err := sc.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	blog, err := sc.EnsureApp(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range []CIDeploy{
		ciDeploy("c1", shop.ID, CIQueued, 10), ciDeploy("c2", shop.ID, CIQueued, 20),
		ciDeploy("c3", blog.ID, CIQueued, 15), ciDeploy("c4", shop.ID, CIQueued, 30),
	} {
		if err := sc.PutCIDeploy(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := sc.SupersedeQueuedCI(ctx, shop.ID, "c4", time.Unix(0, 40))
	if err != nil {
		t.Fatal(err)
	}
	if slices.Sort(ids); !slices.Equal(ids, []string{"c1", "c2"}) {
		t.Errorf("superseded %v, want [c1 c2]", ids)
	}
	for id, want := range map[string]string{"c1": CISuperseded, "c2": CISuperseded, "c3": CIQueued, "c4": CIQueued} {
		d, err := sc.CIDeploy(ctx, id)
		if err != nil || d.State != want {
			t.Errorf("%s = %q, %v; want %q", id, d.State, err, want)
		}
	}
	if d, _ := sc.CIDeploy(ctx, "c1"); !d.UpdatedAt.Equal(time.Unix(0, 40)) {
		t.Errorf("c1 updated at %v, want 40", d.UpdatedAt)
	}
	q, err := sc.QueuedCIDeploys(ctx)
	if err != nil || len(q) != 2 || q[0].ID != "c3" || q[1].ID != "c4" {
		t.Errorf("QueuedCIDeploys = %+v, %v; want c3, c4", q, err)
	}
	orgs, err := s.CIQueuedOrgs(ctx)
	if err != nil || !slices.Equal(orgs, []string{"o1"}) {
		t.Errorf("CIQueuedOrgs = %v, %v; want [o1]", orgs, err)
	}
}

// TestCIDeployRoundTrip: an upsert by id keeps the row's organisation,
// app and creation; every field reads back; a deploy is found by the
// deployment it made; counts leave out the rows that failed before they
// started; a row of an app outside the handle is refused.
func TestCIDeployRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	shop, err := sc.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	blog, err := sc.EnsureApp(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	d := ciDeploy("c1", shop.ID, CIQueued, 10)
	if err := sc.PutCIDeploy(ctx, d); err != nil {
		t.Fatal(err)
	}
	d.State, d.DeploymentID, d.UpdatedAt = CIStarted, "dep-1", time.Unix(0, 50)
	if err := sc.PutCIDeploy(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := sc.CIDeploy(ctx, "c1")
	want := d
	want.OrgID = "o1"
	want.FollowUntil, want.CreatedAt, want.UpdatedAt = want.FollowUntil.UTC(), want.CreatedAt.UTC(), want.UpdatedAt.UTC()
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("CIDeploy(c1) = %+v, %v\nwant %+v", got, err, want)
	}
	if _, err := sc.CIDeploy(ctx, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("CIDeploy(nope) = %v, want ErrNotFound", err)
	}
	failed := ciDeploy("c2", shop.ID, CIFailed, 20)
	failedAfter := ciDeploy("c3", blog.ID, CIFailed, 30)
	failedAfter.DeploymentID = "dep-3"
	other := ciDeploy("c4", shop.ID, CIQueued, 40)
	other.RuleID = "r2"
	for _, x := range []CIDeploy{failed, failedAfter, other} {
		if err := sc.PutCIDeploy(ctx, x); err != nil {
			t.Fatal(err)
		}
	}
	if n, oldest, err := sc.CountCIDeploys(ctx, "r1", time.Unix(0, 0)); err != nil || n != 2 || !oldest.Equal(time.Unix(0, 10)) {
		t.Errorf("CountCIDeploys(r1, 0) = %d, %v, %v; want 2 (c1, c3), the oldest c1's", n, oldest, err)
	}
	if n, oldest, err := sc.CountCIDeploys(ctx, "r1", time.Unix(0, 11)); err != nil || n != 1 || !oldest.Equal(time.Unix(0, 30)) {
		t.Errorf("CountCIDeploys(r1, 11) = %d, %v, %v; want 1 (c3), the oldest c3's", n, oldest, err)
	}
	if n, oldest, err := sc.CountCIDeploys(ctx, "r1", time.Unix(0, 31)); err != nil || n != 0 || !oldest.IsZero() {
		t.Errorf("CountCIDeploys(r1, 31) = %d, %v, %v; want none, no oldest", n, oldest, err)
	}
	of, err := sc.CIDeploysOf(ctx, []string{"dep-1", "dep-3", "dep-none"})
	if err != nil || len(of) != 2 || of["dep-1"].ID != "c1" || of["dep-3"].ID != "c3" {
		t.Errorf("CIDeploysOf = %+v, %v; want dep-1: c1, dep-3: c3", of, err)
	}
	if of, err := sc.CIDeploysOf(ctx, nil); err != nil || len(of) != 0 {
		t.Errorf("CIDeploysOf(nil) = %+v, %v; want none", of, err)
	}
	// A handle on blog writes no row of shop, and reads none.
	onBlog := s.For(NewScope("o1", AppSet{IDs: []string{blog.ID}}))
	if err := onBlog.PutCIDeploy(ctx, ciDeploy("c9", shop.ID, CIQueued, 50)); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("a handle on blog writing shop's row: %v, want ErrOutOfScope", err)
	}
	if _, err := onBlog.CIDeploy(ctx, "c1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("a handle on blog reading shop's row: %v, want ErrNotFound", err)
	}
	// An existing row keeps its app: written as blog's, it is refused.
	moved := d
	moved.AppID = blog.ID
	if err := sc.PutCIDeploy(ctx, moved); err == nil {
		t.Errorf("c1 written as blog's: accepted")
	}
	if got, _ := sc.CIDeploy(ctx, "c1"); got.AppID != shop.ID {
		t.Errorf("c1's app = %q, want shop's", got.AppID)
	}
	if err := sc.PutCIDeploy(ctx, CIDeploy{ID: "c8", OrgID: "o2", AppID: shop.ID, State: CIQueued, FollowHash: "fh-c8"}); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("a deploy of another organisation: %v, want ErrOutOfScope", err)
	}
}

// TestCIDeployByFollowExpires: a follow handle's row is found until its
// follow_until, and not from then on.
func TestCIDeployByFollowExpires(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	shop, err := sc.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	until := time.Unix(5_000, 0)
	d := ciDeploy("c1", shop.ID, CIQueued, 10)
	d.FollowHash, d.FollowUntil = "fh", until
	if err := sc.PutCIDeploy(ctx, d); err != nil {
		t.Fatal(err)
	}
	got, err := s.CIDeployByFollow(ctx, "fh", until.Add(-time.Second))
	if err != nil || got.ID != "c1" || got.OrgID != "o1" {
		t.Errorf("CIDeployByFollow before follow_until = %+v, %v; want c1 of o1", got, err)
	}
	if _, err := s.CIDeployByFollow(ctx, "fh", until); !errors.Is(err, ErrNotFound) {
		t.Errorf("CIDeployByFollow at follow_until = %v, want ErrNotFound", err)
	}
	if _, err := s.CIDeployByFollow(ctx, "other", until.Add(-time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("CIDeployByFollow of an unknown hash = %v, want ErrNotFound", err)
	}
	if _, err := s.CIDeployByFollow(ctx, "", until.Add(-time.Hour)); !errors.Is(err, ErrNotFound) {
		t.Errorf("CIDeployByFollow of an empty hash = %v, want ErrNotFound", err)
	}
}

// TestDeploymentSource: a deployment's source is stored and read back.
func TestDeploymentSource(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	if err := sc.PutDeployment(ctx, Deployment{ID: "d1", App: "shop", State: "running", Source: "ci", StartedAt: time.Unix(0, 1)}); err != nil {
		t.Fatal(err)
	}
	if d, err := sc.Deployment(ctx, "d1"); err != nil || d.Source != "ci" {
		t.Errorf("Deployment(d1).Source = %q, %v; want ci", d.Source, err)
	}
	if ds, err := sc.Deployments(ctx, "shop"); err != nil || len(ds) != 1 || ds[0].Source != "ci" {
		t.Errorf("Deployments(shop) = %+v, %v; want source ci", ds, err)
	}
}

// TestHoldCarriesCIFields: a CI hold's rule, commit and decider are stored
// and read back by Hold and Holds; DecideHold records who decided.
func TestHoldCarriesCIFields(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	h := ApprovalHold{ID: "h1", Method: "Deploy", RequestHash: "x", State: "pending", AppID: "id-shop",
		CIRule: "r1:3", CISHA: "abc123", ExpiresAt: time.Unix(0, leakFar)}
	if ok, err := sc.PutHoldCapped(ctx, h, 5); err != nil || !ok {
		t.Fatalf("PutHoldCapped = %v, %v", ok, err)
	}
	if err := sc.DecideHold(ctx, "h1", "approved", "acc-bob", time.Unix(0, leakFar)); err != nil {
		t.Fatal(err)
	}
	got, err := s.Hold(ctx, "h1")
	if err != nil || got.CIRule != "r1:3" || got.CISHA != "abc123" || got.DecidedBy != "acc-bob" || got.State != "approved" {
		t.Errorf("Hold(h1) = %+v, %v; want r1:3, abc123, decided by acc-bob", got, err)
	}
	hs, err := sc.Holds(ctx, "")
	if err != nil || len(hs) != 1 || hs[0].CIRule != "r1:3" || hs[0].DecidedBy != "acc-bob" {
		t.Errorf("Holds = %+v, %v", hs, err)
	}
}

// TestDeleteOrgTakesCIRows: a deleted organisation's trust rules and CI
// deploys go with it (a rule left behind would trust a repository for an
// organisation that no longer exists); another organisation's stay.
func TestDeleteOrgTakesCIRows(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	var orgs []string
	for _, slug := range []string{"acme", "other"} {
		o, err := s.CreateOrg(ctx, slug, slug)
		if err != nil {
			t.Fatal(err)
		}
		orgs = append(orgs, o.ID)
		sc := scopeAll(s, o.ID)
		if _, err := sc.PutCIRule(ctx, ciRule("r1", "deploy-shop")); err != nil {
			t.Fatal(err)
		}
		app, err := sc.EnsureApp(ctx, "shop")
		if err != nil {
			t.Fatal(err)
		}
		d := ciDeploy("c1", app.ID, CIQueued, 10)
		d.FollowHash = "fh-" + o.ID
		if err := sc.PutCIDeploy(ctx, d); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.DeleteOrg(ctx, orgs[0]); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"ci_rules", "ci_deploys"} {
		if n := count(t, s, `SELECT COUNT(*) FROM `+table+` WHERE org_id=?`, orgs[0]); n != 0 {
			t.Errorf("%s: %d rows left", table, n)
		}
		if n := count(t, s, `SELECT COUNT(*) FROM `+table+` WHERE org_id=?`, orgs[1]); n != 1 {
			t.Errorf("%s: the other organisation has %d rows", table, n)
		}
	}
}

// TestRenameOnlyPinned: RenameCIRuleRepo changes nothing on an unpinned
// rule (it matches by that name) and returns nil; on a pinned one it sets
// the shown name and the owner id.
func TestRenameOnlyPinned(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	before, err := sc.PutCIRule(ctx, ciRule("r1", "deploy-shop"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.RenameCIRuleRepo(ctx, "r1", "evil/shop", "999"); err != nil {
		t.Fatalf("rename of an unpinned rule: %v, want nil", err)
	}
	if got, _ := sc.CIRule(ctx, "r1"); !reflect.DeepEqual(got, before) {
		t.Errorf("rename changed an unpinned rule: %+v, was %+v", got, before)
	}
	if err := sc.PinCIRule(ctx, "r1", "acme/shop", "111", "222"); err != nil {
		t.Fatal(err)
	}
	if err := sc.RenameCIRuleRepo(ctx, "r1", "acme/store", "777"); err != nil {
		t.Fatal(err)
	}
	if got, _ := sc.CIRule(ctx, "r1"); got.Repository != "acme/store" || got.OwnerID != "777" {
		t.Errorf("pinned rule after the rename: %q (owner id %s), want acme/store (777)", got.Repository, got.OwnerID)
	}
}

// TestPutCIRuleKeepsPin: a rule with one of its IDs is refused; a put
// with no IDs keeps the stored pin; a put with both replaces it.
func TestPutCIRuleKeepsPin(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	for _, half := range []CIRule{ciRule("h1", "half-1"), ciRule("h2", "half-2")} {
		if half.ID == "h1" {
			half.RepositoryID = "111"
		} else {
			half.OwnerID = "222"
		}
		if _, err := sc.PutCIRule(ctx, half); err == nil {
			t.Errorf("rule %s with one ID: accepted", half.ID)
		}
		if _, err := sc.CIRule(ctx, half.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("rule %s with one ID stored: %v", half.ID, err)
		}
	}
	r := ciRule("r1", "deploy-shop")
	if _, err := sc.PutCIRule(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := sc.PinCIRule(ctx, "r1", "acme/shop", "111", "222"); err != nil {
		t.Fatal(err)
	}
	r.Refs = []string{"refs/heads/release"}
	got, err := sc.PutCIRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if got.RepositoryID != "111" || got.OwnerID != "222" || !slices.Equal(got.Refs, r.Refs) {
		t.Errorf("put with no IDs over a pinned rule = %+v; want IDs 111/222 kept, new refs", got)
	}
	r.RepositoryID, r.OwnerID = "333", "444"
	if got, err = sc.PutCIRule(ctx, r); err != nil || got.RepositoryID != "333" || got.OwnerID != "444" {
		t.Errorf("put with both IDs = %+v, %v; want 333/444", got, err)
	}
	half := r
	half.RepositoryID, half.OwnerID = "", "555"
	if _, err := sc.PutCIRule(ctx, half); err == nil {
		t.Errorf("update with one ID: accepted")
	}
	if got, _ := sc.CIRule(ctx, "r1"); got.RepositoryID != "333" || got.OwnerID != "444" {
		t.Errorf("after the refused update: %+v; want 333/444", got)
	}
}

// TestPutCIRuleDefaults: zero fields take Ruling 19's defaults; given
// ones are kept, and Enabled is as given.
func TestPutCIRuleDefaults(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	r := ciRule("r1", "deploy-shop")
	r.Events, r.MaxPerHour, r.Mode, r.Issuer, r.Enabled = nil, 0, "", "", false
	got, err := sc.PutCIRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Events, []string{"push", "workflow_dispatch", "release"}) || got.MaxPerHour != 30 ||
		got.Mode != CIModeImages || got.Issuer != "https://token.actions.githubusercontent.com" || got.Enabled {
		t.Errorf("defaults = events %v, max %d, mode %q, issuer %q, enabled %v", got.Events, got.MaxPerHour, got.Mode, got.Issuer, got.Enabled)
	}
	r.Events, r.MaxPerHour, r.Mode, r.Issuer = []string{}, 5, CIModeSpec, "https://example.test"
	got, err = sc.PutCIRule(ctx, r)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Events, []string{"push", "workflow_dispatch", "release"}) || got.MaxPerHour != 5 ||
		got.Mode != CIModeSpec || got.Issuer != "https://example.test" {
		t.Errorf("given fields = events %v, max %d, mode %q, issuer %q", got.Events, got.MaxPerHour, got.Mode, got.Issuer)
	}
}

// TestCIRuleWithDefaults: the one source of a rule's defaults, which
// PutCIRule stores and ciauth validates: it fills only the zero fields.
func TestCIRuleWithDefaults(t *testing.T) {
	r := CIRuleWithDefaults(CIRule{Name: "x"})
	if !slices.Equal(r.Events, CIDefaultEvents()) || r.MaxPerHour != CIDefaultMaxPerHour ||
		r.Mode != CIModeImages || r.Issuer != CIDefaultIssuer || r.Name != "x" {
		t.Errorf("CIRuleWithDefaults = %+v", r)
	}
	given := CIRule{Events: []string{"push"}, MaxPerHour: 5, Mode: CIModeSpec, Issuer: "https://example.test"}
	if got := CIRuleWithDefaults(given); !reflect.DeepEqual(got, given) {
		t.Errorf("CIRuleWithDefaults changed given fields: %+v", got)
	}
}

// TestPinSetsUpdatedAt: a pin records when the rule changed.
func TestPinSetsUpdatedAt(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	r, err := sc.PutCIRule(ctx, ciRule("r1", "deploy-shop"))
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.PinCIRule(ctx, "r1", "acme/shop", "111", "222"); err != nil {
		t.Fatal(err)
	}
	if got, _ := sc.CIRule(ctx, "r1"); !got.UpdatedAt.After(r.UpdatedAt) {
		t.Errorf("updated at %v after the pin, want after %v", got.UpdatedAt, r.UpdatedAt)
	}
}

// TestPutCIDeployTakenIDOutOfScope: an id another app's deploy holds,
// whether inside the handle or not, is ErrOutOfScope, never a store error.
func TestPutCIDeployTakenIDOutOfScope(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	shop, err := sc.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	blog, err := sc.EnsureApp(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.PutCIDeploy(ctx, ciDeploy("c1", shop.ID, CIQueued, 10)); err != nil {
		t.Fatal(err)
	}
	moved := ciDeploy("c1", blog.ID, CIQueued, 10)
	moved.FollowHash = "fh-moved"
	if err := sc.PutCIDeploy(ctx, moved); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("c1 written as blog's: %v, want ErrOutOfScope", err)
	}
	onBlog := s.For(NewScope("o1", AppSet{IDs: []string{blog.ID}}))
	if err := onBlog.PutCIDeploy(ctx, moved); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("a handle on blog writing shop's c1 id: %v, want ErrOutOfScope", err)
	}
	if got, _ := sc.CIDeploy(ctx, "c1"); got.AppID != shop.ID || got.FollowHash != "fh-c1" {
		t.Errorf("c1 = %+v; want shop's, unchanged", got)
	}
}

// TestCIZeroTimes: a zero time reads as the store's zero (0), as every
// other stored time: a deploy with no follow handle expiry is never
// followed, and a zero since counts every deploy.
func TestCIZeroTimes(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	shop, err := sc.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	d := ciDeploy("c1", shop.ID, CIQueued, 10)
	d.FollowUntil = time.Time{}
	if err := sc.PutCIDeploy(ctx, d); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CIDeployByFollow(ctx, "fh-c1", time.Time{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("CIDeployByFollow of a handle with no expiry at the zero time: %v, want ErrNotFound", err)
	}
	if n, _, err := sc.CountCIDeploys(ctx, "r1", time.Time{}); err != nil || n != 1 {
		t.Errorf("CountCIDeploys(r1, zero) = %d, %v; want 1", n, err)
	}
	if err := s.SpendJTI(ctx, "h0", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if n, err := s.SweepJTI(ctx, time.Time{}); err != nil || n != 0 {
		t.Errorf("SweepJTI(zero) = %d, %v; want 0", n, err)
	}
}

// ciHold is a pending CI hold of o1 under the rule version ciRule, for the
// commit sha, created at now.
func ciHold(id, ciRule, sha string, now time.Time) ApprovalHold {
	return ApprovalHold{ID: id, OrgID: "o1", Method: "DeployFromCI", RequestHash: "rh", State: "pending",
		CIRule: ciRule, CISHA: sha, AppID: "id-shop", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
}

// TestUseCITicketBindsRuleAndCommit: a CI ticket is spent once, only for
// its request hash, rule version and commit, before its time; an agent's
// ticket is never a CI ticket.
func TestUseCITicketBindsRuleAndCommit(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	now := time.Unix(1_000, 0)
	approve := func(h ApprovalHold) {
		t.Helper()
		if err := sc.PutHold(ctx, h); err != nil {
			t.Fatal(err)
		}
		if err := sc.DecideHold(ctx, h.ID, "approved", "acc-ada", now.Add(5*time.Minute)); err != nil {
			t.Fatal(err)
		}
	}
	approve(ciHold("h1", "r1:3", "sha1", now))
	for _, c := range []struct {
		what, hash, rule, sha string
		at                    time.Time
	}{
		{"another request", "other", "r1:3", "sha1", now},
		{"another rule version", "rh", "r1:4", "sha1", now},
		{"another rule", "rh", "r2:3", "sha1", now},
		{"another commit", "rh", "r1:3", "sha2", now},
		{"no rule", "rh", "", "sha1", now},
		{"no commit", "rh", "r1:3", "", now},
		{"past its time", "rh", "r1:3", "sha1", now.Add(6 * time.Minute)},
	} {
		if _, err := s.UseCITicket(ctx, "h1", c.hash, c.rule, c.sha, c.at); !errors.Is(err, ErrTicketRefused) {
			t.Errorf("%s: %v, want ErrTicketRefused", c.what, err)
		}
	}
	if h, _ := s.Hold(ctx, "h1"); h.State != "approved" {
		t.Errorf("after refusals the hold is %s, want approved", h.State)
	}
	h, err := s.UseCITicket(ctx, "h1", "rh", "r1:3", "sha1", now.Add(time.Minute))
	if err != nil || h.State != "used" || h.DecidedBy != "acc-ada" || h.CIRule != "r1:3" {
		t.Fatalf("use = %+v, %v", h, err)
	}
	if _, err := s.UseCITicket(ctx, "h1", "rh", "r1:3", "sha1", now.Add(time.Minute)); !errors.Is(err, ErrTicketRefused) {
		t.Errorf("second use: %v, want ErrTicketRefused", err)
	}
	// An agent's approved hold (a grant, an account) with the same fields.
	agent := ciHold("h2", "r1:3", "sha1", now)
	agent.GrantID, agent.AccountID = "g1", "acc-ada"
	approve(agent)
	if _, err := s.UseCITicket(ctx, "h2", "rh", "r1:3", "sha1", now); !errors.Is(err, ErrTicketRefused) {
		t.Errorf("an agent's ticket: %v, want ErrTicketRefused", err)
	}
	// A pending one has no ticket.
	if err := sc.PutHold(ctx, ciHold("h3", "r1:3", "sha1", now)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UseCITicket(ctx, "h3", "rh", "r1:3", "sha1", now); !errors.Is(err, ErrTicketRefused) {
		t.Errorf("a pending hold: %v, want ErrTicketRefused", err)
	}
}

// TestCIHoldCapPerRule: CI holds (no grant) are capped per trust rule, by
// the rule id of their rule version: one rule's do not count against
// another's or an agent grant's, and expired ones count for none.
func TestCIHoldCapPerRule(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	now := time.Unix(1_000, 0)
	put := func(h ApprovalHold) bool {
		t.Helper()
		ok, err := sc.PutHoldCapped(ctx, h, 2)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !put(ciHold("a", "r1:1", "s", now)) || !put(ciHold("b", "r1:2", "s", now)) {
		t.Fatal("rule r1's first two holds (two of its versions) were refused")
	}
	if put(ciHold("c", "r1:3", "s", now)) {
		t.Error("rule r1's third hold was stored past the cap of 2")
	}
	// Rule r1 is not a prefix of r10's id.
	if !put(ciHold("d", "r10:1", "s", now)) || !put(ciHold("e", "r2:1", "s", now)) {
		t.Error("another rule's hold was refused for r1's")
	}
	agent := ApprovalHold{ID: "f", OrgID: "o1", GrantID: "g1", AccountID: "acc", Method: "Deploy", RequestHash: "x",
		State: "pending", CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	if !put(agent) {
		t.Error("an agent's hold was refused for a rule's")
	}
	// Past their time, r1's holds count no more.
	if !put(ciHold("g", "r1:3", "s", now.Add(time.Hour))) {
		t.Error("a hold of r1 an hour on was refused for expired holds")
	}
}

// TestCIDeployByHold: the CI deploy a hold holds, by the hold's id.
func TestCIDeployByHold(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	sc := scopeAll(s, "o1")
	shop, err := sc.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	d := ciDeploy("c1", shop.ID, CIHeld, 10)
	d.HoldID = "h1"
	if err := sc.PutCIDeploy(ctx, d); err != nil {
		t.Fatal(err)
	}
	if err := sc.PutCIDeploy(ctx, ciDeploy("c2", shop.ID, CIQueued, 20)); err != nil {
		t.Fatal(err)
	}
	if got, err := sc.CIDeployByHold(ctx, "h1"); err != nil || got.ID != "c1" {
		t.Errorf("CIDeployByHold(h1) = %+v, %v; want c1", got, err)
	}
	for _, id := range []string{"", "h2"} {
		if _, err := sc.CIDeployByHold(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("CIDeployByHold(%q) = %v, want ErrNotFound", id, err)
		}
	}
}
