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
// name only.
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
	if err := sc.RenameCIRuleRepo(ctx, "r1", "acme/store"); err != nil {
		t.Fatal(err)
	}
	renamed, _ := sc.CIRule(ctx, "r1")
	if renamed.Repository != "acme/store" || renamed.RepositoryID != "111" || renamed.Version != 2 {
		t.Errorf("after the rename: %+v; want acme/store, IDs kept, version 2", renamed)
	}
	if err := sc.RenameCIRuleRepo(ctx, "nope", "x/y"); !errors.Is(err, ErrNotFound) {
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
	if err := s.SpendJTI(ctx, "h1", exp); err != nil {
		t.Fatal(err)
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
	if n, err := sc.CountCIDeploys(ctx, "r1", time.Unix(0, 0)); err != nil || n != 2 {
		t.Errorf("CountCIDeploys(r1, 0) = %d, %v; want 2 (c1, c3)", n, err)
	}
	if n, err := sc.CountCIDeploys(ctx, "r1", time.Unix(0, 11)); err != nil || n != 1 {
		t.Errorf("CountCIDeploys(r1, 11) = %d, %v; want 1 (c3)", n, err)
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
