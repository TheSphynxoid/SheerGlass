package store

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"
)

// TestAppStateRoundTrip: a state set is read back with its time, listed by
// AppsInState, and cleared; an unknown app is ErrNotFound.
func TestAppStateRoundTrip(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	if _, err := s.EnsureOrg(ctx, "o1"); err != nil {
		t.Fatal(err)
	}
	o1 := scopeAll(s, "o1")
	for _, a := range []string{"galerie", "shop"} {
		if _, err := o1.EnsureApp(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	if st, since, err := o1.AppState(ctx, "galerie"); err != nil || st != AppStateNone || !since.IsZero() {
		t.Errorf("a new app's state = %q, %v, %v; want none, zero", st, since, err)
	}
	t0 := time.Unix(1_800_000_000, 123).UTC()
	if err := o1.SetAppState(ctx, "galerie", AppMoving, t0); err != nil {
		t.Fatal(err)
	}
	if st, since, err := o1.AppState(ctx, "galerie"); err != nil || st != AppMoving || !since.Equal(t0) {
		t.Errorf("AppState(galerie) = %q, %v, %v; want %q, %v", st, since, err, AppMoving, t0)
	}
	if got, err := o1.AppsInState(ctx); err != nil || !slices.Equal(got, []string{"galerie"}) {
		t.Errorf("AppsInState = %v, %v; want [galerie]", got, err)
	}
	if err := o1.SetAppState(ctx, "galerie", AppStateNone, t0); err != nil {
		t.Fatal(err)
	}
	if st, since, err := o1.AppState(ctx, "galerie"); err != nil || st != AppStateNone || !since.IsZero() {
		t.Errorf("cleared state = %q, %v, %v; want none, zero", st, since, err)
	}
	if got, err := o1.AppsInState(ctx); err != nil || len(got) != 0 {
		t.Errorf("AppsInState after clearing = %v, %v; want none", got, err)
	}
	if _, _, err := o1.AppState(ctx, "ghost"); !errors.Is(err, ErrNotFound) {
		t.Errorf("AppState(ghost) = %v, want ErrNotFound", err)
	}
	if err := o1.SetAppState(ctx, "ghost", AppRenaming, t0); !errors.Is(err, ErrNotFound) {
		t.Errorf("SetAppState(ghost) = %v, want ErrNotFound", err)
	}
	if err := o1.SetAppState(ctx, "galerie", "sideways", t0); err == nil {
		t.Error("SetAppState accepted an unknown state")
	}
}

// TestNewAppDataIdentity: a new app's data identity is its organisation
// and name, unless an app of the organisation holds that data name, or an
// app moved away holds that data path: then <name>-<first 6 of its id>.
// Another organisation's data names do not count.
func TestNewAppDataIdentity(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	o1, o2 := scopeAll(s, "o1"), scopeAll(s, "o2")
	blog, err := o1.EnsureApp(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	if blog.DataOrg != "o1" || blog.DataName != "blog" {
		t.Errorf("new blog's data identity = %s/%s, want o1/blog", blog.DataOrg, blog.DataName)
	}
	if d, err := o1.AppData(ctx, "blog"); err != nil || d != (DataIdentity{"o1", "blog"}) {
		t.Errorf("AppData(blog) = %v, %v; want {o1 blog}", d, err)
	}
	again, err := o1.EnsureApp(ctx, "blog")
	if err != nil || again != blog {
		t.Errorf("EnsureApp(blog) again = %+v, %v; want %+v", again, err, blog)
	}
	if o2blog, err := o2.EnsureApp(ctx, "blog"); err != nil || o2blog.DataOrg != "o2" || o2blog.DataName != "blog" {
		t.Errorf("o2's blog = %+v, %v; want data o2/blog", o2blog, err)
	}

	// blog is renamed journal (records only): its data name stays blog,
	// so a new blog takes another.
	if _, err := s.q.ExecContext(ctx, `UPDATE apps SET name='journal' WHERE id=?`, blog.ID); err != nil {
		t.Fatal(err)
	}
	nb, err := o1.EnsureApp(ctx, "blog")
	if err != nil {
		t.Fatal(err)
	}
	if want := "blog-" + nb.ID[:6]; nb.DataOrg != "o1" || nb.DataName != want {
		t.Errorf("a new blog beside journal (data blog) has data %s/%s, want o1/%s", nb.DataOrg, nb.DataName, want)
	}
	if apps, err := o1.Apps(ctx); err != nil || len(apps) != 2 || apps[1].Name != "journal" || apps[1].DataName != "blog" {
		t.Errorf("Apps = %+v, %v; want journal keeping data name blog", apps, err)
	}

	// shop is moved to o2 (records only): its data path stays o1/shop, so a
	// new o1 shop takes another data name.
	shop, err := o1.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE apps SET org_id='o2' WHERE id=?`, shop.ID); err != nil {
		t.Fatal(err)
	}
	ns, err := o1.EnsureApp(ctx, "shop")
	if err != nil {
		t.Fatal(err)
	}
	if ns.ID == shop.ID {
		t.Fatal("EnsureApp(shop) found the app moved away")
	}
	if want := "shop-" + ns.ID[:6]; ns.DataOrg != "o1" || ns.DataName != want {
		t.Errorf("a new shop after shop moved away has data %s/%s, want o1/%s", ns.DataOrg, ns.DataName, want)
	}
}

// TestAppByDataName: a data name gives the app's current name; another
// organisation's data names are never seen.
func TestAppByDataName(t *testing.T) {
	s := openTest(t)
	ctx := context.Background()
	for _, o := range []string{"o1", "o2"} {
		if _, err := s.EnsureOrg(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	o1, o2 := scopeAll(s, "o1"), scopeAll(s, "o2")
	galerie, err := o1.EnsureApp(ctx, "galerie")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o2.EnsureApp(ctx, "shop"); err != nil {
		t.Fatal(err)
	}
	if got, err := o1.AppByDataName(ctx, "galerie"); err != nil || got != "galerie" {
		t.Errorf("AppByDataName(galerie) = %q, %v; want galerie", got, err)
	}
	if _, err := s.q.ExecContext(ctx, `UPDATE apps SET name='perline' WHERE id=?`, galerie.ID); err != nil {
		t.Fatal(err)
	}
	if got, err := o1.AppByDataName(ctx, "galerie"); err != nil || got != "perline" {
		t.Errorf("AppByDataName(galerie) after a rename = %q, %v; want perline", got, err)
	}
	if _, err := o1.AppByDataName(ctx, "perline"); !errors.Is(err, ErrNotFound) {
		t.Errorf("AppByDataName(perline), a name that is no data name = %v, want ErrNotFound", err)
	}
	if got, err := o1.AppByDataName(ctx, "shop"); !errors.Is(err, ErrNotFound) {
		t.Errorf("o1's AppByDataName(shop), o2's data name = %q, %v; want ErrNotFound", got, err)
	}
	if got, err := o2.AppByDataName(ctx, "shop"); err != nil || got != "shop" {
		t.Errorf("o2's AppByDataName(shop) = %q, %v; want shop", got, err)
	}
}
