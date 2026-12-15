package ui

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// reviewedPrivateUI is the reviewed list of private-only UI path prefixes
// (the plan's Ruling 3): the platform, the box's updates, DNS, nodes (the
// join token) and checklist. Every other route is public: the settings
// pages too, which show only an organisation's own settings there.
var reviewedPrivateUI = []string{"/platform", "/settings/updates", "/dns", "/nodes", "/checklist", "/recovery-key"}

func isReviewedPrivate(path string) bool {
	for _, p := range reviewedPrivateUI {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func TestEveryRouteHasAClass(t *testing.T) {
	for _, rt := range routes {
		id := rt.Method + " " + rt.Pattern
		if !rt.Class.Valid() {
			t.Errorf("%s: class %d is not public or private", id, rt.Class)
			continue
		}
		if rt.Class == api.ClassNode {
			t.Errorf("%s: the UI has no node routes", id)
		}
		if (rt.guard == platform || rt.need.kind == api.CheckOperator) && rt.Class != api.ClassPrivate {
			t.Errorf("%s: an operator route must be private-only", id)
		}
		if want := isReviewedPrivate(rt.Pattern); want != (rt.Class == api.ClassPrivate) {
			t.Errorf("%s: class %v disagrees with the reviewed private list", id, rt.Class)
		}
	}
}

func TestRouteWithoutAClassPanics(t *testing.T) {
	f := newUIFixture(t)
	saved := routes[0].Class
	routes[0].Class = 0
	defer func() { routes[0].Class = saved }()
	defer func() {
		if recover() == nil {
			t.Error("New served a route with no class")
		}
	}()
	New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Surface: api.PrivateSurface()})
}

func TestNoPrivateOnlyRouteIsReachableOnPublic(t *testing.T) {
	f := newUIFixture(t)
	ran := 0
	saved := slices.Clone(routes)
	t.Cleanup(func() { copy(routes, saved) })
	for i := range routes {
		routes[i].h = func(*UI, http.ResponseWriter, *http.Request, *request) { ran++ }
	}
	pub := New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Surface: api.PublicSurface(nil), PublicHost: func() string { return "h.example.net" }})
	for _, rt := range routes {
		if rt.Class != api.ClassPrivate {
			continue
		}
		path := rt.Pattern
		for _, seg := range strings.Split(path, "/") {
			if strings.HasPrefix(seg, "{") {
				path = strings.Replace(path, seg, "x1", 1)
			}
		}
		for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
			ran = 0
			w := httptest.NewRecorder()
			withClient(pub.Handler()).ServeHTTP(w, httptest.NewRequest(m, path, nil))
			if w.Code != http.StatusNotFound || ran != 0 {
				t.Errorf("%s %s on public answered %d (handler ran %d times), want 404 and none", m, rt.Pattern, w.Code, ran)
			}
		}
	}
}

func TestPublicSurfaceListsOnlyPublicRoutes(t *testing.T) {
	f := newUIFixture(t)
	pub := New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Surface: api.PublicSurface(nil), PublicHost: func() string { return "h.example.net" }})
	var want []Route
	for _, rt := range routes {
		if rt.Class == api.ClassPublic {
			want = append(want, rt.Route)
		}
	}
	got := pub.Served()
	if !slices.Equal(got, want) || len(got) == 0 || len(got) == len(routes) {
		t.Errorf("public Served() = %d routes, want the %d public-class ones of %d", len(got), len(want), len(routes))
	}
	if len(pub.Routes()) != len(routes) {
		t.Errorf("Routes() lists %d, want all %d", len(pub.Routes()), len(routes))
	}
}

func TestPrivateSurfaceServesEverything(t *testing.T) {
	f := newUIFixture(t)
	u := New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Surface: api.PrivateSurface()})
	// All of them but the public-entry-only consent pages.
	if got := u.Served(); len(got) != len(routes)-len(publicOnly)*2 {
		t.Errorf("private Served() = %d routes, want all %d but the %d public-only ones", len(got), len(routes), len(publicOnly)*2)
	}
}

func TestZeroOrMissingSurfacePanics(t *testing.T) {
	f := newUIFixture(t)
	defer func() {
		if recover() == nil {
			t.Error("New accepted the zero Surface")
		}
	}()
	New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets})
}

// The public routes are actually served by a public surface's mux, not just
// listed: a public page answers something other than 404.
func TestPublicRoutesAreServedOnPublic(t *testing.T) {
	f := newUIFixture(t)
	pub := New(Options{Service: f.svc, Sessions: f.sessions, Assets: f.assets, Surface: api.PublicSurface(nil), PublicHost: func() string { return "h.example.net" }})
	for _, rt := range pub.Served() {
		path := rt.Pattern
		for _, seg := range strings.Split(path, "/") {
			if strings.HasPrefix(seg, "{") && seg != "{$}" {
				path = strings.Replace(path, seg, "x1", 1)
			}
		}
		path = strings.Replace(path, "{$}", "", 1)
		w := httptest.NewRecorder()
		req := httptest.NewRequest(rt.Method, path, nil)
		req = req.WithContext(api.WithClientAddr(req.Context(), netip.MustParseAddr("203.0.113.9")))
		pub.Handler().ServeHTTP(w, req)
		if w.Code == http.StatusNotFound || w.Code == http.StatusMethodNotAllowed {
			t.Errorf("%s %s answered %d on the public surface", rt.Method, rt.Pattern, w.Code)
		}
	}
}
