package api

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

// reviewedPrivate is the reviewed list of private-only API routes (the
// plan's Ruling 3): everything else that is not a node route is public. A
// route that changes class must change this list on purpose.
var reviewedPrivate = []string{
	"POST /v1/upgrades", "GET /v1/update", "POST /v1/update", "POST /v1/update/check", "POST /v1/join-tokens", "POST /v1/nodes/register",
	"GET /v1/zones", "GET /v1/dns", "DELETE /v1/dns/{zone}/{id}", "POST /v1/recovery-key/confirm",
	"POST /v1/platform/invites", "GET /v1/platform/invites", "DELETE /v1/platform/invites/{id}", "GET /v1/platform/orgs", "GET /v1/platform/accounts",
	"PUT /v1/platform/accounts/{account}/operator", "POST /v1/platform/accounts/{account}/unlock",
	"POST /v1/platform/accounts/{account}/reset-totp", "GET /v1/platform/audit",
	"GET /v1/platform/audit/verify", "GET /v1/platform/audit/proof", "POST /v1/platform/audit/accept",
	"PUT /v1/platform/secrets/{name}",
	"GET /v1/platform/secrets/{name}/delete",
	"DELETE /v1/platform/secrets/{name}",
	"GET /v1/platform/nodes", "GET /v1/platform/overview", "GET /v1/platform/nodes/{node}", "PUT /v1/platform/nodes/{node}/grants/{org}", "DELETE /v1/platform/nodes/{node}/grants/{org}",
	"GET /v1/platform/hosts", "PUT /v1/platform/hosts/{host}", "DELETE /v1/platform/hosts/{host}", "GET /v1/platform/encryption",
	"GET /v1/platform/notify/channels", "POST /v1/platform/notify/channels", "PATCH /v1/platform/notify/channels/{name}",
	"DELETE /v1/platform/notify/channels/{name}", "POST /v1/platform/notify/channels/{name}/test",
	"POST /v1/platform/notify/channels/{name}/secret",
	"GET /v1/platform/cleanup", "POST /v1/platform/cleanup/{node}", "POST /v1/platform/nodes/{node}/verifier-key",
	"GET /v1/platform/ps",
}

func TestEveryRouteHasAClass(t *testing.T) {
	for _, rt := range routeTable {
		if !rt.class.Valid() {
			t.Errorf("%s: class %d is not public, private or node", rt.pattern, rt.class)
			continue
		}
		_, path, _ := strings.Cut(rt.pattern, " ")
		if (rt.access.kind == byNode) != (rt.class == ClassNode) {
			t.Errorf("%s: class %v; node routes and only they are ClassNode", rt.pattern, rt.class)
		}
		if (rt.access.operator() || strings.HasPrefix(path, "/v1/platform/")) && rt.class != ClassPrivate {
			t.Errorf("%s: a route holding the operator bit, or a platform route, must be private-only, is %v", rt.pattern, rt.class)
		}
		want := rt.class == ClassPrivate
		if got := slices.Contains(reviewedPrivate, rt.pattern); got != want {
			t.Errorf("%s: class %v disagrees with the reviewed private list (listed: %v)", rt.pattern, rt.class, got)
		}
		if c, ok := RouteClass(rt.pattern); !ok || c != rt.class {
			t.Errorf("RouteClass(%q) = %v, %v; want %v", rt.pattern, c, ok, rt.class)
		}
	}
	for _, p := range reviewedPrivate {
		if _, ok := RouteClass(p); !ok {
			t.Errorf("reviewed private list names %q, which is not a route", p)
		}
	}
	if _, ok := RouteClass("GET /nope"); ok {
		t.Error("RouteClass knows a route that does not exist")
	}
}

func TestRouteWithoutAClassPanics(t *testing.T) {
	f := newFixture(t, 0)
	saved := routeTable[0].class
	routeTable[0].class = 0
	defer func() { routeTable[0].class = saved }()
	defer func() {
		if recover() == nil {
			t.Error("NewServer served a route with no class")
		}
	}()
	NewServer(f.srv.Service())
}

// stubbed replaces every route's handler with a counter (restored when the
// test ends) and returns the counter.
func stubbed(t *testing.T) *int {
	t.Helper()
	n := new(int)
	saved := slices.Clone(routeTable)
	t.Cleanup(func() { copy(routeTable, saved) })
	for i := range routeTable {
		routeTable[i].h = func(_ *Server, w http.ResponseWriter, _ *http.Request, _ principal) {
			*n++
			w.WriteHeader(http.StatusOK)
		}
	}
	return n
}

func probe(h http.Handler, method, pattern string) int {
	_, path, _ := strings.Cut(pattern, " ")
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") {
			path = strings.Replace(path, seg, "x1", 1)
		}
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
	return w.Code
}

func TestNoPrivateOnlyRouteIsReachableOnPublic(t *testing.T) {
	f := newFixture(t, 0)
	n := stubbed(t)
	methods := []string{"GET", "POST", "PUT", "PATCH", "DELETE"}
	for _, nodes := range []bool{false, true} {
		pub := withClient(NewServer(f.srv.Service(), PublicSurface(func() bool { return nodes })).Handler())
		for _, p := range reviewedPrivate {
			for _, m := range methods {
				*n = 0
				if code := probe(pub, m, p); code != http.StatusNotFound || *n != 0 {
					t.Errorf("nodes=%v: %s on public answered %d (handler ran %d times), want 404 and none", nodes, m+" "+strings.SplitN(p, " ", 2)[1], code, *n)
				}
			}
		}
		for _, rt := range routeTable {
			if rt.class != ClassNode {
				continue
			}
			*n = 0
			code := probe(pub, strings.SplitN(rt.pattern, " ", 2)[0], rt.pattern)
			switch {
			case !nodes && code != http.StatusNotFound:
				t.Errorf("%s with public.nodes off answered %d, want 404", rt.pattern, code)
			case nodes && code != http.StatusUnauthorized:
				t.Errorf("%s with public.nodes on answered %d, want 401 (the node guard)", rt.pattern, code)
			}
			if *n != 0 {
				t.Errorf("%s: the handler ran without a node token", rt.pattern)
			}
		}
	}
	// The private surface still serves a private-only route to its guard.
	priv := NewServer(f.srv.Service()).Handler()
	if code := probe(priv, "GET", "GET /v1/status"); code != http.StatusUnauthorized {
		t.Errorf("private GET /v1/status answered %d, want 401", code)
	}
}

func TestPublicSurfaceServesPublicRoutes(t *testing.T) {
	f := newFixture(t, 0)
	n := stubbed(t)
	pub := withClient(NewServer(f.srv.Service(), PublicSurface(nil)).Handler())
	for _, rt := range routeTable {
		if rt.class != ClassPublic {
			continue
		}
		*n = 0
		if code := probe(pub, strings.SplitN(rt.pattern, " ", 2)[0], rt.pattern); code == http.StatusNotFound {
			t.Errorf("%s answered 404 on the public surface", rt.pattern)
		}
	}
}

func TestPrivateSurfaceServesEverything(t *testing.T) {
	f := newFixture(t, 0)
	n := stubbed(t)
	for _, srv := range []*Server{NewServer(f.srv.Service()), NewServer(f.srv.Service(), PrivateSurface())} {
		h := srv.Handler()
		for _, rt := range routeTable {
			*n = 0
			if code := probe(h, strings.SplitN(rt.pattern, " ", 2)[0], rt.pattern); code == http.StatusNotFound {
				t.Errorf("%s answered 404 on the private surface", rt.pattern)
			}
		}
	}
}

func TestPublicSurfaceListsOnlyPublicRoutes(t *testing.T) {
	want := 0
	for _, rt := range routeTable {
		if rt.class == ClassPublic {
			want++
		}
		if got := (PublicSurface(nil)).Admits(rt.class); got != (rt.class != ClassPrivate) {
			t.Errorf("%s: public surface admits %v for class %v", rt.pattern, got, rt.class)
		}
	}
	if want == 0 || want == len(routeTable) {
		t.Errorf("%d of %d routes are public; the split is broken", want, len(routeTable))
	}
}

func TestStatusIsPublicAndRecoveryKeyPrivate(t *testing.T) {
	if c, _ := RouteClass("GET /v1/status"); c != ClassPublic {
		t.Errorf("GET /v1/status is %v, want public (org-scoped; the box-level parts are omitted on the public surface)", c)
	}
	if c, _ := RouteClass("POST /v1/recovery-key/confirm"); c != ClassPrivate {
		t.Errorf("POST /v1/recovery-key/confirm is %v, want private (box-level)", c)
	}
}

func TestSurfacesMustBeChosen(t *testing.T) {
	f := newFixture(t, 0)
	mustPanic := func(name string, fn func()) {
		t.Helper()
		defer func() {
			if recover() == nil {
				t.Errorf("%s did not panic", name)
			}
		}()
		fn()
	}
	mustPanic("the zero Surface", func() { NewServer(f.srv.Service(), Surface{}) })
	mustPanic("two Surfaces", func() { NewServer(f.srv.Service(), PrivateSurface(), PublicSurface(nil)) })
}
