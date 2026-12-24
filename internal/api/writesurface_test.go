package api

import (
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
)

// A GET route that writes is flagged (route.writes) and so in WriteSurface:
// one that names a method not declared a read, and the node's GETs known to
// write (the assignment's poll recomposes, reseals and touches the node; the
// runs' poll claims runs). A flag on a route that is no GET is a mistake.
func TestGetsThatWriteAreInTheWriteSurface(t *testing.T) {
	surface := WriteSurface()
	for _, want := range []string{"route GET /v1/nodes/{id}/assignment", "route GET /v1/nodes/{id}/runs",
		"route GET /v1/apps/{app}/volumes/{volume}/files"} {
		if !slices.Contains(surface, want) {
			t.Errorf("WriteSurface leaves out %s", want)
		}
	}
	for _, rt := range routeTable {
		isGet := strings.HasPrefix(rt.pattern, "GET ")
		if rt.writes && !isGet {
			t.Errorf("%s: writes is for a GET; every other route is in WriteSurface already", rt.pattern)
		}
		if m, ok := methodTable[rt.method]; isGet && ok && !m.reads && !rt.writes {
			t.Errorf("%s reaches %s, which is no read: flag it writes", rt.pattern, rt.method)
		}
	}
}

// Whoever reads an app's audit log may read its spec: spec.put carries the
// spec's plain SHA-256, which would let a reader who may not read the spec
// test a guess of a value in it. Every built-in role, a token's read scope
// and the box token hold app.read wherever they hold audit.read (the
// marked-secret sweep's allowance for GET /v1/audit relies on it).
func TestAuditReadersReadTheSpec(t *testing.T) {
	sets := map[string]authz.Set{"the read scope": readPerms, "the box token": boxPerms}
	for _, id := range []authz.RoleID{authz.Owner, authz.Admin, authz.Deployer, authz.Viewer} {
		s, _ := authz.BuiltinRole(id)
		sets[string(id)] = s
	}
	for name, s := range sets {
		if s.Has(authz.AuditRead) && !s.Has(authz.AppRead) {
			t.Errorf("%s holds audit.read without app.read", name)
		}
	}
}
