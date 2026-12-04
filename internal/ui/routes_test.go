package ui

import (
	"go/ast"
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// The structural guard over the route table: a new route cannot slip past
// the parity, CSRF, session and no-secrets checks unseen.

// readRouteExempt are GET routes the no-secrets sweep does not read, each
// with the reason. The others are in readRoutes.
var readRouteExempt = map[string]string{
	"GET /apps/{app}/runs/{id}/output": "run output is the command's own output; owner-only, like logs",
}

// serviceReads are the *api.Service methods that change nothing: no row,
// no audit entry, no vault write. A GET handler may call only these. One
// exception, like ImportStatus's lazy expiry but stored: Runs, RunInfo and
// RunOutput mark lost runs failed (no audit entry) before they read.
var serviceReads = []string{
	"App", "AppContainerStates", "AppDomains", "Apps", "Audit", "AuthenticateOwner", "BackupNights", "Backups",
	"Checklist", "DataVolumes", "Deployment", "Deployments", "DNS", "Env", "IgnoredKeys", "ImportStatus", "Info",
	"ListSecrets", "Logs", "Metrics", "MetricsSeries", "Nodes", "PlanDomainChange", "ReportedContainers", "RunInfo", "RunOutput", "Runs", "SecretApps",
	"SelfBackupTarget", "Setting", "Settings", "Status", "TelemetryOn", "UpdateAvailable", "UpdateInfo", "UpdatesOrg", "VerifyAudit", "Zones",
}

// serviceWrites are the *api.Service methods that change state or write an
// audit entry (RevealSecret audits the reveal; PlanRedeploy audits a
// refused plan; CopyOut audits volume.read; JobTick queues and records
// scheduled runs). A GET handler must never
// reach one.
var serviceWrites = []string{
	"CheckBackup", "ConfirmRecoveryKey", "Deploy", "DeleteDNS", "Import", "MintJoinToken", "PlanRedeploy", "RecomposeStale", "RecordUpgrade",
	"RecordSelfBackup", "RequestUpdate", "AutoUpdate", "Redeploy", "ResetDomain", "ResetEnv", "RevealSecret", "RunBackup", "SaveSettings", "SetDomain", "SetEnv",
	"SetSecret", "StartRun", "StopRun", "CopyOut", "RunJob", "JobTick",
}

// handlerName is the method name of a route's handler, "" when it is not a
// method of *UI.
func handlerName(h any) string {
	full := runtime.FuncForPC(reflect.ValueOf(h).Pointer()).Name()
	const marker = ".(*UI)."
	i := strings.LastIndex(full, marker)
	if i < 0 {
		return ""
	}
	return strings.TrimSuffix(full[i+len(marker):], "-fm")
}

// Every route is accounted for: a state-changing one in parity (or exempt
// with a reason), a GET one in readRoutes (or exempt with a reason). Its
// guard fits its method: a non-GET route is an action (only POST /sign-in
// is sameOrigin), a GET route is a page or stream (only GET /sign-in is
// public). Each parity row's route is bound to the handler the row names.
func TestRouteTableGuards(t *testing.T) {
	rows := map[string]parityRow{}
	for _, row := range parity {
		rows[row.UIRoute] = row
	}
	for _, rt := range routes {
		key := routeKey(rt.Route)
		name := handlerName(rt.h)
		if name == "" {
			t.Errorf("%s: handler is not a method of *UI", key)
		}
		if rt.Method == http.MethodGet {
			_, read := readRoutes[key]
			_, exempt := readRouteExempt[key]
			if !read && !exempt {
				t.Errorf("%s: GET route neither in readRoutes nor in readRouteExempt", key)
			}
			switch {
			case rt.guard == page || rt.guard == stream:
			case rt.guard == public && key == "GET /sign-in":
			default:
				t.Errorf("%s: GET route with guard %d, want page or stream", key, rt.guard)
			}
			continue
		}
		row, inParity := rows[key]
		reason, exempt := parityExempt[key]
		switch {
		case inParity && exempt:
			t.Errorf("%s: both a parity row and exempt", key)
		case !inParity && (!exempt || reason == ""):
			t.Errorf("%s: changes state but has no parity row and no exemption reason", key)
		}
		if inParity && row.UIHandler != name {
			t.Errorf("%s: the parity row names (*UI).%s but the route is bound to (*UI).%s", key, row.UIHandler, name)
		}
		switch {
		case rt.guard == action:
		case rt.guard == sameOrigin && key == "POST /sign-in":
		default:
			t.Errorf("%s: state-changing route with guard %d, want action", key, rt.guard)
		}
	}
	for key := range readRouteExempt {
		if readRouteExempt[key] == "" {
			t.Errorf("readRouteExempt %s: no reason", key)
		}
	}
}

// uiFuncs indexes the ui package's functions: "UI.name" for methods of
// *UI, the bare name for package functions.
func uiFuncs(files []*ast.File) map[string]*ast.FuncDecl {
	out := map[string]*ast.FuncDecl{}
	for _, f := range files {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if fd.Recv == nil {
				out[fd.Name.Name] = fd
				continue
			}
			if star, ok := fd.Recv.List[0].Type.(*ast.StarExpr); ok {
				if id, ok := star.X.(*ast.Ident); ok && id.Name == "UI" {
					out["UI."+fd.Name.Name] = fd
				}
			}
		}
	}
	return out
}

// reachesCall reports the first callee name in names that the function
// start reaches, following calls to the package's own functions and *UI
// methods (by name: an over-approximation, never an under one). path is
// how it got there.
func reachesCall(funcs map[string]*ast.FuncDecl, start string, names []string) (hit string, path []string) {
	seen := map[string]bool{}
	var walk func(key string, trail []string) bool
	walk = func(key string, trail []string) bool {
		if seen[key] {
			return false
		}
		seen[key] = true
		fd := funcs[key]
		if fd == nil {
			return false
		}
		trail = append(trail, key)
		found := false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			if found {
				return false
			}
			c, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			switch fn := c.Fun.(type) {
			case *ast.SelectorExpr:
				if slices.Contains(names, fn.Sel.Name) {
					hit, path, found = fn.Sel.Name, trail, true
					return false
				}
				if walk("UI."+fn.Sel.Name, trail) {
					found = true
				}
			case *ast.Ident:
				if walk(fn.Name, trail) {
					found = true
				}
			}
			return !found
		})
		// Method values passed as arguments (u.render, (*UI).x) are
		// followed too.
		if !found {
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				if found {
					return false
				}
				if sel, ok := n.(*ast.SelectorExpr); ok {
					if slices.Contains(names, sel.Sel.Name) {
						hit, path, found = sel.Sel.Name, trail, true
					} else if walk("UI."+sel.Sel.Name, trail) {
						found = true
					}
				}
				return !found
			})
		}
		return found
	}
	walk(start, nil)
	return hit, path
}

// GET handlers never reach a state-changing service method.
func TestGetHandlersOnlyRead(t *testing.T) {
	apiFiles := parsePackage(t, filepath.Join("..", "api"))
	// Every exported *api.Service method is classified, so a new one must
	// be put on a side.
	for _, f := range apiFiles {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || !fd.Name.IsExported() {
				continue
			}
			star, ok := fd.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			if id, ok := star.X.(*ast.Ident); !ok || id.Name != "Service" {
				continue
			}
			r, w := slices.Contains(serviceReads, fd.Name.Name), slices.Contains(serviceWrites, fd.Name.Name)
			if r == w {
				t.Errorf("(*api.Service).%s must be in exactly one of serviceReads and serviceWrites", fd.Name.Name)
			}
		}
	}
	funcs := uiFuncs(parsePackage(t, "."))
	for _, rt := range routes {
		if rt.Method != http.MethodGet {
			continue
		}
		name := handlerName(rt.h)
		if hit, path := reachesCall(funcs, "UI."+name, serviceWrites); hit != "" {
			t.Errorf("%s reaches (*api.Service).%s through %s", routeKey(rt.Route), hit, strings.Join(path, " → "))
		}
	}
}

// The checker is not blind: it sees a write reached through a helper.
func TestReachesCallSeesHelpers(t *testing.T) {
	funcs := uiFuncs(parsePackage(t, "."))
	if hit, _ := reachesCall(funcs, "UI.settingsSave", serviceWrites); hit != "SaveSettings" {
		t.Errorf("settingsSave reaches %q, want SaveSettings", hit)
	}
	if hit, _ := reachesCall(funcs, "UI.mintJoinToken", serviceWrites); hit != "MintJoinToken" {
		t.Errorf("mintJoinToken reaches %q, want MintJoinToken", hit)
	}
}

// Signed out, every route but the sign-in page and form refuses before
// its handler runs: a page or action answers 303 to /sign-in, htmx 401
// with HX-Redirect, with a missing or a bogus session cookie alike; and no
// audit entry is written.
func TestSignedOutSweep(t *testing.T) {
	f := newUIFixture(t)
	before := f.auditCount(t)
	for _, rt := range routes {
		key := routeKey(rt.Route)
		// Skipped by route, not by guard: a route marked public by
		// mistake must fail here.
		if key == "GET /sign-in" || key == "POST /sign-in" {
			continue
		}
		path := samplePath(rt.Pattern)
		for _, cookie := range []string{"", "bogus-session-cookie"} {
			for _, hx := range []bool{false, true} {
				c := newClient(t)
				var body *strings.Reader
				if rt.Method == http.MethodGet {
					body = strings.NewReader("")
				} else {
					body = strings.NewReader(url.Values{"csrf": {"x"}}.Encode())
				}
				req, err := http.NewRequest(rt.Method, f.hs.URL+path, body)
				if err != nil {
					t.Fatal(err)
				}
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Origin", f.origin())
				if cookie != "" {
					req.Header.Set("Cookie", session.CookieName+"="+cookie)
				}
				if hx {
					req.Header.Set("HX-Request", "true")
				}
				res, err := c.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				res.Body.Close()
				switch {
				case hx && (res.StatusCode != http.StatusUnauthorized || res.Header.Get("HX-Redirect") != "/sign-in"):
					t.Errorf("%s (htmx, cookie %q): status %d, HX-Redirect %q; want 401 to /sign-in",
						key, cookie, res.StatusCode, res.Header.Get("HX-Redirect"))
				case !hx && (res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/sign-in"):
					t.Errorf("%s (cookie %q): status %d, Location %q; want 303 to /sign-in",
						key, cookie, res.StatusCode, res.Header.Get("Location"))
				}
			}
		}
	}
	if n := f.auditCount(t) - before; n != 0 {
		t.Errorf("signed-out requests wrote %d audit entries", n)
	}
}

// Every exemption names a UI route, so a renamed route cannot leave a stale
// one behind.
func TestReadRouteExemptNamesRoutes(t *testing.T) {
	have := map[string]bool{}
	for _, rt := range routes {
		have[routeKey(rt.Route)] = true
	}
	for key := range readRouteExempt {
		if !have[key] {
			t.Errorf("readRouteExempt %s: not a UI route", key)
		}
		if _, dup := readRoutes[key]; dup {
			t.Errorf("readRouteExempt %s: also in readRoutes", key)
		}
	}
}
