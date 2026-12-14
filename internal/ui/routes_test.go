package ui

import (
	"net/http"
	"net/url"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/astcheck"
	"github.com/TheSphynxoid/sheerglass/internal/ui/session"
)

// The structural guard over the route table: a new route cannot slip past
// the parity, CSRF, session and no-secrets checks unseen.

// readRouteExempt are GET routes the no-secrets sweep does not read, each
// with the reason. The others are in readRoutes.
var readRouteExempt = map[string]string{
	"GET /apps/{app}/runs/{id}/output": "run output is the command's own output, like logs; a run given secrets needs the secrets permission",
	// The consent pages are on the public entry only (publicOnly): the
	// sweep's private UI answers them 404. consent_test.go checks their
	// pages carry no credential.
	"GET /device":          "public entry only; consent_test.go checks the page carries no credential",
	"GET /oauth/authorize": "public entry only; consent_test.go checks the page carries no credential",
	"GET /approvals/{id}":  "needs a hold; approvals_test.go checks the page shows only the masked request",
}

// serviceReads are the *api.Service methods that change nothing: no row,
// no audit entry, no vault write. A GET handler may call only these. One
// exception, like ImportStatus's lazy expiry but stored: Runs, RunInfo and
// RunOutput mark lost runs failed (no audit entry) before they read.
var serviceReads = []string{
	"App", "AppContainerStates", "AppDomains", "Apps", "Audit", "Authenticate", "BackupNights", "Backups",
	"Checklist", "DataVolumes", "Deployment", "Deployments", "DNS", "Env", "IgnoredKeys", "ImportStatus", "Info",
	"ListSecrets", "Logs", "Members", "Roles", "Metrics", "MetricsSeries", "Nodes", "PlanDomainChange", "PlanMove", "ReportedContainers", "RunInfo", "RunOutput", "Runs", "SecretApps",
	"Admit",                                      // answers whether the session passes a route's check
	"AccountOrgs", "HasAccounts", "SessionActor", // a session's account: what it may switch to, whether any exists, what it acts as
	"PendingAuthorize", // checks an authorization request and shows who asks: stores nothing
	// The operator's reads. PlatformOrgs, Accounts and PlatformAudit write audit
	// entries (the operator's reads are recorded in the platform log), and a read
	// which only writes audit entries counts as a read.
	"PlatformOrgs", "Accounts", "PlatformAudit", "PendingInvites", "PlatformNodes", "PlatformHosts", "PlatformPS", "PS",
	"PublicHostnameReady", "SelfBackupTarget", "Setting", "Settings", "Status", "TelemetryOn", "TokenChoices", "Tokens", "Grants", "ApprovalState", "Approvals", "UpdateAvailable", "UpdateInfo", "UpdatesOrg", "VerifyAudit", "Zones",
}

// serviceWrites are the *api.Service methods that change state or write an
// audit entry (RevealSecret audits the reveal; PlanRedeploy audits a
// refused plan; CopyOut audits volume.read; JobTick queues and records
// scheduled runs). A GET handler must never reach one.
var serviceWrites = []string{
	"AuditRefusal", "CheckBackup", "ConfirmRecoveryKey", "Deploy", "DeleteDNS", "Import", "MintJoinToken", "PlanRedeploy", "RecomposeStale", "RenamePrefixes", "ResealAll", "RecordUpgrade",
	"RecordSelfBackup", "RequestUpdate", "AutoUpdate", "Redeploy", "ResetDomain", "ResetEnv", "RevealSecret", "RunBackup", "SaveSettings", "SetDomain", "SetEnv",
	"SetSecret", "SetBackupSecret", "SetPlatformSecret", "StartRun", "StopRun", "CopyOut", "RunJob", "JobTick", "SettleApps",
	"CreateOrg", "RenameOrg", "RenameApp", "MoveApp", "DeleteOrg", "SetMemberAccess", "RemoveMemberAccess", "RemoveMember", "CreateInvite", "CreatePlatformInvite",
	"CreateToken", "RevokeToken", "RevokeGrant", "LeaveOrg",
	"AcceptInvite", "ConfirmSignIn", "SignIn", // they audit, count failures and record TOTP steps
	"JoinOrg", // takes an invite and adds a membership
	"SetOperator", "UnlockAccount", "ResetTOTP",
	"GrantNode", "RevokeNodeGrant", // an operator's node grants: audited, and the node recomposed
	"AssignHost", "UnassignHost", // an operator's host assignments: audited in two logs
	"RotateTOTP", "ConfirmRotateTOTP", // the first returns the new seed, shown once
	// The OAuth protocol: each stores or uses a client, code or token.
	"RegisterClient", "StartDevice", "ExchangeCode", "PollDevice", "RefreshGrant", "RevokeOAuthToken", "SweepOAuth",
	// Consent: PendingCode counts wrong codes; the others approve or deny
	// a code and audit it.
	"PendingCode", "ConsentDevice", "ConsentCode",
	// Approvals: re-authentication counts failures and records the session's time; deciding changes a hold.
	"Reauthenticate", "ApproveHold", "DenyHold",
	// Fill-in requests: the person types the value, which goes to the vault;
	// the request route holds an agent's call.
	"FillSecret", "RequestSecretFill",
}

// publicRoutes are the routes a visitor without a session uses: signing in,
// accepting an invite, setting up an authenticator. A GET one is public, a
// POST one sameOrigin; every other route needs a session.
var publicRoutes = map[string]bool{
	"GET /sign-in": true, "POST /sign-in": true,
	"GET /invite": true, "GET /invite/{code}": true, "POST /invite": true,
	"GET /enrol": true, "POST /enrol": true,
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
// guard fits its method: a non-GET route is an action or a platform route
// (only POST /sign-in is sameOrigin), a GET route is a page, stream or
// platform route (only GET /sign-in is public). Each parity row's route is bound to the handler the row names.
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
			case rt.guard == page || rt.guard == stream || rt.guard == platform:
			case rt.guard == public && publicRoutes[key]:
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
		case rt.guard == action || rt.guard == platform:
		case rt.guard == sameOrigin && publicRoutes[key]:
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

// uiIndex indexes the ui package's functions and *UI methods. A hit is a
// selector on the service (onService), so a field that shares a method's
// name is no call (TestServiceOnlyInUISvc keeps that sound).
func uiIndex(t *testing.T) *astcheck.Index {
	t.Helper()
	ix := astcheck.NewIndex(parsePackage(t, "."), "UI")
	ix.HitOn = onService
	return ix
}

// GET handlers never reach a state-changing service method.
func TestGetHandlersOnlyRead(t *testing.T) {
	apiFiles := parsePackage(t, filepath.Join("..", "api"))
	// Every exported *api.Service method is classified, so a new one must
	// be put on a side.
	for _, m := range astcheck.ExportedMethods(apiFiles, "Service") {
		r, w := slices.Contains(serviceReads, m), slices.Contains(serviceWrites, m)
		if r == w {
			t.Errorf("(*api.Service).%s must be in exactly one of serviceReads and serviceWrites", m)
		}
	}
	ix := uiIndex(t)
	for _, rt := range routes {
		if rt.Method != http.MethodGet {
			continue
		}
		name := handlerName(rt.h)
		if hit, path := ix.Reaches("UI."+name, serviceWrites); hit != "" {
			t.Errorf("%s reaches (*api.Service).%s through %s", routeKey(rt.Route), hit, strings.Join(path, " → "))
		}
	}
}

// The checker is not blind: it sees a write reached through a helper.
func TestReachesCallSeesHelpers(t *testing.T) {
	ix := uiIndex(t)
	if hit, _ := ix.Reaches("UI.settingsSave", serviceWrites); hit != "SaveSettings" {
		t.Errorf("settingsSave reaches %q, want SaveSettings", hit)
	}
	if hit, _ := ix.Reaches("UI.mintJoinToken", serviceWrites); hit != "MintJoinToken" {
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
		if publicRoutes[key] || publicOnly[rt.Pattern] { // publicOnly: TestConsentPagesSignedOut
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
