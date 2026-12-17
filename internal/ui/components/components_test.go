package components

import (
	"bytes"
	"context"
	"io"
	"regexp"
	"strings"
	"testing"

	"github.com/a-h/templ"
)

// fakeAssets names every asset by a fixed path.
type fakeAssets struct{}

func (fakeAssets) Path(name string) string { return "/assets/" + name }

func renderString(t *testing.T, c templ.Component) string {
	t.Helper()
	var b bytes.Buffer
	if err := c.Render(context.Background(), &b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func TestBadgeHasIconAndWord(t *testing.T) {
	for _, tc := range []struct {
		kind  BadgeKind
		word  string
		class string
	}{
		{BadgeOK, "Running", "badge-ok"},
		{BadgeWarn, "On-box only", "badge-warn"},
		{BadgeErr, "Failed", "badge-err"},
		{BadgeAccent, "Deploying", "badge-accent"},
		{BadgeNeutral, "Stopped", "badge-neutral"},
	} {
		out := renderString(t, Badge(tc.kind, tc.word))
		if !strings.Contains(out, "<svg") {
			t.Errorf("%s badge has no icon: %s", tc.word, out)
		}
		if !strings.Contains(out, `aria-hidden="true"`) {
			t.Errorf("%s badge icon is not aria-hidden: %s", tc.word, out)
		}
		if !strings.Contains(out, ">"+tc.word+"<") {
			t.Errorf("%s badge lacks its word: %s", tc.word, out)
		}
		if !strings.Contains(out, tc.class) {
			t.Errorf("%s badge lacks class %s: %s", tc.word, tc.class, out)
		}
	}
}

var navLink = regexp.MustCompile(`<a [^>]*href="([^"]*)"[^>]*>`)

func layoutProps(active string) LayoutProps {
	return LayoutProps{
		Title: "Overview", Active: active, Org: "default", Node: "box",
		CSRF: "tok", Assets: fakeAssets{}, Version: "v0.1.0",
	}
}

func TestLayoutSidebar(t *testing.T) {
	want := []struct{ href, label, key string }{
		{"/", "Overview", "overview"},
		{"/apps", "Apps", "apps"},
		{"/backups", "Backups", "backups"},
		{"/logs", "Logs and metrics", "logs"},
		{"/secrets", "Secrets", "secrets"},
		{"/nodes", "Nodes", "nodes"},
		{"/dns", "DNS", "dns"},
		{"/settings", "Settings", "settings"},
		{"/notifications", "Notifications", "notify"},
		{"/audit", "Audit", "audit"},
		{"/members", "Members", "members"},
		{"/tokens", "Tokens", "tokens"},
		{"/approvals", "Approvals", "approvals"},
	}
	for _, active := range want {
		out := renderString(t, Layout(layoutProps(active.key)))
		start := strings.Index(out, "<nav")
		end := strings.Index(out, "</nav>")
		if start < 0 || end < start {
			t.Fatalf("no <nav> in the layout")
		}
		nav := out[start:end]
		links := navLink.FindAllStringSubmatch(nav, -1)
		if len(links) != len(want) {
			t.Fatalf("active %s: %d nav links, want %d", active.key, len(links), len(want))
		}
		pos := 0
		for i, w := range want {
			if links[i][1] != w.href {
				t.Errorf("nav link %d: href %q, want %q", i, links[i][1], w.href)
			}
			j := strings.Index(nav[pos:], w.label)
			if j < 0 {
				t.Errorf("nav item %q missing or out of order", w.label)
				continue
			}
			pos += j
			current := strings.Contains(links[i][0], `aria-current="page"`)
			if current != (w.key == active.key) {
				t.Errorf("active %s: %s aria-current=%v", active.key, w.href, current)
			}
		}
	}
}

// The organisation switcher shows only when the account has more than one
// organisation, marks the current one, and posts with the CSRF token.
func TestLayoutOrgSwitcher(t *testing.T) {
	p := layoutProps("overview")
	if out := renderString(t, Layout(p)); strings.Contains(out, "/org/switch") {
		t.Error("the switcher shows without organisations to choose from")
	}
	p.Orgs = []OrgChoice{{Slug: "default", Name: "Default", Current: true}}
	if out := renderString(t, Layout(p)); strings.Contains(out, "/org/switch") {
		t.Error("the switcher shows for a single organisation")
	}
	p.Orgs = append(p.Orgs, OrgChoice{Slug: "acme", Name: "Acme"})
	p.Account = "dana"
	out := renderString(t, Layout(p))
	for _, want := range []string{`action="/org/switch"`, `name="csrf" value="tok"`, `<option value="default" selected>Default</option>`,
		`<option value="acme">Acme</option>`, "Signed in as dana", `href="/account"`} {
		if !strings.Contains(out, want) {
			t.Errorf("layout lacks %q", want)
		}
	}
}

func TestLayoutTopBar(t *testing.T) {
	out := renderString(t, Layout(layoutProps("overview")))
	for _, s := range []string{
		"default", "box", // breadcrumb
		"data-live", ">Live<", // live indicator
		`action="/sign-out"`, `action="/sign-out-everywhere"`,
		`name="csrf" value="tok"`,
		`name="csrf-token" content="tok"`,
	} {
		if !strings.Contains(out, s) {
			t.Errorf("layout lacks %q", s)
		}
	}
}

// TestLayoutHasToasts keeps one place for messages in the layout, empty and
// announced: a failed request's message is put in it by app.js.
func TestLayoutHasToasts(t *testing.T) {
	out := renderString(t, Layout(layoutProps("overview")))
	if n := strings.Count(out, `id="toasts"`); n != 1 {
		t.Fatalf("%d elements with the id toasts, want 1", n)
	}
	tag := regexp.MustCompile(`<div id="toasts"[^>]*></div>`).FindString(out)
	for _, want := range []string{`role="status"`, `aria-live="polite"`, `aria-atomic="false"`} {
		if !strings.Contains(tag, want) {
			t.Errorf("the place for messages is not empty or lacks %s: %q", want, tag)
		}
	}
	for id, word := range map[string]string{"toast-err": ">Failed<", "toast-done": ">Done<"} {
		_, after, _ := strings.Cut(out, `<template id="`+id+`">`)
		message, _, ok := strings.Cut(after, "</template>")
		if !ok {
			t.Errorf("no template %s", id)
		}
		for _, want := range []string{"<svg", word, "data-toast-text", "data-dismiss", ">Dismiss<"} {
			if !strings.Contains(message, want) {
				t.Errorf("%s lacks %s: %s", id, want, message)
			}
		}
	}
}

var (
	scriptTag = regexp.MustCompile(`<script[^>]*>`)
	onAttr    = regexp.MustCompile(` on[a-z]+=`)
)

func TestNoInlineScriptOrStyle(t *testing.T) {
	everything := templ.ComponentFunc(func(ctx context.Context, w io.Writer) error {
		for _, c := range []templ.Component{
			Badge(BadgeOK, "Running"), Badge(BadgeWarn, "Warn"), Badge(BadgeErr, "Failed"),
			Badge(BadgeAccent, "Deploying"), Badge(BadgeNeutral, "Stopped"),
			Button(ButtonProps{Label: "Deploy", Kind: ButtonPrimary}),
			Button(ButtonProps{Label: "Open", Attrs: templ.Attributes{"data-open-dialog": "d"}}),
			LinkButton(ButtonDefault, "Apps", "/apps"),
			PostButton(ButtonDefault, "Run", "/x", "tok"),
			PageHeader("Overview", "1 node"),
			Panel(),
			Banner(BannerWarn, "On-box only", nil),
			Banner(BannerErr, "Deploy failed", Button(ButtonProps{Label: "View log"})),
			Table([]string{"App", "Status"}),
			SettingRow(SettingProps{Title: "Backup schedule", Help: "When.", Key: "backup.schedule", Default: "0 3 * * *"}),
			Empty("inbox", "Nothing here", "No apps yet."),
			CopyBox("copy-me"),
			Bar(41.5),
		} {
			if err := c.Render(ctx, w); err != nil {
				return err
			}
		}
		return nil
	})
	out := renderString(t, Layout(layoutProps("apps")))
	ctx := templ.WithChildren(context.Background(), everything)
	var b bytes.Buffer
	if err := Layout(layoutProps("apps")).Render(ctx, &b); err != nil {
		t.Fatal(err)
	}
	for _, page := range []string{out, b.String(), renderString(t, Document("Sign in", fakeAssets{}, ""))} {
		for _, tag := range scriptTag.FindAllString(page, -1) {
			if !strings.Contains(tag, " src=") {
				t.Errorf("inline script: %s", tag)
			}
		}
		if strings.Contains(page, " style=") {
			t.Error("a style= attribute")
		}
		if strings.Contains(page, "<style") {
			t.Error("a <style> element")
		}
		if m := onAttr.FindString(page); m != "" {
			t.Errorf("an inline handler %q", m)
		}
		if strings.Contains(page, "hx-on") {
			t.Error("an hx-on attribute")
		}
		if strings.Contains(page, "http://") || strings.Contains(page, "https://") {
			t.Error("an absolute URL (third-party origin or SVG namespace)")
		}
	}
	for _, s := range []string{"copy-me", `data-width="41.5"`, "badge-neutral", "banner-err", "<table"} {
		if !strings.Contains(b.String(), s) {
			t.Errorf("components render lacks %q", s)
		}
	}
}

func TestNavForPublicDropsTheBoxScreens(t *testing.T) {
	keys := func(items []NavItem) string {
		var s []string
		for _, it := range items {
			s = append(s, it.Key)
		}
		return strings.Join(s, ",")
	}
	if got := keys(NavFor(false)); got != keys(Nav) {
		t.Errorf("private nav = %s, want all of Nav", got)
	}
	got := keys(NavFor(true))
	for _, k := range []string{"nodes", "dns"} {
		if strings.Contains(got, k) {
			t.Errorf("public nav keeps %q: %s", k, got)
		}
	}
	for _, k := range []string{"overview", "apps", "backups", "members", "settings"} {
		if !strings.Contains(got, k) {
			t.Errorf("public nav lost %q: %s", k, got)
		}
	}
}

// Settings is offered on either listener to a session that reads
// settings, and to no other.
func TestSidebarSettingsFollowsSettingsRead(t *testing.T) {
	for _, public := range []bool{false, true} {
		if got := renderString(t, SidebarFor("overview", "", false, false, public, false, false, 0)); !strings.Contains(got, `href="/settings"`) {
			t.Errorf("public=%v, settings.read: no Settings in the sidebar", public)
		}
		if got := renderString(t, SidebarFor("overview", "", false, false, public, false, true, 0)); strings.Contains(got, `href="/settings"`) {
			t.Errorf("public=%v, no settings.read: Settings in the sidebar", public)
		}
	}
}

func TestSidebarFootClaimsNoReachability(t *testing.T) {
	for _, public := range []bool{false, true} {
		got := renderString(t, SidebarWith("overview", "v1.2.3", false, false, public))
		if !strings.Contains(got, "v1.2.3") || strings.Contains(strings.ToLower(got), "tailnet") {
			t.Errorf("public=%v: foot = %q", public, got)
		}
	}
	if got := renderString(t, SidebarWith("overview", "", false, false, true)); strings.Contains(strings.ToLower(got), "tailnet") {
		t.Errorf("no version: %q", got)
	}
}

// An app-scoped member's sidebar is their apps, their apps' notification
// rules, their tokens and their agents' approvals, on either listener.
func TestNavOfAppScoped(t *testing.T) {
	for _, public := range []bool{false, true} {
		var keys []string
		for _, it := range NavOf(public, true) {
			keys = append(keys, it.Key)
		}
		if got := strings.Join(keys, ","); got != "apps,notify,tokens,approvals" {
			t.Errorf("app-scoped nav (public %v) = %s, want apps,notify,tokens,approvals", public, got)
		}
	}
	if len(NavOf(false, false)) != len(Nav) {
		t.Error("NavOf(false, false) is not all of Nav")
	}
}

// TestAccountMenu keeps the menu that holds the theme switch named for what
// it is, with both ways to sign out named in full inside it.
func TestAccountMenu(t *testing.T) {
	out := renderString(t, Topbar(layoutProps("overview")))
	i := strings.Index(out, `class="seg"`)
	if i < 0 {
		t.Fatal("the top bar has no theme switch")
	}
	start := strings.LastIndex(out[:i], "<details")
	menu := out[start:]
	menu = menu[:strings.Index(menu, "</details>")]
	summary, items, _ := strings.Cut(menu, "</summary>")
	if !strings.Contains(summary, "<span>Account</span>") || strings.Contains(summary, "Sign out") {
		t.Errorf("the menu's button is not Account: %s", summary)
	}
	for _, want := range []string{">Sign out</button>", ">Sign out everywhere</button>"} {
		if !strings.Contains(items, want) {
			t.Errorf("the menu lacks %s", want)
		}
	}
}
