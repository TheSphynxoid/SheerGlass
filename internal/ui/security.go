package ui

import (
	"context"
	"fmt"
	"log"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// Whether the running version has a known security problem: the banner on
// every page, and the panel on the Updates page and the platform's overview.

// security is the running version's state as a may see it: nil for anyone
// but an operator and a reader of the default organisation, and on the
// public listener.
func (u *UI) security(ctx context.Context, a api.Actor) *api.SecurityState {
	var st *api.SecurityState
	var err error
	if b, ok := u.boxReads(a); ok {
		st, err = b.security(ctx)
	} else if o, ok := u.orgReads(a); ok {
		st, err = o.security(ctx)
	}
	if err != nil {
		log.Printf("sheerglassd: ui: the security state: %v", err)
		return nil
	}
	return st
}

// securityBanner is the shell's banner for a, nil without a known problem.
func (u *UI) securityBanner(ctx context.Context, a api.Actor) *components.SecurityBanner {
	return u.bannerOf(u.security(ctx, a), a)
}

// bannerOf is the banner for a that says st. A page with the security panel
// makes its banner of the panel's own st: read a second time, st may have
// changed (an agent's poll came in), and the page would contradict itself.
func (u *UI) bannerOf(st *api.SecurityState, a api.Actor) *components.SecurityBanner {
	if st == nil {
		return nil
	}
	agents := st.AgentsShort()
	if len(st.Fixes) == 0 && agents == "" {
		return nil
	}
	b := &components.SecurityBanner{Href: "/platform#platform-update-h"}
	if o, ok := u.orgReads(a); ok && a.Org != "" && o.isDefault() {
		b.Href = "/settings/updates"
	}
	if len(st.Fixes) == 0 {
		b.Text = agents + " Agents follow the server by themselves, mostly within minutes. See what to do if one does not."
		return b
	}
	worst := st.Fixes[0]
	b.Text = "This server has a known security problem (" + worst.Severity + "): " + worst.TitleText() + ". "
	if n := len(st.Fixes); n > 1 {
		b.Text = fmt.Sprintf("This server has %d known security problems, the worst of them (%s): %s. ", n, worst.Severity, worst.TitleText())
	}
	next := worst.Short()
	for _, f := range st.Fixes[1:] {
		if f.Short() != next {
			next = "See what to do about each."
		}
	}
	b.Text += next
	if agents != "" {
		b.Text += " " + agents
	}
	return b
}

// noBackticks is a service text without the marks around its commands,
// which a page shows as they are.
func noBackticks(s string) string { return strings.ReplaceAll(s, "`", "") }

// securityView is st as the panel shows it.
func securityView(st *api.SecurityState, running string) pages.SecurityView {
	v := pages.SecurityView{Reason: noBackticks(st.Reason)}
	if st.CheckedAt != nil {
		v.Checked = when(*st.CheckedAt)
	}
	switch {
	case st.State == release.Affected.String():
		v.Kind, v.Word = components.BadgeErr, "Affected"
	case st.State == release.NotAffected.String():
		v.Kind, v.Word = components.BadgeOK, "No known problem"
	default:
		v.Kind, v.Word = components.BadgeWarn, "Not known"
	}
	for _, a := range st.Agents {
		v.Agents = append(v.Agents, noBackticks(a.Message))
	}
	for _, f := range st.Fixes {
		v.Problems = append(v.Problems, pages.SecurityProblem{ID: f.ID, Severity: f.Severity, Title: f.Title,
			Allows: f.Allows, Do: f.Do, Next: f.Says(running), Advisory: f.AdvisoryURL})
	}
	return v
}
