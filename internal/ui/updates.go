package ui

import (
	"log"
	"net/http"
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// The Updates page: what runs, the newest release the box saw and the newest
// patch of the running minor, the last attempt and the Upgrade buttons.
// Only the default org gets more than the running version: UpdateInfo
// answers the others nothing else.

// updateState is an upgrade state as a badge.
func updateState(state string) (components.BadgeKind, string) {
	switch state {
	case upgrade.StateRequested:
		return components.StatusRequested.Badge()
	case upgrade.StateFetching:
		return components.StatusDownloading.Badge()
	case upgrade.StateVerified:
		return components.StatusReleaseVerified.Badge()
	case upgrade.StateUpgrading:
		return components.StatusUpgrading.Badge()
	case upgrade.StateCompleted:
		return components.StatusDone.Badge()
	case upgrade.StateFailed:
		return components.StatusFailed.Badge()
	case upgrade.StateRolledBack:
		return components.StatusRolledBack.Badge()
	}
	return components.StatusUnknown.Badge()
}

// checkView is the last release check as the page shows it.
func checkView(c *api.UpdateCheck, operator bool) pages.CheckView {
	if c == nil {
		return pages.CheckView{}
	}
	var v pages.CheckView
	switch c.State {
	case api.UpdateCheckAsked:
		v = pages.CheckView{Kind: components.BadgeAccent, Word: "Requested", Line: "Waiting for the box to begin.", Active: true}
	case api.UpdateCheckRunning:
		v = pages.CheckView{Kind: components.BadgeAccent, Word: "Checking", Active: true}
		if !c.StartedAt.IsZero() {
			v.Line = "since " + when(c.StartedAt)
		}
	case api.UpdateCheckDone:
		v = pages.CheckView{Kind: components.BadgeOK, Word: "Finished", Line: when(c.EndedAt)}
	case api.UpdateCheckFailed:
		v = pages.CheckView{Kind: components.BadgeErr, Word: "Failed", Line: c.Message}
		if !c.EndedAt.IsZero() {
			v.Line = when(c.EndedAt) + ". " + c.Message
		}
	case api.UpdateCheckNotStarted:
		v = pages.CheckView{Kind: components.BadgeErr, Word: "Not started", Line: c.Message}
	default:
		v.Line = c.Message
	}
	if operator {
		v.ByHand = c.ByHand
		v.CanAsk = c.ByHand == "" && !v.Active
	}
	return v
}

// updateView is info as the page shows it.
func updateView(info *api.UpdateInfo, owner bool) pages.UpdateView {
	v := pages.UpdateView{Running: info.Running, AutoPatch: info.AutoPatch, AutoPaused: noBackticks(info.AutoPatchPaused), OldBackups: noBackticks(info.OldBackups), Owner: owner}
	if info.Latest != "" {
		v.Latest = info.Latest
		v.Checked = when(info.CheckedAt)
	}
	if info.Security != nil {
		s := securityView(info.Security, info.Running)
		v.Security = &s
		// Doubt must stand beside the time, also when the server's own
		// check is current: that one is not signed.
		v.Doubt = info.Security.CheckFailed && release.ValidVersion(info.Running)
		v.Never = info.CheckedAt.IsZero()
	}
	if info.LatestPatch != "" && info.LatestPatch != info.Latest {
		v.Patch, v.Minor = info.LatestPatch, semver.MajorMinor(info.LatestPatch)
	}
	if info.Pending != nil {
		v.Pending = info.Pending.Version
		if info.Stuck {
			v.StuckHint = "The box " + strings.TrimPrefix(api.UpdateStuckHint, "the box ") + "."
		}
	}
	if l := info.Last; l != nil {
		v.HasLast = true
		v.Kind, v.Word = updateState(l.State)
		v.From, v.To, v.Message, v.Backup = l.From, l.To, l.Message, l.Backup
	}
	// A waiting request is the current attempt, whatever the last status
	// says about an earlier one.
	if v.Pending != "" {
		v.HasLast = false
	}
	v.Active = v.Pending != "" || info.Last != nil && upgrade.IsRunningState(info.Last.State)
	// A completed upgrade to something newer than what runs: the box is
	// about to restart into it.
	restarting := info.Last != nil && info.Last.State == upgrade.StateCompleted &&
		release.ValidVersion(info.Last.To) && release.ValidVersion(info.Running) && semver.Compare(info.Last.To, info.Running) > 0
	if owner && !v.Active && !restarting && release.ValidVersion(info.Running) && release.ValidVersion(info.Latest) &&
		semver.Compare(info.Latest, info.Running) > 0 {
		v.Targets = append(v.Targets, info.Latest)
		if v.Patch != "" {
			v.Targets = append(v.Targets, v.Patch)
		}
		if info.Security != nil {
			v.Targets = fixesFirst(info.Security.Fixes, v.Targets)
		}
	}
	return v
}

// fixesFirst is targets with the versions that fix a known security problem
// before the others.
func fixesFirst(fixes []api.SecurityFix, targets []string) []string {
	var out []string
	for _, f := range fixes {
		if f.InstallVersion != "" && !slices.Contains(out, f.InstallVersion) {
			out = append(out, f.InstallVersion)
		}
	}
	for _, f := range fixes {
		if f.PatchVersion != "" && !slices.Contains(out, f.PatchVersion) {
			out = append(out, f.PatchVersion)
		}
	}
	for _, t := range targets {
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	return out
}

// updatesProps reads the page.
func (u *UI) updatesProps(r *http.Request, q *request) (pages.UpdatesProps, error) {
	info, err := u.svc.UpdateInfo(r.Context(), u.actor(q))
	if err != nil {
		return pages.UpdatesProps{}, err
	}
	v := updateView(info, u.svc.UpdatesOrg(q.sess.Org))
	v.Check = checkView(info.Check, u.actor(q).Operator)
	l := u.shell(r, q, "Updates", "settings")
	l.Security = u.bannerOf(info.Security, q.actor)
	return pages.UpdatesProps{Layout: l, CSRF: q.csrf(), View: v, Elsewhere: u.updatesWhere(r, q)}, nil
}

// updatesWhere says where the box's updates are to a session whose Settings
// has no Updates tab: on the private address, for the default organisation
// on the public one; in the default organisation, for an operator or a
// member of it whose session is in another. nil for anyone else, and where
// the tab is.
func (u *UI) updatesWhere(r *http.Request, q *request) *pages.UpdatesWhere {
	here := u.svc.UpdatesOrg(q.sess.Org)
	if api.IsPublic(r.Context()) {
		if here {
			return &pages.UpdatesWhere{Private: true}
		}
		return nil
	}
	if here {
		return nil
	}
	orgs, err := u.svc.AccountOrgs(r.Context(), q.sess.AccountID)
	if err != nil {
		log.Printf("sheerglassd: ui: the organisations of the session's account: %v", err)
	}
	for _, o := range orgs {
		if u.svc.UpdatesOrg(o.ID) {
			return &pages.UpdatesWhere{Slug: o.Slug, CSRF: q.csrf()}
		}
	}
	if q.actor.Operator {
		return &pages.UpdatesWhere{}
	}
	return nil
}

// updatesPage shows the Updates page.
func (u *UI) updatesPage(w http.ResponseWriter, r *http.Request, q *request) {
	p, err := u.updatesProps(r, q)
	if err != nil {
		internalError(w, err)
		return
	}
	render(w, r, http.StatusOK, pages.Updates(p))
}

// updatesStatus is the last attempt's fragment, polled while it runs.
func (u *UI) updatesStatus(w http.ResponseWriter, r *http.Request, q *request) {
	info, err := u.svc.UpdateInfo(r.Context(), u.actor(q))
	if err != nil {
		internalError(w, err)
		return
	}
	v := updateView(info, u.svc.UpdatesOrg(q.sess.Org))
	if isHTMX(r) && !v.Active {
		// The poll reached an end state: reload the page so the whole
		// panel (running, latest, button) is current, not only this block.
		w.Header().Set("HX-Refresh", "true")
	}
	render(w, r, http.StatusOK, pages.UpdateStatus(v))
}

// updatesUpgrade asks the box to install the release the form names. The
// service refuses what it must (not the default org, a request or upgrade
// already under way, a version that is not newer); the page then says why.
func (u *UI) updatesUpgrade(w http.ResponseWriter, r *http.Request, q *request) {
	u.updatesAnswer(w, r, q, u.svc.RequestUpdate(r.Context(), u.actor(q), formValue(r, "version")))
}

// updatesAskCheck asks the box to look for releases now.
func (u *UI) updatesAskCheck(w http.ResponseWriter, r *http.Request, q *request) {
	_, err := u.svc.RequestUpdateCheck(r.Context(), u.actor(q))
	u.updatesAnswer(w, r, q, err)
}

// updatesCheck is the last check's fragment, polled while one is under way.
func (u *UI) updatesCheck(w http.ResponseWriter, r *http.Request, q *request) {
	info, err := u.svc.UpdateInfo(r.Context(), u.actor(q))
	if err != nil {
		internalError(w, err)
		return
	}
	v := checkView(info.Check, u.actor(q).Operator)
	if isHTMX(r) && !v.Active {
		// It ended: the releases, the security panel and the button change too.
		w.Header().Set("HX-Refresh", "true")
	}
	render(w, r, http.StatusOK, pages.CheckStatus(v))
}

// updatesAnswer ends a post of the Updates page: the page again, with why
// when err is a refusal.
func (u *UI) updatesAnswer(w http.ResponseWriter, r *http.Request, q *request, err error) {
	if err != nil {
		code, _ := api.ErrorStatus(err)
		n := appNotice("update", err)
		if code == http.StatusInternalServerError {
			internalError(w, err)
			return
		}
		p, perr := u.updatesProps(r, q)
		if perr != nil {
			internalError(w, perr)
			return
		}
		p.Notice = &n
		render(w, r, code, pages.Updates(p))
		return
	}
	redirect(w, r, "/settings/updates")
}
