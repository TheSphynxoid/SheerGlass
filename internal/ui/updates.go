package ui

import (
	"net/http"
	"strings"
	"time"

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

// updateView is info as the page shows it.
func updateView(info *api.UpdateInfo, owner bool, now time.Time) pages.UpdateView {
	v := pages.UpdateView{Running: info.Running, AutoPatch: info.AutoPatch, Owner: owner}
	if info.Latest != "" {
		v.Latest = info.Latest
		v.Checked = when(info.CheckedAt)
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
	v.Active = v.Pending != "" || upgrade.Running(info.Last, now)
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
	}
	return v
}

// updatesProps reads the page.
func (u *UI) updatesProps(r *http.Request, q *request) (pages.UpdatesProps, error) {
	info, err := u.svc.UpdateInfo(r.Context(), q.sess.Org)
	if err != nil {
		return pages.UpdatesProps{}, err
	}
	return pages.UpdatesProps{Layout: u.shell(r, q, "Updates", "settings"), CSRF: q.csrf(), View: updateView(info, u.svc.UpdatesOrg(q.sess.Org), time.Now())}, nil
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
	info, err := u.svc.UpdateInfo(r.Context(), q.sess.Org)
	if err != nil {
		internalError(w, err)
		return
	}
	v := updateView(info, u.svc.UpdatesOrg(q.sess.Org), time.Now())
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
	version := formValue(r, "version")
	if err := u.svc.RequestUpdate(r.Context(), u.actor(q), version); err != nil {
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
