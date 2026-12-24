package ui

import (
	"net/http"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The operator's Notifications page: the box's channels, where the box's
// own events go. It is the organisation's channel panel (notify.go) on the
// box's routes, each change one service call like its API route and CLI
// command (platform notify channels). The platform guard answers anyone
// but an operator 404, and every service method checks the operator flag
// again. A channel's URL is never shown again; a webhook's secret is shown
// once, in the answer to the post that makes or rotates it.

// boxChannelsBase is the box channels' path.
const boxChannelsBase = "/platform/notify/channels"

// platformNotifyPage is /platform/notify.
func (u *UI) platformNotifyPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.platformNotifyWith(w, r, q, http.StatusOK, notifyAnswer{})
}

// platformNotifyWith renders the page with an answer.
func (u *UI) platformNotifyWith(w http.ResponseWriter, r *http.Request, q *request, code int, ans notifyAnswer) {
	cs, err := u.svc.BoxChannels(r.Context(), q.actor)
	if err != nil && ans.secret == nil {
		internalError(w, err)
		return
	}
	p := pages.NotifyProps{Layout: u.platformShell(r, q, "Box notifications", "platform-notify"), CSRF: q.csrf(), Proved: u.proved(q),
		CanChannels: true, Services: notify.ChannelServices, ChannelBase: boxChannelsBase, ChannelNote: pages.BoxChannelNote,
		Notice: ans.notice, NewSecret: ans.secret, Test: ans.test}
	if err != nil {
		p.NotRead = notRead(r, err)
	}
	p.Channels, p.ChannelNames = channelRows(cs)
	render(w, r, code, pages.PlatformNotify(p))
}

// platformNotifyRefused answers a refused post: the page with its refusal.
func (u *UI) platformNotifyRefused(w http.ResponseWriter, r *http.Request, q *request, err error) {
	u.refused(w, r, q, secNotify, err, func(code int, n *pages.Notice) { u.platformNotifyWith(w, r, q, code, notifyAnswer{notice: n}) })
}

// platformCreateChannel adds a box channel from the form (service, name,
// url). The URL is never put back in the form; a webhook's secret is
// shown once.
func (u *UI) platformCreateChannel(w http.ResponseWriter, r *http.Request, q *request) {
	err := u.proveTypedOperator(r, q)
	var out api.ChannelCreated
	if err == nil {
		out, err = u.svc.CreateBoxChannel(r.Context(), q.actor, channelRequestForm(r))
	}
	if err != nil {
		u.platformNotifyRefused(w, r, q, err)
		return
	}
	u.platformNotifyWith(w, r, q, http.StatusOK, channelCreatedAnswer(w, out))
}

// platformUpdateChannel renames a box channel, replaces its URL (when one
// is typed), or turns it on or off.
func (u *UI) platformUpdateChannel(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	if err := u.svc.UpdateBoxChannel(r.Context(), q.actor, name, channelUpdateForm(r, name)); err != nil {
		u.platformNotifyRefused(w, r, q, err)
		return
	}
	redirect(w, r, "/platform/notify")
}

// platformDeleteChannel removes a box channel, after the box was ticked.
func (u *UI) platformDeleteChannel(w http.ResponseWriter, r *http.Request, q *request) {
	err := confirmed(r, "remove the channel")
	if err == nil {
		err = u.svc.DeleteBoxChannel(r.Context(), q.actor, r.PathValue("name"))
	}
	if err != nil {
		u.platformNotifyRefused(w, r, q, err)
		return
	}
	redirect(w, r, "/platform/notify")
}

// platformTestChannel sends a test message through a box channel and
// shows the provider's answer.
func (u *UI) platformTestChannel(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	res, err := u.svc.TestBoxChannel(r.Context(), q.actor, name)
	if err != nil {
		u.platformNotifyRefused(w, r, q, err)
		return
	}
	u.platformNotifyWith(w, r, q, http.StatusOK, testAnswer(name, res))
}

// platformRotateWebhookSecret replaces a box webhook's secret, after the
// box was ticked, and shows the new one once.
func (u *UI) platformRotateWebhookSecret(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	err := confirmed(r, "replace the signing secret")
	if err == nil {
		err = u.proveTypedOperator(r, q)
	}
	var secret string
	if err == nil {
		secret, err = u.svc.RotateBoxWebhookSecret(r.Context(), q.actor, name)
	}
	if err != nil {
		u.platformNotifyRefused(w, r, q, err)
		return
	}
	u.platformNotifyWith(w, r, q, http.StatusOK, rotatedAnswer(w, name, secret))
}
