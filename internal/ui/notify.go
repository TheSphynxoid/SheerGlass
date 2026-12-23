package ui

import (
	"net/http"
	"slices"
	"strings"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/ui/pages"
)

// The Notifications page: the organisation's channels and rules, each
// change one service call like its API route and CLI command. A channel's
// URL is typed into the form and never shown again, on this page or any
// other; a webhook's signing secret is shown once, in the answer to the
// post that makes it (or rotates it). A test message's answer is shown as
// the provider gave it, redacted of the URL and secret.

const secNotify = "notify"

// notifyAnswer is what a post's answer shows besides the page.
type notifyAnswer struct {
	notice *pages.Notice
	secret *pages.NewWebhookSecret
	test   *pages.ChannelTestRow
}

// notifyPage shows the channels and rules.
func (u *UI) notifyPage(w http.ResponseWriter, r *http.Request, q *request) {
	u.notifyPageWith(w, r, q, http.StatusOK, notifyAnswer{})
}

// notifyPageWith renders the page with an answer.
func (u *UI) notifyPageWith(w http.ResponseWriter, r *http.Request, q *request, code int, ans notifyAnswer) {
	cs, err := u.svc.NotifyChannels(r.Context(), q.actor)
	var rs []api.RuleView
	if err == nil {
		rs, err = u.svc.NotifyRules(r.Context(), q.actor)
	}
	var apps []api.AppSummary
	if err == nil {
		apps, err = u.svc.Apps(r.Context(), q.actor)
	}
	if err != nil {
		if ans.secret == nil {
			internalError(w, err)
			return
		}
		render(w, r, code, pages.Notify(pages.NotifyProps{Layout: u.shell(r, q, "Notifications", "notify"), CSRF: q.csrf(), Proved: u.proved(q),
			Notice: ans.notice, NewSecret: ans.secret, NotRead: notRead(r, err)}))
		return
	}
	p := pages.NotifyProps{Layout: u.shell(r, q, "Notifications", "notify"), CSRF: q.csrf(), Proved: u.proved(q),
		CanChannels: q.actor.Holds(authz.NotifyManage), Services: notify.ChannelServices,
		Severities: []string{string(notify.Critical), string(notify.Warning), string(notify.Info)},
		Roles:      []string{string(api.RoleOwner), string(api.RoleAdmin), string(api.RoleDeployer), string(api.RoleViewer)},
		Notice:     ans.notice, NewSecret: ans.secret, Test: ans.test}
	// Rules may be changed by whoever holds notify.manage: on the
	// organisation, any rule; on some apps, rules limited to those apps.
	// The form offers the apps the session manages, and a rule's dialogs
	// only when the session may change it.
	for _, k := range notify.Kinds() {
		p.Kinds = append(p.Kinds, string(k))
	}
	for _, a := range apps {
		if p.CanChannels || u.svc.Admit(r.Context(), q.actor, api.Check{Perm: authz.NotifyManage, Kind: api.CheckApp}, a.Name) == nil {
			p.Apps = append(p.Apps, a.Name)
		}
	}
	p.CanRules = p.CanChannels || len(p.Apps) > 0
	p.Channels, p.ChannelNames = channelRows(cs)
	for _, rl := range rs {
		change := p.CanChannels || len(rl.Apps) > 0
		for _, a := range rl.Apps {
			change = change && slices.Contains(p.Apps, a)
		}
		p.Rules = append(p.Rules, pages.RuleRow{Name: rl.Name, Kinds: rl.Kinds, Severities: rl.Severities, Apps: rl.Apps,
			Roles: rl.Roles, Channels: rl.Channels, Email: rl.Email, Enabled: rl.Enabled, CanChange: change})
	}
	render(w, r, code, pages.Notify(p))
}

// channelRows are the channels' rows and names, for a channels panel.
func channelRows(cs []api.ChannelView) ([]pages.ChannelRow, []string) {
	var rows []pages.ChannelRow
	var names []string
	for _, c := range cs {
		state := "On"
		if !c.Enabled {
			state = "Off"
			if c.DisabledReason != "" {
				state = "Off: " + c.DisabledReason
			}
		}
		rows = append(rows, pages.ChannelRow{Name: c.Name, Service: c.Service, Display: c.Display, State: state,
			Enabled: c.Enabled, Webhook: c.Service == notify.KindWebhook, CreatedBy: c.CreatedBy, Created: stamp(c.CreatedAt, "")})
		names = append(names, c.Name)
	}
	return rows, names
}

// channelRequestForm is a new channel's form (service, name, url).
func channelRequestForm(r *http.Request) api.ChannelRequest {
	return api.ChannelRequest{Name: formValue(r, "name"), Service: formValue(r, "service"), URL: strings.TrimSpace(r.PostFormValue("url"))}
}

// channelUpdateForm is a channel's change form for the channel called
// name: a new name, a URL (when one is typed), enabled (on or off).
func channelUpdateForm(r *http.Request, name string) api.ChannelUpdate {
	var req api.ChannelUpdate
	if n := formValue(r, "rename"); n != "" && n != name {
		req.Name = &n
	}
	if v := strings.TrimSpace(r.PostFormValue("url")); v != "" {
		req.URL = &v
	}
	switch formValue(r, "enabled") {
	case "on":
		on := true
		req.Enabled = &on
	case "off":
		off := false
		req.Enabled = &off
	}
	return req
}

// channelCreatedAnswer is the answer to a new channel: its note, and a
// webhook's secret, once (the answer is then uncached).
func channelCreatedAnswer(w http.ResponseWriter, out api.ChannelCreated) notifyAnswer {
	ans := notifyAnswer{notice: notifyNote("Added the channel " + out.Channel.Name + " (" + out.Channel.Display + ").")}
	if out.WebhookSecret != "" {
		ans.secret = &pages.NewWebhookSecret{Name: out.Channel.Name, Secret: out.WebhookSecret}
		w.Header().Set("Cache-Control", "no-store")
	}
	return ans
}

// rotatedAnswer is the answer to a replaced webhook secret, shown once.
func rotatedAnswer(w http.ResponseWriter, name, secret string) notifyAnswer {
	w.Header().Set("Cache-Control", "no-store")
	return notifyAnswer{notice: notifyNote("Replaced the signing secret of " + name + "."),
		secret: &pages.NewWebhookSecret{Name: name, Secret: secret}}
}

// testAnswer is the answer to a test message: the provider's answer.
func testAnswer(name string, res api.ChannelTestResult) notifyAnswer {
	return notifyAnswer{test: &pages.ChannelTestRow{Name: name, OK: res.OK, Status: res.Status, Answer: res.Answer}}
}

// notifyRefused answers a refused post: the page with its refusal.
func (u *UI) notifyRefused(w http.ResponseWriter, r *http.Request, q *request, err error) {
	u.refused(w, r, q, secNotify, err, func(code int, n *pages.Notice) { u.notifyPageWith(w, r, q, code, notifyAnswer{notice: n}) })
}

func notifyNote(msg string) *pages.Notice { return &pages.Notice{Section: secNotify, Message: msg} }

// confirmed refuses a post whose confirmation box was not ticked.
func confirmed(r *http.Request, what string) error {
	if formValue(r, "confirm") != "yes" {
		return &api.ServiceError{Kind: api.KindInvalid, Message: "Tick the confirmation to " + what + ". Nothing was changed."}
	}
	return nil
}

// createChannel adds a channel from the form (service, name, url). The URL
// is never put back in the form; a webhook's secret is shown once.
func (u *UI) createChannel(w http.ResponseWriter, r *http.Request, q *request) {
	err := u.proveTyped(r, q)
	var out api.ChannelCreated
	if err == nil {
		out, err = u.svc.CreateChannel(r.Context(), u.actor(q), channelRequestForm(r))
	}
	if err != nil {
		u.notifyRefused(w, r, q, err)
		return
	}
	u.notifyPageWith(w, r, q, http.StatusOK, channelCreatedAnswer(w, out))
}

// updateChannel renames a channel, replaces its URL (when one is typed),
// or turns it on or off (enabled: on or off).
func (u *UI) updateChannel(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	if err := u.svc.UpdateChannel(r.Context(), u.actor(q), name, channelUpdateForm(r, name)); err != nil {
		u.notifyRefused(w, r, q, err)
		return
	}
	redirect(w, r, "/notify")
}

// deleteChannel removes a channel, after the box was ticked.
func (u *UI) deleteChannel(w http.ResponseWriter, r *http.Request, q *request) {
	err := confirmed(r, "remove the channel")
	if err == nil {
		err = u.svc.DeleteChannel(r.Context(), u.actor(q), r.PathValue("name"))
	}
	if err != nil {
		u.notifyRefused(w, r, q, err)
		return
	}
	redirect(w, r, "/notify")
}

// testChannel sends a test message and shows the provider's answer.
func (u *UI) testChannel(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	res, err := u.svc.TestChannel(r.Context(), u.actor(q), name)
	if err != nil {
		u.notifyRefused(w, r, q, err)
		return
	}
	u.notifyPageWith(w, r, q, http.StatusOK, testAnswer(name, res))
}

// rotateWebhookSecret replaces a webhook's secret, after the box was
// ticked, and shows the new one once.
func (u *UI) rotateWebhookSecret(w http.ResponseWriter, r *http.Request, q *request) {
	name := r.PathValue("name")
	err := confirmed(r, "replace the signing secret")
	if err == nil {
		err = u.proveTyped(r, q)
	}
	var secret string
	if err == nil {
		secret, err = u.svc.RotateWebhookSecret(r.Context(), u.actor(q), name)
	}
	if err != nil {
		u.notifyRefused(w, r, q, err)
		return
	}
	u.notifyPageWith(w, r, q, http.StatusOK, rotatedAnswer(w, name, secret))
}

// ruleRequest is a rule form: one checkbox per kind, severity, app, role
// and channel ticked; email and enabled.
func ruleRequest(r *http.Request) api.RuleRequest {
	_ = r.ParseForm()
	on := formValue(r, "enabled") == "yes"
	return api.RuleRequest{Kinds: r.PostForm["kind"], Severities: r.PostForm["severity"], Apps: r.PostForm["app"],
		Roles: r.PostForm["role"], Channels: r.PostForm["channel"], Email: formValue(r, "email") == "yes", Enabled: &on}
}

// createRule sets the rule the form names.
func (u *UI) createRule(w http.ResponseWriter, r *http.Request, q *request) {
	_, err := u.svc.SaveRule(r.Context(), u.actor(q), formValue(r, "name"), ruleRequest(r))
	u.ruleAnswer(w, r, q, err)
}

// saveRule sets the rule the path names, whole, from the form.
func (u *UI) saveRule(w http.ResponseWriter, r *http.Request, q *request) {
	_, err := u.svc.SaveRule(r.Context(), u.actor(q), r.PathValue("name"), ruleRequest(r))
	u.ruleAnswer(w, r, q, err)
}

// ruleAnswer answers a rule's change: back to the page, or its refusal.
func (u *UI) ruleAnswer(w http.ResponseWriter, r *http.Request, q *request, err error) {
	if err != nil {
		u.notifyRefused(w, r, q, err)
		return
	}
	redirect(w, r, "/notify")
}

// deleteRule removes a rule, after the box was ticked.
func (u *UI) deleteRule(w http.ResponseWriter, r *http.Request, q *request) {
	err := confirmed(r, "remove the rule")
	if err == nil {
		err = u.svc.DeleteRule(r.Context(), u.actor(q), r.PathValue("name"))
	}
	if err != nil {
		u.notifyRefused(w, r, q, err)
		return
	}
	redirect(w, r, "/notify")
}
