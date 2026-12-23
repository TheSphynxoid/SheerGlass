package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An organisation's notification channels. A channel's URL, and a
// webhook's signing secret, are in the vault under the pseudo-app _notify
// (which checkApp refuses, so no secrets route reaches it), never in its
// row: every answer, error, log line and audit entry shows only its name,
// service and redacted host (Display). The webhook secret is shown once,
// when it is made.

// notifyVaultApp is the vault's pseudo-app of channel secrets.
const notifyVaultApp = "_notify"

// channelURLName is the vault name of channel id's URL; channelSigningName
// its webhook secret's. Ids are hex, so the names are the vault's form.
func channelURLName(id string) string     { return "CHANNEL_" + strings.ToUpper(id) }
func channelSigningName(id string) string { return channelURLName(id) + "_SECRET" }

// maxChannels is how many channels an organisation may have, and (apart
// from them) the box: each costs the worker a send per event, so the cap
// keeps one organisation from taking the pass from the others.
const maxChannels = 20

// testSends is how many test messages an organisation's channels (and,
// apart, the box's) send within testSendsFor: a test connects to a server
// the caller chose, and waits for it.
const (
	testSends    = 10
	testSendsFor = 10 * time.Minute
)

// notifyNameRe is a channel's or a rule's name: letters, digits, spaces,
// dots, dashes and underscores, starting and ending with no space.
var notifyNameRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9 ._-]{0,62}[A-Za-z0-9._-])?$`)

func checkNotifyName(what, name string) error {
	if !notifyNameRe.MatchString(name) {
		return serviceErr(KindInvalid, "a %s's name is 1 to 64 letters, digits, spaces, dots, dashes or underscores, starting with a letter or digit", what)
	}
	return nil
}

// newNotifyID is a new channel's or rule's id.
func newNotifyID() (string, error) {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// newWebhookSecret is a webhook's signing secret: 32 random bytes,
// base64url without padding (43 characters).
func newWebhookSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// errWebhookByAgent refuses an agent the one channel write that mints a
// credential: a webhook's secret.
var errWebhookByAgent = serviceErr(KindForbidden, "forbidden: agents cannot mint a webhook secret; ask the person to do it")

func channelView(c store.NotifyChannel) ChannelView {
	return ChannelView{Name: c.Name, Service: c.Service, Display: c.Display, Enabled: c.Enabled,
		DisabledReason: c.DisabledReason, CreatedBy: c.CreatedBy, CreatedAt: c.CreatedAt}
}

// channelKind is the Target kind of a channel of service.
func channelKind(service string) string {
	if service == notify.KindWebhook {
		return notify.KindWebhook
	}
	return notify.KindShoutrrr
}

// channelByName is the channel called name of sc's organisation: of its
// own channels, or of the box's (box); KindNotFound when there is none.
// The two sets are apart: a box channel is never found among the
// organisation's, nor one of the organisation's among the box's.
func channelByName(ctx context.Context, sc *store.Scoped, box bool, name string) (store.NotifyChannel, error) {
	c, err := sc.NotifyChannelByName(ctx, box, name)
	if errors.Is(err, store.ErrNotFound) {
		return c, serviceErr(KindNotFound, "no channel named %q", name)
	}
	return c, err
}

// channelSet is the channels a write acts on: an organisation's own, or
// (box) the box's, which are the operators' and kept in the default
// organisation. sc is a handle on every app of org: the caller's (an
// organisation's channel) or systemScope's, the caller listed in
// systemScopeCallers.
type channelSet struct {
	sc  *store.Scoped
	org string
	box bool
}

// channelTx runs fn in one transaction on cs's organisation, with the
// context fn's writes use. record appends fn's audit entry in that
// transaction: an organisation's channel is audited in its log as
// notify.<action>, a box channel in the platform log as
// platform.notify_<action>, the vault's secret.* entries of its URL and
// secret with it (an organisation's log never shows the operators'
// channels).
func (s *Service) channelTx(ctx context.Context, cs channelSet, a Actor,
	fn func(ctx context.Context, tx *store.Scoped, record func(action, target string, data map[string]any) error) error) error {
	if !cs.box {
		return cs.sc.Tx(ctx, func(tx *store.Scoped) error {
			return fn(ctx, tx, func(action, target string, data map[string]any) error {
				return s.auditNotify(ctx, tx, a, "", "notify."+action, target, data)
			})
		})
	}
	return s.st.Tx(ctx, func(st *store.Store) error {
		// The vault's own entries of the channel's URL and secret go to the
		// platform log too, in this transaction: the default organisation's
		// log shows no trace of a box channel.
		plog := s.log.In(st)
		ctx := secrets.AuditTo(ctx, plog, platformOrg)
		return fn(ctx, cs.sc.In(st), func(action, target string, data map[string]any) error {
			_, err := plog.Append(ctx, audit.Entry{OrgID: platformOrg, Actor: a.Name, Action: "platform.notify_" + action,
				Target: target, Data: data})
			return err
		})
	})
}

// validateChannelURL checks a channel's URL for service, as it is saved,
// and returns its display. A Shoutrrr URL must be one of service's. The
// refusal is the egress's (naming the host only) or fixed text.
func (s *Service) validateChannelURL(ctx context.Context, org, service, rawURL string) (string, error) {
	if strings.TrimSpace(rawURL) == "" {
		return "", serviceErr(KindInvalid, "the channel's URL is empty")
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return "", err
	}
	got, display, err := notify.ValidateTarget(ctx, s.notifyEgress(snap), notify.Target{Kind: channelKind(service), URL: rawURL})
	if err != nil {
		return "", serviceErr(KindInvalid, "%v", err)
	}
	if got != service {
		return "", serviceErr(KindInvalid, "the URL is a %s URL, not a %s one", got, service)
	}
	return display, nil
}

// auditNotify appends a notification entry through tx: about app (a
// rule limited to apps, written through an app-scoped handle, names its
// first), or the organisation's ("").
func (s *Service) auditNotify(ctx context.Context, tx *store.Scoped, a Actor, app, action, target string, data map[string]any) error {
	_, err := s.log.With(tx).Append(ctx, audit.Entry{OrgID: tx.Org(), Actor: a.Name, App: app, Action: action, Target: target, Data: data})
	return err
}

// NotifyChannels lists the organisation's channels, by name: their
// service and redacted host, never a URL or secret. The box's channels
// are not among them, in the default organisation either.
func (s *Service) NotifyChannels(ctx context.Context, a Actor) ([]ChannelView, error) {
	sc, err := s.scope(ctx, a, authz.NotifyRead)
	if err != nil {
		return nil, err
	}
	cs, err := sc.NotifyChannels(ctx, false)
	if err != nil {
		return nil, err
	}
	// Who made a channel is a member's name: shown only to a principal who
	// reaches every app, as an app-scoped member is never shown the
	// organisation's members.
	all := sc.AppSet().All
	out := make([]ChannelView, 0, len(cs))
	for _, c := range cs {
		v := channelView(c)
		if !all {
			v.CreatedBy = ""
		}
		out = append(out, v)
	}
	return out, nil
}

// CreateChannel adds a channel. Its URL is checked (a private host is
// refused unless an operator allowed it) and kept in the vault. A
// webhook gets a new signing secret, returned here once; an agent may
// not make one.
func (s *Service) CreateChannel(ctx context.Context, a Actor, req ChannelRequest) (ChannelCreated, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.NotifyManage); err != nil {
		return ChannelCreated{}, err
	}
	return s.createChannel(ctx, a, channelSet{sc: s.systemScope(a.Org), org: a.Org}, req)
}

// checkNewChannel refuses a new channel for its name or service, and
// checkChannelUpdate a change of one that changes nothing or gives it a name
// it can't have. The URL is validateChannelURL's.
func checkNewChannel(req ChannelRequest) error {
	if err := checkNotifyName("channel", req.Name); err != nil {
		return err
	}
	if req.Service == "" || !slices.Contains(notify.ChannelServices, req.Service) {
		return serviceErr(KindInvalid, "a channel's service is one of %s", strings.Join(notify.ChannelServices, ", "))
	}
	return nil
}

func checkChannelUpdate(req ChannelUpdate) error {
	if req.Name == nil && req.URL == nil && req.Enabled == nil {
		return serviceErr(KindInvalid, "nothing to change: give a new name, a URL, or enabled")
	}
	if req.Name != nil {
		return checkNotifyName("channel", *req.Name)
	}
	return nil
}

// createChannel adds a channel to cs.
func (s *Service) createChannel(ctx context.Context, a Actor, cs channelSet, req ChannelRequest) (ChannelCreated, error) {
	if err := checkNewChannel(req); err != nil {
		return ChannelCreated{}, err
	}
	webhook := req.Service == notify.KindWebhook
	if webhook && a.IsAgent() {
		return ChannelCreated{}, errWebhookByAgent
	}
	if webhook {
		// It mints a credential, shown here once (needProof).
		if err := s.needProof(ctx, a); err != nil {
			return ChannelCreated{}, err
		}
	}
	display, err := s.validateChannelURL(ctx, cs.org, req.Service, req.URL)
	if err != nil {
		return ChannelCreated{}, err
	}
	id, err := newNotifyID()
	if err != nil {
		return ChannelCreated{}, err
	}
	var secret string
	if webhook {
		if secret, err = newWebhookSecret(); err != nil {
			return ChannelCreated{}, err
		}
	}
	c := store.NotifyChannel{ID: id, Name: req.Name, Box: cs.box, Kind: channelKind(req.Service), Service: req.Service, Display: display,
		Enabled: true, CreatedBy: a.Name, CreatedAt: s.now()}
	err = s.channelTx(ctx, cs, a, func(ctx context.Context, tx *store.Scoped, record func(string, string, map[string]any) error) error {
		have, err := tx.NotifyChannels(ctx, cs.box)
		if err != nil {
			return err
		}
		if len(have) >= maxChannels {
			whose := "the organisation"
			if cs.box {
				whose = "the box"
			}
			return serviceErr(KindConflict, "%s has %d channels, the most it may have: remove one first", whose, maxChannels)
		}
		if err := tx.PutNotifyChannel(ctx, c); err != nil {
			return err
		}
		if err := s.vault.Set(ctx, tx, notifyVaultApp, channelURLName(id), req.URL, a.Name); err != nil {
			return err
		}
		if webhook {
			if err := s.vault.Set(ctx, tx, notifyVaultApp, channelSigningName(id), secret, a.Name); err != nil {
				return err
			}
		}
		return record("channel_add", c.Name, map[string]any{"name": c.Name, "service": c.Service})
	})
	if errors.Is(err, store.ErrExists) {
		return ChannelCreated{}, serviceErr(KindConflict, "a channel named %q exists", req.Name)
	}
	if err != nil {
		return ChannelCreated{}, err
	}
	return ChannelCreated{Channel: channelView(c), WebhookSecret: secret}, nil
}

// UpdateChannel renames a channel, replaces its URL (of the same
// service), or turns it on or off. Turning it on clears its failures and
// the reason SheerGlass turned it off; turning it off drops the messages
// waiting to go through it, so none comes out when it is turned on later.
func (s *Service) UpdateChannel(ctx context.Context, a Actor, name string, req ChannelUpdate) error {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.NotifyManage); err != nil {
		return err
	}
	return s.updateChannel(ctx, a, channelSet{sc: s.systemScope(a.Org), org: a.Org}, name, req)
}

// updateChannel changes cs's channel called name.
func (s *Service) updateChannel(ctx context.Context, a Actor, cs channelSet, name string, req ChannelUpdate) error {
	if err := checkChannelUpdate(req); err != nil {
		return err
	}
	cur, err := channelByName(ctx, cs.sc, cs.box, name)
	if err != nil {
		return err
	}
	display := ""
	if req.URL != nil {
		if display, err = s.validateChannelURL(ctx, cs.org, cur.Service, *req.URL); err != nil {
			return err
		}
	}
	data := map[string]any{"name": cur.Name, "service": cur.Service}
	err = s.channelTx(ctx, cs, a, func(ctx context.Context, tx *store.Scoped, record func(string, string, map[string]any) error) error {
		c, err := channelByName(ctx, tx, cs.box, name)
		if err != nil {
			return err
		}
		if c.ID != cur.ID {
			// Removed and made again since its URL was checked above.
			return serviceErrCode(KindConflict, CodeRetry, "the channel %q changed meanwhile; try again", name)
		}
		if req.Name != nil && *req.Name != c.Name {
			data["renamed_to"] = *req.Name
			c.Name = *req.Name
		}
		if req.URL != nil {
			c.Display = display
			data["url_changed"] = true
			if err := s.vault.Set(ctx, tx, notifyVaultApp, channelURLName(c.ID), *req.URL, a.Name); err != nil {
				return err
			}
		}
		if req.Enabled != nil {
			c.Enabled = *req.Enabled
			if c.Enabled {
				c.ConfigFailures, c.DisabledReason = 0, ""
			} else if err := tx.DropDeliveries(ctx, c.ID, channelOff); err != nil {
				return err
			}
			data["enabled"] = c.Enabled
		}
		if err := tx.PutNotifyChannel(ctx, c); err != nil {
			return err
		}
		return record("channel_change", cur.Name, data)
	})
	if errors.Is(err, store.ErrExists) {
		return serviceErr(KindConflict, "a channel named %q exists", *req.Name)
	}
	return err
}

// DeleteChannel removes a channel and its secrets. A channel a rule sends
// to is refused: take it out of the rules first.
func (s *Service) DeleteChannel(ctx context.Context, a Actor, name string) error {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.NotifyManage); err != nil {
		return err
	}
	sc, err := s.scope(ctx, a, authz.NotifyManage)
	if err != nil {
		return err
	}
	return s.deleteChannel(ctx, a, channelSet{sc: sc, org: a.Org}, name)
}

// deleteChannel removes cs's channel called name and its secrets. No rule
// sends to a box channel (every box event goes to every box channel), so
// only an organisation's channel is checked against the rules.
func (s *Service) deleteChannel(ctx context.Context, a Actor, cs channelSet, name string) error {
	return s.channelTx(ctx, cs, a, func(ctx context.Context, tx *store.Scoped, record func(string, string, map[string]any) error) error {
		c, err := channelByName(ctx, tx, cs.box, name)
		if err != nil {
			return err
		}
		if !cs.box {
			rules, err := tx.NotifyRules(ctx)
			if err != nil {
				return err
			}
			var users []string
			for _, r := range rules {
				if slices.Contains(r.Channels, c.ID) {
					users = append(users, r.Name)
				}
			}
			if len(users) > 0 {
				return serviceErr(KindConflict, "channel %q is used by the rules %s: take it out of them first", c.Name, strings.Join(users, ", "))
			}
		}
		if err := tx.DeleteNotifyChannel(ctx, c.ID); err != nil {
			return err
		}
		for _, n := range []string{channelURLName(c.ID), channelSigningName(c.ID)} {
			if _, err := s.vault.Delete(ctx, tx, notifyVaultApp, n, a.Name); err != nil {
				return err
			}
		}
		return record("channel_remove", c.Name, map[string]any{"name": c.Name, "service": c.Service})
	})
}

// RotateWebhookSecret replaces a webhook channel's signing secret and
// returns the new one, once. Never an agent's: it mints a credential.
func (s *Service) RotateWebhookSecret(ctx context.Context, a Actor, name string) (string, error) {
	if err := refuseAgent(a, "RotateWebhookSecret"); err != nil {
		return "", err
	}
	ctx = a.with(ctx)
	if err := needPerm(a, authz.NotifyManage); err != nil {
		return "", err
	}
	return s.rotateWebhookSecret(ctx, a, channelSet{sc: s.systemScope(a.Org), org: a.Org}, name)
}

// rotateWebhookSecret replaces the signing secret of cs's webhook called
// name.
func (s *Service) rotateWebhookSecret(ctx context.Context, a Actor, cs channelSet, name string) (string, error) {
	// It mints a credential, shown here once (needProof).
	if err := s.needProof(ctx, a); err != nil {
		return "", err
	}
	secret, err := newWebhookSecret()
	if err != nil {
		return "", err
	}
	err = s.channelTx(ctx, cs, a, func(ctx context.Context, tx *store.Scoped, record func(string, string, map[string]any) error) error {
		c, err := channelByName(ctx, tx, cs.box, name)
		if err != nil {
			return err
		}
		if c.Kind != notify.KindWebhook {
			return serviceErr(KindInvalid, "channel %q is a %s channel, not a webhook: it has no secret", c.Name, c.Service)
		}
		if err := s.vault.Set(ctx, tx, notifyVaultApp, channelSigningName(c.ID), secret, a.Name); err != nil {
			return err
		}
		return record("channel_secret", c.Name, map[string]any{"name": c.Name, "service": c.Service})
	})
	if err != nil {
		return "", err
	}
	return secret, nil
}

// testChannelTitle is a test message's title.
const testChannelTitle = "Test notification from SheerGlass"

// TestChannel sends a test message through a channel, on or off, and
// answers the provider's answer, redacted of the channel's URL and secret.
// An organisation sends testSends of them within testSendsFor at most.
func (s *Service) TestChannel(ctx context.Context, a Actor, name string) (ChannelTestResult, error) {
	ctx = a.with(ctx)
	if err := needPerm(a, authz.NotifyManage); err != nil {
		return ChannelTestResult{}, err
	}
	return s.testChannel(ctx, a, channelSet{sc: s.systemScope(a.Org), org: a.Org}, name)
}

// testChannel sends a test message through cs's channel called name.
func (s *Service) testChannel(ctx context.Context, a Actor, cs channelSet, name string) (ChannelTestResult, error) {
	c, err := channelByName(ctx, cs.sc, cs.box, name)
	if err != nil {
		return ChannelTestResult{}, err
	}
	limit := "notify-test:" + cs.org
	if cs.box {
		limit = "notify-test-box"
	}
	n, err := s.st.ReserveLoginAttempt(ctx, limit, s.now(), testSendsFor, testSends)
	if err != nil {
		return ChannelTestResult{}, err
	}
	if n > testSends {
		return ChannelTestResult{}, serviceErr(KindRateLimited, "%d test messages were sent in a short time, the most allowed: try again in %d minutes",
			testSends, int(testSendsFor/time.Minute))
	}
	t := notify.Target{Kind: c.Kind, Service: c.Service}
	if t.URL, err = s.vault.Resolve(ctx, cs.sc, notifyVaultApp, channelURLName(c.ID)); unreadable(err) {
		return ChannelTestResult{}, serviceErr(KindConflict, "the stored URL of channel %q can't be read: set the URL again", c.Name)
	} else if err != nil {
		return ChannelTestResult{}, err
	}
	if c.Kind == notify.KindWebhook {
		if t.Secret, err = s.vault.Resolve(ctx, cs.sc, notifyVaultApp, channelSigningName(c.ID)); unreadable(err) {
			return ChannelTestResult{}, serviceErr(KindConflict, "the stored signing secret of channel %q can't be read: make a new secret", c.Name)
		} else if err != nil {
			return ChannelTestResult{}, err
		}
	}
	snap, err := s.snapshot(ctx, cs.org)
	if err != nil {
		return ChannelTestResult{}, err
	}
	e := notify.Event{Kind: "notify.test", Severity: notify.Info, Subject: c.Name, Title: testChannelTitle, At: s.now()}
	// A box channel's message is the box's (no organisation's name), as
	// its events will be.
	orgName, action, logOrg := "", "platform.notify_channel_test", platformOrg
	if cs.box {
		e.Box = true
		e.Body = "The channel " + c.Name + " works: SheerGlass sends the box's notifications to operators through it."
	} else {
		e.Org = cs.org
		e.Body = "The channel " + c.Name + " works: SheerGlass sends this organisation's notifications through it."
		orgName, action, logOrg = cs.org, "notify.channel_test", cs.org
		// A webhook's org is the slug, as in its deliveries ("" for the box).
		t.Org = cs.org
		if o, err := s.st.Org(ctx, cs.org); err == nil {
			if o.Name != "" {
				orgName = o.Name
			}
			if o.Slug != "" {
				t.Org = o.Slug
			}
		}
	}
	o := s.notifySenders(snap).Send(ctx, t, e, notify.Render(e, orgName))
	res := ChannelTestResult{OK: o.OK, Status: o.Status, Answer: o.Detail}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: logOrg, Actor: a.Name, Action: action, Target: c.Name,
		Data: map[string]any{"name": c.Name, "service": c.Service, "ok": o.OK, "status": o.Status}}); err != nil {
		log.Printf("sheerglassd: api: audit %s %s: %v", action, c.Name, err)
	}
	return res, nil
}

// The HTTP handlers of the channel routes.

func (s *Server) handleNotifyChannels(w http.ResponseWriter, r *http.Request, p principal) {
	cs, err := s.NotifyChannels(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, cs)
}

// handleCreateChannel answers POST /v1/notify/channels, uncached: a
// webhook's answer carries its secret.
func (s *Server) handleCreateChannel(w http.ResponseWriter, r *http.Request, p principal) {
	var req ChannelRequest
	if !readJSON(w, r, &req) {
		return
	}
	out, err := s.CreateChannel(r.Context(), p.as(r.Context()), req)
	if err != nil {
		serviceError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

func (s *Server) handleUpdateChannel(w http.ResponseWriter, r *http.Request, p principal) {
	var req ChannelUpdate
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.UpdateChannel(r.Context(), p.as(r.Context()), r.PathValue("name"), req); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleDeleteChannel(w http.ResponseWriter, r *http.Request, p principal) {
	if err := s.DeleteChannel(r.Context(), p.as(r.Context()), r.PathValue("name")); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleTestChannel(w http.ResponseWriter, r *http.Request, p principal) {
	res, err := s.TestChannel(r.Context(), p.as(r.Context()), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// handleRotateWebhookSecret answers POST /v1/notify/channels/{name}/secret,
// uncached.
func (s *Server) handleRotateWebhookSecret(w http.ResponseWriter, r *http.Request, p principal) {
	secret, err := s.RotateWebhookSecret(r.Context(), p.as(r.Context()), r.PathValue("name"))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeOnce(w, WebhookSecretResponse{WebhookSecret: secret})
}
