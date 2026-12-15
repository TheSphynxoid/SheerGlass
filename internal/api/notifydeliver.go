package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// Delivery: each due delivery is sent through its channel or by mail,
// with every connection through the egress. A send runs with its panic
// recovered. A failure is retried with backoff until a day after the
// first attempt; three configuration failures of a channel in a row turn
// it off, and notify.channel_disabled is raised. Every outcome is audited
// with no address and no body.

const (
	// deliverBatch is the most deliveries sent per pass, across
	// organisations.
	deliverBatch = 50
	// retryFor is how long a delivery is retried after its first attempt.
	retryFor = 24 * time.Hour
	// disableAfter is how many configuration failures in a row turn a
	// channel off.
	disableAfter = 3
	// sweepEvery is how often old events, inbox rows and deliveries go.
	sweepEvery = time.Hour
	// eventsKept and deliveriesKept are how long events (and the inbox)
	// and deliveries are kept.
	eventsKept     = 90 * 24 * time.Hour
	deliveriesKept = 30 * 24 * time.Hour
)

// retryDelays are the waits after each failed attempt: 30 s, 1 min,
// 2 min, 5 min, 10 min, 30 min, then hourly.
var retryDelays = []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 5 * time.Minute,
	10 * time.Minute, 30 * time.Minute}

// retryDelay is the wait after attempt number n (from 1) failed.
func retryDelay(n int) time.Duration {
	if n >= 1 && n <= len(retryDelays) {
		return retryDelays[n-1]
	}
	return time.Hour
}

// deliverState is the worker's own state: one pass at a time, and when
// the last sweep ran.
type deliverState struct {
	mu        sync.Mutex
	lastSweep time.Time
	// beforeSend, when set (tests), runs inside each send's recovery,
	// just before the send.
	beforeSend func()
}

// NotifyDeliver is one pass of the notification worker: it routes the
// pending events, then sends the due deliveries, then (once an hour)
// deletes events and inbox rows older than 90 days and deliveries older
// than 30. It is SheerGlass's own work, run by sheerglassd's loop; a
// failure in one organisation does not stop the others.
func (s *Service) NotifyDeliver(ctx context.Context, now time.Time) error {
	s.deliver.mu.Lock()
	defer s.deliver.mu.Unlock()
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return err
	}
	var errs []error
	budget := routeBatch
	for _, o := range orgs {
		if budget <= 0 {
			break
		}
		n, err := s.routeOrg(ctx, o.ID, now, budget)
		budget -= n
		if err != nil {
			errs = append(errs, err)
		}
	}
	budget = deliverBatch
	for _, o := range orgs {
		if budget <= 0 {
			break
		}
		n, err := s.deliverOrg(ctx, o.ID, now, budget)
		budget -= n
		if err != nil {
			errs = append(errs, err)
		}
	}
	if now.Sub(s.deliver.lastSweep) >= sweepEvery {
		for _, o := range orgs {
			if err := s.sweepNotify(ctx, o.ID, now); err != nil {
				errs = append(errs, err)
			}
		}
		s.deliver.lastSweep = now
	}
	return errors.Join(errs...)
}

// sweepNotify deletes org's old events, inbox rows and deliveries.
func (s *Service) sweepNotify(ctx context.Context, org string, now time.Time) error {
	if err := s.systemScope(org).SweepNotify(ctx, now.Add(-eventsKept), now.Add(-deliveriesKept)); err != nil {
		return fmt.Errorf("sweep the notifications of %s: %w", org, err)
	}
	return nil
}

// deliverOrg sends up to limit of org's due deliveries and returns how
// many it took.
func (s *Service) deliverOrg(ctx context.Context, org string, now time.Time, limit int) (int, error) {
	sc := s.systemScope(org)
	ds, err := sc.DueDeliveries(ctx, now, limit)
	if err != nil || len(ds) == 0 {
		return 0, err
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return 0, err
	}
	var errs []error
	for _, d := range ds {
		if ctx.Err() != nil {
			return len(ds), ctx.Err()
		}
		if err := s.deliverOne(ctx, sc, org, snap, d, now); err != nil {
			errs = append(errs, fmt.Errorf("delivery %s: %w", d.ID, err))
		}
	}
	return len(ds), errors.Join(errs...)
}

// deliverOne makes one attempt of delivery d of org, through sc (a
// handle on every app of org), and stores its outcome.
func (s *Service) deliverOne(ctx context.Context, sc *store.Scoped, org string, snap *settings.Snapshot, d store.NotifyDelivery, now time.Time) error {
	se, err := sc.NotifyEvent(ctx, d.EventID)
	if errors.Is(err, store.ErrNotFound) {
		return s.giveUp(ctx, sc, d, "the event is gone")
	}
	if err != nil {
		return err
	}
	e := eventOf(org, se)
	orgName, slug := "", ""
	if !e.Box {
		orgName, slug = org, org
		if o, err := s.st.Org(ctx, org); err == nil {
			if o.Name != "" {
				orgName = o.Name
			}
			if o.Slug != "" {
				slug = o.Slug
			}
		}
	}
	msg := notify.Render(e, orgName)
	senders := s.notifySenders(snap)

	var ch *store.NotifyChannel
	var o notify.Outcome
	switch d.Medium {
	case store.MediumChannel:
		c, err := channelByID(ctx, sc, d.ChannelID)
		if errors.Is(err, store.ErrNotFound) {
			return s.giveUp(ctx, sc, d, "the channel was removed")
		}
		if err != nil {
			return err
		}
		if c.Box != e.Box {
			// A box event goes to box channels only, an organisation's to
			// its own channels only.
			return s.giveUp(ctx, sc, d, "the channel is not one this event goes to")
		}
		if !c.Enabled {
			return s.giveUp(ctx, sc, d, "the channel is turned off")
		}
		ch = &c
		t := notify.Target{Kind: c.Kind, Service: c.Service, Org: slug}
		if t.URL, err = s.vault.Resolve(ctx, sc, notifyVaultApp, channelURLName(c.ID)); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return s.giveUp(ctx, sc, d, "the channel has no URL")
			}
			return err
		}
		if c.Kind == notify.KindWebhook {
			if t.Secret, err = s.vault.Resolve(ctx, sc, notifyVaultApp, channelSigningName(c.ID)); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return s.giveUp(ctx, sc, d, "the webhook has no secret")
				}
				return err
			}
		}
		o = s.safeSend(ctx, org, e, c.Name, func() notify.Outcome { return senders.Send(ctx, t, e, msg) })
	case store.MediumEmail:
		a, err := s.st.Account(ctx, d.AccountID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err != nil || a.Email == "" || a.EmailVerifiedAt.IsZero() {
			return s.giveUp(ctx, sc, d, "no verified email address")
		}
		cfg, ok, err := s.mailServer(ctx, org, e.Box, snap)
		if err != nil {
			return err
		}
		if !ok {
			return s.giveUp(ctx, sc, d, "no SMTP server")
		}
		o = s.safeSend(ctx, org, e, "", func() notify.Outcome { return senders.Mail(ctx, cfg, a.Email, msg) })
	default:
		return s.giveUp(ctx, sc, d, "no such medium")
	}
	return s.settle(ctx, sc, org, e, d, ch, o, now)
}

// channelByID is sc's channel id, of the organisation's or the box's.
func channelByID(ctx context.Context, sc *store.Scoped, id string) (store.NotifyChannel, error) {
	for _, box := range []bool{false, true} {
		cs, err := sc.NotifyChannels(ctx, box)
		if err != nil {
			return store.NotifyChannel{}, err
		}
		for _, c := range cs {
			if c.ID == id {
				return c, nil
			}
		}
	}
	return store.NotifyChannel{}, store.ErrNotFound
}

// giveUp ends delivery d without sending it: it is dead, with why.
func (s *Service) giveUp(ctx context.Context, sc *store.Scoped, d store.NotifyDelivery, why string) error {
	d.State, d.LastError = store.DeliveryDead, why
	return sc.PutDelivery(ctx, d)
}

// mailServer is the mail server org's mail goes through: the
// organisation's own when it set smtp.host, else the box's (the default
// organisation's), which is also every box event's. ok is false when
// neither is set. The password is the vault's SMTP_PASSWORD of the
// organisation whose server it is.
func (s *Service) mailServer(ctx context.Context, org string, box bool, snap *settings.Snapshot) (notify.SMTP, bool, error) {
	src := org
	if box || snap.SMTP.Host == "" {
		src = s.settings.DefaultOrg()
		if src != org {
			var err error
			if snap, err = s.snapshot(ctx, src); err != nil {
				return notify.SMTP{}, false, err
			}
		}
	}
	if snap.SMTP.Host == "" {
		return notify.SMTP{}, false, nil
	}
	cfg := notify.SMTP{Host: snap.SMTP.Host, Port: snap.SMTP.Port, Username: snap.SMTP.Username, From: snap.SMTP.From,
		TLS: snap.SMTP.TLS}
	if snap.SMTP.PasswordSet {
		pw, err := s.vault.Resolve(ctx, s.systemScope(src), settings.PlatformApp, settings.SMTPPasswordVault)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return notify.SMTP{}, false, err
		}
		cfg.Password = pw
	}
	return cfg, true, nil
}

// safeSend runs send with its panic recovered: a sender that panics
// counts as a failure to retry, and is audited as notify.panic with the
// event's kind and the channel's name ("" for mail) only, never what it
// panicked with (which could carry a URL).
func (s *Service) safeSend(ctx context.Context, org string, e notify.Event, channel string, send func() notify.Outcome) (o notify.Outcome) {
	defer func() {
		if r := recover(); r != nil {
			o = notify.Outcome{Class: notify.FailTransient, Detail: "the sender failed"}
			log.Printf("sheerglassd: notify: a sender panicked sending %s", e.Kind)
			s.auditDelivery(ctx, org, e.Box, "panic", map[string]any{"kind": string(e.Kind), "channel": channel})
		}
	}()
	if h := s.deliver.beforeSend; h != nil {
		h()
	}
	return send()
}

// settle stores attempt o of delivery d (to channel ch, nil for mail) and
// audits it. A configuration failure of a channel counts towards turning
// it off; the third in a row does, and raises notify.channel_disabled.
func (s *Service) settle(ctx context.Context, sc *store.Scoped, org string, e notify.Event, d store.NotifyDelivery,
	ch *store.NotifyChannel, o notify.Outcome, now time.Time) error {
	d.Attempts++
	disabled := false
	if o.OK {
		d.State, d.SentAt, d.LastError = store.DeliverySent, now, ""
	} else {
		d.LastError = o.Detail
		if d.LastError == "" {
			d.LastError = "failed"
		}
		next := now.Add(retryDelay(d.Attempts))
		first := d.CreatedAt
		if first.IsZero() {
			first = now
		}
		if next.Sub(first) > retryFor {
			d.State = store.DeliveryDead
		} else {
			d.NextAt = next
		}
	}
	var chChanged bool
	if ch != nil {
		switch {
		case o.OK && ch.ConfigFailures > 0:
			ch.ConfigFailures, chChanged = 0, true
		case !o.OK && o.Class == notify.FailConfig:
			ch.ConfigFailures++
			chChanged = true
			if ch.ConfigFailures >= disableAfter && ch.Enabled {
				ch.Enabled = false
				ch.DisabledReason = "turned off after " + strconv.Itoa(disableAfter) + " failures caused by its settings: " + failStatus(o)
				d.State = store.DeliveryDead
				disabled = true
			}
		}
	}
	err := sc.Tx(ctx, func(tx *store.Scoped) error {
		if err := tx.PutDelivery(ctx, d); err != nil {
			return err
		}
		if chChanged {
			return tx.PutNotifyChannel(ctx, *ch)
		}
		return nil
	})
	if err != nil {
		return err
	}
	medium, channel := d.Medium, ""
	if ch != nil {
		channel = ch.Name
	}
	data := map[string]any{"kind": string(e.Kind), "medium": medium, "channel": channel, "status": o.Status,
		"class": o.Class.String()}
	if o.OK {
		s.auditDelivery(ctx, org, e.Box, "sent", data)
	} else {
		s.auditDelivery(ctx, org, e.Box, "failed", data)
	}
	if disabled {
		s.raise(ctx, nil, notify.Event{Kind: notify.ChannelDisabled, Org: org, Box: ch.Box, Subject: ch.Name,
			Body: "SheerGlass " + ch.DisabledReason + ". Fix its settings and turn it on again.", At: now})
	}
	return nil
}

// failStatus is what a disabled channel's reason names: the status the
// provider answered, or the refusal's (redacted) text when there was none.
func failStatus(o notify.Outcome) string {
	if o.Status != 0 {
		return strconv.Itoa(o.Status)
	}
	if o.Detail != "" {
		return o.Detail
	}
	return "no answer"
}

// auditDelivery records a delivery's outcome: notify.<what> in org's log,
// or for a box event platform.notify_<what> in the platform log, as the
// box's channels are audited. It carries no address and no body; a
// failure to write it is logged.
func (s *Service) auditDelivery(ctx context.Context, org string, box bool, what string, data map[string]any) {
	logOrg, action := org, "notify."+what
	if box {
		logOrg, action = platformOrg, "platform.notify_"+what
	}
	if _, err := s.log.Append(context.WithoutCancel(ctx), audit.Entry{OrgID: logOrg, Actor: ActorSystem, Action: action,
		Target: fmt.Sprint(data["kind"]), Data: data}); err != nil {
		log.Printf("sheerglassd: notify: audit %s: %v", action, err)
	}
}
