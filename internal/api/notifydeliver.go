package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strconv"
	"sync"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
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
	// statesKept is how long after its last message the throttle remembers
	// a key that is not open: well over its longest window, a day.
	statesKept = 3 * 24 * time.Hour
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

// passMax bounds one pass's time, on the worker's clock: a pass whose
// sends are slow (a channel's host that never answers costs a send's
// whole timeout) stops taking work there, and the next pass, starting at
// another lane, goes on.
const passMax = time.Minute

// notifyLane is one share of a pass: an organisation's own events and
// deliveries, or (box) the box's, which are kept in the default
// organisation.
type notifyLane struct {
	org string
	box bool
}

// deliverState is the worker's own state: one pass at a time, the lane
// the next pass starts at, the events waiting to be routed again, and
// when the last sweep ran.
type deliverState struct {
	mu        sync.Mutex
	lastSweep time.Time
	offset    int
	// retry holds the events that failed to route: their failures and
	// when they are tried again. Guarded by rmu (a pass holds mu).
	rmu   sync.Mutex
	retry map[string]routeRetry
	// beforeSend, when set (tests), runs inside each send's recovery,
	// just before the send; beforeRoute inside each event's routing.
	beforeSend  func()
	beforeRoute func(store.NotifyEvent) error
	// passHook, when set (tests), runs in the pass after its lanes are
	// read.
	passHook func()
}

// routeRetry is an event's failures to route, and when it is tried
// again; org is the event's organisation.
type routeRetry struct {
	org   string
	tries int
	next  time.Time
}

// waiting is how many events wait to be routed again: a lane's read
// takes that many more, so the events behind them are reached.
func (d *deliverState) waiting() int {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	return len(d.retry)
}

// due reports whether event id may be routed at now.
func (d *deliverState) due(id string, now time.Time) bool {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	r, ok := d.retry[id]
	return !ok || !now.Before(r.next)
}

// routeFailed counts a failure of event id at now and returns its
// failures so far.
func (d *deliverState) routeFailed(org, id string, now time.Time) int {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	if d.retry == nil {
		d.retry = map[string]routeRetry{}
	}
	r := d.retry[id]
	r.org = org
	r.tries++
	r.next = now.Add(retryDelay(r.tries))
	d.retry[id] = r
	return r.tries
}

// waitingEvents is the events waiting to be routed again, by id, with
// their organisation.
func (d *deliverState) waitingEvents() map[string]string {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	out := make(map[string]string, len(d.retry))
	for id, r := range d.retry {
		out[id] = r.org
	}
	return out
}

// routed forgets event id's failures.
func (d *deliverState) routed(id string) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	delete(d.retry, id)
}

// lanes is the pass's lanes: each organisation's own, and the box's,
// starting at a lane that moves on each pass.
func (s *Service) lanes(ctx context.Context) ([]notifyLane, error) {
	orgs, err := s.st.Orgs(ctx)
	if err != nil {
		return nil, err
	}
	lanes := make([]notifyLane, 0, len(orgs)+1)
	for _, o := range orgs {
		lanes = append(lanes, notifyLane{org: o.ID})
	}
	lanes = append(lanes, notifyLane{org: s.settings.DefaultOrg(), box: true})
	k := s.deliver.offset % len(lanes)
	s.deliver.offset++
	out := make([]notifyLane, 0, len(lanes))
	out = append(out, lanes[k:]...)
	return append(out, lanes[:k]...), nil
}

// NotifyDeliver is one pass of the notification worker: it routes the
// pending events, then sends the due deliveries, then (once an hour)
// deletes events and inbox rows older than 90 days and deliveries older
// than 30. It is SheerGlass's own work, run by sheerglassd's loop.
//
// Each organisation, and the box, gets its turn: routing and delivery take
// one item per lane in turn, from a lane that moves on each pass, so no
// organisation's backlog or slow channels hold up another's or the box's
// alerts; and the pass stops taking work once it has run passMax on the
// worker's clock. A failure in one lane does not stop the others, and a
// panic anywhere in the pass is recovered, audited once in the platform
// log, and the pass ends.
func (s *Service) NotifyDeliver(ctx context.Context, now time.Time) (err error) {
	s.deliver.mu.Lock()
	defer s.deliver.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			// The value may quote what was being sent: never logged.
			log.Printf("sheerglassd: notify: the pass panicked; the next pass goes on")
			s.auditDelivery(ctx, "", true, "panic", map[string]any{"kind": "", "channel": "", "where": "pass"})
			err = errors.New("notify: the pass panicked")
		}
	}()
	lanes, err := s.lanes(ctx)
	if err != nil {
		return err
	}
	if h := s.deliver.passHook; h != nil {
		h()
	}
	deadline := s.waitClock().Now().Add(passMax)
	var errs []error
	if err := s.routeAll(ctx, lanes, now, deadline); err != nil {
		errs = append(errs, err)
	}
	if err := s.deliverAll(ctx, lanes, now, deadline); err != nil {
		errs = append(errs, err)
	}
	if now.Sub(s.deliver.lastSweep) >= sweepEvery {
		for _, l := range lanes {
			if l.box {
				continue
			}
			if err := s.sweepNotify(ctx, l.org, now); err != nil {
				errs = append(errs, err)
			}
		}
		s.deliver.lastSweep = now
	}
	return errors.Join(errs...)
}

// sweepNotify deletes org's old events, inbox rows and deliveries.
func (s *Service) sweepNotify(ctx context.Context, org string, now time.Time) error {
	if err := s.systemScope(org).SweepNotify(ctx, now.Add(-eventsKept), now.Add(-deliveriesKept), now.Add(-statesKept)); err != nil {
		return fmt.Errorf("sweep the notifications of %s: %w", org, err)
	}
	return nil
}

// deliverAll sends up to deliverBatch due deliveries, in turns across the
// lanes, one per lane per turn, until the budget is spent, every lane is
// empty, or the deadline (on the worker's clock) has passed.
func (s *Service) deliverAll(ctx context.Context, lanes []notifyLane, now, deadline time.Time) error {
	clk := s.waitClock()
	queues := make([][]store.NotifyDelivery, len(lanes))
	snaps := map[string]*settings.Snapshot{}
	var errs []error
	for i, l := range lanes {
		ds, err := s.systemScope(l.org).DueDeliveries(ctx, now, l.box, deliverBatch)
		if err != nil {
			errs = append(errs, fmt.Errorf("due deliveries of %s: %w", l.org, err))
			continue
		}
		if len(ds) > 0 && snaps[l.org] == nil {
			snap, err := s.snapshot(ctx, l.org)
			if err != nil {
				errs = append(errs, err)
				continue
			}
			snaps[l.org] = snap
		}
		queues[i] = ds
	}
	budget := deliverBatch
	for budget > 0 && ctx.Err() == nil && !clk.Now().After(deadline) {
		took := false
		for i, l := range lanes {
			if budget == 0 || len(queues[i]) == 0 || clk.Now().After(deadline) {
				continue
			}
			d := queues[i][0]
			queues[i] = queues[i][1:]
			budget--
			took = true
			if err := s.deliverOne(ctx, s.systemScope(l.org), l.org, snaps[l.org], d, now); err != nil {
				errs = append(errs, fmt.Errorf("delivery %s: %w", d.ID, err))
			}
		}
		if !took {
			break
		}
	}
	return errors.Join(errs...)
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
	if e.Node != "" {
		// The outbox keeps the node's id: the message names the node (its
		// id when it is gone).
		nodes, err := s.st.AllNodes(ctx)
		if err != nil {
			return err
		}
		for _, n := range nodes {
			if n.ID == e.Node {
				e.NodeName = n.Name
			}
		}
	}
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

	var ch *sentTo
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
			return s.giveUp(ctx, sc, d, channelOff)
		}
		t := notify.Target{Kind: c.Kind, Service: c.Service, Org: slug}
		if t.URL, err = s.vault.Resolve(ctx, sc, notifyVaultApp, channelURLName(c.ID)); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return s.giveUp(ctx, sc, d, "the channel has no URL")
			}
			if damaged(err) {
				return s.giveUpChannel(ctx, sc, e, d, c, channelURLName(c.ID), urlUnreadable, now)
			}
			if unreadable(err) {
				return s.settle(ctx, sc, org, e, d, nil, notOpened, now)
			}
			return err
		}
		if c.Kind == notify.KindWebhook {
			if t.Secret, err = s.vault.Resolve(ctx, sc, notifyVaultApp, channelSigningName(c.ID)); err != nil {
				if errors.Is(err, store.ErrNotFound) {
					return s.giveUp(ctx, sc, d, "the webhook has no secret")
				}
				if damaged(err) {
					return s.giveUpChannel(ctx, sc, e, d, c, channelSigningName(c.ID), signingUnreadable, now)
				}
				if unreadable(err) {
					return s.settle(ctx, sc, org, e, d, nil, notOpened, now)
				}
				return err
			}
		}
		ch = &sentTo{channel: c, url: t.URL, secret: t.Secret}
		o = s.safeSend(ctx, org, e, c.Name, func() notify.Outcome { return senders.Send(ctx, t, e, msg) })
	case store.MediumEmail:
		a, err := s.st.Account(ctx, d.AccountID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return err
		}
		if err != nil || a.Email == "" || a.EmailVerifiedAt.IsZero() {
			return s.giveUp(ctx, sc, d, "no verified email address")
		}
		// The recipient's access is read again at the send: one who lost
		// it since the event was routed is not mailed.
		reads, err := s.stillReads(ctx, org, a, e)
		if err != nil {
			return err
		}
		if !reads {
			return s.giveUp(ctx, sc, d, "the recipient no longer reads this event")
		}
		cfg, ok, err := s.mailServer(ctx, org, e.Box, snap)
		if unreadable(err) {
			// Tried again as any failure is, so a password that is set again
			// within a day loses no mail, and this holds nothing else back.
			o = notify.Outcome{Class: notify.FailTransient, Detail: "the mail server's settings can't be read: set them again"}
			break
		}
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

// stillReads reports whether account a still reads event e of org: an
// operator with a confirmed authenticator for a box event; else a member
// whose access holds app.read on its app, or org.read for an
// organisation's event.
func (s *Service) stillReads(ctx context.Context, org string, a store.Account, e notify.Event) (bool, error) {
	if e.Box {
		return a.Operator && a.TOTP == totpConfirmed, nil
	}
	p, err := s.loadAccess(ctx, org, a.ID)
	if errors.Is(err, errNotMember) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	perm := authz.OrgRead
	if e.AppID != "" {
		perm = authz.AppRead
	}
	return authorizer.Can(ctx, authz.Request{Principal: p, Permission: perm, Org: org, App: e.AppID}).Allow, nil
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

// Why a channel whose URL or signing secret is stored but can't be read was
// turned off.
const (
	urlUnreadable     = "turned off because its stored URL can't be read: set the URL again"
	signingUnreadable = "turned off because its stored signing secret can't be read: make a new secret"
)

// notOpened is a delivery whose channel's URL or secret can't be opened now and
// may be later: tried again as any failure is, while the others go on.
var notOpened = notify.Outcome{Class: notify.FailTransient, Detail: "what is stored of the channel can't be opened now"}

// giveUpChannel ends d, of event e, and everything else that waits for channel c, whose
// vault value name can't be opened: trying again can't help until a person
// sets it again. c is turned off with why, which its list shows, and
// notify.channel_disabled is raised. One that was set again, or turned off,
// since it was read stays as it is, and d waits for the next pass.
func (s *Service) giveUpChannel(ctx context.Context, sc *store.Scoped, e notify.Event, d store.NotifyDelivery, c store.NotifyChannel, name, why string, now time.Time) error {
	off := false
	err := sc.Tx(ctx, func(tx *store.Scoped) error {
		cur, err := channelByID(ctx, tx, c.ID)
		if errors.Is(err, store.ErrNotFound) || err == nil && !cur.Enabled {
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := s.vault.Resolve(ctx, tx, notifyVaultApp, name); !damaged(err) {
			return err
		}
		cur.Enabled, cur.DisabledReason = false, why
		if err := tx.PutNotifyChannel(ctx, cur); err != nil {
			return err
		}
		if err := tx.DropDeliveries(ctx, c.ID, channelOff); err != nil {
			return err
		}
		off = true
		return s.giveUp(ctx, tx, d, why)
	})
	if err != nil || !off {
		return err
	}
	org := sc.Org()
	log.Printf("sheerglassd: notify: channel %q of %s was %s", c.Name, org, why)
	s.auditDelivery(ctx, org, c.Box, "failed", map[string]any{"kind": string(e.Kind), "medium": d.Medium, "channel": c.Name,
		"status": 0, "class": notify.FailConfig.String()})
	s.raise(ctx, nil, notify.Event{Kind: notify.ChannelDisabled, Org: org, Box: c.Box, Subject: c.Name,
		Body: "SheerGlass " + why + " and turn it on again.", At: now})
	return nil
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

// channelOff is why a delivery to a channel that is turned off ends.
const channelOff = "the channel is turned off"

// settleMax bounds storing an attempt's outcome, which is not cancelled
// with the pass: a message that was sent must not be sent again because
// the server was stopping.
const settleMax = 10 * time.Second

// sentTo is the channel an attempt went to, as it was read before the
// send: with the URL and signing secret the send used.
type sentTo struct {
	channel     store.NotifyChannel
	url, secret string
}

// unchanged reports whether c, read again in tx after the send, is still
// on and sends where and as it did: a person may have changed its
// settings, or turned it off, while the send ran.
func (t *sentTo) unchanged(ctx context.Context, s *Service, tx *store.Scoped, c store.NotifyChannel) (bool, error) {
	if !c.Enabled {
		return false, nil
	}
	for name, was := range map[string]string{channelURLName(c.ID): t.url, channelSigningName(c.ID): t.secret} {
		v, err := s.vault.Resolve(ctx, tx, notifyVaultApp, name)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			return false, err
		}
		if v != was {
			return false, nil
		}
	}
	return true, nil
}

// settle stores attempt o of delivery d (to channel to, nil for mail) and
// audits it. A configuration failure of a channel counts towards turning
// it off; the third in a row does, drops what waits to go through it, and
// raises notify.channel_disabled. The channel is read again in the
// transaction that stores the outcome, and only its failures, and whether
// it is on, are changed: what a person saved during the send stays, and an
// attempt with the settings they replaced counts for nothing.
func (s *Service) settle(ctx context.Context, sc *store.Scoped, org string, e notify.Event, d store.NotifyDelivery,
	to *sentTo, o notify.Outcome, now time.Time) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), settleMax)
	defer cancel()
	d.Attempts++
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
	var disabled *store.NotifyChannel
	err := sc.Tx(ctx, func(tx *store.Scoped) error {
		d := d
		if to != nil {
			off, err := s.countFailure(ctx, tx, to, &d, o)
			if err != nil {
				return err
			}
			disabled = off
		}
		if err := tx.PutDelivery(ctx, d); err != nil {
			return err
		}
		if disabled != nil {
			return tx.DropDeliveries(ctx, disabled.ID, channelOff)
		}
		return nil
	})
	if err != nil {
		return err
	}
	channel := ""
	if to != nil {
		channel = to.channel.Name
	}
	data := map[string]any{"kind": string(e.Kind), "medium": d.Medium, "channel": channel, "status": o.Status,
		"class": o.Class.String()}
	if o.OK {
		s.auditDelivery(ctx, org, e.Box, "sent", data)
	} else {
		s.auditDelivery(ctx, org, e.Box, "failed", data)
	}
	if disabled != nil {
		s.raise(ctx, nil, notify.Event{Kind: notify.ChannelDisabled, Org: org, Box: disabled.Box, Subject: disabled.Name,
			Body: "SheerGlass " + disabled.DisabledReason + ". Fix its settings and turn it on again.", At: now})
	}
	return nil
}

// countFailure applies outcome o of delivery d to the channel it went to,
// as it is now in tx, and returns the channel when this turned it off. A
// failed delivery to a channel that is gone or off is dead.
func (s *Service) countFailure(ctx context.Context, tx *store.Scoped, to *sentTo, d *store.NotifyDelivery, o notify.Outcome) (*store.NotifyChannel, error) {
	c, err := channelByID(ctx, tx, to.channel.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	if err != nil || !c.Enabled {
		if !o.OK {
			d.State = store.DeliveryDead
		}
		return nil, nil
	}
	same, err := to.unchanged(ctx, s, tx, c)
	if err != nil || !same {
		return nil, err
	}
	if o.OK || o.Class != notify.FailConfig {
		if c.ConfigFailures == 0 {
			return nil, nil
		}
		// A success or a failure of another kind ends the run: three
		// configuration failures in a row turn a channel off.
		c.ConfigFailures = 0
		return nil, tx.PutNotifyChannel(ctx, c)
	}
	c.ConfigFailures++
	if c.ConfigFailures < disableAfter {
		return nil, tx.PutNotifyChannel(ctx, c)
	}
	c.Enabled = false
	c.DisabledReason = "turned off after " + strconv.Itoa(disableAfter) + " failures caused by its settings: " + failStatus(o)
	d.State = store.DeliveryDead
	return &c, tx.PutNotifyChannel(ctx, c)
}

// failStatus is what a disabled channel's reason names: the status the
// provider answered, or that the connection was refused. The outcome's own
// text (Detail) is what a server said: the reason is shown and sent on to
// other channels, so it never carries it.
func failStatus(o notify.Outcome) string {
	if o.Status != 0 {
		return strconv.Itoa(o.Status)
	}
	return "its address or sign-in was refused (Send test says why)"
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
