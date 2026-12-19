package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"slices"
	"sort"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// The router: each pending event of the outbox, oldest first, is run
// through the throttle (notify.Decide over its key's state) and, when it
// is sent, put in its recipients' inboxes and queued for delivery to their
// verified email and the channels it goes to. Routing runs outside every
// job's transaction (NotifyDeliver).
//
// An organisation's event goes where its enabled rules that match it say:
// to the members holding one of a rule's roles where the event is (an app
// event: at organisation scope or on its app; an organisation's event: at
// organisation scope) who still read it (app.read on its app, or
// org.read), and to the rule's channels. A box event goes to every
// operator with a confirmed authenticator and to every box channel, and to
// nothing of any organisation's; account.codes_guessed also goes by email to
// the account it is about.

// routeBatch is the most events routed per pass, across organisations.
const routeBatch = 200

// routePlan is where one event goes: inbox rows and email deliveries by
// account id, channel deliveries by channel id.
type routePlan struct {
	inbox, email, channels map[string]bool
}

func newRoutePlan() routePlan {
	return routePlan{inbox: map[string]bool{}, email: map[string]bool{}, channels: map[string]bool{}}
}

// sortedKeys is m's keys, sorted, so rows are written in a stable order.
func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// routeMaxTries is how many times an event that fails to route (an
// error, or a panic) is tried before it is marked failed. Between tries
// it waits as a delivery does (retryDelay), and the events behind it are
// routed meanwhile.
const routeMaxTries = 5

// routeAll routes up to routeBatch pending events, in turns across the
// lanes (each organisation's own events, and the box's), one event per
// lane per turn, until the budget is spent, every lane is empty, or the
// pass's deadline (on the worker's clock) has passed.
func (s *Service) routeAll(ctx context.Context, lanes []notifyLane, now, deadline time.Time) error {
	clk := s.waitClock()
	queues := make([][]store.NotifyEvent, len(lanes))
	var errs []error
	s.pruneRetries(ctx)
	for i, l := range lanes {
		evs, err := s.systemScope(l.org).PendingNotifyEvents(ctx, l.box, routeBatch+s.deliver.waiting())
		if err != nil {
			errs = append(errs, fmt.Errorf("pending events of %s: %w", l.org, err))
			continue
		}
		for _, e := range evs {
			if s.deliver.due(e.ID, now) {
				queues[i] = append(queues[i], e)
			}
		}
	}
	budget := routeBatch
	for budget > 0 && ctx.Err() == nil && !clk.Now().After(deadline) {
		took := false
		for i, l := range lanes {
			if budget == 0 || len(queues[i]) == 0 || clk.Now().After(deadline) {
				continue
			}
			se := queues[i][0]
			queues[i] = queues[i][1:]
			budget--
			took = true
			if err := s.routeSafely(ctx, l.org, se, now); err != nil {
				errs = append(errs, err)
			}
		}
		if !took {
			break
		}
	}
	return errors.Join(errs...)
}

// pruneRetries forgets the events waiting to be routed again that are no
// longer pending (routed elsewhere, swept, or their organisation gone), so
// waiting() counts only the ones a lane's read must step over. An event
// that cannot be read now is kept.
func (s *Service) pruneRetries(ctx context.Context) {
	for id, org := range s.deliver.waitingEvents() {
		e, err := s.systemScope(org).NotifyEvent(ctx, id)
		if errors.Is(err, store.ErrNotFound) || (err == nil && e.State != store.EventPending) {
			s.deliver.routed(id)
		}
	}
}

// routeSafely routes one event with its panic recovered. An event that
// fails is tried again after a wait, and after routeMaxTries failures is
// marked failed, so it never holds up the events behind it.
func (s *Service) routeSafely(ctx context.Context, org string, se store.NotifyEvent, now time.Time) (err error) {
	sc := s.systemScope(org)
	defer func() {
		if r := recover(); r != nil {
			// The panic's value may quote the event: it is not logged.
			err = errors.New("a panic")
		}
		if err == nil {
			s.deliver.routed(se.ID)
			return
		}
		transient := ctx.Err() != nil || store.Transient(err)
		err = fmt.Errorf("route %s event %s: %w", se.Kind, se.ID, err)
		if transient {
			// The database's trouble or the server's shutdown, not the
			// event's: it is tried again next pass, and not counted.
			return
		}
		if s.deliver.routeFailed(org, se.ID, now) >= routeMaxTries {
			s.deliver.routed(se.ID)
			if serr := sc.SetNotifyEventState(context.WithoutCancel(ctx), se.ID, store.EventFailed); serr != nil {
				err = errors.Join(err, serr)
			}
			log.Printf("sheerglassd: notify: gave up routing a %s event of %s after %d tries", se.Kind, org, routeMaxTries)
		}
	}()
	if h := s.deliver.beforeRoute; h != nil {
		if err := h(se); err != nil {
			return err
		}
	}
	return s.routeEvent(ctx, sc, org, se, now)
}

// routeEvent routes one pending event of org through sc, a handle on
// every app of org: the throttle's states, the inbox rows, the deliveries
// and the event's own state are written in one transaction.
func (s *Service) routeEvent(ctx context.Context, sc *store.Scoped, org string, se store.NotifyEvent, now time.Time) error {
	e := eventOf(org, se)
	send, states, err := s.throttle(ctx, sc, se, &e, now)
	if err != nil {
		return err
	}
	plan := newRoutePlan()
	if send {
		if e.Box {
			plan, err = s.boxPlan(ctx, sc, e, now)
		} else {
			plan, err = s.orgPlan(ctx, sc, org, e, now)
		}
		if err != nil {
			return err
		}
	}
	return sc.Tx(ctx, func(tx *store.Scoped) error {
		for _, st := range states {
			if err := tx.PutNotifyState(ctx, st); err != nil {
				return err
			}
		}
		if !send {
			return tx.SetNotifyEventState(ctx, se.ID, store.EventSuppressed)
		}
		for _, acc := range sortedKeys(plan.inbox) {
			if err := tx.AddInbox(ctx, acc, se); err != nil {
				return err
			}
		}
		put := func(d store.NotifyDelivery) error {
			id, err := newNotifyID()
			if err != nil {
				return err
			}
			d.ID, d.EventID, d.State, d.NextAt, d.CreatedAt = id, se.ID, store.DeliveryPending, now, now
			return tx.PutDelivery(ctx, d)
		}
		for _, acc := range sortedKeys(plan.email) {
			if err := put(store.NotifyDelivery{Medium: store.MediumEmail, AccountID: acc}); err != nil {
				return err
			}
		}
		for _, ch := range sortedKeys(plan.channels) {
			if err := put(store.NotifyDelivery{Medium: store.MediumChannel, ChannelID: ch}); err != nil {
				return err
			}
		}
		return tx.SetNotifyEventState(ctx, se.ID, store.EventRouted)
	})
}

// throttle runs notify.Decide for e over its key's state (a recovery:
// over the state of each key it clears) and returns whether e is sent and
// the states to store. A recovery is sent when any key it clears was open
// (its alert was sent); e.Clears becomes the highest severity among those.
// What the watchers keep in a state (since when a condition held, their
// data) is kept as it was.
func (s *Service) throttle(ctx context.Context, sc *store.Scoped, se store.NotifyEvent, e *notify.Event, now time.Time) (bool, []store.NotifyState, error) {
	keys := []string{se.DedupKey}
	if e.Kind.IsRecovery() {
		keys = nil
		for _, k := range e.ClearsKeys() {
			keys = append(keys, throttleKey(*e, k))
		}
	}
	sent := false
	var clears notify.Severity
	var states []store.NotifyState
	for _, key := range keys {
		st, found, err := sc.NotifyStateOf(ctx, key)
		if err != nil {
			return false, nil, err
		}
		cur := notify.State{Open: st.Open, Severity: notify.Severity(st.Severity), LastSentAt: st.LastSentAt}
		send, next := notify.Decide(cur, found, *e, now)
		if send {
			sent = true
			if e.Kind.IsRecovery() {
				clears = notify.Max(clears, cur.Severity)
			}
		}
		if found || send {
			st.Key, st.Open, st.Severity, st.LastSentAt = key, next.Open, string(next.Severity), next.LastSentAt
			states = append(states, st)
		}
	}
	if sent && e.Kind.IsRecovery() && clears != "" {
		e.Clears = clears
	}
	return sent, states, nil
}

// throttleKey is key, an event's dedup key, as the throttle keeps it: a
// box event's keys are apart from the default organisation's own, so the
// two never share a state.
func throttleKey(e notify.Event, key string) string {
	if e.Box {
		return "box/" + key
	}
	return key
}

// orgPlan is where org's event e goes, by its rules. Each recipient gets
// one inbox row and at most one email, however many rules match; a
// rule's channel that is gone or off is skipped. notify.channel_disabled
// also goes to every other enabled channel of the organisation, outside
// the rules, and never to the channel it is about.
func (s *Service) orgPlan(ctx context.Context, sc *store.Scoped, org string, e notify.Event, now time.Time) (routePlan, error) {
	plan := newRoutePlan()
	rules, err := sc.NotifyRules(ctx)
	if err != nil {
		return plan, err
	}
	chans, err := sc.NotifyChannels(ctx, false)
	if err != nil {
		return plan, err
	}
	usable := map[string]bool{}
	for _, c := range chans {
		if c.Enabled && !(e.Kind == notify.ChannelDisabled && c.Name == e.Subject) {
			usable[c.ID] = true
		}
	}
	var members []recipient
	loaded := false
	for _, r := range rules {
		nr := notify.Rule{Severities: toSeverities(r.Severities), Apps: r.Apps, Enabled: r.Enabled}
		for _, k := range r.Kinds {
			nr.Kinds = append(nr.Kinds, notify.Kind(k))
		}
		if !nr.Matches(e) {
			continue
		}
		for _, id := range r.Channels {
			if usable[id] {
				plan.channels[id] = true
			}
		}
		if len(r.Roles) == 0 {
			continue
		}
		if !loaded {
			if members, err = s.recipients(ctx, sc, org, e); err != nil {
				return plan, err
			}
			loaded = true
		}
		for _, m := range members {
			if !m.holdsRole(r.Roles, e) {
				continue
			}
			plan.inbox[m.account] = true
			if r.Email {
				plan.email[m.account] = true
			}
		}
	}
	if e.Kind == notify.ChannelDisabled {
		for id := range usable {
			plan.channels[id] = true
		}
	}
	return plan, s.keepMailable(ctx, sc, e, now, plan.email)
}

func toSeverities(ss []string) []notify.Severity {
	var out []notify.Severity
	for _, s := range ss {
		out = append(out, notify.Severity(s))
	}
	return out
}

// recipient is a member of an organisation who still reads an event.
type recipient struct {
	account  string
	bindings []authz.Binding
}

// holdsRole reports whether one of m's bindings is of a role in roles and
// covers e: at organisation scope, or (for an app's event) on its app.
func (m recipient) holdsRole(roles []string, e notify.Event) bool {
	for _, b := range m.bindings {
		if !slices.Contains(roles, string(b.Role)) {
			continue
		}
		if b.Scope.Kind == authz.ScopeOrg || (e.AppID != "" && b.Scope.Kind == authz.ScopeApp && b.Scope.App == e.AppID) {
			return true
		}
	}
	return false
}

// recipients lists org's members whose access still reads e: app.read
// on its app, or org.read at organisation scope for an organisation's
// event. A member whose access cannot be loaded is skipped (and logged).
func (s *Service) recipients(ctx context.Context, sc *store.Scoped, org string, e notify.Event) ([]recipient, error) {
	ms, err := sc.Members(ctx)
	if err != nil {
		return nil, err
	}
	perm := authz.OrgRead
	if e.AppID != "" {
		perm = authz.AppRead
	}
	var out []recipient
	for _, m := range ms {
		p, err := s.loadAccess(ctx, org, m.AccountID)
		if err != nil {
			log.Printf("sheerglassd: notify: the access of a member of %s: %v", org, err)
			continue
		}
		if !authorizer.Can(ctx, authz.Request{Principal: p, Permission: perm, Org: org, App: e.AppID}).Allow {
			continue
		}
		out = append(out, recipient{account: m.AccountID, bindings: p.Bindings})
	}
	return out, nil
}

// boxPlan is where the box event e goes: the inbox of every operator with
// a confirmed authenticator (rows of the default organisation, marked as
// the box's), their verified email, and every enabled box channel. No
// rule applies, and no organisation's channel or member as such.
func (s *Service) boxPlan(ctx context.Context, sc *store.Scoped, e notify.Event, now time.Time) (routePlan, error) {
	plan := newRoutePlan()
	accs, err := s.st.Accounts(ctx)
	if err != nil {
		return plan, err
	}
	for _, a := range accs {
		if e.Kind == notify.CodesGuessed && a.Name == e.Subject {
			// The account the codes were guessed for is told too, by
			// email (the box's inbox is the operators').
			plan.email[a.ID] = true
		}
		if !a.Operator || a.TOTP != totpConfirmed {
			continue
		}
		plan.inbox[a.ID] = true
		plan.email[a.ID] = true
	}
	chans, err := sc.NotifyChannels(ctx, true)
	if err != nil {
		return plan, err
	}
	for _, c := range chans {
		if c.Enabled && !(e.Kind == notify.ChannelDisabled && c.Name == e.Subject) {
			plan.channels[c.ID] = true
		}
	}
	return plan, s.keepMailable(ctx, sc, e, now, plan.email)
}

// keepMailable keeps, of the accounts in email, those with a verified
// address and no active mute of e (its kind, its app, or both) in sc's
// organisation. A mute never touches the inbox.
func (s *Service) keepMailable(ctx context.Context, sc *store.Scoped, e notify.Event, now time.Time, email map[string]bool) error {
	for acc := range email {
		a, err := s.st.Account(ctx, acc)
		if errors.Is(err, store.ErrNotFound) {
			delete(email, acc)
			continue
		}
		if err != nil {
			return err
		}
		if a.Email == "" || a.EmailVerifiedAt.IsZero() {
			delete(email, acc)
			continue
		}
		mutes, err := sc.NotifyMutes(ctx, acc)
		if err != nil {
			return err
		}
		if slices.ContainsFunc(mutes, func(m store.NotifyMute) bool { return muteMatches(m, e, now) }) {
			delete(email, acc)
		}
	}
	return nil
}

// muteMatches reports whether mute m, still in force at now, covers e.
func muteMatches(m store.NotifyMute, e notify.Event, now time.Time) bool {
	if !m.Until.IsZero() && !now.Before(m.Until) {
		return false
	}
	return (m.Kind == "" || m.Kind == string(e.Kind)) && (m.AppID == "" || m.AppID == e.AppID)
}
