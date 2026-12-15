package api

import (
	"context"
	"log"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// raise writes e to the outbox of e.Org (the default organisation for a
// box event) in tx (nil: its own write). It never returns an error and
// never fails the job that raised it: inside a transaction the insert runs
// in a savepoint (store.PutNotifyEvent), so a broken or locked outbox
// leaves the job's writes to commit, and a failure is only logged as
// "notify: event dropped: <kind>".
//
// It fills what the raiser left out: the severity (the kind's), the time
// (now), the title (notify.Title) and the dedup key. Routing and delivery
// happen later, outside the job (NotifyDeliver).
func (s *Service) raise(ctx context.Context, tx *store.Store, e notify.Event) {
	defer func() {
		// A raise must never take its job down, whatever goes wrong in it.
		if r := recover(); r != nil {
			log.Printf("notify: event dropped: %s: a panic", e.Kind)
		}
	}()
	if e.Kind.Scope() == notify.ScopeBox {
		// A box kind is the box's, whatever the raiser said. Other kinds
		// may be the box's too (a box channel turned off, the control
		// plane's own backup), as their raiser says.
		e.Box = true
	}
	if e.Box {
		e.Org = s.settings.DefaultOrg()
	}
	if e.Org == "" || !e.Kind.Valid() {
		log.Printf("notify: event dropped: %s: no organisation or no such kind", e.Kind)
		return
	}
	if e.Box {
		// A box event concerns no app of the default organisation.
		e.AppID, e.App = "", ""
	}
	if e.Severity == "" {
		e.Severity = e.Kind.Severity()
	}
	if e.At.IsZero() {
		e.At = s.now()
	}
	if e.Title == "" {
		e.Title = notify.Title(e)
	}
	sc := s.systemScope(e.Org)
	if tx != nil {
		sc = sc.In(tx)
	}
	err := sc.PutNotifyEvent(context.WithoutCancel(ctx), store.NotifyEvent{
		Kind: string(e.Kind), Severity: string(e.Severity), Clears: string(e.Clears), Box: e.Box,
		AppID: e.AppID, App: e.App, NodeID: e.Node, Subject: e.Subject,
		Title: e.Title, Body: e.Body, Link: e.Link, DedupKey: throttleKey(e, e.Key()), At: e.At,
	})
	if err != nil {
		log.Printf("notify: event dropped: %s: %v", e.Kind, err)
	}
}

// eventOf is a stored event as the notify package reads it, in org.
func eventOf(org string, se store.NotifyEvent) notify.Event {
	e := notify.Event{ID: se.ID, Kind: notify.Kind(se.Kind), Severity: notify.Severity(se.Severity),
		Clears: notify.Severity(se.Clears), Box: se.Box, AppID: se.AppID, App: se.App, Node: se.NodeID,
		Subject: se.Subject, Title: se.Title, Body: se.Body, Link: se.Link, At: se.At}
	if !se.Box {
		e.Org = org
	}
	return e
}
