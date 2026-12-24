package store

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/atrest"
)

// NotifyChannel is an organisation's channel. Its URL and webhook secret
// are in the vault, never here: Display is the service and its redacted
// host. Box marks a box channel (the default organisation's, for
// operators).
type NotifyChannel struct {
	ID, Name                  string
	Box                       bool
	Kind, Service, Display    string
	Enabled                   bool
	ConfigFailures            int
	DisabledReason, CreatedBy string
	CreatedAt                 time.Time
}

// NotifyRule routes events to roles, email and channels. An empty list
// matches every value. Apps are app ids and Channels channel ids, never
// names, so a rename keeps the rule.
type NotifyRule struct {
	ID, Name                                 string
	Kinds, Severities, Apps, Roles, Channels []string
	Email, Enabled                           bool
	CreatedBy                                string
	UpdatedAt                                time.Time
}

// NotifyEvent is an event in the outbox. AppID is "" for an organisation's
// own event (and the box's); Clears is the severity of the incident a
// recovery closes.
type NotifyEvent struct {
	ID, Kind, Severity, Clears string
	Box                        bool
	AppID, App, NodeID, Subject,
	Title, Body, Link, DedupKey, State string
	At time.Time
}

// InboxEntry is one event in a person's inbox.
type InboxEntry struct {
	OrgID  string
	Event  NotifyEvent
	ReadAt time.Time
}

// InboxFilter narrows an inbox read. BoxOnly reads the box's rows (an
// operator's box events) alone; without it, the box's rows are left out,
// so a person who is both an operator and a member of the default
// organisation reads each row once. Kind, AppID and Severity match
// exactly when set; Before keeps rows older than it, and with BeforeID
// also the rows at Before whose event id sorts below BeforeID (the last
// row of the page before, as Inbox orders them); Limit 0 is 100.
type InboxFilter struct {
	Unread, BoxOnly       bool
	Kind, AppID, Severity string
	Before                time.Time
	BeforeID              string
	Limit                 int
}

// NotifyDelivery is one attempt chain of an event to a channel or to an
// account's email. LastError is redacted by its writer.
type NotifyDelivery struct {
	ID, EventID, Medium, ChannelID, AccountID, State string
	Attempts                                         int
	NextAt                                           time.Time
	LastError                                        string
	CreatedAt, SentAt                                time.Time
}

// NotifyMute is a person's mute of a kind, an app (by id), or both (""
// is any), until a time (zero: until removed).
type NotifyMute struct {
	ID, AccountID, Kind, AppID string
	Until, CreatedAt           time.Time
}

// NotifyState is the throttle's and the watchers' state of a dedup key.
// Keys name an app by its id, never its name.
type NotifyState struct {
	Key                      string
	Open                     bool
	Severity                 string
	PendingSince, LastSentAt time.Time
	Data                     []byte
}

// Event states.
const (
	EventPending    = "pending"
	EventRouted     = "routed"
	EventSuppressed = "suppressed"
	// EventFailed is an event the router gave up on: it failed to route
	// too many times.
	EventFailed = "failed"
)

// Delivery states and media.
const (
	DeliveryPending = "pending"
	DeliverySent    = "sent"
	DeliveryDead    = "dead"
	MediumChannel   = "channel"
	MediumEmail     = "email"
)

// defaultNotifyRules are every organisation's rules from its start, as
// migration 0023 seeds them: critical alerts to owners and admins in the
// inbox and by email, warnings to them in the inbox.
var defaultNotifyRules = []NotifyRule{
	{ID: "default-critical", Name: "Critical alerts", Severities: []string{"critical"}, Roles: []string{"owner", "admin"}, Email: true},
	{ID: "default-warning", Name: "Warnings", Severities: []string{"warning"}, Roles: []string{"owner", "admin"}},
}

// seedNotifyRules writes the default rules of a new organisation, in the
// transaction that makes it (CreateOrg, EnsureOrg).
func (s *Store) seedNotifyRules(ctx context.Context, org string) error {
	for _, r := range defaultNotifyRules {
		if _, err := s.q.ExecContext(ctx, `INSERT INTO notify_rules(org_id,id,name,severities,roles,email,created_by,updated_at)
			VALUES(?,?,?,?,?,?,'system',0)`, org, r.ID, r.Name, jsonList(r.Severities), jsonList(r.Roles), boolInt(r.Email)); err != nil {
			return fmt.Errorf("store: seed the default notification rules: %w", err)
		}
	}
	return nil
}

// jsonList is a list as a JSON array; nil is [].
func jsonList(v []string) string {
	if v == nil {
		v = []string{}
	}
	b, _ := json.Marshal(v) // a []string always marshals
	return string(b)
}

// parseList reads a JSON array column; it is never nil.
func parseList(s string) ([]string, error) {
	out := []string{}
	if s == "" {
		return out, nil
	}
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		return nil, fmt.Errorf("store: a stored list does not parse: %w", err)
	}
	if out == nil {
		out = []string{}
	}
	return out, nil
}

func rowsAffected(res sql.Result, err error) (int, error) {
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// found turns no row affected into ErrNotFound.
func found(res sql.Result, err error) error {
	n, err := rowsAffected(res, err)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

// PutNotifyEvent writes an event to the outbox. Inside a transaction the
// insert runs in a savepoint, so a failure (a broken or locked outbox)
// leaves the caller's transaction as it was, to commit its own writes;
// outside one, the insert runs alone. e.AppID must be one of the handle's
// apps ("" needs an all-apps handle). An empty ID is made; an empty State
// is pending.
func (sc *Scoped) PutNotifyEvent(ctx context.Context, e NotifyEvent) error {
	if e.ID == "" {
		id, err := randHex(16)
		if err != nil {
			return err
		}
		e.ID = id
	}
	if e.State == "" {
		e.State = EventPending
	}
	insert := func(sc *Scoped) error {
		title, err := sc.st.sealText(ctx, "notify_events", "title_enc", sc.Org(), e.Title, e.ID)
		if err != nil {
			return err
		}
		body, err := sc.st.sealText(ctx, "notify_events", "body_enc", sc.Org(), e.Body, e.ID)
		if err != nil {
			return err
		}
		_, err = sc.Q().ExecContext(ctx, `INSERT INTO notify_events(org_id,id,kind,severity,clears,box,app_id,app,node_id,subject,
			title_enc,body_enc,link,dedup_key,state,at)
			VALUES(@sg_org,@id,@kind,@severity,@clears,@box,@app_id,@app,@node_id,@subject,@title,@body,@link,@dedup_key,@state,@at)`,
			sql.Named("id", e.ID), sql.Named("kind", e.Kind), sql.Named("severity", e.Severity), sql.Named("clears", e.Clears),
			sql.Named("box", boolInt(e.Box)), sql.Named("app_id", e.AppID), sql.Named("app", e.App), sql.Named("node_id", e.NodeID),
			sql.Named("subject", e.Subject), sql.Named("title", title), sql.Named("body", body), sql.Named("link", e.Link),
			sql.Named("dedup_key", e.DedupKey), sql.Named("state", e.State), sql.Named("at", ts(e.At)))
		return err
	}
	if !sc.st.tx {
		return sc.Tx(ctx, insert)
	}
	raw := sc.st.q
	// Not cancelled with ctx: a cancelled ctx must not leave the savepoint
	// open, or half undone, in a transaction the caller commits.
	bg := context.WithoutCancel(ctx)
	if _, err := raw.ExecContext(bg, `SAVEPOINT notify_event`); err != nil {
		return fmt.Errorf("store: notify event: %w", err)
	}
	if err := insert(sc); err != nil {
		if _, rerr := raw.ExecContext(bg, `ROLLBACK TO notify_event`); rerr != nil {
			return errors.Join(err, fmt.Errorf("store: notify event: roll back: %w", rerr))
		}
		if _, rerr := raw.ExecContext(bg, `RELEASE notify_event`); rerr != nil {
			return errors.Join(err, fmt.Errorf("store: notify event: release: %w", rerr))
		}
		return err
	}
	if _, err := raw.ExecContext(bg, `RELEASE notify_event`); err != nil {
		return fmt.Errorf("store: notify event: release: %w", err)
	}
	return nil
}

const eventCols = `id,kind,severity,clears,box,app_id,app,node_id,subject,title_enc,body_enc,link,dedup_key,state,at`

func (sc *Scoped) scanEvent(ctx context.Context, r rowScanner, extra ...any) (NotifyEvent, error) {
	var e NotifyEvent
	var title, body atrest.Sealed
	var box int
	var at int64
	dest := append([]any{&e.ID, &e.Kind, &e.Severity, &e.Clears, &box, &e.AppID, &e.App, &e.NodeID, &e.Subject,
		&title, &body, &e.Link, &e.DedupKey, &e.State, &at}, extra...)
	if err := r.Scan(dest...); err != nil {
		return NotifyEvent{}, err
	}
	var err error
	if e.Title, _, err = sc.st.openRecord(ctx, "notify_events", "title_enc", sc.Org(), title, e.ID); err != nil {
		return NotifyEvent{}, err
	}
	if e.Body, _, err = sc.st.openRecord(ctx, "notify_events", "body_enc", sc.Org(), body, e.ID); err != nil {
		return NotifyEvent{}, err
	}
	e.Box, e.At = box != 0, fromTS(at)
	return e, nil
}

// PendingNotifyEvents lists up to limit of the handle's pending events,
// oldest first: the box's (box) or the organisation's own, so the
// router gives each its share.
func (sc *Scoped) PendingNotifyEvents(ctx context.Context, box bool, limit int) ([]NotifyEvent, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+eventCols+` FROM notify_events
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND state='pending'
			AND box=@box
		ORDER BY at, id LIMIT @limit`, sql.Named("box", boolInt(box)), sql.Named("limit", limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotifyEvent
	for rows.Next() {
		e, err := sc.scanEvent(ctx, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// NotifyEvent returns the handle's event id; ErrNotFound if the handle
// has no such event (another app's, or another organisation's).
func (sc *Scoped) NotifyEvent(ctx context.Context, id string) (NotifyEvent, error) {
	e, err := sc.scanEvent(ctx, sc.Q().QueryRowContext(ctx, `SELECT `+eventCols+` FROM notify_events
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`,
		sql.Named("id", id)))
	if errors.Is(err, sql.ErrNoRows) {
		return NotifyEvent{}, ErrNotFound
	}
	return e, err
}

// SetNotifyEventState sets an event's state; ErrNotFound if the handle
// has no such event.
func (sc *Scoped) SetNotifyEventState(ctx context.Context, id, state string) error {
	return found(sc.Q().ExecContext(ctx, `UPDATE notify_events SET state=@state
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND id=@id`,
		sql.Named("state", state), sql.Named("id", id)))
}

const channelCols = `id,name,box,kind,service,display,enabled,config_failures,disabled_reason_enc,created_by,created_at`

func (sc *Scoped) scanChannel(ctx context.Context, r rowScanner) (NotifyChannel, error) {
	var c NotifyChannel
	var reason atrest.Sealed
	var box, enabled int
	var at int64
	err := r.Scan(&c.ID, &c.Name, &box, &c.Kind, &c.Service, &c.Display, &enabled, &c.ConfigFailures, &reason,
		&c.CreatedBy, &at)
	if err != nil {
		return NotifyChannel{}, err
	}
	c.DisabledReason, _, err = sc.st.openRecord(ctx, "notify_channels", "disabled_reason_enc", sc.Org(), reason, c.ID)
	c.Box, c.Enabled, c.CreatedAt = box != 0, enabled != 0, fromTS(at)
	return c, err
}

// NotifyChannels lists the organisation's channels (box: its box
// channels instead), by name.
func (sc *Scoped) NotifyChannels(ctx context.Context, box bool) ([]NotifyChannel, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+channelCols+` FROM notify_channels WHERE org_id=@sg_org AND box=@box
		ORDER BY name, id`, sql.Named("box", boolInt(box)))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotifyChannel
	for rows.Next() {
		c, err := sc.scanChannel(ctx, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NotifyChannelByName returns the organisation's channel (box: box
// channel) named name; ErrNotFound if there is none.
func (sc *Scoped) NotifyChannelByName(ctx context.Context, box bool, name string) (NotifyChannel, error) {
	c, err := sc.scanChannel(ctx, sc.Q().QueryRowContext(ctx, `SELECT `+channelCols+` FROM notify_channels
		WHERE org_id=@sg_org AND box=@box AND name=@name`, sql.Named("box", boolInt(box)), sql.Named("name", name)))
	if errors.Is(err, sql.ErrNoRows) {
		return NotifyChannel{}, ErrNotFound
	}
	return c, err
}

// PutNotifyChannel stores a channel, by id: a new one is inserted, an
// existing one updated (its creator and creation time kept). A taken name
// is ErrExists.
func (sc *Scoped) PutNotifyChannel(ctx context.Context, c NotifyChannel) error {
	err := sc.Tx(ctx, func(tx *Scoped) error {
		reason, err := tx.st.sealText(ctx, "notify_channels", "disabled_reason_enc", tx.Org(), c.DisabledReason, c.ID)
		if err != nil {
			return err
		}
		args := []any{sql.Named("id", c.ID), sql.Named("name", c.Name), sql.Named("box", boolInt(c.Box)),
			sql.Named("kind", c.Kind), sql.Named("service", c.Service), sql.Named("display", c.Display),
			sql.Named("enabled", boolInt(c.Enabled)), sql.Named("config_failures", c.ConfigFailures),
			sql.Named("disabled_reason", reason)}
		n, err := rowsAffected(tx.Q().ExecContext(ctx, `UPDATE notify_channels SET name=@name,box=@box,kind=@kind,service=@service,
			display=@display,enabled=@enabled,config_failures=@config_failures,
			disabled_reason_enc=CASE WHEN @keep_reason THEN disabled_reason_enc ELSE @disabled_reason END
			WHERE org_id=@sg_org AND id=@id`, append(args, sql.Named("keep_reason", c.DisabledReason == Unreadable))...))
		if err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO notify_channels(org_id,id,name,box,kind,service,display,enabled,
			config_failures,disabled_reason_enc,created_by,created_at)
			VALUES(@sg_org,@id,@name,@box,@kind,@service,@display,@enabled,@config_failures,@disabled_reason,@created_by,@created_at)`,
			append(args, sql.Named("created_by", c.CreatedBy), sql.Named("created_at", ts(c.CreatedAt)))...)
		return err
	})
	if isUnique(err) {
		return fmt.Errorf("%w: channel %q", ErrExists, c.Name)
	}
	return err
}

// DeleteNotifyChannel deletes a channel; ErrNotFound if there is none.
func (sc *Scoped) DeleteNotifyChannel(ctx context.Context, id string) error {
	return found(sc.Q().ExecContext(ctx, `DELETE FROM notify_channels WHERE org_id=@sg_org AND id=@id`, sql.Named("id", id)))
}

// NotifyRules lists the organisation's rules, by name.
func (sc *Scoped) NotifyRules(ctx context.Context) ([]NotifyRule, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT r.id,r.name,r.kinds,r.severities,r.apps,r.roles,r.email,r.channels,r.enabled,
		r.created_by,r.updated_at FROM notify_rules r WHERE r.org_id=@sg_org ORDER BY r.name, r.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotifyRule
	for rows.Next() {
		var r NotifyRule
		var kinds, sevs, apps, roles, chans string
		var email, enabled int
		var at int64
		if err := rows.Scan(&r.ID, &r.Name, &kinds, &sevs, &apps, &roles, &email, &chans, &enabled, &r.CreatedBy, &at); err != nil {
			return nil, err
		}
		for _, l := range []struct {
			s string
			d *[]string
		}{{kinds, &r.Kinds}, {sevs, &r.Severities}, {apps, &r.Apps}, {roles, &r.Roles}, {chans, &r.Channels}} {
			v, err := parseList(l.s)
			if err != nil {
				return nil, err
			}
			*l.d = v
		}
		r.Email, r.Enabled, r.UpdatedAt = email != 0, enabled != 0, fromTS(at)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PutNotifyRule stores a rule, by id: a new one is inserted, an existing
// one updated (its creator kept). A taken name is ErrExists.
func (sc *Scoped) PutNotifyRule(ctx context.Context, r NotifyRule) error {
	err := sc.Tx(ctx, func(tx *Scoped) error {
		args := []any{sql.Named("id", r.ID), sql.Named("name", r.Name), sql.Named("kinds", jsonList(r.Kinds)),
			sql.Named("severities", jsonList(r.Severities)), sql.Named("rule_apps", jsonList(r.Apps)),
			sql.Named("roles", jsonList(r.Roles)), sql.Named("email", boolInt(r.Email)),
			sql.Named("channels", jsonList(r.Channels)), sql.Named("enabled", boolInt(r.Enabled)),
			sql.Named("updated_at", ts(r.UpdatedAt))}
		n, err := rowsAffected(tx.Q().ExecContext(ctx, `UPDATE notify_rules SET name=@name,kinds=@kinds,severities=@severities,
			apps=@rule_apps,roles=@roles,email=@email,channels=@channels,enabled=@enabled,updated_at=@updated_at
			WHERE org_id=@sg_org AND id=@id`, args...))
		if err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO notify_rules(org_id,id,name,kinds,severities,apps,roles,email,channels,
			enabled,created_by,updated_at)
			VALUES(@sg_org,@id,@name,@kinds,@severities,@rule_apps,@roles,@email,@channels,@enabled,@created_by,@updated_at)`,
			append(args, sql.Named("created_by", r.CreatedBy))...)
		return err
	})
	if isUnique(err) {
		return fmt.Errorf("%w: rule %q", ErrExists, r.Name)
	}
	return err
}

// DeleteNotifyRule deletes a rule; ErrNotFound if there is none.
func (sc *Scoped) DeleteNotifyRule(ctx context.Context, id string) error {
	return found(sc.Q().ExecContext(ctx, `DELETE FROM notify_rules WHERE org_id=@sg_org AND id=@id`, sql.Named("id", id)))
}

// AddInbox puts event e in an account's inbox, with the event's app and
// box flag; e.AppID must be one of the handle's apps. A row already there
// is kept as it is.
func (sc *Scoped) AddInbox(ctx context.Context, accountID string, e NotifyEvent) error {
	_, err := sc.Q().ExecContext(ctx, `INSERT INTO notify_inbox(org_id,account_id,event_id,app_id,box,at)
		VALUES(@sg_org,@account,@event,@app_id,@box,@at)`,
		sql.Named("account", accountID), sql.Named("event", e.ID), sql.Named("app_id", e.AppID),
		sql.Named("box", boolInt(e.Box)), sql.Named("at", ts(e.At)))
	if isUnique(err) {
		return nil
	}
	return err
}

// Inbox lists an account's inbox in the handle's organisation, newest
// first: only rows of the handle's apps (an organisation's own events
// need an all-apps handle), narrowed by f.
func (sc *Scoped) Inbox(ctx context.Context, accountID string, f InboxFilter) ([]InboxEntry, error) {
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	rows, err := sc.Q().QueryContext(ctx, `SELECT e.id,e.kind,e.severity,e.clears,e.box,e.app_id,e.app,e.node_id,e.subject,
		e.title_enc,e.body_enc,e.link,e.dedup_key,e.state,e.at,i.read_at
		FROM notify_inbox i
		JOIN notify_events e ON e.org_id=@sg_org AND (@sg_all OR e.app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND e.id=i.event_id
		WHERE i.org_id=@sg_org AND (@sg_all OR i.app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND i.account_id=@account AND i.box=@box
			AND (@unread=0 OR i.read_at=0) AND (@kind='' OR e.kind=@kind) AND (@filter_app='' OR i.app_id=@filter_app)
			AND (@severity='' OR e.severity=@severity)
			AND (@before=0 OR i.at<@before OR (@before_id<>'' AND i.at=@before AND i.event_id<@before_id))
		ORDER BY i.at DESC, i.event_id DESC LIMIT @limit`,
		sql.Named("account", accountID), sql.Named("box", boolInt(f.BoxOnly)), sql.Named("unread", boolInt(f.Unread)),
		sql.Named("kind", f.Kind), sql.Named("filter_app", f.AppID), sql.Named("severity", f.Severity),
		sql.Named("before", ts(f.Before)), sql.Named("before_id", f.BeforeID), sql.Named("limit", limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []InboxEntry
	for rows.Next() {
		var read int64
		e, err := sc.scanEvent(ctx, rows, &read)
		if err != nil {
			return nil, err
		}
		out = append(out, InboxEntry{OrgID: sc.scope.org, Event: e, ReadAt: fromTS(read)})
	}
	return out, rows.Err()
}

// UnreadCount counts an account's unread inbox rows of the handle's apps
// in the handle's organisation: the box's rows alone (box), or without
// them, as Inbox's BoxOnly reads them, so a row is never counted twice.
func (sc *Scoped) UnreadCount(ctx context.Context, accountID string, box bool) (int, error) {
	var n int
	err := sc.Q().QueryRowContext(ctx, `SELECT COUNT(*) FROM notify_inbox
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND account_id=@account AND box=@box AND read_at=0`,
		sql.Named("account", accountID), sql.Named("box", boolInt(box))).Scan(&n)
	return n, err
}

// MarkRead marks an account's unread rows of eventIDs (nil: every row) of
// the handle's apps read at at: the box's rows alone (box), or without
// them, as Inbox's BoxOnly reads them. For an agent (byAgent) a critical
// alert and every alert about the audit log stay unread: they are for the
// person. It returns how many it marked.
func (sc *Scoped) MarkRead(ctx context.Context, accountID string, eventIDs []string, box, byAgent bool, at time.Time) (int, error) {
	every := eventIDs == nil
	return rowsAffected(sc.Q().ExecContext(ctx, `UPDATE notify_inbox SET read_at=@at
		WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids)))
			AND account_id=@account AND box=@box AND read_at=0
			AND (@every=1 OR event_id IN (SELECT value FROM json_each(@ids)))
			AND (@agent=0 OR NOT EXISTS (SELECT 1 FROM notify_events e WHERE e.org_id=@sg_org
				AND (@sg_all OR e.app_id IN (SELECT value FROM json_each(@sg_app_ids)))
				AND e.id=notify_inbox.event_id AND (e.severity='critical' OR e.kind LIKE 'audit.%')))`,
		sql.Named("at", ts(at)), sql.Named("account", accountID), sql.Named("box", boolInt(box)),
		sql.Named("every", boolInt(every)), sql.Named("ids", jsonList(eventIDs)), sql.Named("agent", boolInt(byAgent))))
}

const deliveryCols = `id,event_id,medium,channel_id,account_id,state,attempts,next_at,last_error_enc,created_at,sent_at`

// PutDelivery stores a delivery, by id: a new one is inserted; an
// existing one gets d's state, attempts, next and last error and sent
// time.
func (sc *Scoped) PutDelivery(ctx context.Context, d NotifyDelivery) error {
	if d.State == "" {
		d.State = DeliveryPending
	}
	return sc.Tx(ctx, func(tx *Scoped) error {
		lastErr, err := tx.st.sealText(ctx, "notify_deliveries", "last_error_enc", tx.Org(), d.LastError, d.ID)
		if err != nil {
			return err
		}
		args := []any{sql.Named("id", d.ID), sql.Named("state", d.State), sql.Named("attempts", d.Attempts),
			sql.Named("next_at", ts(d.NextAt)), sql.Named("last_error", lastErr), sql.Named("sent_at", ts(d.SentAt))}
		n, err := rowsAffected(tx.Q().ExecContext(ctx, `UPDATE notify_deliveries SET state=@state,attempts=@attempts,
			next_at=@next_at,last_error_enc=@last_error,sent_at=@sent_at WHERE org_id=@sg_org AND id=@id`, args...))
		if err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO notify_deliveries(org_id,id,event_id,medium,channel_id,account_id,state,
			attempts,next_at,last_error_enc,created_at,sent_at)
			VALUES(@sg_org,@id,@event_id,@medium,@channel_id,@account_id,@state,@attempts,@next_at,@last_error,@created_at,@sent_at)`,
			append(args, sql.Named("event_id", d.EventID), sql.Named("medium", d.Medium), sql.Named("channel_id", d.ChannelID),
				sql.Named("account_id", d.AccountID), sql.Named("created_at", ts(d.CreatedAt)))...)
		return err
	})
}

// DropDeliveries ends the organisation's pending deliveries to channel
// channelID: they are dead, with why.
func (sc *Scoped) DropDeliveries(ctx context.Context, channelID, why string) error {
	return sc.Tx(ctx, func(tx *Scoped) error {
		rows, err := tx.Q().QueryContext(ctx, `SELECT id FROM notify_deliveries
			WHERE org_id=@sg_org AND channel_id=@channel AND medium='channel' AND state='pending'`, sql.Named("channel", channelID))
		if err != nil {
			return err
		}
		ids, err := scanColumn[string](rows)
		if err != nil {
			return err
		}
		for _, id := range ids {
			sealed, err := tx.st.sealText(ctx, "notify_deliveries", "last_error_enc", tx.Org(), why, id)
			if err != nil {
				return err
			}
			if _, err := tx.Q().ExecContext(ctx, `UPDATE notify_deliveries SET state='dead',last_error_enc=@why
				WHERE org_id=@sg_org AND id=@id`, sql.Named("why", sealed), sql.Named("id", id)); err != nil {
				return err
			}
		}
		return nil
	})
}

// DueDeliveries lists up to limit pending deliveries due at now (next_at
// at or before it), oldest first: those of the box's events (box), or of
// the organisation's own (a delivery whose event is gone counts as the
// organisation's).
func (sc *Scoped) DueDeliveries(ctx context.Context, now time.Time, box bool, limit int) ([]NotifyDelivery, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+deliveryCols+` FROM notify_deliveries d
		WHERE d.org_id=@sg_org AND d.state='pending' AND d.next_at<=@now
			AND @box=(SELECT COALESCE(MAX(e.box),0) FROM notify_events e WHERE e.org_id=@sg_org
				AND (@sg_all OR e.app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND e.id=d.event_id)
		ORDER BY d.next_at, d.created_at, d.id LIMIT @limit`,
		sql.Named("now", ts(now)), sql.Named("box", boolInt(box)), sql.Named("limit", limit))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotifyDelivery
	for rows.Next() {
		var d NotifyDelivery
		var lastErr atrest.Sealed
		var next, created, sent int64
		if err := rows.Scan(&d.ID, &d.EventID, &d.Medium, &d.ChannelID, &d.AccountID, &d.State, &d.Attempts, &next,
			&lastErr, &created, &sent); err != nil {
			return nil, err
		}
		if d.LastError, _, err = sc.st.openRecord(ctx, "notify_deliveries", "last_error_enc", sc.Org(), lastErr, d.ID); err != nil {
			return nil, err
		}
		d.NextAt, d.CreatedAt, d.SentAt = fromTS(next), fromTS(created), fromTS(sent)
		out = append(out, d)
	}
	return out, rows.Err()
}

// NotifyMutes lists an account's mutes ("": every account's), oldest
// first.
func (sc *Scoped) NotifyMutes(ctx context.Context, accountID string) ([]NotifyMute, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT id,account_id,kind,app_id,until,created_at FROM notify_mutes
		WHERE org_id=@sg_org AND (@account='' OR account_id=@account) ORDER BY created_at, id`, sql.Named("account", accountID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotifyMute
	for rows.Next() {
		var m NotifyMute
		var until, at int64
		if err := rows.Scan(&m.ID, &m.AccountID, &m.Kind, &m.AppID, &until, &at); err != nil {
			return nil, err
		}
		m.Until, m.CreatedAt = fromTS(until), fromTS(at)
		out = append(out, m)
	}
	return out, rows.Err()
}

// PutNotifyMute stores a mute, by id: a new one is inserted; the
// account's own existing one gets m's kind, app and end. An id another
// account holds is ErrExists.
func (sc *Scoped) PutNotifyMute(ctx context.Context, m NotifyMute) error {
	err := sc.Tx(ctx, func(tx *Scoped) error {
		args := []any{sql.Named("id", m.ID), sql.Named("account", m.AccountID), sql.Named("kind", m.Kind),
			sql.Named("mute_app", m.AppID), sql.Named("until", ts(m.Until))}
		n, err := rowsAffected(tx.Q().ExecContext(ctx, `UPDATE notify_mutes SET kind=@kind,app_id=@mute_app,until=@until
			WHERE org_id=@sg_org AND id=@id AND account_id=@account`, args...))
		if err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO notify_mutes(org_id,id,account_id,kind,app_id,until,created_at)
			VALUES(@sg_org,@id,@account,@kind,@mute_app,@until,@created_at)`, append(args, sql.Named("created_at", ts(m.CreatedAt)))...)
		return err
	})
	if isUnique(err) {
		return fmt.Errorf("%w: mute", ErrExists)
	}
	return err
}

// DeleteNotifyMute deletes an account's mute; ErrNotFound if the account
// has no such mute (another's included).
func (sc *Scoped) DeleteNotifyMute(ctx context.Context, accountID, id string) error {
	return found(sc.Q().ExecContext(ctx, `DELETE FROM notify_mutes WHERE org_id=@sg_org AND id=@id AND account_id=@account`,
		sql.Named("id", id), sql.Named("account", accountID)))
}

const stateCols = `key,open,severity,pending_since,last_sent_at,data_enc`

func (sc *Scoped) scanState(ctx context.Context, r rowScanner) (NotifyState, error) {
	var st NotifyState
	var open int
	var since, sent int64
	var sealed atrest.Sealed
	if err := r.Scan(&st.Key, &open, &st.Severity, &since, &sent, &sealed); err != nil {
		return NotifyState{}, err
	}
	data, ok, err := sc.st.openRecord(ctx, "notify_state", "data_enc", sc.Org(), sealed, st.Key)
	if err != nil {
		return NotifyState{}, err
	}
	st.Open, st.PendingSince, st.LastSentAt = open != 0, fromTS(since), fromTS(sent)
	if ok && data != "" {
		st.Data = []byte(data)
	}
	return st, nil
}

// NotifyStateOf returns a key's state, and whether there is one.
func (sc *Scoped) NotifyStateOf(ctx context.Context, key string) (NotifyState, bool, error) {
	st, err := sc.scanState(ctx, sc.Q().QueryRowContext(ctx, `SELECT `+stateCols+` FROM notify_state WHERE org_id=@sg_org AND key=@key`,
		sql.Named("key", key)))
	if errors.Is(err, sql.ErrNoRows) {
		return NotifyState{}, false, nil
	}
	if err != nil {
		return NotifyState{}, false, err
	}
	return st, true, nil
}

// PutNotifyState stores a key's state, replacing what was there.
func (sc *Scoped) PutNotifyState(ctx context.Context, st NotifyState) error {
	return sc.Tx(ctx, func(tx *Scoped) error {
		data, err := tx.st.sealText(ctx, "notify_state", "data_enc", tx.Org(), string(st.Data), st.Key)
		if err != nil {
			return err
		}
		args := []any{sql.Named("key", st.Key), sql.Named("open", boolInt(st.Open)), sql.Named("severity", st.Severity),
			sql.Named("pending_since", ts(st.PendingSince)), sql.Named("last_sent_at", ts(st.LastSentAt)),
			sql.Named("data", data)}
		n, err := rowsAffected(tx.Q().ExecContext(ctx, `UPDATE notify_state SET open=@open,severity=@severity,
			pending_since=@pending_since,last_sent_at=@last_sent_at,data_enc=@data WHERE org_id=@sg_org AND key=@key`, args...))
		if err != nil || n > 0 {
			return err
		}
		_, err = tx.Q().ExecContext(ctx, `INSERT INTO notify_state(org_id,key,open,severity,pending_since,last_sent_at,data_enc)
			VALUES(@sg_org,@key,@open,@severity,@pending_since,@last_sent_at,@data)`, args...)
		return err
	})
}

// DeleteNotifyState deletes a key's state; deleting a key with none is
// not an error.
func (sc *Scoped) DeleteNotifyState(ctx context.Context, key string) error {
	_, err := sc.Q().ExecContext(ctx, `DELETE FROM notify_state WHERE org_id=@sg_org AND key=@key`, sql.Named("key", key))
	return err
}

// NotifyStates lists the states whose key starts with prefix ("": every
// key), by key.
func (sc *Scoped) NotifyStates(ctx context.Context, prefix string) ([]NotifyState, error) {
	rows, err := sc.Q().QueryContext(ctx, `SELECT `+stateCols+` FROM notify_state
		WHERE org_id=@sg_org AND substr(key,1,length(@prefix))=@prefix ORDER BY key`, sql.Named("prefix", prefix))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []NotifyState
	for rows.Next() {
		st, err := sc.scanState(ctx, rows)
		if err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// SweepNotify deletes the handle's events and inbox rows from before
// events, the organisation's deliveries made before deliveries, and the
// throttle's closed keys last sent before states: past its window a key
// that is not open tells the throttle nothing, and one whose subject comes
// once (a job, a version, a token) would stay for good. The watchers' own
// keys (seen/, svc/) are not the throttle's.
func (sc *Scoped) SweepNotify(ctx context.Context, events, deliveries, states time.Time) error {
	return sc.Tx(ctx, func(tx *Scoped) error {
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM notify_inbox
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND at<@before`,
			sql.Named("before", ts(events))); err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM notify_events
			WHERE org_id=@sg_org AND (@sg_all OR app_id IN (SELECT value FROM json_each(@sg_app_ids))) AND at<@before`,
			sql.Named("before", ts(events))); err != nil {
			return err
		}
		if _, err := tx.Q().ExecContext(ctx, `DELETE FROM notify_deliveries WHERE org_id=@sg_org AND created_at<@before`,
			sql.Named("before", ts(deliveries))); err != nil {
			return err
		}
		_, err := tx.Q().ExecContext(ctx, `DELETE FROM notify_state WHERE org_id=@sg_org AND open=0
			AND last_sent_at>0 AND last_sent_at<@before AND substr(key,1,5)<>'seen/' AND substr(key,1,4)<>'svc/'`,
			sql.Named("before", ts(states)))
		return err
	})
}

// Transient reports whether err is the database's passing trouble rather
// than anything about the rows read or written: a busy or locked
// database, a connection gone or closed, or a cancelled or timed-out
// context. A caller may try again later without counting it against what
// it was doing.
func Transient(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, sql.ErrConnDone) || errors.Is(err, driver.ErrBadConn) {
		return true
	}
	msg := err.Error()
	for _, s := range []string{"SQLITE_BUSY", "SQLITE_LOCKED", "database is locked", "database table is locked",
		"sql: database is closed", "unable to open database"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}
