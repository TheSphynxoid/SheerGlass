// Package notify holds what notifications are made of, apart from where
// they are stored and how they are sent: the kinds of event, the
// throttle (Decide), rule matching, the text of a message, and the egress
// dialer every outgoing notification connection goes through.
package notify

import (
	"slices"
	"time"
)

// Kind is an event's kind, as the spec's table names it.
type Kind string

// Severity is how urgent an event is.
type Severity string

// Severities.
const (
	Critical Severity = "critical"
	Warning  Severity = "warning"
	Info     Severity = "info"
)

// Scope is who an event concerns: an app's people, an organisation's, or
// the box's operators.
type Scope string

// Scopes.
const (
	ScopeApp Scope = "app"
	ScopeOrg Scope = "org"
	ScopeBox Scope = "box"
)

// The kinds of this release.
const (
	DeployFailed      Kind = "deploy.failed"
	DeploySucceeded   Kind = "deploy.succeeded"
	ServiceDown       Kind = "service.down"
	ServiceRestarting Kind = "service.restarting"
	ServiceUnhealthy  Kind = "service.unhealthy"
	ServiceRecovered  Kind = "service.recovered"
	BackupFailed      Kind = "backup.failed"
	BackupMissed      Kind = "backup.missed"
	BackupRecovered   Kind = "backup.recovered"
	JobFailed         Kind = "job.failed"
	NodeDown          Kind = "node.down"
	NodeRecovered     Kind = "node.recovered"
	DiskLow           Kind = "disk.low"
	CleanupFailed     Kind = "cleanup.failed"
	CertExpiring      Kind = "cert.expiring"
	TokenExpiring     Kind = "token.expiring"
	ChannelDisabled   Kind = "notify.channel_disabled"
	UpgradeAvailable  Kind = "upgrade.available"
	SecurityAffected  Kind = "security.affected"
	SecurityFixed     Kind = "security.fixed"
	AuditBroken       Kind = "audit.broken"
	AuditAccepted     Kind = "audit.accepted"
	AuditBoxBroken    Kind = "audit.box_broken"
	AuditBoxAccepted  Kind = "audit.box_accepted"
	NodeKeyChanged    Kind = "node.key_changed"
	PlainBackups      Kind = "upgrade.plain_backups"
	ScrubPending      Kind = "encryption.scrub_pending"
	// CodesGuessed: someone with an account's password got its
	// authenticator code wrong too often (Subject: the account's name).
	CodesGuessed Kind = "account.codes_guessed"
	// NodeInsecure: a node polls the control plane over plain HTTP from
	// another machine, without a pinned key (NodeName).
	NodeInsecure Kind = "node.insecure"
	// NodeNetworkConflict: a network a node keeps pins a range the node
	// uses now (Subject: which app's network, and the range).
	NodeNetworkConflict Kind = "node.network_conflict"
	// NodeApplyStuck: a node has been applying its assignment for longer
	// than an apply should take; node.recovered closes it.
	NodeApplyStuck Kind = "node.apply_stuck"
	// NodePullGivenUp: a node gave up the pull of an app's image, which held
	// its apply, and every organisation's work there, meanwhile.
	NodePullGivenUp Kind = "node.pull_given_up"
)

type kindInfo struct {
	severity Severity
	scope    Scope
	recovers []Kind
	// incident marks a condition that opens and stays open until a
	// recovery closes it (or for good, as token.expiring and
	// upgrade.available). Deploy, job, cleanup and channel kinds are
	// single happenings, each failure its own.
	incident bool
	// window is, for a happening, the least time between two messages of
	// one key (15 minutes; a day for cleanup.failed, whose run is daily);
	// for an incident, how often an open key is sent again (0:
	// never, until it closes and re-opens).
	window time.Duration
}

// window15 is most happenings' window, and the flap hold of an incident that
// re-opens: at most one message per key per 15 minutes.
const window15 = 15 * time.Minute

// daily is the repeat of backup.failed, backup.missed, disk.low and
// cert.expiring while they hold, and cleanup.failed's window. An hour less
// than a day: what is checked at the same time each day is never a little
// early for it, and so sent every other day.
const daily = 23 * time.Hour

// weekly is the repeat of security.affected while it holds.
const weekly = 7 * 24 * time.Hour

var kinds = []Kind{
	DeployFailed, DeploySucceeded,
	ServiceDown, ServiceRestarting, ServiceUnhealthy, ServiceRecovered,
	BackupFailed, BackupMissed, BackupRecovered,
	JobFailed,
	NodeDown, NodeRecovered,
	DiskLow, CleanupFailed, CertExpiring,
	TokenExpiring, ChannelDisabled, UpgradeAvailable,
	SecurityAffected, SecurityFixed,
	AuditBroken, AuditAccepted, AuditBoxBroken, AuditBoxAccepted,
	NodeKeyChanged, PlainBackups, ScrubPending,
	CodesGuessed, NodeInsecure, NodeNetworkConflict,
	NodeApplyStuck, NodePullGivenUp,
}

var kindTable = map[Kind]kindInfo{
	DeployFailed:      {severity: Critical, scope: ScopeApp, window: window15},
	DeploySucceeded:   {severity: Info, scope: ScopeApp, window: window15},
	ServiceDown:       {severity: Critical, scope: ScopeApp, incident: true},
	ServiceRestarting: {severity: Warning, scope: ScopeApp, incident: true},
	ServiceUnhealthy:  {severity: Warning, scope: ScopeApp, incident: true},
	ServiceRecovered:  {severity: Info, scope: ScopeApp, recovers: []Kind{ServiceDown, ServiceRestarting, ServiceUnhealthy}},
	BackupFailed:      {severity: Critical, scope: ScopeApp, incident: true, window: daily},
	BackupMissed:      {severity: Warning, scope: ScopeApp, incident: true, window: daily},
	BackupRecovered:   {severity: Info, scope: ScopeApp, recovers: []Kind{BackupFailed, BackupMissed}},
	JobFailed:         {severity: Warning, scope: ScopeApp, window: window15},
	NodeDown:          {severity: Critical, scope: ScopeOrg, incident: true},
	NodeRecovered:     {severity: Info, scope: ScopeOrg, recovers: []Kind{NodeDown, NodeApplyStuck}},
	DiskLow:           {severity: Warning, scope: ScopeBox, incident: true, window: daily},
	CleanupFailed:     {severity: Warning, scope: ScopeBox, window: daily},
	CertExpiring:      {severity: Warning, scope: ScopeBox, incident: true, window: daily},
	TokenExpiring:     {severity: Info, scope: ScopeOrg, incident: true},
	ChannelDisabled:   {severity: Warning, scope: ScopeOrg, window: window15},
	UpgradeAvailable:  {severity: Info, scope: ScopeBox, incident: true},
	SecurityAffected:  {severity: Critical, scope: ScopeBox, incident: true, window: weekly},
	SecurityFixed:     {severity: Info, scope: ScopeBox, recovers: []Kind{SecurityAffected}},
	AuditBroken:       {severity: Critical, scope: ScopeOrg, incident: true},
	AuditAccepted:     {severity: Info, scope: ScopeOrg, recovers: []Kind{AuditBroken}},
	AuditBoxBroken:    {severity: Critical, scope: ScopeBox, incident: true},
	AuditBoxAccepted:  {severity: Info, scope: ScopeBox, recovers: []Kind{AuditBoxBroken}},
	// One message per node and key: its raiser sets Critical when the
	// organisation's approval of the key is awaited.
	NodeKeyChanged: {severity: Warning, scope: ScopeOrg, window: window15},
	// Sent once while older upgrade backups hold plain text: it never closes.
	PlainBackups: {severity: Warning, scope: ScopeBox, incident: true},
	// Once a day while the old plain text is still in the database.
	ScrubPending: {severity: Warning, scope: ScopeBox, incident: true, window: daily},
	// Once per account and window: the operators, and the account itself
	// by email (boxPlan).
	CodesGuessed: {severity: Critical, scope: ScopeBox, window: window15},
	// Once per node, while it holds: it never closes (a poll over TLS
	// clears the node's mark, not the message).
	NodeInsecure: {severity: Warning, scope: ScopeBox, incident: true},
	// As disk.low: sent again once a day per node, network and range while
	// the node reports it.
	NodeNetworkConflict: {severity: Warning, scope: ScopeBox, incident: true, window: daily},
	// Once per node while it holds, to every organisation the node serves:
	// their deploys, runs and backups there wait.
	NodeApplyStuck: {severity: Warning, scope: ScopeOrg, incident: true},
	// To the operators, naming the app and its organisation: once a day per
	// node and app while its pulls are given up.
	NodePullGivenUp: {severity: Warning, scope: ScopeBox, incident: true, window: daily},
}

// Kinds lists every kind, in the spec's order.
func Kinds() []Kind { return slices.Clone(kinds) }

// Valid reports whether k is a kind of this release.
func (k Kind) Valid() bool {
	_, ok := kindTable[k]
	return ok
}

// Severity is the kind's severity in the spec's table. DiskLow is Warning;
// its raiser sets Critical on the event at 95%. AuditBroken and AuditBoxBroken
// are Critical; their raiser sets Warning while a log only can't be checked.
func (k Kind) Severity() Severity { return kindTable[k].severity }

// Scope is the kind's scope in the spec's table.
func (k Kind) Scope() Scope { return kindTable[k].scope }

// Recovers lists the kinds a recovery closes; nil for any other kind.
func (k Kind) Recovers() []Kind { return slices.Clone(kindTable[k].recovers) }

// IsRecovery reports whether k closes other kinds.
func (k Kind) IsRecovery() bool { return len(kindTable[k].recovers) > 0 }

// Incident reports whether k opens a condition that stays open until a
// recovery closes it (token.expiring and upgrade.available never close:
// they are sent once per key). Deploy, job, cleanup and channel kinds are
// not incidents.
func (k Kind) Incident() bool { return kindTable[k].incident }

// Window is, for a kind that is not an incident, the least time between
// two messages of one key (15 minutes; a day for cleanup.failed). For an
// incident it is how often an
// open key is sent again: a day for backup.failed, backup.missed,
// disk.low, cert.expiring and encryption.scrub_pending, 7 days for security.affected, 0 (never,
// until it closes and re-opens) for the others. A recovery has none.
func (k Kind) Window() time.Duration { return kindTable[k].window }

// Valid reports whether s is one of the three severities.
func (s Severity) Valid() bool { return s == Critical || s == Warning || s == Info }

// rank orders severities, Info lowest.
func (s Severity) rank() int {
	switch s {
	case Critical:
		return 3
	case Warning:
		return 2
	case Info:
		return 1
	}
	return 0
}

// Max is the higher of two severities.
func Max(a, b Severity) Severity {
	if b.rank() > a.rank() {
		return b
	}
	return a
}

// Event is one notification-worthy happening.
//
// Org is the organisation's id ("" with Box for a box event). AppID is the
// app's id and App its name at the time; both are "" for an organisation's
// or the box's event. Node is the node's id (it enters the key) and
// NodeName its name, for the text. Subject is what the event is about
// within its app or node (a service, a resource, a volume, a token's name,
// a version). Clears is, on a recovery, the severity of the incident it
// closes, which the router fills in.
//
// ID is the stored event's id ("" before it is stored): a webhook's
// receiver deduplicates retries by it.
//
// Percent (DiskLow) and Expires (CertExpiring, TokenExpiring) feed the
// title only; the raiser sets Title from Title(e), so a stored event keeps
// its text without them.
type Event struct {
	ID               string
	Kind             Kind
	Severity, Clears Severity
	Org              string
	Box              bool
	AppID, App       string
	Node, NodeName   string
	Subject          string
	Title, Body      string
	Link             string
	At               time.Time

	Percent int
	Expires time.Time
}

// severity is the event's severity, or its kind's when it has none.
func (e Event) severity() Severity {
	if e.Severity != "" {
		return e.Severity
	}
	return e.Kind.Severity()
}

// Key is the event's dedup key. It names the app by its id, never its
// name, so a new app on a freed name starts with no state. The key of a
// kind whose severity varies (graded) carries it, so a warning that turns
// critical is sent again.
func (e Event) Key() string {
	k := string(e.Kind) + "/" + e.AppID + "/" + e.Node + "/" + e.Subject
	if e.Kind.graded() {
		k += "/" + string(e.severity())
	}
	return k
}

func (k Kind) graded() bool { return k == DiskLow || k == AuditBroken || k == AuditBoxBroken }

// ClearsKeys lists, for a recovery, the key of each kind it closes with the
// event's app, node and subject; nil for any other kind.
func (e Event) ClearsKeys() []string {
	rec := kindTable[e.Kind].recovers
	if len(rec) == 0 {
		return nil
	}
	keys := make([]string, 0, len(rec))
	for _, k := range rec {
		c := Event{Kind: k, AppID: e.AppID, Node: e.Node, Subject: e.Subject}
		if k.graded() {
			c.Severity = Warning
			keys = append(keys, c.Key())
			c.Severity = Critical
		}
		keys = append(keys, c.Key())
	}
	return keys
}
