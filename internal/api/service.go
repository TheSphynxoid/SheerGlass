package api

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	sheerglass "github.com/TheSphynxoid/sheerglass"
	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/clock"
	"github.com/TheSphynxoid/sheerglass/internal/data"
	"github.com/TheSphynxoid/sheerglass/internal/ingress"
	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/settings"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/telemetry"
	"github.com/TheSphynxoid/sheerglass/internal/textcap"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// The service layer. Service holds the control plane's dependencies and
// its operations: typed inputs, typed results and *ServiceError for what
// the caller did wrong. Validation and audit happen here, never in the
// transports; the JSON API (Server) and the UI are thin handlers over it.

// Options are the service's dependencies.
type Options struct {
	// ToolOutput runs a local program by name without a shell and returns
	// what it printed (RunTool): the server's ssh and rclone, which tell
	// the host its own backup target reaches (selfReaches). nil asks no
	// tool: an sftp host or an rclone remote is then not told.
	ToolOutput func(ctx context.Context, name string, args ...string) ([]byte, error)
	// ServerPin returns the private listener's current pin ("sha256:...",
	// or "" when it has none); join tokens minted by the service carry it.
	// nil: tokens carry none (the form before pinning).
	ServerPin   func() string
	Store       *store.Store
	Audit       *audit.Log
	Vault       *secrets.Vault
	Data        data.Driver
	PollTimeout time.Duration // 0 = DefaultPollTimeout
	// Settings holds each org's current settings: deploys, info, logs and
	// metrics read it at use, so a saved setting needs no restart. nil
	// means every org has the default settings (nothing stored).
	Settings *settings.Holder
	// SettingsStore stores the settings SaveSettings saves; nil refuses
	// saves.
	SettingsStore *settings.Store
	// NewCloudflare builds the Cloudflare client of an org's Cloudflare
	// settings (enabled ones only); nil means Cloudflare is never used.
	NewCloudflare func(cf settings.Cloudflare, org string) ingress.Cloudflare
	// Cloudflare, when set, is used for every org whatever its settings
	// (a test override of NewCloudflare).
	Cloudflare ingress.Cloudflare
	// Reschedule restarts the control plane's backup on schedule after a
	// save of the default org's Backups group (the self target is read at
	// each run); nil skips it. Its error must not carry a secret value.
	Reschedule func(org, schedule string) error
	// IgnoredKeys are the sheerglassd.yaml keys the server ignores (they
	// now live in the settings), as the file names them.
	IgnoredKeys []string
	// PublicListen is public_listen from sheerglassd.yaml ("" when unset): a
	// save of ingress.edge_subnet that would leave it outside the new
	// subnet's gateway is refused.
	PublicListen string
	// DirectLookup and DirectCert, when set (tests), resolve a name in
	// direct mode ("ip4" or "ip6") and check the box's certificate for it,
	// in place of the system's resolver and the box's loopback
	// (directroutes.go).
	DirectLookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
	DirectCert   func(ctx context.Context, host string) error
	// Listen is listen from sheerglassd.yaml, the private listener's
	// address ("" when unknown): the verifier's port (ingress.verify_port)
	// may not be its port.
	Listen string
	// EdgeGatewaysFile keeps the sg-edge gateways the nodes reported
	// (state_dir/EdgeGatewaysFile), so a restart starts with them; ""
	// keeps them in memory only.
	EdgeGatewaysFile string
	// PublicActivity is told of each request a pinned ingress proxy sends
	// to the public listener (PublicEntry.Activity); Status warns when
	// none came while the entry is on. nil: no such warning.
	PublicActivity *PublicActivity
	// Version is served by GET /v1/info.
	Version string
	// UpdatePaths are the box-side update files; empty paths mean the
	// server cannot ask its box to update.
	UpdatePaths UpdatePaths
	// ReleaseHTTP is the client of the on-demand release check; nil means
	// a plain client (tests inject one).
	ReleaseHTTP *http.Client
	// Now is the clock of sign-in limits and TOTP; nil means time.Now.
	Now func() time.Time
	// AttemptClock times the waits of sign-in attempts after failures
	// (signin.go); nil means the real clock. Tests set one that does not
	// wait.
	AttemptClock clock.Clock
	// RenameWake is sent to (never blocking) when the prefix rename has
	// something to do now (rename.go): sheerglassd's rename loop runs a
	// pass. nil: no wake is sent.
	RenameWake chan struct{}
	// MoveFault, when set (tests), is called by MoveApp after each step of
	// its transaction (grant, drops, rows, secrets, hosts, boundaries,
	// spec, fragments, state, audit): an error fails the move there, and
	// the transaction rolls back. It is called once more, as settle, after
	// the commit and before the settle: an error then skips the settle,
	// as a server that died there would. nil outside tests.
	MoveFault func(step string) error
	// NotifyResolver looks up the hosts notifications are sent to (nil:
	// the system's). Tests set a fake, so they never do real DNS.
	NotifyResolver notify.Resolver
	// AtRest is what the server knows of its machine for the encryption
	// page (encryption.go).
	AtRest AtRestHost
}

// Service is the control plane's operations over its dependencies.
type Service struct {
	refused        refusalTally // refused sign-ins written once a window (auditSignInRefusal)
	refusedWrites  refusalTally // refused writes written once a window (auditRefusal)
	attemptsPruned atomic.Int64 // when pruneAttempts last ran (unix ns)
	// getenv reads the server's environment (os.Getenv); tests replace it.
	getenv func(string) string
	// toolOutput runs a local program of the server's, without a shell
	// (Options.ToolOutput); nil asks no tool.
	toolOutput func(ctx context.Context, name string, args ...string) ([]byte, error)
	// nodeBudget is what the organisations granted a node may take of its
	// assignment together (shareBoundary); 0 is nodeShareBudget. Tests
	// make it small.
	nodeBudget int

	// badSpecs are the stored spec versions the cleanup history could not
	// read ("<org>/<app>/<version>"), each logged once.
	badSpecs sync.Map

	// deploying counts the deploys under way (dropRefusedApp).
	deploying deploys
	// refusals are the agents' deploys refused lately (auditAgentRefusal).
	refusals agentRefusals
	// refusedTokens is when each node last polled with a token this server
	// doesn't know (nodeTokenRefused).
	refusedTokens refusedNodeTokens

	// boundaryMu orders the saves and revokes whose checks read another
	// organisation's state: a cloudflare.zones save (no zone in two
	// organisations), an ingress.node or telemetry.node save, and a revoke
	// of the default organisation's grant (the box's platform nodes stay
	// granted to it). Taken before any settings save lock or transaction,
	// and held across the save's apply (a Cloudflare reconnect, a
	// recompose of the nodes): a revoke waits for it.
	boundaryMu sync.Mutex
	// tunnelMu orders the writes of the box tunnel's routes: each reads
	// the whole list (tunnelHosts) and sends it, after its own commit.
	tunnelMu   sync.Mutex
	serverPin  func() string // Options.ServerPin
	st         *store.Store
	log        *audit.Log
	vault      *secrets.Vault
	data       data.Driver
	settings   *settings.Holder
	ss         *settings.Store
	newCF      func(settings.Cloudflare, string) ingress.Cloudflare
	cfOverride ingress.Cloudflare
	// direct is what direct mode learnt of the app domains
	// (directroutes.go); directLookup and directCert, when set (tests),
	// resolve a name ("ip4" or "ip6") and check its certificate in place of
	// the system's resolver and the box's loopback; directCap and
	// directWeekly, when not 0, replace defaultDirectCap and
	// defaultDirectWeekly.
	direct             directState
	directLookup       func(ctx context.Context, network, host string) ([]netip.Addr, error)
	directCert         func(context.Context, string) error
	directCap          int
	directWeekly       int
	reschedule         func(org, schedule string) error
	ignored            []string
	version            string
	updatePaths        UpdatePaths
	atRest             AtRestHost // Options.AtRest
	tpm                tpmOnce    // atRest.TPM's answer
	zoneCount          zoneCount  // the encryption page's count of unmanaged zones
	publicListen       string     // Options.PublicListen
	listen             string     // Options.Listen
	updateMu           sync.Mutex
	releaseHTTP        *http.Client
	latestCache        latestCache
	poll               time.Duration
	wake               *notifier
	copies             *copyTable       // pending copy-outs (copy.go)
	copyWait           time.Duration    // how long a copy-out waits for its node (0: 60 s); tests shorten it
	copyIdle           time.Duration    // how long a copy's peer may stall (0: 2 min); tests shorten it
	logReads           *logsTable       // pending node log reads (nodelogs.go)
	logsWait           time.Duration    // how long a log read waits for each node (0: 60 s); tests shorten it
	logsRecheck        time.Duration    // how often a followed log stream checks its principal again (0: 5 s); tests shorten it
	followEvery        time.Duration    // how often a log follow checks the app's nodes (0: 10 s); tests shorten it
	followBase         time.Duration    // a log follow's first re-ask delay, its backoff's base (0: 10 s); tests shorten it
	followMu           sync.Mutex       // guards followsOpen
	followsOpen        map[string]int   // open log follows by org, guarded by followMu (logfollow.go)
	follow             followers        // agents' versions, and the one asked to follow
	challenges         keyChallenges    // key-rotation challenges (keyproof.go)
	edgeGW             reportedGateways // nodes' reported sg-edge gateways (publiclocal.go)
	verifierQuiet      quietVerifiers   // nodes whose last report said their verifier can't listen (verify.go)
	tailnet            tailnetSeen      // the ingress node's tailnet device between reports (tailnet.go)
	publicAct          *PublicActivity  // Options.PublicActivity
	publicWatch        atomic.Int64     // when the public entry's quiet window began, unix ns (publicquiet.go)
	sealChecked        sealChecks       // nodes found sealed in full (sealing.go)
	damagedSeen        sync.Map         // damaged records already logged (damaged.go)
	recomposeDue       sync.Map         // node id -> true: a change to it could not be composed; its next poll does (verify.go)
	recomposeDueLogged sync.Map         // node id -> time.Time its due recompose's failure was last logged
	renames            renameState      // the prefix rename's lock and sends (rename.go)
	renameWake         chan struct{}    // Options.RenameWake
	unchecked          uncheckedFrags   // fragments the backfill could not handle (legacyseal.go)
	clock              func() time.Time // Options.Now; nil means time.Now (now)
	hashSem            chan struct{}    // argon2id slots (signin.go)
	nameKey            [32]byte         // keys the counts of names no account has (unknownSubject); memory only
	strangers          strangerQueues   // the codes from new places, by account and listener (strangers.go)
	plainSeen          sync.Map         // node id -> whether its last poll was plain HTTP from elsewhere (notePlainHTTP)
	// Counts, for tests: password checks (dummy ones included), checks of
	// an account's own password, and password hashes.
	pwChecks, pwEvaluated, pwHashes atomic.Int64

	// clk times the waits of long-polls (assignments, run output), of a
	// copy-out and a past log read for their nodes, and a follow's checks
	// and backoff (waitClock); nil means clock.Real. Tests set a fake. It
	// is not clock (Options.Now, the clock of sign-in limits and TOTP,
	// read through now()): a fake here moves only the waits it times.
	clk clock.Clock
	// attemptClk times the waits of sign-in attempts (beginAttempt):
	// Options.AttemptClock; nil means waitClock. Tests set one that records
	// them.
	attemptClk clock.Clock
	// readLock, when set (tests), tells of UpdatePaths.Lock and CheckLock in
	// place of upgrade.ReadLock.
	readLock func(string) upgrade.LockState
	// aheadRequest and aheadCutOff are the upgrade request and the upgrade
	// that was cut off, when dated in the future (requestState, autoPatch).
	aheadRequest, aheadCutOff aheadTime
	// followChecked, when set (tests), is called after each check of a
	// follow's nodes (followTracker.run).
	followChecked func()
	// notify is what notifications reach the network with (notifydeps.go).
	notify notifyDeps
	// deliver is the notification worker's state (notifydeliver.go).
	deliver deliverState
	// watch is the notification watcher's state (notifywatch.go).
	watch watchState
	// view is what the operator's overview reads of it.
	view watchView
	// audited is which reads were written to the platform log lately
	// (platformoverview.go).
	audited auditedReads
	// audits is what the checks of the audit logs remember.
	audits auditWatch

	// Clients built from each org's snapshot, kept until it changes.
	mu      sync.Mutex
	clients map[string]*orgClients

	// The latest failed apply of each org's settings groups.
	applyFailed applyFailures

	// Test hooks. beforeDeployTx runs in Deploy after its inputs are read
	// and before its transaction; beforeSettingsSave runs in SaveSettings
	// after its dry run and before the save takes the org's lock;
	// afterSettingsCommit runs in SaveSettings after the save commits and
	// before the group is applied.
	beforeDeployTx      atomic.Pointer[func()]
	afterDeployCommit   atomic.Pointer[func()]                  // Deploy, after its transaction commits and before it publishes
	afterDomainRedeploy atomic.Pointer[func(error) error]       // changeDomain, after its redeploy: given its error, the one the change goes on with
	beforeGrantTx       atomic.Pointer[func()]                  // CreateToken and putInvite, before their transaction
	beforePasswordTx    atomic.Pointer[func()]                  // ChangePassword, after the proof and before its transaction
	beforeSignInIssue   atomic.Pointer[func()]                  // signInToken and platformToken, before their transaction
	beforeHeldTx        atomic.Pointer[func(stage, app string)] // node work held while its app changes (heldHook): after its id read, and before its transaction
	beforeTicketTx      atomic.Pointer[func()]                  // useTicket, after its checks and before its transaction
	beforeBackfillWrite atomic.Pointer[func() error]            // backfillFragment, before its write; an error fails it
	beforeSettingsSave  atomic.Pointer[func()]
	afterSettingsCommit atomic.Pointer[func()]
	beforePipeRead      atomic.Pointer[func(app string)] // resolveRef, just before it reads the source secret from the vault
	afterLogsRecheck    atomic.Pointer[func(ok bool)]    // a followed log stream, after each check of its principal
	// beforeRegatedRecompose: regated, before its recompose; an error fails it.
	beforeRegatedRecompose atomic.Pointer[func() error]
	// beforeKeyRecompose: ReplaceVerifierKey, before its recompose; an error fails it.
	beforeKeyRecompose atomic.Pointer[func() error]
	// beforeReplaceTx: ReplaceVerifierKey, after its reads and before its transaction.
	beforeReplaceTx atomic.Pointer[func()]

	// moveFault is Options.MoveFault (tests): MoveApp calls it after each
	// step.
	moveFault func(step string) error

	// builtinNotice is the list of security problems this build was made
	// with (security.go); a test sets another.
	builtinNotice []byte
}

// NewService returns a Service over opts.
func NewService(opts Options) *Service {
	s := &Service{
		refusedWrites: refusalTally{groupKeys: maxRefusedKeysPerCaller},
		st:            opts.Store, log: opts.Audit, vault: opts.Vault, data: opts.Data,
		settings: opts.Settings, ss: opts.SettingsStore, newCF: opts.NewCloudflare, cfOverride: opts.Cloudflare,
		publicListen: opts.PublicListen, listen: opts.Listen, reschedule: opts.Reschedule, serverPin: opts.ServerPin, ignored: opts.IgnoredKeys, version: opts.Version, updatePaths: opts.UpdatePaths, atRest: opts.AtRest, builtinNotice: sheerglass.SecurityNotice, releaseHTTP: opts.ReleaseHTTP,
		poll: opts.PollTimeout, clock: opts.Now, attemptClk: opts.AttemptClock, renameWake: opts.RenameWake, moveFault: opts.MoveFault, notify: notifyDeps{resolver: opts.NotifyResolver}, hashSem: make(chan struct{}, maxConcurrentHashes), wake: newNotifier(), copies: newCopyTable(), logReads: newLogsTable(), followsOpen: map[string]int{}, clients: map[string]*orgClients{},
	}
	rand.Read(s.nameKey[:]) // never fails (crypto/rand)
	if s.settings == nil {
		s.settings = settings.NewHolder(DefaultOrg, func(context.Context, string) (*settings.Snapshot, error) {
			return settings.Build(nil, nil)
		})
	}
	if s.poll <= 0 {
		s.poll = DefaultPollTimeout
	}
	s.getenv = os.Getenv
	s.toolOutput = opts.ToolOutput
	s.edgeGW.load(opts.EdgeGatewaysFile)
	s.direct.load(directNamesFile(opts.EdgeGatewaysFile))
	s.directLookup, s.directCert = opts.DirectLookup, opts.DirectCert
	s.publicAct = opts.PublicActivity
	s.publicWatch.Store(s.now().UnixNano())
	return s
}

// IgnoredKeys lists the sheerglassd.yaml keys the server ignores (they now
// live in the settings), as the file names them.
func (s *Service) IgnoredKeys() []string { return slices.Clone(s.ignored) }

// DefaultOrg is the org of a server whose Options carry no settings holder.
const DefaultOrg = "default"

// snapshot returns org's current settings.
func (s *Service) snapshot(ctx context.Context, org string) (*settings.Snapshot, error) {
	snap, err := s.settings.For(ctx, org)
	if err != nil {
		return nil, fmt.Errorf("settings of org %q: %w", org, err)
	}
	return snap, nil
}

// orgClients are the clients built from one snapshot of an org.
type orgClients struct {
	snap *settings.Snapshot
	telq *telemetry.Query   // nil without telemetry
	cf   ingress.Cloudflare // nil with Cloudflare off
}

// clientsFor returns the clients of org's snapshot snap, building them when
// the snapshot changed: turning telemetry or Cloudflare on (or changing
// their settings) needs no restart.
func (s *Service) clientsFor(org string, snap *settings.Snapshot) *orgClients {
	s.mu.Lock()
	defer s.mu.Unlock()
	if c := s.clients[org]; c != nil && c.snap == snap {
		return c
	}
	c := &orgClients{snap: snap}
	if snap.Telemetry.Node != "" {
		c.telq = telemetry.NewQuery(snap.Telemetry)
	}
	// Only the default organisation's Cloudflare publishes (cloudflare).
	if s.newCF != nil && snap.Cloudflare.Enabled && org == s.settings.DefaultOrg() {
		c.cf = s.newCF(snap.Cloudflare, org)
	}
	s.clients[org] = c
	return c
}

// telemetryQuery returns the query client of snap's telemetry, nil when
// telemetry is off.
func (s *Service) telemetryQuery(org string, snap *settings.Snapshot) *telemetry.Query {
	return s.clientsFor(org, snap).telq
}

// cloudflare returns the Cloudflare client of org's settings snap, nil when
// Cloudflare is off. Options.Cloudflare, when set, overrides it.
//
// It is nil for every organisation but the default, whatever its stored
// settings say: until organisations have tunnels of their own, the box's
// one tunnel and connector are the default organisation's, so another
// organisation's Cloudflare would publish records and routes to a tunnel
// no connector serves. Turning it on there is refused (SaveSettings); a
// stored "on" from before v0.16.0 is ignored (logged at start-up) and
// nothing is withdrawn from that account. Reading and deleting its own
// records (the DNS page, dns delete, the zone picker) go through registrar.
func (s *Service) cloudflare(org string, snap *settings.Snapshot) ingress.Cloudflare {
	if org != s.settings.DefaultOrg() {
		return nil
	}
	if s.cfOverride != nil {
		return s.cfOverride
	}
	return s.clientsFor(org, snap).cf
}

// Audit sources, re-exported so transports need not import audit.
const (
	SourceCLI    = audit.SourceCLI
	SourceUI     = audit.SourceUI
	SourceAgent  = audit.SourceAgent
	SourceOAuth  = audit.SourceOAuth
	SourceSystem = audit.SourceSystem
)

// Actor is who a service call acts as: the org it acts in, the audit
// actor name, the account it acts for ("" for an integration token, a
// node or the legacy owner), what it may do there (Access: its bindings
// and what narrows them, loaded once per request), whether it holds the
// operator flag, and the audit source.
type Actor struct {
	Org, Name, Account, Source string
	Access                     authz.Principal `json:"-"`
	// Operator is the account flag (or the legacy owner's, the box's): never
	// a permission a role holds, and never an agent's.
	Operator bool
	// TokenHash or SessionHash identify the credential of an account's own
	// sign-in (a personal token, a UI session): RotateTOTP needs one, and
	// keeps that credential when it ends the others. Never printed or
	// audited.
	TokenHash   string `json:"-"`
	SessionHash string `json:"-"`
	// TokenID is the id of the API token the call came with, as the list of
	// tokens shows it; "" for a UI session.
	TokenID string `json:"-"`
	// GrantID, ClientID and ClientName are set when an agent holds the
	// grant the call acts under: the person is Name and Account, the agent
	// is the client. Never serialised.
	GrantID    string `json:"-"`
	ClientID   string `json:"-"`
	ClientName string `json:"-"`
}

// IsAgent reports whether a is an agent acting under a person's grant.
func (a Actor) IsAgent() bool { return a.GrantID != "" }

// OwnerActor is the org's legacy owner (today's owner token, linked to no
// account) acting through source: the built-in owner at organisation
// scope and the operator flag, under the actor name owner.
func OwnerActor(org, source string) Actor {
	return Actor{Org: org, Name: ActorOwner, Source: source, Access: orgOwnerAccess(org), Operator: true}
}

// ContextWithSource returns ctx carrying source (SourceUI, SourceCLI, ...)
// as its audit source, for callers outside this package whose service calls
// take no Actor (Env) but may write incidental audit entries.
func ContextWithSource(ctx context.Context, source string) context.Context {
	return audit.WithSource(ctx, source)
}

// with returns ctx carrying a's audit source.
// and, for an agent, the client and grant its entries are attributed to.
func (a Actor) with(ctx context.Context) context.Context {
	ctx = audit.WithSource(ctx, a.Source)
	if a.IsAgent() {
		ctx = audit.WithAgent(ctx, a.ClientID, a.ClientName, a.GrantID)
	}
	return ctx
}

// Kind classifies a ServiceError.
type Kind int

// Error kinds. Each maps to one HTTP status (ErrorStatus).
const (
	KindInvalid     Kind = iota + 1 // 400
	KindNotFound                    // 404
	KindConflict                    // 409
	KindForbidden                   // 403
	KindUnavailable                 // 502
	KindRateLimited                 // 429
)

func (k Kind) status() int {
	switch k {
	case KindInvalid:
		return http.StatusBadRequest
	case KindNotFound:
		return http.StatusNotFound
	case KindConflict:
		return http.StatusConflict
	case KindForbidden:
		return http.StatusForbidden
	case KindUnavailable:
		return http.StatusBadGateway
	case KindRateLimited:
		return http.StatusTooManyRequests
	}
	return http.StatusInternalServerError
}

// ServiceError is an error the caller can act on; its message is safe to
// show (it never carries a secret value). Any other error a service
// method returns is internal.
type ServiceError struct {
	Kind    Kind
	Message string
	// Code is the error's specific code (Code*), when a caller acts on
	// the difference from its kind's general one; "" for the general one.
	Code string
	// OldName marks the refusal of an app's former name; RenamedTo is then
	// the app's name now, "" when it can't be told (see ErrorBody).
	OldName   bool
	RenamedTo string
}

func (e *ServiceError) Error() string { return e.Message }

// code is what e's answer carries: its specific code, or its kind's
// general one.
func (e *ServiceError) code() string {
	if e.Code != "" {
		return e.Code
	}
	return statusCode(e.Kind.status())
}

// serviceErrCode is serviceErr with a specific code.
func serviceErrCode(k Kind, code, format string, args ...any) error {
	return &ServiceError{Kind: k, Code: code, Message: textcap.Cut(fmt.Sprintf(format, args...))}
}

// serviceErr makes the error a caller is answered, bounded (textcap): its
// text can quote what was sent.
func serviceErr(k Kind, format string, args ...any) error {
	return &ServiceError{Kind: k, Message: textcap.Cut(fmt.Sprintf(format, args...))}
}

// ErrorStatus maps err to an HTTP status and a message for the client: a
// *ServiceError gives its kind's status and its message; any other error,
// and a *ServiceError whose kind maps to 500 (the zero Kind included), is
// logged and gives 500 "internal error", so internal details never reach
// the client.
func ErrorStatus(err error) (status int, message string) {
	status, body := errorAnswer(err)
	return status, body.Error
}

// errorAnswer is ErrorStatus with the answer's whole body, its code
// included.
func errorAnswer(err error) (int, ErrorBody) {
	var se *ServiceError
	if errors.As(err, &se) {
		if code := se.Kind.status(); code != http.StatusInternalServerError {
			body := ErrorBody{Error: textcap.Cut(se.Message), Code: se.code()}
			if se.OldName {
				body.RenamedTo = &se.RenamedTo
			}
			return code, body
		}
	}
	return http.StatusInternalServerError, ErrorBody{Error: "internal error", Code: CodeInternal, ErrorID: LogInternal("api", err)}
}

// IsUnauthenticated reports whether err is Authenticate refusing the token
// (any other error is internal).
func IsUnauthenticated(err error) bool { return errors.Is(err, errNoToken) }

// Authenticate maps an API token (legacy owner, personal or integration) to
// the actor it acts as, with the audit source on ctx. A node token, the
// box token (it reaches only the upgrade path's API routes), an
// unknown, expired or revoked token, or none, is errNoToken
// (IsUnauthenticated).
func (s *Service) Authenticate(ctx context.Context, token string) (Actor, error) {
	p, err := s.authenticate(ctx, token)
	if err != nil {
		return Actor{}, err
	}
	if p.kind == kindNode || p.kind == kindBox {
		return Actor{}, errNoToken
	}
	return p.as(ctx), nil
}

// waitClock is the clock of the service's long-poll, log read and follow
// waits: clock.Real unless a test set clk.
func (s *Service) waitClock() clock.Clock {
	if s.clk != nil {
		return s.clk
	}
	return clock.Real
}
