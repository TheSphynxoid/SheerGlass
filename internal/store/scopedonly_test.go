package store

import (
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"go/types"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// allowed is a (file, function) the scan lets through, and why. Files are
// relative to the module root with forward slashes; a function is "Name"
// or "Recv.Name" (a closure counts as the function that holds it; a
// package-level var or const as its name).
type allowed struct{ file, fn, reason string }

// site is a (file, function).
type site struct{ file, fn string }

// scopeAllowlist: the only callers of store.NewScope and store.Unscoped,
// and of (*Store).ForNode, which makes a node's handle.
var scopeAllowlist = []allowed{
	{"internal/api/access.go", "loadAccessIn", "loading a principal's access reads its own membership and bindings, with no apps, before any access exists"},
	{"internal/api/authz/storescope.go", "StoreScope", "the check's own scope"},
	{"internal/audit/audit.go", "Log.Append", "appends one entry to its own organisation's chain; reads only that chain's head (and the entry's app's id) across every app, and writes through the caller's handle when it has one (Log.With)"},
	{"internal/store/auditheads.go", "Store.AuditLogs", "box: where each organisation's audit log ends, found as an append finds it"},
	{"internal/audit/boxcheck.go", "Log.whole", "the check and the sealing of the audit logs walk every organisation's whole log, for the box's own result (CheckAll) and its signing key; they return sequence numbers and fixed reasons, never an entry"},
	{"internal/audit/audit.go", "legacy", "lists, for a handle on some apps, the entries from before app ids (app_id '') whose target names one of the handle's own apps, current or former; those rows carry no app id for the handle's predicate to select"},
	{"internal/api/auth.go", "CreateLegacyOwnerToken", "the legacy owner token is the box's own credential, written for the server's start before any principal exists; api_tokens is reached with no app"},
	{"internal/api/bootstrap.go", "CreateInitInvite", "the box's first invite is written by the server's setup before any principal exists; invites is reached with no app"},
	{"internal/api/bootstrap.go", "CreateBoxToken", "the box token is written by root (sheerglassd box-token) before any principal exists; api_tokens is reached with no app"},
	{"internal/api/bootstrap.go", "ClaimOwner", "the box's first owner is written before anyone holds access, with no apps; its TOTP seed goes to the platform organisation's pseudo-app _accounts, which only an all-apps handle reaches"},
	{"internal/api/scope.go", "Service.systemScope", "SheerGlass's own work on every app; each caller is listed in systemScopeCallers (TestSystemScopeCallersListed)"},
	{"cmd/sheerglassd/main.go", "systemVault", "SheerGlass's own vault readers that name an organisation per call: the managed-Postgres driver (resource passwords, for a deploy that checked its caller) and the Cloudflare token reader (the _platform pseudo-app)"},
	{"internal/api/scope.go", "Service.nodeScope", "the node ring: a node's own work, on the node id authenticate took from the node principal's token, in the organisations it is granted to (any other principal gets a handle that refuses everything)"},
	{"internal/api/fragments.go", "Service.replaceFragments", "a deploy composes, seals and stores each affected node's assignment through that node's handle, bound to the deploy's transaction"},
	{"internal/api/fragments.go", "Service.compose", "composition reads the node's granted organisations, its flags and its stored assignment through that node's handle, bound to the caller's transaction"},
	{"internal/api/confighash.go", "Service.composeLost", "the repair of a node's stored assignment seals what it composed to the node's key through that node's handle, bound to its transaction"},
	{"internal/api/recompose.go", "Service.recomposeIn", "a recompose composes and seals each node's assignment to its key through that node's handle, bound to the recompose's transaction"},
	{"cmd/sheerglassd/clearsetting.go", "runClearSetting", "clear-setting on the box, with the server stopped: the default organisation's settings, to name and clear one that can't be opened; it reads no other organisation's"},
	{"cmd/sheerglassd/clearsetting.go", "recordClearedSettings", "the start after clear-setting: the audit log of the organisation whose setting was cleared, to write settings.cleared once"},
	{"cmd/sheerglassd/rotatekeys.go", "auditOnce", "rotate-keys on the box: reads the box's own audit log (_platform) for the rotation's entry, so that a rerun after a kill writes it once; it reads no organisation's"},
	{"internal/api/rollbackopens.go", "servedLists", "sheerglassd rollback, as root on the box, before it restores: reads every organisation's apps in two copies of the database (now, and the one it would put back) to name the services the rollback would open; names only, never an entry"},
	{"cmd/sheerglassd/main.go", "systemSettings", "SheerGlass's own settings reads: the legacy import at start and the server's settings holder, which loads each organisation's snapshot outside any caller's access; settings secrets are the pseudo-app _platform's, which only an all-apps handle reaches"},
}

// rescopeAllowlist: the only callers of (*Scoped).Rescope, which binds a
// handle of another scope where a handle is (its transaction). Only an
// allowlisted NewScope caller can make the wider scope, but a new use is
// still a decision for review.
var rescopeAllowlist = []allowed{
	{"internal/audit/audit.go", "Log.Append", "Log.With's append reads the chain's head and the entry's app's id across every app of the handle's organisation, inside the handle's transaction; the INSERT still goes through the caller's handle"},
	{"internal/audit/audit.go", "legacy", "reads, through the caller's transaction, the entries from before app ids that name the handle's own apps (scopeAllowlist's legacy)"},
}

// storeExceptions: *Store methods (and the store's other functions) that
// name an owned table and stay unscoped, each with the reason.
var storeExceptions = []allowed{
	{"internal/store/store.go", "Store.logSkippedObjects", "box: once at start, after migration 0021, the operator's log names the object names in every organisation's stored fragments that the migration could not record (names only)"},
	{"internal/store/imagepasswords.go", "Store.takeImagePasswords", "the scrub, box-wide, once: takes a user name and password out of every deployment's stored image references; returns no row"},
	{"internal/store/auditheads.go", "Store.AuditHeads", "box: the signing key signs the heads of all logs when it moves; organisation ids, sequence numbers and salted hashes only"},
	{"internal/store/auditheads.go", "Store.AuditLogs", "box: where every organisation's audit log ends, for its signature and the check; a count and a number each"},
	{"internal/store/auditheads.go", "Store.DropAuditHeads", "box: the audit logs' heads that name no period, deleted when a person accepts a break"},
	{"internal/store/auditheads.go", "Store.auditState", "box: the audit check compares every log's signed heads with the lists that were signed; organisation ids, sequence numbers and salted hashes only"},
	{"internal/store/encrypt.go", "encryptAtRest", "migration 0024: empties every audit entry's plain hashes once they are encrypted"},
	{"internal/store/keyring.go", "Store.activeKey", "the key an organisation's values are sealed with, by the organisation the handle (or the box) names; a key leaves the store only inside atrest.Key"},
	{"internal/store/keyring.go", "Store.keyByID", "the key a stored value names; one of another organisation or purpose than the value's is refused"},
	{"internal/store/keyring.go", "Store.noValuesLeft", "whether the organisation activeKey names has values whose key is gone; returns no row"},
	{"internal/store/keyring.go", "Store.wrappingMaster", "which master key the box's hash key is wrapped with; returns no row"},
	{"internal/store/keyring.go", "Store.putKey", "stores a new key, wrapped, for the organisation activeKey or migration 0024 names"},
	{"internal/store/forupgrade.go", "rewrapDataKeys", "root's copy of a backup's database, which nothing serves: its data keys wrapped again with the box's master key (RewrapDatabase)"},
	{"internal/store/forupgrade.go", "CarryAuditOver", "root's copy of a backup's database, which nothing serves: a rollback between two releases that both sign gives it the audit log (every organisation's, whole) and the data keys its entries need from the database it replaces, unread (upgrade.carryLogOver)"},
	{"internal/store/forupgrade.go", "foldCarriedKeys", "root's copy of a backup's database, in CarryAuditOver's transaction: the audit values under a carried key sealed again with their organisation's active key, and the carried key deleted once no value names it"},
	{"internal/store/forupgrade.go", "AuditLogEnds", "box: where every organisation's audit log ends in a database that a rollback or restore replaces or puts back, for its record of what it took away; organisation ids and numbers only"},
	{"internal/store/rotate.go", "Store.RotationState", "box: how many data keys are rotated out, for the box's encryption state; returns counts only"},
	{"internal/store/rotate.go", "Store.startRotation", "box: rotate-keys rotates every organisation's data keys out (the hash key aside) and makes new ones, wrapped as putKey wraps them"},
	{"internal/store/rotate.go", "Store.RenewKeys", "box: rotate-keys --master refuses while a rotation of the data keys is unfinished; no key leaves the store"},
	{"internal/store/rotate.go", "Store.renewHashKey", "box: rotate-keys --master makes a new hash key (org_id '') and keeps the old one inactive; no key leaves the store"},
	{"internal/store/keyring.go", "oldHashKeys", "box: the hash keys (org_id '') that rotations of the master key replaced, opened with the active one"},
	{"internal/store/rotate.go", "Store.rotatedKeys", "box: the ids of the rotated data keys, for RotateStep; no key leaves the store"},
	{"internal/store/rotate.go", "Store.finishPass", "box: deletes a rotated data key once no value of any organisation names it, in RotateStep's transaction"},
	{"internal/store/rotate.go", "Store.rewrapKeys", "box: rotate-keys --master wraps every data key with the new master key in one transaction; no key leaves the store"},
	{"internal/store/rotate.go", "Store.KeysWrappedBy", "box: whether every data key is wrapped by a master key; returns a yes or no"},
	{"internal/store/keyring.go", "boxKeys", "box: the box's own keys (org_id ''), opened before anything else is read"},
	{"internal/store/accounts.go", "Store.deleteOrgKeys", "DeleteOrg's keys (called only by it): the vault key, and the records key once no row needs it"},
	{"internal/store/objects.go", "Store.objectNameHeld", "box: a Docker name is one object's box-wide, so a name recorded or a rename's target set (RecordObjects, SetNextNames) is refused while any organisation's object holds it, as its name or its pending target; it reads only a count"},
	{"internal/store/appstate.go", "Store.dataNameHeld", "box: an app's data path (<data_org>/<data_name>) is one app's box-wide, and an app moved away keeps its path in the organisation it left, so a new app (EnsureApp) takes another data name while any organisation's app holds the name's path or its data name; it reads only a count"},
	{"internal/store/rehome.go", "RehomeApp", "move: one app's rows between organisations (or to a new name), in the caller's transaction; both handles all-apps; the caller checks the actor in both"},
	{"internal/store/rehome.go", "rehomeWrites", "move: RehomeApp's writes (called only by it, on its transaction, inside its savepoint): the app's rows, then its secrets through the vault, and the check that every secret moved"},
	{"internal/store/rehome.go", "rehomeRuns", "move: RehomeApp's backup runs (called only by it, on its transaction): renamed, or renumbered into the target organisation with the source recorded as their repository"},
	{"internal/store/hosts.go", "Store.PutHostAssignment", "box: an operator assigns the box's hosts"},
	{"internal/store/hosts.go", "Store.DeleteHostAssignment", "box: an operator assigns the box's hosts"},
	{"internal/store/hosts.go", "Store.HostAssignments", "box: an operator assigns the box's hosts"},
	{"internal/store/hosts.go", "Store.HostHolder", "box: a host's holder, read only to refuse"},
	{"internal/store/grants.go", "Store.FragmentOrgs", "box: composition refuses a node holding fragments of an organisation it is not granted to, instead of dropping them; it reads organisation ids only"},
	{"internal/store/accounts.go", "Store.allocPrefix", "box: a new organisation's prefix must differ from every organisation's prefix and every app's name, in every organisation; it reads only a count"},
	{"internal/store/accounts.go", "Store.DeleteTokensOfKind", "box: the box's own credentials (the box token, the legacy owner tokens), deleted by kind in every organisation"},
	{"internal/store/accounts.go", "Store.IntegrationTokensBy", "account-wide: counts the integration tokens an account made, in every organisation, for the account's own authenticator rotation"},
	{"internal/store/accounts.go", "Store.PendingInvites", "box: the operator's overview counts the open invites of every organisation and of none"},
	{"internal/store/accounts.go", "Store.PutPlatformInvite", "box: an operator invite belongs to no organisation (org_id '')"},
	{"internal/store/accounts.go", "Store.PlatformInvites", "box: an operator invite belongs to no organisation (org_id '')"},
	{"internal/store/accounts.go", "Store.DeletePlatformInvites", "box: an operator invite belongs to no organisation (org_id '')"},
	{"internal/store/accounts.go", "Store.PutPlatformToken", "box: an operator's platform token belongs to no organisation (org_id '')"},
	{"internal/store/accounts.go", "Store.RevokePersonalTokensExcept", "account-wide: an account's sign-in tokens in every organisation, for its authenticator rotation"},
	{"internal/store/accounts.go", "Store.AccountTokens", "account-wide: the tokens that act as an account, and the integration tokens it made, in every organisation, for its own password change"},
	{"internal/store/accounts.go", "Store.DeleteAccountTokens", "account-wide: ends an account's sign-in tokens in every organisation and of none, for its own password change"},
	{"internal/store/accounts.go", "Store.AccountGrants", "account-wide: an account's agent grants in every organisation, named in its own password change's answer"},
	{"internal/store/oauth.go", "Store.CountUngrantedClients", "box: OAuth clients are box-wide; a client with a grant in any organisation is granted"},
	{"internal/store/oauth.go", "Store.DeleteStaleClients", "sweep: OAuth clients are box-wide; a client with a grant in any organisation stays"},
	{"internal/store/access.go", "Store.AppIDByName", "the check itself resolves an app name before a principal has a handle; it returns only an id"},
	{"internal/store/accounts.go", "Store.APIToken", "authentication: finds a token by its hash, before a principal exists"},
	{"internal/store/accounts.go", "Store.DeleteOrg", "deletes a whole organisation's rows, operator only"},
	{"internal/store/notify.go", "Store.seedNotifyRules", "a new organisation's default notification rules, written in the transaction that makes it (CreateOrg, EnsureOrg), before any handle on it exists"},
	{"internal/store/accounts.go", "Store.Memberships", "account-wide: the organisations an account belongs to, across organisations"},
	{"internal/store/accounts.go", "Store.PeekInvite", "authentication: an invite by its hash, before its account is a member"},
	{"internal/store/accounts.go", "Store.RevokeAccountTokens", "account-wide: an account's tokens in every organisation"},
	{"internal/store/accounts.go", "Store.RevokeAccountInvites", "account-wide: the open invites an account made in every organisation and of none, for its recovery"},
	{"internal/store/accounts.go", "Store.RevokePlatformTokens", "account-wide: an account's platform tokens (no organisation)"},
	{"internal/store/accounts.go", "Store.TakeInvite", "authentication: an invite by its hash, before its account is a member"},
	{"internal/store/accounts.go", "Store.TouchAPIToken", "authentication: marks a token used by its hash, before a principal exists"},
	{"internal/store/oauth.go", "Store.TouchGrant", "authentication: marks an agent token's grant used by the grant id the token row names, before a principal exists"},
	{"internal/store/oauth.go", "Store.DeleteExpiredAgentTokens", "sweep: deletes every organisation's expired agent tokens"},
	{"internal/store/oauth.go", "Store.ExpireHolds", "sweep: expires every organisation's pending holds past their time"},
	{"internal/store/oauth.go", "Store.ExpireTickets", "sweep: expires every organisation's approved holds past their ticket time"},
	{"internal/store/oauth.go", "Store.Grant", "authentication: an agent token's grant, by id, before a principal exists"},
	{"internal/store/oauth.go", "Store.Hold", "authentication: an approval ticket's hold, by id, before a principal exists"},
	{"internal/store/oauth.go", "Store.UseTicket", "authentication: spends an approval ticket by id and request hash"},
	{"internal/store/oauth.go", "Store.deleteGrantRows", "deletes one grant's rows by id, for revokeGrantsWhere and DeleteGrant"},
	{"internal/store/oauth.go", "Store.revokeGrantsWhere", "the grant deletion of the sweeps (DeleteExpiredGrants), the account-wide revocation (RevokeAccountGrants) and DeleteOrg"},
}

// scopedRecvs are the store's types whose methods are the handle itself:
// their SQL must carry the markers, like a caller's.
var scopedRecvs = map[string]bool{"Scoped": true, "NodeScoped": true, "scopedQuerier": true, "nodeQuerier": true}

type violation struct {
	file, fn string
	kind     string // scope, rescope, raw, sql, store
	detail   string
}

// TestStoreScopedOnly reads every non-test Go file of the module. It fails
// on a use of store.NewScope, store.Unscoped or ForNode outside
// scopeAllowlist; on (*Scoped).Rescope outside rescopeAllowlist; on any .Q
// or .DB outside the store that yields a raw executor (the Store has none
// exported: raw SQL lives only in the store); on an SQL string outside the
// store that names an owned table without @sg_org; and, inside the store,
// on a function other than the handle's whose SQL names an owned table,
// unless it is in storeExceptions. A stale entry on any list fails too.
func TestStoreScopedOnly(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	vs, err := scanModule(root)
	if err != nil {
		t.Fatal(err)
	}

	scopeOK := map[site]bool{}
	for _, a := range scopeAllowlist {
		if a.reason == "" {
			t.Errorf("scopeAllowlist %s %s has no reason", a.file, a.fn)
		}
		scopeOK[site{a.file, a.fn}] = true
	}
	rescopeOK := map[site]bool{}
	for _, a := range rescopeAllowlist {
		if a.reason == "" {
			t.Errorf("rescopeAllowlist %s %s has no reason", a.file, a.fn)
		}
		rescopeOK[site{a.file, a.fn}] = true
	}
	storeOK := map[site]bool{}
	for _, a := range storeExceptions {
		if a.reason == "" {
			t.Errorf("storeExceptions %s %s has no reason", a.file, a.fn)
		}
		storeOK[site{a.file, a.fn}] = true
	}
	used := map[site]bool{}
	var missing []violation
	for _, v := range vs {
		at := site{v.file, v.fn}
		switch {
		case v.kind == "scope" && scopeOK[at]:
		case v.kind == "store" && storeOK[at]:
		case v.kind == "rescope" && rescopeOK[at]:
		default:
			missing = append(missing, v)
			continue
		}
		used[at] = true
	}
	for _, v := range missing {
		t.Errorf("%s %s: %s", v.file, v.fn, v.detail)
	}
	for _, a := range scopeAllowlist {
		if !used[site{a.file, a.fn}] {
			t.Errorf("scopeAllowlist %s %s no longer makes a scope: remove it", a.file, a.fn)
		}
	}
	for _, a := range rescopeAllowlist {
		if !used[site{a.file, a.fn}] {
			t.Errorf("rescopeAllowlist %s %s no longer calls Rescope: remove it", a.file, a.fn)
		}
	}
	for _, a := range storeExceptions {
		if !used[site{a.file, a.fn}] {
			t.Errorf("storeExceptions %s %s no longer names an owned table: remove it", a.file, a.fn)
		}
	}
}

// TestStoreScopedOnlyCatches keeps the scan honest on a small module of
// its own: each kind of site is found, and the handle's own use is not.
func TestStoreScopedOnlyCatches(t *testing.T) {
	root := t.TempDir()
	write := func(rel, body string) {
		t.Helper()
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module example.com/m\n\ngo 1.26\n")
	write("internal/store/store.go", `package store
type Querier interface{ Exec(q string) }
type Store struct{ q Querier }
func (s *Store) Q() Querier { return s.q }
func (s *Store) DB() Querier { return s.q }
func (s *Store) Specs() { s.q.Exec("SELECT raw FROM specs WHERE org_id=?") }
func (s *Store) Lower() { s.q.Exec("select raw from (secrets) where org_id=?") }
func (s *Store) Comma() { s.q.Exec("SELECT s.raw FROM orgs o, specs s WHERE s.org_id=?") }
func (s *Store) Indexed() { s.q.Exec("SELECT raw FROM orgs INDEXED BY i, specs") }
func (s *Store) Prose() error { return errors.New("store: specs and secrets are owned") }
type Scope struct{}
type AppSet struct{}
func NewScope(org string, a AppSet) Scope { return Scope{} }
func Unscoped(s *Store, reason string) Querier { return s.q }
type Scoped struct{ st *Store }
func (s *Store) For(sc Scope) *Scoped { return &Scoped{s} }
func (sc *Scoped) Q() Querier { return sc.st.q }
func (sc *Scoped) Rescope(s Scope) *Scoped { return sc }
type NodeScoped struct{ st *Store }
func (s *Store) ForNode(node string) *NodeScoped { return &NodeScoped{s} }
func (sc *Scoped) ForNode(node string) *NodeScoped { return &NodeScoped{sc.st} }
func (sc *Scoped) Specs() { sc.Q().Exec("SELECT raw FROM specs WHERE org_id=@sg_org") }
`)
	write("internal/api/api.go", `package api
import st "example.com/m/internal/store"
type Service struct{ db *st.Store }
func (s *Service) Raw() { s.db.Q().Exec("SELECT 1") }
func (s *Service) Handle() { s.db.For(st.NewScope("o", st.AppSet{})).Q().Exec("SELECT raw FROM specs WHERE org_id=@sg_org") }
func Loose() { _ = st.Unscoped(nil, "x") }
type qer interface{ Q() st.Querier }
func (s *Service) Sneaky() { var x qer = s.db; x.Q().Exec("SELECT 1") }
type holder struct{ DB st.Querier }
func (s *Service) Field(h holder) { h.DB.Exec("SELECT 1") }
func (s *Service) Variable() { f := s.db.Q; f().Exec("SELECT 1") }
func (s *Service) Widen(sc *st.Scoped) *st.Scoped { return sc.Rescope(st.Scope{}) }
func (s *Service) Node() *st.NodeScoped { return s.db.ForNode("n") }
func (s *Service) Derived(sc *st.Scoped) *st.NodeScoped { return sc.ForNode("n") }
type noder interface{ ForNode(node string) *st.NodeScoped }
func (s *Service) NodeIface(sc *st.Scoped) *st.NodeScoped { var x noder = sc; return x.ForNode("n") }
func (s *Service) NodeValue(sc *st.Scoped) *st.NodeScoped { f := sc.ForNode; return f("n") }
func NodeGeneric[T noder](x T) *st.NodeScoped { return x.ForNode("n") }
type widener interface{ Rescope(s st.Scope) *st.Scoped }
func (s *Service) WidenIface(sc *st.Scoped) *st.Scoped { var x widener = sc; return x.Rescope(st.Scope{}) }
type plain struct{}
func (plain) ForNode(string) int { return 0 }
func (plain) Rescope(int) int { return 0 }
func Unrelated() int { var p plain; return p.ForNode("n") + p.Rescope(1) }
const q = "DELETE FROM " + "secrets WHERE org_id=?"
func Prose() error { return fmt.Errorf("no rows from the specs table") }
`)
	vs, err := scanModule(root)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, v := range vs {
		got[v.kind+" "+v.file+" "+v.fn] = true
	}
	for _, want := range []string{
		"store internal/store/store.go Store.Specs",
		"store internal/store/store.go Store.Lower",
		"store internal/store/store.go Store.Comma",
		"store internal/store/store.go Store.Indexed",
		"raw internal/api/api.go Service.Raw",
		"scope internal/api/api.go Service.Handle",
		"scope internal/api/api.go Loose",
		"sql internal/api/api.go q",
		"raw internal/api/api.go Service.Sneaky",
		"raw internal/api/api.go Service.Field",
		"raw internal/api/api.go Service.Variable",
		"rescope internal/api/api.go Service.Widen",
		"scope internal/api/api.go Service.Node",
		"scope internal/api/api.go Service.Derived",
		"scope internal/api/api.go Service.NodeIface",
		"scope internal/api/api.go Service.NodeValue",
		"scope internal/api/api.go NodeGeneric",
		"rescope internal/api/api.go Service.WidenIface",
	} {
		if !got[want] {
			t.Errorf("scan missed %q; found %v", want, got)
		}
	}
	for _, not := range []string{
		"sql internal/store/store.go Scoped.Specs",
		"store internal/store/store.go Store.Prose",
		"store internal/store/store.go Scoped.Specs",
		"raw internal/api/api.go Service.Handle",
		"sql internal/api/api.go Service.Handle",
		"scope internal/api/api.go Unrelated",
		"rescope internal/api/api.go Unrelated",
	} {
		if got[not] {
			t.Errorf("scan flagged %q, which is scoped", not)
		}
	}
}

// isStoreForNode reports whether sel is (*store.Store).ForNode or
// (*store.Scoped).ForNode.
func isStoreForNode(sel *types.Selection, storePath string) bool {
	fn, ok := sel.Obj().(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != storePath {
		return false
	}
	recv := fn.Signature().Recv()
	if recv == nil {
		return false
	}
	n := namedOf(recv.Type())
	return n != nil && (n.Obj().Name() == "Store" || n.Obj().Name() == "Scoped")
}

// viaInterface reports whether sel selects a method of an interface (or of
// a type parameter, through its constraint): a call the scan cannot tie to
// the type behind it, so a ForNode or Rescope through one fails closed.
func viaInterface(sel *types.Selection) bool {
	return types.IsInterface(sel.Recv())
}

// isScopedRescope reports whether sel is (*store.Scoped).Rescope.
func isScopedRescope(sel *types.Selection, storePath string) bool {
	fn, ok := sel.Obj().(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != storePath {
		return false
	}
	recv := fn.Signature().Recv()
	if recv == nil {
		return false
	}
	t := recv.Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	return ok && n.Obj().Name() == "Scoped"
}

// scanModule reads the module at root and returns every site the rules
// name.
func scanModule(root string) ([]violation, error) {
	mod, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		return nil, err
	}
	module := ""
	for _, line := range strings.Split(string(mod), "\n") {
		if f := strings.Fields(line); len(f) == 2 && f[0] == "module" {
			module = f[1]
		}
	}
	if module == "" {
		return nil, fmt.Errorf("no module line in %s", filepath.Join(root, "go.mod"))
	}
	l := &loader{root: root, module: module, fset: token.NewFileSet(), pkgs: map[string]*types.Package{}}
	var dirs []string
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			n := d.Name()
			// Only tests import it (TestStoretestOnlyInTests).
			if rel, _ := filepath.Rel(root, p); filepath.ToSlash(rel) == "internal/store/storetest" {
				return filepath.SkipDir
			}
			if p != root && (strings.HasPrefix(n, ".") || strings.HasPrefix(n, "_") || n == "testdata" || n == "vendor" || n == "node_modules" || n == "bin") {
				return filepath.SkipDir
			}
			dirs = append(dirs, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	storePath := module + "/internal/store"
	var out []violation
	for _, dir := range dirs {
		rel, _ := filepath.Rel(root, dir)
		rel = filepath.ToSlash(rel)
		ipath := module
		if rel != "." {
			ipath = module + "/" + rel
		}
		pkg, err := l.load(ipath)
		if err != nil {
			return nil, err
		}
		for _, f := range pkg.files {
			name := filepath.ToSlash(filepath.Join(rel, filepath.Base(l.fset.Position(f.file.Pos()).Filename)))
			name = strings.TrimPrefix(name, "./")
			out = append(out, scanFile(f, name, ipath == storePath, storePath)...)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.file != b.file {
			return a.file < b.file
		}
		if a.fn != b.fn {
			return a.fn < b.fn
		}
		return a.kind+a.detail < b.kind+b.detail
	})
	return out, nil
}

// parsedFile is one file and, when it builds for this platform, its types.
type parsedFile struct {
	file *ast.File
	info *types.Info // nil: the file was parsed but not type-checked
}

type loadedPkg struct{ files []parsedFile }

// loader type-checks the module's packages from source. Packages outside
// the module are empty stand-ins: what matters is the module's own types
// (which *Store a call is on), and errors from the stand-ins are ignored.
type loader struct {
	root, module string
	fset         *token.FileSet
	pkgs         map[string]*types.Package
	loaded       map[string]*loadedPkg
}

func (l *loader) Import(p string) (*types.Package, error) {
	if pk, ok := l.pkgs[p]; ok {
		return pk, nil
	}
	if p != l.module && !strings.HasPrefix(p, l.module+"/") {
		pk := types.NewPackage(p, path.Base(p))
		pk.MarkComplete()
		l.pkgs[p] = pk
		return pk, nil
	}
	if _, err := l.load(p); err != nil {
		return nil, err
	}
	return l.pkgs[p], nil
}

func (l *loader) load(ipath string) (*loadedPkg, error) {
	if l.loaded == nil {
		l.loaded = map[string]*loadedPkg{}
	}
	if lp, ok := l.loaded[ipath]; ok {
		return lp, nil
	}
	lp := &loadedPkg{}
	l.loaded[ipath] = lp
	dir := filepath.Join(l.root, filepath.FromSlash(strings.TrimPrefix(strings.TrimPrefix(ipath, l.module), "/")))
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var checked []*ast.File
	for _, e := range entries {
		n := e.Name()
		if e.IsDir() || !strings.HasSuffix(n, ".go") || strings.HasSuffix(n, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(l.fset, filepath.Join(dir, n), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		pf := parsedFile{file: f}
		if ok, _ := build.Default.MatchFile(dir, n); ok {
			checked = append(checked, f)
			pf.info = &types.Info{Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
		}
		lp.files = append(lp.files, pf)
	}
	// One Info for the package, shared by its checked files.
	info := &types.Info{Uses: map[*ast.Ident]types.Object{}, Selections: map[*ast.SelectorExpr]*types.Selection{}}
	for i := range lp.files {
		if lp.files[i].info != nil {
			lp.files[i].info = info
		}
	}
	conf := types.Config{Importer: l, Error: func(error) {}, FakeImportC: true}
	pkg, _ := conf.Check(ipath, l.fset, checked, info)
	if pkg == nil {
		pkg = types.NewPackage(ipath, path.Base(ipath))
	}
	l.pkgs[ipath] = pkg
	return lp, nil
}

// scanFile reports a file's sites. inStore: the file is internal/store's.
func scanFile(pf parsedFile, file string, inStore bool, storePath string) []violation {
	f, info := pf.file, pf.info
	storeName := "" // the store package's name in this file, for files not type-checked
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		if p == storePath {
			storeName = "store"
			if im.Name != nil {
				storeName = im.Name.Name
			}
		}
	}
	tags := map[*ast.BasicLit]bool{}
	ast.Inspect(f, func(n ast.Node) bool {
		if fl, ok := n.(*ast.Field); ok && fl.Tag != nil {
			tags[fl.Tag] = true
		}
		return true
	})

	var out []violation
	scan := func(fn, recv string, body ast.Node) {
		add := func(kind, detail string) { out = append(out, violation{file, fn, kind, detail}) }
		scopedFn := inStore && scopedRecvs[recv]
		folded := map[*ast.BasicLit]bool{}
		checkSQL := func(q string) {
			if inStore && !scopedFn {
				// Either rule: a table right after FROM/JOIN/INTO/UPDATE in any
				// case, or any owned name in upper-case SQL (a comma list,
				// after INDEXED BY).
				owned := storeSQLTables(q)
				if len(owned) == 0 && looksLikeSQL(q) {
					owned = ownedTablesIn(q)
				}
				if len(owned) > 0 {
					add("store", "names owned table "+owned[0]+" outside a scoped handle")
				}
				return
			}
			if !looksLikeSQL(q) {
				return
			}
			// A node handle's statement carries @sg_node_orgs, but for an
			// INSERT, which writes org_id as @org (checked against the
			// node's grants).
			toks := sqlTokens(q)
			nodeInsert := len(toks) > 0 && toks[0].is("insert") && countParam(toks, "@org") > 0
			if len(ownedTablesIn(q)) > 0 && countParam(toks, markOrg) == 0 && countParam(toks, markNodeOrgs) == 0 && !nodeInsert {
				add("sql", "SQL names owned table "+ownedTablesIn(q)[0]+" without "+markOrg+" or "+markNodeOrgs+" (or, an INSERT, @org)")
			}
		}
		ast.Inspect(body, func(n ast.Node) bool {
			switch x := n.(type) {
			case *ast.BinaryExpr:
				if s, lits, ok := foldString(x); ok && !folded[lits[0]] {
					for _, l := range lits {
						folded[l] = true
					}
					checkSQL(s)
				}
			case *ast.BasicLit:
				if x.Kind == token.STRING && !folded[x] && !tags[x] {
					if s, err := strconv.Unquote(x.Value); err == nil {
						checkSQL(s)
					}
				}
			case *ast.Ident:
				if info != nil {
					if obj, ok := info.Uses[x].(*types.Func); ok && obj.Pkg() != nil && obj.Pkg().Path() == storePath &&
						(obj.Name() == "NewScope" || obj.Name() == "Unscoped") && obj.Signature().Recv() == nil {
						add("scope", "uses store."+obj.Name())
						return true
					}
				}
				if info == nil && inStore && (x.Name == "NewScope" || x.Name == "Unscoped") {
					add("scope", "uses store."+x.Name)
				}
			case *ast.SelectorExpr:
				if id, ok := x.X.(*ast.Ident); ok && storeName != "" && id.Name == storeName &&
					(x.Sel.Name == "NewScope" || x.Sel.Name == "Unscoped") && (info == nil || info.Uses[x.Sel] == nil) {
					add("scope", "uses store."+x.Sel.Name)
				}
				if !inStore && x.Sel.Name == "ForNode" {
					// A node's handle, from the Store or from an all-apps
					// Scoped, directly or through an interface (whose
					// method the scan cannot follow to its type): a selector
					// the scan cannot type fails closed.
					if info == nil || info.Selections[x] == nil || isStoreForNode(info.Selections[x], storePath) || viaInterface(info.Selections[x]) {
						add("scope", "uses ForNode, a node's handle")
					}
					return true
				}
				if !inStore && x.Sel.Name == "Rescope" {
					// Any Rescope outside the store: a method of Scoped, or a
					// selector the scan cannot type (fails closed).
					if info == nil || info.Selections[x] == nil || isScopedRescope(info.Selections[x], storePath) || viaInterface(info.Selections[x]) {
						add("rescope", "calls (*Scoped).Rescope, a handle of another scope in the caller's place")
					}
					return true
				}
				if inStore || (x.Sel.Name != "Q" && x.Sel.Name != "DB") {
					return true
				}
				if info != nil {
					if sel := info.Selections[x]; sel != nil {
						switch {
						case isStoreMethod(sel, storePath):
							add("raw", "calls (*Store)."+x.Sel.Name)
						case yieldsRaw(sel, storePath):
							add("raw", "reaches ."+x.Sel.Name+" yielding a raw querier (through an interface, field or variable)")
						}
						return true
					}
				}
				// No type for the receiver: fail closed.
				add("raw", "calls ."+x.Sel.Name+" on a receiver of unknown type")
			}
			return true
		})
	}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			if d.Body == nil {
				continue
			}
			fn, recv := d.Name.Name, recvTypeName(d)
			if recv != "" {
				fn = recv + "." + fn
			}
			scan(fn, recv, d.Body)
		case *ast.GenDecl:
			for _, sp := range d.Specs {
				if vs, ok := sp.(*ast.ValueSpec); ok && len(vs.Names) > 0 {
					for _, v := range vs.Values {
						scan(vs.Names[0].Name, "", v)
					}
				}
			}
		}
	}
	return out
}

// sqlKeywords are the words that make a Go string SQL for the scan, in
// upper case as the code base writes its SQL. Prose and route patterns
// ("DELETE /v1/apps/{app}") name tables as words too; they hold none of
// these (SQL's DELETE always has FROM, REPLACE always INTO). SQL written in
// lower case slips this scan, but not the handle's own check at run time.
var sqlKeywords = map[string]bool{"SELECT": true, "INSERT": true, "UPDATE": true,
	"FROM": true, "JOIN": true, "INTO": true, "WHERE": true, "VALUES": true}

// storeSQLTables is the rule inside internal/store, where an unscoped
// method's SQL runs raw and no handle checks it at run time: an owned table
// named directly after FROM, JOIN, INTO or UPDATE (any case, through
// parentheses and a schema name), whatever case the rest is in.
func storeSQLTables(q string) []string {
	toks := sqlTokens(q)
	var out []string
	for _, r := range ownedRefs(toks) {
		p := r.pos - 1
		if p >= 1 && toks[p].punct(".") {
			p -= 2
		}
		for p >= 0 && toks[p].punct("(") {
			p--
		}
		if p < 0 {
			continue
		}
		switch {
		case toks[p].is("from"), toks[p].is("join"), toks[p].is("into"), toks[p].is("update"),
			p >= 2 && toks[p-1].is("or") && toks[p-2].is("update"):
			if !slices.Contains(out, r.name) {
				out = append(out, r.name)
			}
		}
	}
	return out
}

func looksLikeSQL(q string) bool {
	for _, t := range sqlTokens(q) {
		if t.kind == tWord && sqlKeywords[t.text] {
			return true
		}
	}
	return false
}

func recvTypeName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	switch x := t.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.IndexExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

// isStoreMethod reports whether sel selects a method of the store's Store
// type.
func isStoreMethod(sel *types.Selection, storePath string) bool {
	fn, ok := sel.Obj().(*types.Func)
	if !ok || fn.Pkg() == nil || fn.Pkg().Path() != storePath {
		return false
	}
	recv := fn.Signature().Recv()
	if recv == nil {
		return false
	}
	t := recv.Type()
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	named, ok := t.(*types.Named)
	return ok && named.Obj().Name() == "Store"
}

// yieldsRaw reports whether sel, a .Q or .DB that is not the Store's own
// method, yields a raw executor: a method or field whose type (or result)
// is store.Querier or *sql.DB, or a type the scan cannot see (it fails
// closed). The handles' own Q (a ScopedQuerier) is never raw.
func yieldsRaw(sel *types.Selection, storePath string) bool {
	if recv := namedOf(sel.Recv()); recv != nil && recv.Obj().Pkg() != nil && recv.Obj().Pkg().Path() == storePath &&
		(recv.Obj().Name() == "Scoped" || recv.Obj().Name() == "NodeScoped") {
		return false
	}
	var ts []types.Type
	switch obj := sel.Obj().(type) {
	case *types.Func:
		res := obj.Signature().Results()
		for i := range res.Len() {
			ts = append(ts, res.At(i).Type())
		}
	case *types.Var:
		ts = append(ts, obj.Type())
	}
	for _, t := range ts {
		if rawType(t, storePath) {
			return true
		}
	}
	return false
}

// rawType reports whether t is store.Querier or *sql.DB, or a type the
// scan cannot see.
func rawType(t types.Type, storePath string) bool {
	if t == nil {
		return true
	}
	if b, ok := t.Underlying().(*types.Basic); ok && b.Kind() == types.Invalid {
		return true
	}
	if n := namedOf(t); n != nil && n.Obj().Pkg() != nil {
		path, name := n.Obj().Pkg().Path(), n.Obj().Name()
		return path == storePath && name == "Querier" || path == "database/sql" && name == "DB"
	}
	return false
}

// namedOf returns t's named type, through one pointer.
func namedOf(t types.Type) *types.Named {
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, _ := t.(*types.Named)
	return n
}

// foldString joins a + chain made only of string literals.
func foldString(e ast.Expr) (string, []*ast.BasicLit, bool) {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind != token.STRING {
			return "", nil, false
		}
		s, err := strconv.Unquote(x.Value)
		return s, []*ast.BasicLit{x}, err == nil
	case *ast.ParenExpr:
		return foldString(x.X)
	case *ast.BinaryExpr:
		if x.Op != token.ADD {
			return "", nil, false
		}
		a, la, ok := foldString(x.X)
		if !ok {
			return "", nil, false
		}
		b, lb, ok := foldString(x.Y)
		if !ok {
			return "", nil, false
		}
		return a + b, append(la, lb...), true
	}
	return "", nil, false
}

// Unscoped needs a reason: an empty one panics.
func TestUnscopedNeedsAReason(t *testing.T) {
	s := openTest(t)
	defer func() {
		if recover() == nil {
			t.Error("Unscoped with no reason did not panic")
		}
	}()
	Unscoped(s, "")
}

// TestStoretestOnlyInTests: storetest reads and writes rows past every
// handle, so nothing a binary is built from may import it.
func TestStoretestOnlyInTests(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	seen := false
	if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && p != root && (strings.HasPrefix(d.Name(), ".") || d.Name() == "node_modules" || d.Name() == "storetest") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			if !strings.Contains(im.Path.Value, "/internal/store/storetest") {
				continue
			}
			seen = true
			if !strings.HasSuffix(p, "_test.go") {
				t.Errorf("%s imports %s", p, im.Path.Value)
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if !seen {
		t.Error("no file imports storetest: this test looks in the wrong place")
	}
}
