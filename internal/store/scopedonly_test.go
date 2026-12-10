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

// site is a (file, function) on the transitional list.
type site struct{ file, fn string }

// scopeAllowlist: the only callers of store.NewScope and store.Unscoped.
var scopeAllowlist = []allowed{
	{"internal/api/access.go", "loadAccessIn", "loading a principal's access reads its own membership and bindings, with no apps, before any access exists"},
	{"internal/api/authz/storescope.go", "StoreScope", "the check's own scope"},
	{"internal/api/bootstrap.go", "ClaimOwner", "the box's first owner is written before anyone holds access, with no apps; its TOTP seed goes to the platform organisation's pseudo-app _accounts, which only an all-apps handle reaches"},
	{"internal/api/scope.go", "Service.systemScope", "SheerGlass's own work on every app; each caller is listed in systemScopeCallers (TestSystemScopeCallersListed)"},
	{"cmd/sheerglassd/main.go", "systemVault", "SheerGlass's own vault readers that name an organisation per call: the managed-Postgres driver (resource passwords, for a deploy that checked its caller) and the Cloudflare token reader (the _platform pseudo-app)"},
	{"internal/settings/store.go", "vaultScope", "settings take an organisation until they take a handle (Task 7); their secrets are the pseudo-app _platform's, which only an all-apps handle reaches"},
}

// txStoreAllowlist: the only callers of (*Scoped).TxStore, which hands a
// handle's raw transaction out. Transitional: TxStore goes when its last
// caller does.
var txStoreAllowlist = []allowed{
	{"internal/secrets/secrets.go", "Vault.audit", "the audit log still takes a *Store (audit.Log.In); the vault's entry must join the handle's transaction. Until Task 8 gives the audit log a handle, after which TxStore is deleted"},
}

// storeExceptions: *Store methods (and the store's other functions) that
// name an owned table and stay unscoped, each with the reason.
var storeExceptions = []allowed{
	{"internal/store/access.go", "Store.AppIDByName", "the check itself resolves an app name before a principal has a handle; it returns only an id"},
	{"internal/store/accounts.go", "Store.APIToken", "authentication: finds a token by its hash, before a principal exists"},
	{"internal/store/accounts.go", "Store.DeleteOrg", "deletes a whole organisation's rows, operator only"},
	{"internal/store/accounts.go", "Store.Memberships", "account-wide: the organisations an account belongs to, across organisations"},
	{"internal/store/accounts.go", "Store.PeekInvite", "authentication: an invite by its hash, before its account is a member"},
	{"internal/store/accounts.go", "Store.RevokeAccountTokens", "account-wide: an account's tokens in every organisation"},
	{"internal/store/accounts.go", "Store.RevokePlatformTokens", "account-wide: an account's platform tokens (no organisation)"},
	{"internal/store/accounts.go", "Store.TakeInvite", "authentication: an invite by its hash, before its account is a member"},
	{"internal/store/accounts.go", "Store.TouchAPIToken", "authentication: marks a token used by its hash, before a principal exists"},
	{"internal/store/oauth.go", "Store.DeleteExpiredAgentTokens", "sweep: deletes every organisation's expired agent tokens"},
	{"internal/store/oauth.go", "Store.ExpireHolds", "sweep: expires every organisation's pending holds past their time"},
	{"internal/store/oauth.go", "Store.ExpireTickets", "sweep: expires every organisation's approved holds past their ticket time"},
	{"internal/store/oauth.go", "Store.Grant", "authentication: an agent token's grant, by id, before a principal exists"},
	{"internal/store/oauth.go", "Store.Hold", "authentication: an approval ticket's hold, by id, before a principal exists"},
	{"internal/store/oauth.go", "Store.UseTicket", "authentication: spends an approval ticket by id and request hash"},
	{"internal/store/oauth.go", "Store.deleteGrantRows", "deletes one grant's rows by id, for revokeGrantsWhere and DeleteGrant"},
	{"internal/store/oauth.go", "Store.revokeGrantsWhere", "the grant deletion of the sweeps (DeleteExpiredGrants), the account-wide revocation (RevokeAccountGrants) and DeleteOrg"},
	{"internal/store/runs.go", "Store.AppendRunOutput", "node ring: the node's own run, until Task 12 moves it to *NodeScoped"},
	{"internal/store/runs.go", "Store.ClaimRun", "node ring: the node's own run, until Task 12 moves it to *NodeScoped"},
	{"internal/store/runs.go", "Store.FinishRun", "node ring: the node's own run, until Task 12 moves it to *NodeScoped"},
	{"internal/store/runs.go", "Store.PendingRuns", "node ring: the node's own runs, until Task 12 moves it to *NodeScoped"},
	{"internal/store/runs.go", "Store.RunOutput", "node ring: the node's own run, until Task 12 moves it to *NodeScoped"},
	{"internal/store/runs.go", "Store.StartRun", "node ring: the node's own run, until Task 12 moves it to *NodeScoped"},
	{"internal/store/runs.go", "Store.runChanged", "node ring: StartRun's and FinishRun's not-found check, until Task 12"},
}

// maxTransitional is how many entries transitional holds, exactly. It only
// falls: lower it in the commit that removes an entry. Raising it, or
// adding an entry, needs the owner's review.
const maxTransitional = 81

// transitional lists the sites that reached owned tables without a handle
// when the handle arrived: raw (*Store).Q and DB outside the store, SQL
// naming an owned table without @sg_org, and the store's repository
// methods on owned tables. Tasks 5 to 12 move them behind For; an entry
// that no longer matches anything fails the test, so the list only
// shrinks. Task 13 deletes it.
var transitional = []site{
	{"internal/api/auth.go", "CreateReplaceJoinToken"},
	{"internal/api/auth.go", "Service.authenticate"},
	{"internal/api/auth.go", "consumeJoinToken"},
	{"internal/api/auth.go", "createToken"},
	{"internal/api/auth.go", "putNodeToken"},
	{"internal/api/backups.go", "Server.handleBackupRequests"},
	{"internal/api/backups.go", "Service.queueBackup"},
	{"internal/api/backups.go", "Service.recordRun"},
	{"internal/api/backups.go", "Service.runs"},
	{"internal/api/copy.go", "Service.copyVolume"},
	{"internal/api/dns.go", "Service.hostAppsStrict"},
	{"internal/api/fragments.go", "compose"},
	{"internal/api/fragments.go", "replaceFragments"},
	{"internal/api/imports.go", "Server.handleImportResult"},
	{"internal/api/imports.go", "Server.pendingImports"},
	{"internal/api/imports.go", "Service.Import"},
	{"internal/api/imports.go", "Service.importRow"},
	{"internal/api/ingress.go", "nodeRoutes"},
	{"internal/api/jobs.go", "Service.JobTick"},
	{"internal/api/jobs.go", "Service.distinct"},
	{"internal/api/jobs.go", "Service.jobWarnings"},
	{"internal/api/legacyseal.go", "Service.backfillFragment"},
	{"internal/api/legacyseal.go", "Service.backfillSecretEnv"},
	{"internal/api/legacyseal.go", "Service.legacyWarnings"},
	{"internal/api/nodelogs.go", "Service.logContainers"},
	{"internal/api/nodes.go", "Server.handleRegister"},
	{"internal/api/nodes.go", "Server.handleReport"},
	{"internal/api/nodes.go", "Server.touch"},
	{"internal/api/nodes.go", "Service.nodeStatuses"},
	{"internal/api/rolling.go", "olderBuildWarningsOf"},
	{"internal/api/rolling.go", "olderContainers"},
	{"internal/api/runs.go", "Service.appNodeIDs"},
	{"internal/api/runs.go", "Service.sweepLostRuns"},
	{"internal/api/sealing.go", "sealedBehind"},
	{"internal/api/service_apps.go", "Service.Apps"},
	{"internal/api/service_apps.go", "Service.appNodes"},
	{"internal/api/service_checklist.go", "Service.Checklist"},
	{"internal/api/service_overview.go", "Service.AppContainerStates"},
	{"internal/api/service_overview.go", "Service.AppDomains"},
	{"internal/api/service_overview.go", "Service.BackupNights"},
	{"internal/api/service_overview.go", "Service.DataVolumes"},
	{"internal/api/service_overview.go", "Service.appContainerNames"},
	{"internal/api/service_overview.go", "Service.firstDeployments"},
	{"internal/api/service_overview.go", "Service.reportedContainers"},
	{"internal/api/service_settings.go", "Service.fragmentNodes"},
	{"internal/api/status.go", "Service.Status"},
	{"internal/api/tracking.go", "Server.track"},
	{"internal/api/tracking.go", "settle"},
	{"internal/api/tracking.go", "unsettled"},
	{"internal/api/volumes.go", "Service.appVolumes"},
	{"internal/api/volumes.go", "Service.volumeUsed"},
	{"internal/api/volumes.go", "putVolumeUsage"},
	{"internal/audit/audit.go", "Log.Append"},
	{"internal/audit/audit.go", "Log.List"},
	{"internal/audit/audit.go", "Log.Verify"},
	{"internal/settings/store.go", "Store.Empty"},
	{"internal/settings/store.go", "Store.SaveReadOnly"},
	{"internal/settings/store.go", "readRows"},
	{"internal/settings/store.go", "write"},
	{"internal/store/accounts.go", "Store.DeleteTokensOfKind"},
	{"internal/store/accounts.go", "Store.IntegrationTokensBy"},
	{"internal/store/accounts.go", "Store.LinkLegacyOwnerTokens"},
	{"internal/store/accounts.go", "Store.PendingInvites"},
	{"internal/store/accounts.go", "Store.PutAPIToken"},
	{"internal/store/accounts.go", "Store.PutInvite"},
	{"internal/store/accounts.go", "Store.RevokePersonalTokensExcept"},
	{"internal/store/accounts.go", "Store.allocPrefix"},
	{"internal/store/oauth.go", "Store.CountPendingHolds"},
	{"internal/store/oauth.go", "Store.CountUngrantedClients"},
	{"internal/store/oauth.go", "Store.DecideHold"},
	{"internal/store/oauth.go", "Store.DeleteGrant"},
	{"internal/store/oauth.go", "Store.DeleteStaleClients"},
	{"internal/store/oauth.go", "Store.FinishHold"},
	{"internal/store/oauth.go", "Store.PutGrant"},
	{"internal/store/oauth.go", "Store.PutHold"},
	{"internal/store/oauth.go", "Store.PutHoldCapped"},
	{"internal/ui/session/session.go", "Store.Create"},
	{"internal/ui/session/session.go", "Store.DeleteAll"},
	{"internal/ui/session/session.go", "Store.SetOrg"},
	{"internal/ui/session/session.go", "Store.end"},
	{"internal/ui/session/session.go", "Store.lookup"},
}

// scopedRecvs are the store's types whose methods are the handle itself:
// their SQL must carry the markers, like a caller's.
var scopedRecvs = map[string]bool{"Scoped": true, "NodeScoped": true, "scopedQuerier": true, "nodeQuerier": true}

type violation struct {
	file, fn string
	kind     string // scope, raw, sql, store
	detail   string
}

// TestStoreScopedOnly reads every non-test Go file of the module. It fails
// on a use of store.NewScope or store.Unscoped outside scopeAllowlist; on
// (*Store).Q or DB outside the store, not in transitional; on an SQL
// string outside the store that names an owned table without @sg_org;
// and, inside the store, on a function other than the handle's whose SQL
// names an owned table, unless it is in storeExceptions or transitional.
// A stale entry on any list fails too.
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
	txOK := map[site]bool{}
	for _, a := range txStoreAllowlist {
		if a.reason == "" {
			t.Errorf("txStoreAllowlist %s %s has no reason", a.file, a.fn)
		}
		txOK[site{a.file, a.fn}] = true
	}
	storeOK := map[site]bool{}
	for _, a := range storeExceptions {
		if a.reason == "" {
			t.Errorf("storeExceptions %s %s has no reason", a.file, a.fn)
		}
		storeOK[site{a.file, a.fn}] = true
	}
	if len(transitional) != maxTransitional {
		t.Errorf("transitional holds %d entries, maxTransitional says %d: the list only shrinks; lower maxTransitional with each entry removed, and move a new site behind store.For instead of listing it", len(transitional), maxTransitional)
	}
	trans := map[site]bool{}
	for _, s := range transitional {
		if trans[s] {
			t.Errorf("transitional lists %s %s twice", s.file, s.fn)
		}
		trans[s] = true
	}

	used := map[site]bool{}
	var missing []violation
	for _, v := range vs {
		at := site{v.file, v.fn}
		switch {
		case v.kind == "scope" && scopeOK[at]:
		case v.kind == "store" && storeOK[at]:
		case v.kind == "txstore" && txOK[at]:
		case v.kind != "scope" && v.kind != "txstore" && trans[at]:
		default:
			missing = append(missing, v)
			continue
		}
		used[at] = true
	}
	for _, v := range missing {
		t.Errorf("%s %s: %s", v.file, v.fn, v.detail)
	}
	if len(missing) > 0 {
		seen := map[site]bool{}
		var b strings.Builder
		for _, v := range missing {
			if v.kind == "scope" || v.kind == "txstore" || seen[site{v.file, v.fn}] {
				continue
			}
			seen[site{v.file, v.fn}] = true
			fmt.Fprintf(&b, "\t{%q, %q},\n", v.file, v.fn)
		}
		if b.Len() > 0 {
			t.Logf("unlisted sites (move them behind store.For; transitional only shrinks):\n%s", b.String())
		}
	}
	for _, a := range scopeAllowlist {
		if !used[site{a.file, a.fn}] {
			t.Errorf("scopeAllowlist %s %s no longer makes a scope: remove it", a.file, a.fn)
		}
	}
	for _, a := range txStoreAllowlist {
		if !used[site{a.file, a.fn}] {
			t.Errorf("txStoreAllowlist %s %s no longer calls TxStore: remove it", a.file, a.fn)
		}
	}
	for _, a := range storeExceptions {
		if !used[site{a.file, a.fn}] {
			t.Errorf("storeExceptions %s %s no longer names an owned table: remove it", a.file, a.fn)
		}
	}
	for _, s := range transitional {
		if !used[s] {
			t.Errorf("transitional %s %s is scoped now (or gone): remove it", s.file, s.fn)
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
func (sc *Scoped) TxStore() *Store { return sc.st }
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
func (s *Service) Escape(sc *st.Scoped) *st.Store { return sc.TxStore() }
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
		"txstore internal/api/api.go Service.Escape",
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
	} {
		if got[not] {
			t.Errorf("scan flagged %q, which is scoped", not)
		}
	}
}

// isScopedTxStore reports whether sel is (*store.Scoped).TxStore.
func isScopedTxStore(sel *types.Selection, storePath string) bool {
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
			if owned := ownedTablesIn(q); len(owned) > 0 && countParam(sqlTokens(q), markOrg) == 0 {
				add("sql", "SQL names owned table "+owned[0]+" without "+markOrg)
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
				if !inStore && x.Sel.Name == "TxStore" {
					// Any TxStore outside the store: a method of Scoped, or a
					// selector the scan cannot type (fails closed).
					if info == nil || info.Selections[x] == nil || isScopedTxStore(info.Selections[x], storePath) {
						add("txstore", "calls (*Scoped).TxStore, the handle's raw transaction")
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
