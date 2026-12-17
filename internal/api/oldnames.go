package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/api/authz"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/secrets"
	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// An app's former names. Whoever uses one is told the app's name now
// (ServiceError.OldName) instead of a plain "not found", and nothing is done: the one who
// wrote the old name may mean another app. A deploy under a former name is
// refused, unless it says that a new app is wanted (DeployRequest.NewApp).
//
// Former names are read from what a rename and a move store already: their
// audit entries and the app's data name. They are told only to somebody who
// may read the app under its name now, and as if an app they may not read
// did not exist: one that has taken the name since changes nothing in their
// answer, which would tell of it. After a move, the source organisation's
// people are told what the move's entry in their own audit log says, if they
// may read it.

// checksOldName are the methods whose route's gate (Server.perm) leaves a
// former name to them, since they may be asked to make a new app: their risk
// rule asks before an agent's request is held, and the method asks again.
// The two that remove an app ask only once there is no row of that name: one
// that a refused first deploy left is no app, but can be removed.
var checksOldName = map[string]bool{"Deploy": true, "SetSecret": true, "PlanRemoveApp": true, "RemoveApp": true}

// formerApp is an app that had a name asked for: its name now, and since
// when (zero when not known). org is the organisation (slug) it was moved
// to, "" for an app of the caller's organisation. from is set when the name
// asked for was not the app's here but the one it was moved there as: the
// app's name when it was moved.
type formerApp struct {
	name, org, from string
	at              time.Time
}

// String is the app as a list of several names it.
func (f formerApp) String() string { return f.named(strconv.Quote) }

// named is String with the app's name as quote writes it.
func (f formerApp) named(quote func(string) string) string {
	verb, where := "renamed", ""
	if f.org != "" {
		verb, where = "moved", " in organisation "+f.org
	}
	return fmt.Sprintf("%s%s (%s%s)", quote(f.name), where, verb, onDay(f.at))
}

// onDay is " on <day>" (UTC), "" for no time.
func onDay(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return " on " + t.UTC().Format(time.DateOnly)
}

// oldName refuses name (OldName) when it is a former name of an app
// that a may read and no app of a's has it now; nil otherwise. st is the
// caller's transaction, or s.st.
func (s *Service) oldName(ctx context.Context, st *store.Store, a Actor, name string) error {
	return s.refuseOldName(ctx, st, a, name, false)
}

// oldNameDeploy is oldName for a deploy, whose refusal says both ways on.
func (s *Service) oldNameDeploy(ctx context.Context, st *store.Store, a Actor, name string) error {
	return s.refuseOldName(ctx, st, a, name, true)
}

func (s *Service) refuseOldName(ctx context.Context, st *store.Store, a Actor, name string, deploy bool) error {
	fs, err := s.formerApps(ctx, st, a, name)
	if err != nil {
		return fmt.Errorf("api: former names: %w", err)
	}
	if len(fs) == 0 {
		return nil
	}
	e := &ServiceError{Kind: KindNotFound, OldName: true, Message: oldNameText(name, fs, deploy)}
	if len(fs) == 1 && fs[0].org == "" {
		e.RenamedTo = fs[0].name
	}
	return e
}

// oldNameText is the refusal of name, a former name of fs. It stands alone:
// an older CLI shows it as it is, and an agent may read nothing else.
func oldNameText(name string, fs []formerApp, deploy bool) string {
	nothing := "Nothing was done"
	if deploy {
		nothing = "Nothing was deployed"
	}
	var b strings.Builder
	f := fs[0]
	switch {
	case len(fs) > 1:
		var all []string
		for _, f := range fs {
			all = append(all, f.String())
		}
		fmt.Fprintf(&b, "%q is a former name of more than one app: %s. %s. Find out which app is meant, and use its name now", name, strings.Join(all, ", "), nothing)
	case f.org != "":
		was := name
		if f.from != "" {
			was = f.from
		}
		as := ""
		if f.name != was {
			as = fmt.Sprintf(" as %q", f.name)
		}
		fmt.Fprintf(&b, "%q was moved to organisation %s%s%s. %s. To work with that app, sign in to that organisation", was, f.org, as, onDay(f.at), nothing)
	case deploy:
		fmt.Fprintf(&b, "%q was renamed to %q%s. %s. To deploy to that app, change the name in sheerglass.yaml to %q (name: %s; ask first if the project isn't yours), then deploy again",
			name, f.name, onDay(f.at), nothing, f.name, f.name)
	default:
		fmt.Fprintf(&b, "%q was renamed to %q%s. %s. If you mean that app, use the name %q", name, f.name, onDay(f.at), nothing, f.name)
	}
	if deploy {
		fmt.Fprintf(&b, ". Only if a second, empty app called %q is wanted, deploy with --new-app (in the API: \"new_app\": true)", name)
	}
	return b.String()
}

// orOldName is err, a method's refusal, or oldName's when err says that the
// app called name was not found.
func (s *Service) orOldName(ctx context.Context, a Actor, name string, err error) error {
	var se *ServiceError
	if name == "" || !errors.As(err, &se) || se.Kind != KindNotFound || se.Code != "" || se.OldName {
		return err
	}
	if old := s.oldName(ctx, s.st, a, name); old != nil {
		return old
	}
	return err
}

// orOldNames is orOldName for a method that names several apps.
func (s *Service) orOldNames(ctx context.Context, a Actor, names []string, err error) error {
	for _, n := range names {
		if old := s.orOldName(ctx, a, n, err); old != err {
			return old
		}
	}
	return err
}

// checkNewApp reports whether a deploy to the app called name makes it
// (fresh: nothing was ever deployed under the name). It refuses one that would do so by accident, since name is a
// former name and newApp is not set, and one that asks for a new app where
// there is one. The method and its risk rule ask it alike.
func (s *Service) checkNewApp(ctx context.Context, st *store.Store, a Actor, name string, newApp bool) (fresh bool, err error) {
	sc, err := s.scope(ctx, a, authz.Deploy)
	if err != nil {
		return false, err
	}
	sc = sc.In(st)
	id, err := readAppID(ctx, sc, name)
	if err != nil {
		return false, err
	}
	if id != "" {
		used, deployed, err := s.appInUse(ctx, sc, name)
		switch {
		case err != nil:
			return false, err
		case used && newApp:
			return false, appExists(name)
		case used:
			return !deployed, nil
		}
	}
	if !newApp {
		return true, s.oldNameDeploy(ctx, st, a, name)
	}
	return true, nil
}

// appExists refuses to make the app called name, which is there.
func appExists(name string) error {
	return serviceErr(KindConflict, "there is an app called %s already; to deploy to it, leave out --new-app (in the API: new_app)", name)
}

// idToWrite is the id of sc's app called name ("" for none yet) for a write
// that makes an app where there is none: a former name is refused. The
// write's transaction checks an id again (sameApp).
func (s *Service) idToWrite(ctx context.Context, a Actor, sc *store.Scoped, name string) (string, error) {
	id, err := readAppID(ctx, sc, name)
	if err != nil {
		return "", err
	}
	return id, s.oldName(ctx, s.st, a, name)
}

// appInUse reports whether the app called name, which has a row, holds
// anything of its own (used), and whether that is a deployment. A first deploy that was refused leaves a row with, at
// most, the passwords SheerGlass made for it: nobody's app, and not listed.
func (s *Service) appInUse(ctx context.Context, sc *store.Scoped, name string) (used, deployed bool, err error) {
	if ds, err := sc.DeploymentsLimit(ctx, name, 1); err != nil || len(ds) > 0 {
		return len(ds) > 0, len(ds) > 0, err
	}
	if _, _, err := sc.LatestSpec(ctx, name); !errors.Is(err, store.ErrNotFound) {
		return err == nil, err == nil, err
	}
	if ovr, err := sc.Overrides(ctx, name); err != nil || len(ovr) > 0 {
		return len(ovr) > 0, false, err
	}
	ms, err := s.vault.List(ctx, sc, name)
	return slices.ContainsFunc(ms, func(m secrets.Masked) bool { return m.Source != secrets.SourceGenerated }), false, err
}

// newAppKey marks, in the data of a refused deploy's deploy.failed, that it
// asked for a new app: the row it left behind was made on purpose.
const newAppKey = "new_app"

// madeOnPurpose reports whether a refused deploy that asked for a new app
// made the app with id.
func (s *Service) madeOnPurpose(ctx context.Context, sc *store.Scoped, st *store.Store, id string) (bool, error) {
	es, err := s.log.In(st).List(ctx, sc, audit.Filter{Action: "deploy.failed", AppID: id})
	return slices.ContainsFunc(es, func(e audit.Entry) bool { on, _ := e.Data[newAppKey].(bool); return on }), err
}

// formerApps are the apps that had name and do not have it now, as a may
// know of them, the latest renamed first; none when an app of a's has it.
func (s *Service) formerApps(ctx context.Context, st *store.Store, a Actor, name string) ([]formerApp, error) {
	var se *ServiceError
	sc, err := s.scope(ctx, a, authz.AppRead)
	if errors.As(err, &se) || checkApp(name) != nil {
		return nil, nil // a reads no app
	}
	if err != nil {
		return nil, err
	}
	sc = sc.In(st)
	id, err := readAppID(ctx, sc, name)
	if err != nil {
		return nil, err
	}
	if id != "" {
		if used, _, err := s.appInUse(ctx, sc, name); err != nil || used {
			return nil, err
		}
		if made, err := s.madeOnPurpose(ctx, sc, st, id); err != nil || made {
			return nil, err
		}
	}
	return s.hadName(ctx, sc, st, a, name)
}

// freeOldName drops the row that a refused first deploy left under to, a
// former name that counts as free, with the passwords made for it, so that a
// rename (tx's, own its handle) can take the name. Any other app stays, and
// the rename is refused for it. It is refused too while a role, a token or an
// agent's access is limited to the row: whoever may rename an app may not
// always take those away, and a token may name other apps as well. Invites
// and OAuth codes, which nobody can list, go with the row, and its holds
// expire; no limit is ever narrowed (DropAppAccess).
func (s *Service) freeOldName(ctx context.Context, tx *store.Store, a Actor, own *store.Scoped, to string, now time.Time) error {
	id, err := readAppID(ctx, own, to)
	if err != nil || id == "" {
		return err
	}
	if err := s.oldName(ctx, tx, a, to); err == nil || !IsOldName(err) {
		return err
	}
	given, err := own.AppAccess(ctx, id)
	if err != nil {
		return err
	}
	if tied := tiedAccess(given); tied != "" {
		return serviceErr(KindConflict, "access is still limited to %q (%s), left there by a deploy that was refused; "+
			"take it away first (sheerglass members unset, tokens revoke, grants revoke), then rename again", to, tied)
	}
	if _, err := own.DropAppAccess(ctx, id, now); err != nil {
		return err
	}
	ms, err := s.vault.List(ctx, own, to)
	if err != nil {
		return err
	}
	for _, m := range ms {
		if _, err := s.vault.Delete(ctx, own, to, m.Name, a.Name); err != nil {
			return err
		}
	}
	return own.DropApp(ctx, to, id)
}

// tiedAccess counts the access of d that somebody has to take away, "" for
// none. It names no person, token or agent.
func tiedAccess(d store.Dropped) string {
	var out []string
	for _, c := range []struct {
		n         int
		one, many string
	}{{len(d.Bindings), "role", "roles"}, {len(d.Tokens), "token", "tokens"}, {len(d.Grants), "agent's access", "agents' accesses"}} {
		if c.n > 0 {
			word := c.many
			if c.n == 1 {
				word = c.one
			}
			out = append(out, fmt.Sprintf("%d %s", c.n, word))
		}
	}
	return strings.Join(out, ", ")
}

// hadName is formerApps for sc, a's handle to read apps, whoever has the
// name now.
func (s *Service) hadName(ctx context.Context, sc *store.Scoped, st *store.Store, a Actor, name string) ([]formerApp, error) {
	out, err := s.renamedIn(ctx, sc, st, name)
	if err != nil {
		return nil, err
	}
	away, err := s.movedAway(ctx, st, a, name)
	if err != nil {
		return nil, err
	}
	out = append(out, away...)
	slices.SortStableFunc(out, func(x, y formerApp) int { return y.at.Compare(x.at) })
	return out, nil
}

// renamedIn is hadName for the apps of sc alone (a handle on every app of an
// organisation), without those moved away from it.
func (s *Service) renamedIn(ctx context.Context, sc *store.Scoped, st *store.Store, name string) ([]formerApp, error) {
	apps, err := sc.Apps(ctx)
	if err != nil {
		return nil, err
	}
	changes, err := s.nameChanges(ctx, sc, st, "")
	if err != nil {
		return nil, err
	}
	var out []formerApp
	for _, app := range apps {
		if app.Name == name {
			continue // it has the name now
		}
		own := changes[app.ID]
		if app.DataOrg != sc.Org() {
			// Moved here: its renames before the move are in the log of the
			// organisation it was made in. Only this app's, by its id.
			before, err := s.nameChanges(ctx, s.systemScope(app.DataOrg).In(st), st, app.ID)
			if err != nil {
				return nil, err
			}
			own = append(before[app.ID], own...)
		}
		f, had := formerApp{name: app.Name}, app.DataName == name
		for _, c := range own {
			had = had || c.from == name
			if c.to == app.Name && c.from != c.to {
				f.at = c.at
			}
		}
		if had {
			out = append(out, f)
		}
	}
	slices.SortStableFunc(out, func(x, y formerApp) int { return y.at.Compare(x.at) })
	return out, nil
}

// whoseName says, for an approval, which apps had name before, as far as a
// may know of them; "" for none.
func (s *Service) whoseName(ctx context.Context, a Actor, name string) (string, error) {
	sc, err := s.ruleScope(ctx, a, authz.AppRead)
	if sc == nil || err != nil {
		return "", err
	}
	fs, err := s.hadName(ctx, sc, s.st, a, name)
	if err != nil || len(fs) == 0 {
		return "", err
	}
	var all []string
	for _, f := range fs {
		all = append(all, f.named(code))
	}
	return "; its name was another app's before: " + strings.Join(all, ", "), nil
}

// formerList is fs as a list for a text.
func formerList(fs []formerApp) string {
	var all []string
	for _, f := range fs {
		all = append(all, f.String())
	}
	return strings.Join(all, ", ")
}

// nameChange is one rename, or one move into the organisation, of an app.
type nameChange struct {
	from, to string
	at       time.Time
}

// nameChanges are the renames and the moves in of sc's apps, by app id, in
// order; id, when set, is the one app to read.
func (s *Service) nameChanges(ctx context.Context, sc *store.Scoped, st *store.Store, id string) (map[string][]nameChange, error) {
	out := map[string][]nameChange{}
	for _, k := range []struct{ action, from string }{{appMoveAction, "from_name"}, {appRenameAction, "from"}} {
		es, err := s.log.In(st).List(ctx, sc, audit.Filter{Action: k.action, AppID: id})
		if err != nil {
			return nil, err
		}
		for _, e := range es {
			// A move's entry in the organisation it left has no app id and
			// no former name (auditMove). One app moves in at most once,
			// before any rename here, so moves go first.
			if from, _ := e.Data[k.from].(string); from != "" && e.AppID != "" {
				out[e.AppID] = append(out[e.AppID], nameChange{from: from, to: e.Target, at: e.At})
			}
		}
	}
	return out, nil
}

// movedAway are the apps that had name and were moved to another
// organisation, for an a that may read the whole audit log here: it says
// where each went, when and as what.
func (s *Service) movedAway(ctx context.Context, st *store.Store, a Actor, name string) ([]formerApp, error) {
	if !a.Holds(authz.AuditRead) {
		return nil, nil
	}
	sc, err := s.scope(ctx, a, authz.AuditRead)
	if err != nil {
		return nil, err
	}
	sc = sc.In(st)
	log, err := s.log.In(st).List(ctx, sc, audit.Filter{Action: appMoveAction})
	if err != nil || len(log) == 0 {
		return nil, err
	}
	renames, err := s.log.In(st).List(ctx, sc, audit.Filter{Action: appRenameAction})
	if err != nil {
		return nil, err
	}
	log = append(log, renames...)
	slices.SortFunc(log, func(x, y audit.Entry) int { return cmp.Compare(x.Seq, y.Seq) })
	// The entry of a move away names the app as it was called then, with no
	// id: the app is the one whose last rename gave it that name, if any did.
	var out []formerApp
	holder := map[string]string{} // a name given by a rename, and the app's id
	had := map[string]bool{}      // the ids of the apps that were called name
	for _, e := range log {
		from, _ := e.Data["from"].(string)
		to, _ := e.Data["to"].(string)
		switch {
		case e.Action == appRenameAction:
			delete(holder, from)
			holder[e.Target] = e.AppID
			had[e.AppID] = had[e.AppID] || from == name
		case to != "":
			id, renamed := holder[e.Target]
			delete(holder, e.Target)
			// The name it was moved as counts too: a project changed to it
			// before its person signed in to the target makes no app here.
			as, _ := e.Data["name"].(string)
			if e.Target == name || renamed && had[id] || as == name {
				f := formerApp{org: to, at: e.At, name: as}
				if e.Target != name && !(renamed && had[id]) {
					f.from = e.Target
				}
				out = append(out, f)
			}
		}
	}
	return out, nil
}

// nextAfterRename is what a rename or a move from old to now leaves to do,
// "" for a move that kept the name. It tells nobody whether another app has
// the old name since.
func nextAfterRename(old, now string) string {
	if old == now {
		return ""
	}
	return fmt.Sprintf("change the name in the project's sheerglass.yaml to %q (name: %s) and commit it; a deploy under %q does not reach this app, and may reach another one", now, now, old)
}

// takenNameWarning warns that name, which an app of a's has taken by a
// rename, was other apps' before, "" when it was none's: their projects may
// still have it. sc is a's handle to read apps; only apps a may read are
// named.
func (s *Service) takenNameWarning(ctx context.Context, sc *store.Scoped, st *store.Store, a Actor, name string) (string, error) {
	fs, err := s.hadName(ctx, sc, st, a, name)
	if err != nil || len(fs) == 0 {
		return "", err
	}
	var all []string
	for _, f := range fs {
		all = append(all, f.String())
	}
	return fmt.Sprintf("%q was another app's name before: %s. A project that still has that name now deploys to this app", name, strings.Join(all, ", ")), nil
}

// staleNameFor is how long an app says that its project may still have its
// former name.
const staleNameFor = 30 * 24 * time.Hour

// renameNotice fills in d, the detail of sc's app called name, what its last
// rename may have left behind, for staleNameFor: the name it had, until a
// spec is deployed under the name now (a redeploy sends none), and the
// warning of takenNameWarning.
func (s *Service) renameNotice(ctx context.Context, sc *store.Scoped, a Actor, name string, d *AppDetail) error {
	id, err := readAppID(ctx, sc, name)
	if err != nil || id == "" {
		return err
	}
	changes, err := s.nameChanges(ctx, sc, s.st, id)
	if err != nil {
		return err
	}
	var last nameChange
	for _, c := range changes[id] {
		if c.to == name && c.from != name {
			last = c
		}
	}
	if last.from == "" || s.now().Sub(last.at) > staleNameFor {
		return nil
	}
	if d.RenameWarning, err = s.takenNameWarning(ctx, sc, s.st, a, name); err != nil {
		return err
	}
	deploys, err := s.log.List(ctx, sc, audit.Filter{Action: "deploy.start", AppID: id, Since: last.at})
	if err != nil {
		return err
	}
	if !slices.ContainsFunc(deploys, func(e audit.Entry) bool { return e.Data["redeploy_of"] == nil }) {
		d.RenamedFrom, d.RenamedAt = last.from, timePtr(last.at)
	}
	return nil
}
