package api

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/audit"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/store"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// UpdatePaths are the files a box-side update uses: the request sheerglassd
// writes (watched by a root path unit), and the status, latest-release and
// security files the root side writes. Empty when this server does not run on a box
// set up for updates.
type UpdatePaths struct {
	Request, Status, Latest, Skipped string
	// Security is security.json, the root side's list of every published
	// release, beside the security notice.
	Security string
	// CheckRequest is the file this server writes to ask for a release check,
	// CheckUnit the unit that watches it, and Check where the root side says
	// how the last check went. CheckLock is the lock a check holds meanwhile.
	CheckRequest, CheckUnit, Check, CheckLock string
	// ReleaseConfig is release.yaml, which the on-demand release check
	// reads for the repository and API URL; empty turns the check off.
	ReleaseConfig string
	// Lock is the lock file whoever upgrades the box holds.
	Lock string
	// OldBackups is the root side's count of older upgrade backups that wait
	// for the recovery key to be checked (upgrade.OldBackupsNote).
	OldBackups string
	// WentBack is root's copy of audit.went-back.json (audit.ReadWentBackOf).
	WentBack string
	// RecoveryKey is root's note of the master key whose recovery key a
	// person last showed on the box (upgrade.RecoveryKeyNote).
	RecoveryKey string
}

// UpdateInfo answers GET /v1/update: what runs, the newest release the box
// saw and the newest patch of the running minor, the request waiting for
// the root side, and the last request's progress. Fields the box has no
// file for are empty.
type UpdateInfo struct {
	Running string `json:"running"`
	Latest  string `json:"latest"`
	// LatestPatch is the newest release of the running version's own
	// major.minor, when one newer than it was seen: Latest itself, or a
	// patch beside a newer minor.
	LatestPatch string           `json:"latest_patch"`
	CheckedAt   time.Time        `json:"checked_at"`
	Pending     *upgrade.Request `json:"pending"`
	// Stuck: a request file has waited longer than UpdateStuckAfter, so
	// the box's update units no longer pick requests up (most likely
	// systemd's start limit); UpdateStuckHint says how to revive them.
	Stuck     bool            `json:"stuck"`
	Last      *upgrade.Status `json:"last"`
	AutoPatch bool            `json:"auto_patch"`
	// AutoPatchPaused says why automatic updates install nothing although
	// AutoPatch is on, and what to do; "" when nothing keeps them.
	AutoPatchPaused string `json:"auto_patch_paused,omitempty"`
	// OldBackups says that older upgrade backups on the box still hold the
	// state database as plain text with a copy of the master key, and what to
	// run; "" when none do.
	OldBackups string `json:"old_backups,omitempty"`
	// Security is whether the running version has a known security problem;
	// null for whoever may not see it.
	Security *SecurityState `json:"security"`
	// Check is the last release check, or the one under way; null for an
	// organisation that updates don't belong to.
	Check *UpdateCheck `json:"check"`
	// Elsewhere: updates belong to the default organisation, not this one;
	// told to an operator, or a member of that organisation, which then
	// is ManagedIn (its slug, for org use).
	Elsewhere bool   `json:"elsewhere,omitempty"`
	ManagedIn string `json:"managed_in,omitempty"`
}

// UpdateStuckAfter is how long a request file may wait before it counts as
// stuck. sheerglass-update.service removes it within seconds of its
// writing; one still there after this was not picked up.
const UpdateStuckAfter = 2 * time.Minute

// UpdateResetCommand revives the box's update units after systemd's start
// limit stopped them; UpdateStuckHint says when to run it.
const UpdateResetCommand = "sudo systemctl reset-failed sheerglass-update.path sheerglass-update.service && sudo systemctl start sheerglass-update.path"

// UpdateStuckHint is what the API, the UI and the CLI say about a stuck
// request.
const UpdateStuckHint = "the box has not picked up the update request for over 2 minutes: its update units have likely stopped (systemd's start limit, after repeated failures). On the box, run `" +
	UpdateResetCommand + "`; journalctl -u sheerglass-update says what failed"

// UpdateRequest is the body of POST /v1/update.
type UpdateRequest struct {
	Version string `json:"version"`
}

var (
	loggedMu sync.Mutex
	logged   = map[string]time.Time{}
)

// logOnce logs msg unless the same message was logged within the hour, so
// an unreadable file does not fill the log with every page view.
func logOnce(msg string) {
	loggedMu.Lock()
	defer loggedMu.Unlock()
	if t, ok := logged[msg]; ok && time.Since(t) < time.Hour {
		return
	}
	logged[msg] = time.Now()
	log.Print(msg)
}

// UpdatesOrg is whether org owns the box's updates (the default org): the
// others have no Updates page to speak of.
func (s *Service) UpdatesOrg(org string) bool { return org == s.settings.DefaultOrg() }

// readOptional reads a state file; a missing file or an empty path is
// (nil, false); an unreadable one is logged without its contents.
func readOptional[T any](path string, read func(string) (*T, error)) *T {
	if path == "" {
		return nil
	}
	v, err := read(path)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			logOnce("sheerglassd: update: " + path + " is unreadable and ignored")
		}
		return nil
	}
	return v
}

// lockState tells of a lock file of the root side.
func (s *Service) lockState(path string) upgrade.LockState {
	if s.readLock != nil {
		return s.readLock(path)
	}
	return upgrade.ReadLock(path)
}

// lastUpgrade is the last request's progress, nil for none. One that was cut
// off is failed, with CutOffIn set, also before the root side's next check
// marks it so.
func (s *Service) lastUpgrade(now time.Time) *upgrade.Status {
	return readOptional(s.updatePaths.Status, func(path string) (*upgrade.Status, error) {
		return upgrade.ReadSettled(path, now, s.version, func() bool { return s.lockState(s.updatePaths.Lock).UpgradeRuns() })
	})
}

// UpdateInfo reports the running version, the releases to offer, a pending
// request, the last request's status and the automatic patch setting of a's
// organisation, and what a may see of the running version's security.
// Unreadable files are logged and left out; they never fail it.
func (s *Service) UpdateInfo(ctx context.Context, a Actor) (*UpdateInfo, error) {
	org := a.Org
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return nil, err
	}
	out := &UpdateInfo{Running: s.version, AutoPatch: snap.AutoPatchUpdates}
	if org != s.settings.DefaultOrg() {
		out = &UpdateInfo{Running: s.version} // updates belong to the default org
		if out.Elsewhere, out.ManagedIn, err = s.updatesWhere(ctx, a); err != nil {
			return nil, err
		}
		out.Security, _, err = s.securityFor(ctx, a, true)
		return out, err
	}
	versions, at := s.published(ctx, true)
	// After the list was read again, so that it names what is out now.
	if out.Security, _, err = s.securityFor(ctx, a, true); err != nil {
		return nil, err
	}
	out.AutoPatchPaused = s.autoPatchPaused(org, out.AutoPatch)
	out.OldBackups = s.oldBackups(org)
	out.Latest, out.LatestPatch, out.CheckedAt = newestRelease(versions), newestPatch(s.version, versions), at
	out.Last = s.lastUpgrade(s.now())
	out.Pending = readOptional(s.updatePaths.Request, upgrade.ReadRequest)
	if _, stuck, err := s.requestState(time.Now()); err == nil {
		out.Stuck = stuck
	}
	out.Check = s.updateCheck(s.now())
	return out, nil
}

// updatesWhere says, to a in another organisation, that updates are the
// default organisation's, and its slug if a's account is a member of it: an
// operator, or that member, can go there. Anyone else is told nothing.
func (s *Service) updatesWhere(ctx context.Context, a Actor) (elsewhere bool, slug string, err error) {
	if a.Account != "" {
		orgs, err := s.accountOrgs(ctx, a.Account)
		if err != nil {
			return false, "", err
		}
		for _, o := range orgs {
			if o.ID == s.settings.DefaultOrg() {
				return true, o.Slug, nil
			}
		}
	}
	return a.Operator, "", nil
}

// requestPending is true when a request file waits (valid or not).
func (s *Service) requestPending() (bool, error) {
	pending, _, err := s.requestState(time.Now())
	return pending, err
}

// requestState says whether a request file waits (valid or not) and
// whether it is stuck: older than UpdateStuckAfter at now.
func (s *Service) requestState(now time.Time) (pending, stuck bool, err error) {
	fi, err := os.Lstat(s.updatePaths.Request)
	if errors.Is(err, os.ErrNotExist) {
		return false, false, nil
	}
	if err != nil {
		return false, false, err
	}
	waited := now.Sub(fi.ModTime())
	if waited < 0 {
		waited = now.Sub(s.aheadRequest.since(fi.ModTime(), now))
	}
	return true, waited > UpdateStuckAfter, nil
}

// aheadTime is when something dated at, in the future, was first seen: the
// clock was ahead when it was written, so its own date does not say how long
// ago that was.
type aheadTime struct {
	mu       sync.Mutex
	at, seen time.Time
}

// since is when the thing dated at was first seen, now for a new one.
func (a *aheadTime) since(at, now time.Time) time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.at.Equal(at) || now.Before(a.seen) {
		a.at, a.seen = at, now
	}
	return a.seen
}

// writeUpdateRequest checks and writes a request for version, and audits
// it. The caller has checked the version.
func (s *Service) writeUpdateRequest(ctx context.Context, a Actor, version string, auto bool) error {
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	pending, stuck, err := s.requestState(time.Now())
	if err != nil {
		return err
	}
	if pending && (!stuck || auto) {
		// The automatic updater never replaces a request, stuck or not.
		return serviceErr(KindConflict, "an update request is already waiting")
	}
	if stuck {
		// Replace the stuck request only when it is a plain file: anything
		// else at the path is the root side's to deal with.
		if fi, err := os.Lstat(s.updatePaths.Request); err != nil || !fi.Mode().IsRegular() {
			return serviceErr(KindConflict, "%s", UpdateStuckHint)
		}
	}
	if last := s.lastUpgrade(s.now()); last != nil && upgrade.IsRunningState(last.State) {
		return serviceErr(KindConflict, "an update is already running")
	}
	by := a.Name
	if auto {
		by = "auto"
	}
	data := map[string]any{"version": version, "from": s.version, "auto": auto}
	if stuck {
		data["replaced_stuck"] = true
	}
	if _, err := s.log.Append(ctx, audit.Entry{OrgID: a.Org, Actor: a.Name, Action: "upgrade.requested", Target: "sheerglass",
		Data: data}); err != nil {
		return requestNotWritten(err)
	}
	if err := upgrade.WriteRequest(s.updatePaths.Request, upgrade.Request{Version: version, Auto: auto, By: by}); err != nil {
		return requestNotWritten(err)
	}
	if stuck {
		// The request is in place for when the units run again, but
		// nothing will pick it up before the owner revives them.
		return serviceErr(KindConflict, "%s. The waiting request now names %s and runs once they are revived", UpdateStuckHint, version)
	}
	return nil
}

// requestNotWritten is err, why a request was not recorded or written, or
// words of its own when the disk is full.
func requestNotWritten(err error) error {
	if !store.IsFull(err) {
		return err
	}
	log.Printf("sheerglassd: update: the request was not written: %v", err)
	return serviceErr(KindUnavailable, "the disk with this server's database is full, so nothing was asked for. Free some space (`df -h /var/lib/sheerglassd` on the box shows how much there is), then ask again")
}

// RequestUpdate asks the box to install release version: it writes the
// request file the root side acts on. It refuses a version that is not
// vMAJOR.MINOR.PATCH or not newer than the running one, a build without a
// release version, and a request while one is pending or an update runs. A
// stuck request (older than UpdateStuckAfter) is replaced, but the call
// still fails with UpdateStuckHint: nothing acts on the new request until
// the owner revives the box's update units.
func (s *Service) RequestUpdate(ctx context.Context, a Actor, version string) error {
	if a.Org != s.settings.DefaultOrg() {
		return serviceErr(KindForbidden, "updates belong to the default org")
	}
	if s.updatePaths.Request == "" {
		return serviceErr(KindUnavailable, "box-side updates need state_dir /var/lib/sheerglassd; set it in sheerglassd.yaml and run sheerglassd install-units")
	}
	if !release.ValidVersion(s.version) {
		return serviceErr(KindConflict, "this build has no release version, so it cannot tell what is newer; install a tagged release first")
	}
	if !release.ValidVersion(version) {
		return serviceErr(KindInvalid, "version must look like v1.2.3")
	}
	if semver.Compare(version, s.version) <= 0 {
		return serviceErr(KindInvalid, "%s is not newer than the running %s; use sheerglassd rollback to go back", version, s.version)
	}
	return s.writeUpdateRequest(ctx, a, version, false)
}

// autoRetryAfter is how long the automatic updater waits before it asks
// again for a release whose last request failed before changing anything.
const autoRetryAfter = 24 * time.Hour

// autoPatchDecision says which version the automatic updater should
// request: latest, the newest of published that is a newer patch of
// running's major.minor (newestPatch), when enabled, no patch that high or
// higher is in skipped, or was rolled back or failed after its backup in the
// last attempt (published or withdrawn
// since), and nothing is pending or running. So it never takes an older
// patch instead of one it may not have. It does not repeat a
// finished attempt (completed, failed or rolled back) that concerns
// latest in its From or To, so a manual rollback sticks, except a failure
// to install latest that changed nothing (no backup: a refusal, a
// download that failed), which it retries once autoRetryAfter has passed
// since it, at once when its date is in the future and so tells nothing. One
// that was cut off while it only downloaded is asked for again at once; once
// it was changing the box (CutOffIn), the release itself may be the reason,
// so it counts as such a failure. It never acts on a completed upgrade to
// something newer than running (the box has not restarted into it yet). last
// is as lastUpgrade gives it; see autoPatch.
func autoPatchDecision(running string, published []string, last *upgrade.Status, pending, enabled bool, now time.Time, skipped map[string]bool) (string, bool) {
	latest := newestPatch(running, published)
	if !enabled || pending || latest == "" {
		return "", false
	}
	tried := slices.Collect(maps.Keys(skipped))
	if last != nil && (last.State == upgrade.StateRolledBack || last.State == upgrade.StateFailed && last.Backup != "") {
		tried = append(tried, last.From, last.To) // From after a rollback by hand
	}
	if semver.Compare(newestPatch(running, tried), latest) >= 0 {
		return "", false
	}
	if last != nil && (last.CutOffIn == "" || last.CutOffIn == upgrade.StateUpgrading) {
		if upgrade.IsRunningState(last.State) {
			return "", false
		}
		age, ok := upgrade.Age(last.At, now)
		switch last.State {
		case upgrade.StateCompleted, upgrade.StateFailed, upgrade.StateRolledBack:
			retry := last.State == upgrade.StateFailed && last.Backup == "" && last.To == latest && last.From != latest &&
				(!ok || age >= autoRetryAfter)
			if (last.From == latest || last.To == latest) && !retry {
				return "", false
			}
			if last.State == upgrade.StateCompleted && release.ValidVersion(last.To) && semver.Compare(last.To, running) > 0 {
				return "", false
			}
		}
	}
	return latest, true
}

// autoPatch is autoPatchDecision for this server. An upgrade dated in the
// future that was cut off while it changed the box counts from when this
// server first saw it: at once would be no pause.
func (s *Service) autoPatch(published []string, last *upgrade.Status, pending, enabled bool, now time.Time, skipped map[string]bool) (string, bool) {
	if last != nil && last.CutOffIn == upgrade.StateUpgrading {
		if _, ok := upgrade.Age(last.At, now); !ok {
			seen := *last
			seen.At = s.aheadCutOff.since(last.At, now)
			last = &seen
		}
	}
	return autoPatchDecision(s.version, published, last, pending, enabled, now, skipped)
}

// AutoUpdate requests the newest patch release when org has automatic patch
// updates on and autoPatchDecision allows it; the request and its audit
// entry are made by the system. It returns the version requested, or "".
func (s *Service) AutoUpdate(ctx context.Context, org string) (string, error) {
	if s.updatePaths.Request == "" || org != s.settings.DefaultOrg() {
		return "", nil
	}
	snap, err := s.snapshot(ctx, org)
	if err != nil {
		return "", err
	}
	versions, _ := s.published(ctx, snap.AutoPatchUpdates)
	pending, err := s.requestPending()
	if err != nil {
		return "", err
	}
	skipped, err := s.skippedSet()
	if err != nil {
		return "", err
	}
	v, ok := s.autoPatch(versions, s.lastUpgrade(s.now()), pending, snap.AutoPatchUpdates, s.now(), skipped)
	if !ok {
		return "", nil
	}
	err = s.writeUpdateRequest(audit.WithSource(ctx, audit.SourceSystem), Actor{Org: org, Name: "system", Source: audit.SourceSystem}, v, true)
	var se *ServiceError
	if errors.As(err, &se) && se.Kind == KindConflict {
		return "", nil // raced with another request; the next run looks again
	}
	if err != nil {
		return "", err
	}
	return v, nil
}

// UpdateAvailable is the release the box saw that is newer than the running
// one, "" when there is none (or org is not the default org). It is what
// Status's update warning names, for the UI's notice. An org of "" is the
// box itself, which the operator's platform overview asks about.
func (s *Service) UpdateAvailable(org string) string {
	if org != "" && org != s.settings.DefaultOrg() {
		return ""
	}
	// Cache only: a page render never waits for the network.
	versions, _ := s.published(context.Background(), false)
	latest := newestRelease(versions)
	if latest == "" || !release.ValidVersion(s.version) || semver.Compare(latest, s.version) <= 0 {
		return ""
	}
	return latest
}

// PatchAvailable is the newest patch of the running minor, when the box saw
// one beside a newer minor: "" when UpdateAvailable already names it, when
// there is none, or when org (as in UpdateAvailable) is not the default org.
func (s *Service) PatchAvailable(org string) string {
	latest := s.UpdateAvailable(org)
	if latest == "" {
		return ""
	}
	versions, _ := s.published(context.Background(), false)
	if v := newestPatch(s.version, versions); v != latest {
		return v
	}
	return ""
}

// updateWarning is Status's warnings when the box saw a release newer than
// the running one, and a patch of the running minor beside it.
// oldBackups is UpdateInfo.OldBackups for org: only the default
// organisation's, as the box's updates are.
func (s *Service) oldBackups(org string) string {
	if !s.UpdatesOrg(org) || s.updatePaths.OldBackups == "" {
		return ""
	}
	n, err := upgrade.ReadOldBackupsNote(s.updatePaths.OldBackups)
	if err != nil {
		logOnce("sheerglassd: update: " + s.updatePaths.OldBackups + " is unreadable and ignored")
		return ""
	}
	if n.Waiting <= 0 {
		return ""
	}
	return fmt.Sprintf("%d older upgrade backups on the box still hold the state database as plain text, with a copy of the master key. "+
		"With the recovery key at hand, run `sudo sheerglassd check-recovery-key` on the box: it encrypts them and removes those copies", n.Waiting)
}

func (s *Service) updateWarning(org string) []Warning {
	v := s.UpdateAvailable(org)
	if v == "" {
		return nil
	}
	out := []Warning{{Kind: WarnUpdateAvailable, Message: "SheerGlass " + v + " is available (running " + s.version + ")"}}
	if p := s.PatchAvailable(org); p != "" {
		out = append(out, Warning{Kind: WarnUpdateAvailable,
			Message: "SheerGlass " + p + ", the newest patch of " + semver.MajorMinor(p) + ", is available (running " + s.version + ")"})
	}
	return out
}

func (s *Server) handleUpdateInfo(w http.ResponseWriter, r *http.Request, p principal) {
	out, err := s.UpdateInfo(r.Context(), p.as(r.Context()))
	if err != nil {
		serviceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleRequestUpdate(w http.ResponseWriter, r *http.Request, p principal) {
	var req UpdateRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := s.RequestUpdate(r.Context(), p.as(r.Context()), req.Version); err != nil {
		serviceError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
}

// Update returns the box's update state (GET /v1/update).
func (c *Client) Update(ctx context.Context) (*UpdateInfo, error) {
	var out UpdateInfo
	if _, err := c.do(ctx, http.MethodGet, "/v1/update", c.Token, nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// RequestUpdate asks the box to install release version (POST /v1/update).
func (c *Client) RequestUpdate(ctx context.Context, version string) error {
	_, err := c.do(ctx, http.MethodPost, "/v1/update", c.Token, UpdateRequest{Version: version}, nil)
	return err
}

// autoPatchPaused says why automatic updates, when on, install nothing, to
// org's readers: the list of versions to skip can't be read. "" otherwise,
// and for an organisation that updates don't belong to.
func (s *Service) autoPatchPaused(org string, on bool) string {
	if !on || !s.UpdatesOrg(org) || s.updatePaths.Skipped == "" {
		return ""
	}
	if _, err := upgrade.SkippedSet(s.updatePaths.Skipped); err == nil {
		return ""
	}
	return "Automatic updates are paused: the list of versions that they must skip can't be read. On the box, run `sudo rm " + s.updatePaths.Skipped +
		"`; they then go on, and may try a version again that failed before. An upgrade by hand works all the same."
}

// skippedSet is the versions automatic updates must not install; an
// missing list is empty; an unreadable one is an error (logged), so the
// automatic updater fails closed.
func (s *Service) skippedSet() (map[string]bool, error) {
	if s.updatePaths.Skipped == "" {
		return nil, nil
	}
	set, err := upgrade.SkippedSet(s.updatePaths.Skipped)
	if err != nil {
		log.Printf("sheerglassd: update: %s is unreadable; automatic updates are paused until it is fixed or removed", s.updatePaths.Skipped)
		return nil, errors.New("the skipped-versions list is unreadable; automatic updates are paused")
	}
	return set, nil
}
