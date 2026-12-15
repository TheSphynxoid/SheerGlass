package api

import (
	"cmp"
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Whether the running version has a known security problem, from the signed
// list of fixes: the one built into this server, or the one the root side's
// check kept in security.json when that is newer. The server fetches no list
// itself. The answer is affected, not affected or unknown, and only a check
// that was in order within securityFresh makes it "not affected".
//
// The list's texts are signed, and treated as text from outside all the
// same: whoever shows them escapes them for the place they are shown in. The
// log and the audit log name a problem by its id alone.

const (
	// securityFresh is how long a check that was in order counts.
	securityFresh = 3 * 24 * time.Hour
	// securityGrace is how long after an install or an upgrade the first
	// check may be missing before that is a warning.
	securityGrace = 24 * time.Hour
	// securityEvery is how often the watcher looks.
	securityEvery = 10 * time.Minute
)

// SecurityCheckHint says how to check again, and where the reason is.
const SecurityCheckHint = "To check again, run `sudo systemctl start sheerglass-update-check.service` on the box; " +
	"`journalctl -u sheerglass-update-check` says what went wrong."

// SecurityState says whether the running version has a known security
// problem.
type SecurityState struct {
	State string `json:"state"` // affected, not_affected, unknown
	// Reason says why the answer is unknown and what to do, or, beside
	// "affected", what is wrong with the check.
	Reason string `json:"reason,omitempty"`
	// CheckedAt is the last check that was in order.
	CheckedAt *time.Time    `json:"checked_at,omitempty"`
	Fixes     []SecurityFix `json:"fixes"` // the problems this version has, the worst first
}

// SecurityFix is a problem the running version has, and what fixes it.
type SecurityFix struct {
	ID             string `json:"id"`
	Severity       string `json:"severity"` // low, medium, high, critical
	Title          string `json:"title"`
	Allows         string `json:"allows"`                    // what an attacker could do
	Do             string `json:"do"`                        // what to do about it
	AdvisoryURL    string `json:"advisory_url"`              // "" when there is no advisory
	InstallVersion string `json:"install_version"`           // the published version that fixes it, of the running minor first; "" if none yet
	ByHand         bool   `json:"by_hand"`                   // InstallVersion is not a patch of the running minor, so it never installs itself
	Limited        bool   `json:"limited"`                   // the running version limits the problem
	Automatic      bool   `json:"automatic"`                 // the server installs InstallVersion by itself
	PendingVersion string `json:"pending_version,omitempty"` // has the fix, and is not published yet
}

// Short says in one sentence what comes next for f.
func (f SecurityFix) Short() string {
	switch {
	case f.Automatic:
		return "SheerGlass will install " + f.InstallVersion + " by itself."
	case f.InstallVersion != "":
		return "Install " + f.InstallVersion + "."
	case f.PendingVersion != "":
		return f.PendingVersion + " fixes this and is being published."
	}
	return "No release fixes this yet."
}

// Says is Short in full, for a server running running.
func (f SecurityFix) Says(running string) string { return f.says(running, false) }

// Next is Says with the command to run.
func (f SecurityFix) Next(running string) string { return f.says(running, true) }

func (f SecurityFix) says(running string, command bool) string {
	out := f.Short()
	if f.InstallVersion != "" {
		run := " Run "
		switch {
		case !release.ValidVersion(running):
			// RequestUpdate refuses: a build is neither older nor newer.
			out, command = "Install "+f.InstallVersion+" by hand: this is a development build.", false
		case f.Automatic:
			run = " To install it now, run "
		case f.ByHand:
			out = f.InstallVersion + " fixes this. It is a new minor version, so it needs a person."
		}
		if command {
			out += run + "`sheerglass upgrade --to " + f.InstallVersion + "`."
		}
		if f.PendingVersion != "" {
			out += " " + f.PendingVersion + " fixes this too and is being published."
		}
	}
	if f.Limited {
		out = "This version limits the problem, but does not fix it. " + out
	}
	return out
}

// TitleText is the title without its full stop, to go on in a sentence.
func (f SecurityFix) TitleText() string { return strings.TrimRight(f.Title, ". ") }

// securityCheck is what the server knows about the list.
type securityCheck struct {
	notice *release.Notice // the newest list; nil only in a broken build
	okAt   time.Time       // the last check in order; zero for none
	// fault says what keeps the check from vouching for a version, "" when
	// nothing does. quiet: only that the first check is still to come.
	fault string
	quiet bool
}

// problemText words what security.json gives as the last check's problem.
func problemText(word string) string {
	switch word {
	case upgrade.SecuritySignature:
		return "The last check found a release that is not what SheerGlass signed."
	case upgrade.SecurityMalformed:
		return "The last check found a signed list of security problems that breaks its own rules."
	case upgrade.SecurityFormat:
		return "The newest list of security problems is in a newer format than this version reads. Upgrade SheerGlass."
	case upgrade.SecurityOlder:
		return "The releases the last check found are older than what this server knows. Somebody may be hiding newer ones."
	}
	// A word of a later version. It is not repeated here.
	return "The last check had a problem that this version has no words for."
}

// securityCheckAt reads both lists and judges the last check at now.
func (s *Service) securityCheckAt(ctx context.Context, now time.Time) securityCheck {
	var c securityCheck
	if n, err := release.ParseNotice(s.builtinNotice); err == nil {
		c.notice = n
	} else {
		logOnce("sheerglassd: update: the built-in list of security problems can't be read")
	}
	f, err := (*upgrade.SecurityFile)(nil), os.ErrNotExist
	if s.updatePaths.Security != "" {
		f, err = upgrade.ReadSecurity(s.updatePaths.Security)
	}
	if errors.Is(err, os.ErrNotExist) {
		c.quiet = !s.checkOverdue(ctx, now)
		switch {
		case c.quiet:
			c.fault = "The first check has not finished yet. It runs by itself, every 6 hours."
		case s.updatePaths.Security == "":
			c.fault = "Nothing checks for security problems here: that needs state_dir /var/lib/sheerglassd and the units of `sheerglassd install-units`."
		default:
			c.fault = "No check has finished for a day. " + SecurityCheckHint
		}
		return c
	}
	if err != nil {
		logOnce("sheerglassd: update: " + s.updatePaths.Security + " is unreadable and ignored")
		c.fault = "What the last check found can't be read. " + SecurityCheckHint
		return c
	}
	kept, keptErr := (*release.Notice)(nil), error(nil)
	if len(f.Notice) > 0 {
		kept, keptErr = release.ParseNotice(f.Notice)
	}
	if kept != nil && (c.notice == nil || kept.Serial > c.notice.Serial) {
		c.notice = kept
	}
	future := f.OKAt.After(now)
	if !future {
		c.okAt = f.OKAt
	}
	switch {
	case errors.Is(keptErr, release.ErrNoticeFormat):
		c.fault = problemText(upgrade.SecurityFormat)
	case keptErr != nil:
		c.fault = "The list of security problems that the last check kept can't be read."
	case f.Problem != "" && f.Problem != upgrade.SecurityUnreachable:
		c.fault = problemText(f.Problem)
	case future:
		c.fault = "The last check is dated in the future: this server's clock is wrong, or was."
	case c.okAt.IsZero() && f.Problem != "":
		c.fault = "No check has succeeded yet: GitHub gave no usable answer."
	case c.okAt.IsZero():
		c.fault = "No list of security problems has been found yet."
	case now.Sub(c.okAt) > securityFresh && f.Problem != "":
		c.fault = "No check has succeeded for 3 days: GitHub gives no usable answer."
	case now.Sub(c.okAt) > securityFresh:
		c.fault = "No check has succeeded for 3 days."
	default:
		return c
	}
	c.fault += " " + SecurityCheckHint
	return c
}

// checkMissingKey is the watcher's state key for when it first found
// version without a security.json.
func checkMissingKey(version string) string { return "seen/security/" + version }

// checkOverdue reports whether the running version has been without a first
// check for securityGrace, as the watcher noted. With no note, or one that
// can't be read, it is not.
func (s *Service) checkOverdue(ctx context.Context, now time.Time) bool {
	st, found, err := s.watchScope(s.settings.DefaultOrg()).NotifyStateOf(ctx, checkMissingKey(s.version))
	return err == nil && found && !st.PendingSince.IsZero() && now.Sub(st.PendingSince) >= securityGrace
}

// securityStateAt is the answer for the running version at now.
func (s *Service) securityStateAt(ctx context.Context, c securityCheck, now time.Time) (*SecurityState, error) {
	ans := c.notice.Check(s.version)
	out := &SecurityState{State: ans.State.String(), Fixes: []SecurityFix{}}
	if !c.okAt.IsZero() {
		out.CheckedAt = &c.okAt
	}
	if ans.State == release.Affected {
		if !c.quiet {
			out.Reason = c.fault
		}
		var err error
		out.Fixes, err = s.securityFixes(ctx, ans.Fixes, now)
		return out, err
	}
	out.State = release.Unknown.String()
	switch {
	case ans.Reason == release.ReasonBuild || ans.Reason == release.ReasonNoVersion:
		out.Reason = "This is a development build, so it can't be compared with the list of security problems. Install a release."
		if c.fault != "" && !c.quiet {
			out.Reason += " " + c.fault
		}
	case c.fault != "":
		out.Reason = c.fault
	case ans.State == release.Unknown:
		out.Reason = "The list of security problems does not say whether this version is affected. Install the newest release."
	default:
		out.State = ans.State.String()
	}
	return out, nil
}

// severityRank orders the notice's severities, the worst first.
var severityRank = []string{"critical", "high", "medium", "low"}

// securityFixes is fixes as they are shown, the worst first.
func (s *Service) securityFixes(ctx context.Context, fixes []release.Fix, now time.Time) ([]SecurityFix, error) {
	versions, _ := s.published(ctx, false)
	auto, err := s.installsItself(ctx, versions, now)
	if err != nil {
		return nil, err
	}
	base, _, build := strings.Cut(s.version, "+")
	out := make([]SecurityFix, 0, len(fixes))
	for _, f := range fixes {
		v := SecurityFix{ID: f.ID, Severity: f.Severity, Title: f.Title, Allows: f.Allows, Do: f.Do, Limited: slices.Contains(f.Limited, base)}
		if f.Advisory != "" {
			v.AdvisoryURL = "https://github.com/" + release.DefaultRepo + "/security/advisories/" + f.Advisory
		}
		own := func(x string) bool { return semver.MajorMinor(x) == semver.MajorMinor(base) }
		// The published list is not signed: what it names is only offered.
		var ownFix, otherFix string
		for _, p := range versions {
			if !release.ValidVersion(p) || semver.Compare(p, base) <= 0 || f.Check(p) != release.NotAffected {
				continue
			}
			best := &otherFix
			if own(p) {
				best = &ownFix
			}
			if *best == "" || semver.Compare(p, *best) > 0 {
				*best = p
			}
		}
		v.InstallVersion = cmp.Or(ownFix, otherFix)
		v.ByHand = v.InstallVersion != "" && (ownFix == "" || build)
		v.Automatic = v.InstallVersion != "" && !v.ByHand && v.InstallVersion == auto
		if ownFix == "" {
			// The signed list names a fix that is not out: the first of the
			// running minor, else, with nothing to install, the first of all.
			for _, p := range f.Fixed {
				if semver.Compare(p, base) <= 0 || slices.Contains(versions, p) || !own(p) && otherFix != "" {
					continue
				}
				if v.PendingVersion == "" || own(p) && !own(v.PendingVersion) ||
					own(p) == own(v.PendingVersion) && semver.Compare(p, v.PendingVersion) < 0 {
					v.PendingVersion = p
				}
			}
		}
		out = append(out, v)
	}
	slices.SortStableFunc(out, func(a, b SecurityFix) int {
		return cmp.Compare(slices.Index(severityRank, a.Severity), slices.Index(severityRank, b.Severity))
	})
	return out, nil
}

// installsItself is the patch of versions that automatic updates are
// installing or will ask for, "" for none: not one they gave up on.
func (s *Service) installsItself(ctx context.Context, versions []string, now time.Time) (string, error) {
	if s.updatePaths.Request == "" {
		return "", nil
	}
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil || !snap.AutoPatchUpdates {
		return "", err
	}
	var skipped map[string]bool
	if s.updatePaths.Skipped != "" {
		if skipped, err = upgrade.SkippedSet(s.updatePaths.Skipped); err != nil {
			return "", nil // automatic updates are paused; AutoUpdate logs it
		}
	}
	last := readOptional(s.updatePaths.Status, upgrade.ReadStatus)
	if upgrade.Running(last, now) {
		if last.To == newestPatch(s.version, versions) {
			return last.To, nil
		}
		last = nil
	}
	// A request that waits is this one, or comes before it.
	v, _ := autoPatchDecision(s.version, versions, last, false, true, now, skipped)
	return v, nil
}

// securityNow is the running version's state, without asking who wants it.
func (s *Service) securityNow(ctx context.Context) (*SecurityState, bool, error) {
	now := s.now()
	c := s.securityCheckAt(ctx, now)
	st, err := s.securityStateAt(ctx, c, now)
	return st, c.quiet, err
}

// Security is whether the running version has a known security problem, for
// a reader of org: nil unless org is the default organisation, which the
// box's updates belong to, and nil on the public listener, which never says
// what a server is open to.
func (s *Service) Security(ctx context.Context, org string) (*SecurityState, error) {
	if IsPublic(ctx) || !s.UpdatesOrg(org) {
		return nil, nil
	}
	st, _, err := s.securityNow(ctx)
	return st, err
}

// BoxSecurity is Security for an operator, whose organisation does not
// matter.
func (s *Service) BoxSecurity(ctx context.Context, a Actor) (*SecurityState, error) {
	if err := needOperator(a); err != nil {
		return nil, err
	}
	if IsPublic(ctx) {
		return nil, nil
	}
	st, _, err := s.securityNow(ctx)
	return st, err
}

// securityFor is Security or BoxSecurity, for whom a is: nil for anyone who
// may see neither. reads says that a reads its whole organisation.
func (s *Service) securityFor(ctx context.Context, a Actor, reads bool) (st *SecurityState, quiet bool, err error) {
	if IsPublic(ctx) || !a.Operator && !(reads && s.UpdatesOrg(a.Org)) {
		return nil, false, nil
	}
	return s.securityNow(ctx)
}

// securityWarnings is Status's: one for each known problem, and one when
// the check can't be relied on. That the first check is still to come is
// not one.
func (s *Service) securityWarnings(ctx context.Context, a Actor, reads bool) ([]Warning, error) {
	st, quiet, err := s.securityFor(ctx, a, reads)
	if err != nil || st == nil {
		return nil, err
	}
	var out []Warning
	for _, f := range st.Fixes {
		out = append(out, Warning{Kind: WarnSecurityProblem, Key: f.ID,
			Message: "This server has a known security problem (" + f.Severity + "): " + f.TitleText() + ". " + f.Next(s.version)})
	}
	switch {
	case st.Reason == "" || quiet && st.State == release.Unknown.String() && release.ValidVersion(s.version):
	case len(st.Fixes) > 0:
		out = append(out, Warning{Kind: WarnSecurityCheck, Message: "The check for security problems does not work. " + st.Reason})
	default:
		out = append(out, Warning{Kind: WarnSecurityCheck, Message: "It is not known whether this version has a security problem. " + st.Reason})
	}
	return out, nil
}

// watchSecurity raises security.affected, a box event, for each known
// problem of the running version, and security.fixed once it has it no
// longer. It closes an alert only when a check that is in order says so: an
// answer that went from affected to unknown closes nothing. It also notes
// since when the first check is missing.
func (s *Service) watchSecurity(ctx context.Context, now time.Time) error {
	sc := s.watchScope(s.settings.DefaultOrg())
	c := s.securityCheckAt(ctx, now)
	if c.quiet {
		if _, err := firstSeen(ctx, sc, checkMissingKey(s.version), now); err != nil {
			return err
		}
	}
	st, err := s.securityStateAt(ctx, c, now)
	if err != nil {
		return err
	}
	var errs []error
	for _, f := range st.Fixes {
		errs = append(errs, s.raiseIfDue(ctx, sc, notify.Event{Kind: notify.SecurityAffected, Box: true, Subject: f.ID,
			Body: securityText(s.version, f), Link: "/platform"}, now))
	}
	if c.fault == "" && c.notice != nil {
		for _, f := range c.notice.Fixes {
			if f.Check(s.version) == release.NotAffected {
				errs = append(errs, s.raiseIfDue(ctx, sc, notify.Event{Kind: notify.SecurityFixed, Box: true, Subject: f.ID,
					Body: "This server runs " + s.version + ", which does not have the problem.", Link: "/platform"}, now))
			}
		}
	}
	return errors.Join(errs...)
}

// securityText is the alert's text. It is plain text: notify escapes it for
// each channel.
func securityText(running string, f SecurityFix) string {
	lines := []string{
		"This server runs SheerGlass " + running + ", which has a known security problem (" + f.Severity + "):",
		f.Title,
		"What it allows: " + f.Allows,
		"What to do: " + f.Do,
		f.Next(running),
	}
	if f.AdvisoryURL != "" {
		lines = append(lines, "Advisory: "+f.AdvisoryURL)
	}
	return strings.Join(lines, "\n")
}
