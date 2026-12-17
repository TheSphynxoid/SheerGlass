package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/notify"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/store"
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

// SecurityState says whether the running version, or an agent on a node, has
// a known security problem.
type SecurityState struct {
	State string `json:"state"` // affected, not_affected, unknown; the worst of the server's and the agents'
	// Reason says why the server's own answer is unknown and what to do (each
	// agent has a message of its own), or, beside "affected", what is wrong with the check, or that the first one is
	// still to come.
	Reason string `json:"reason,omitempty"`
	// CheckFailed says that the check has a fault. That the first one is
	// still to come is none.
	CheckFailed bool `json:"check_failed"`
	// CheckedAt is the last check that was in order.
	CheckedAt *time.Time    `json:"checked_at,omitempty"`
	Fixes     []SecurityFix `json:"fixes"` // the problems this version has, the worst first
	// Agents are the nodes whose agent has a problem that this version does
	// not have, or may have one, the worst first. They count in State.
	Agents []SecurityAgent `json:"agents"`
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
	PatchVersion   string `json:"patch_version,omitempty"`   // a patch of the running minor that fixes it too, when InstallVersion is a new minor
	PatchLeaves    string `json:"patch_leaves,omitempty"`    // what PatchVersion leaves open, to go on after its name
	Limits         bool   `json:"limits"`                    // InstallVersion only limits it: no published version fixes it, or WhyNot names the one that does
	PatchLimits    bool   `json:"patch_limits"`              // PatchVersion only limits it
	PendingVersion string `json:"pending_version,omitempty"` // has the fix, and is not published yet
	OthersRemain   bool   `json:"others_remain"`             // InstallVersion has other known problems: no published version is free of all
	WhyNot         string `json:"why_not,omitempty"`         // which published version fixes it, and why it is not advised; with no InstallVersion, or one that only limits it
	AlsoInstalled  string `json:"also_installed,omitempty"`  // what automatic updates will install instead of InstallVersion
	NotYours       bool   `json:"not_yours"`                 // the caller can't request it: updates belong to the default organisation
}

// Doubt is Reason in full, "" without one. The check is blamed only when it
// has a fault.
func (st *SecurityState) Doubt() string {
	switch {
	case st.Reason == "":
		return ""
	case len(st.Fixes) == 0:
		return "It is not known whether this version has a security problem. " + st.Reason
	case st.CheckFailed:
		return "The check for security problems does not work. " + st.Reason
	}
	return st.Reason
}

// Short says in short what comes next for f.
func (f SecurityFix) Short() string { return f.short() + f.instead() + f.patch() + f.also() }

// patch names the patch of the running minor beside a new minor.
func (f SecurityFix) patch() string {
	if f.PatchVersion == "" {
		return ""
	}
	if f.PatchLimits {
		return " " + f.PatchVersion + " limits this without a new minor version, but does not fix it."
	}
	return " " + f.PatchVersion + " fixes this too without a new minor version, but " + f.PatchLeaves + "."
}

// also is AlsoInstalled, to go on with.
func (f SecurityFix) also() string {
	if f.AlsoInstalled == "" {
		return ""
	}
	return " " + f.AlsoInstalled
}

func (f SecurityFix) short() string {
	switch {
	case f.Automatic:
		return "SheerGlass will install " + f.InstallVersion + " by itself." + f.onlyLimits() + f.others()
	case f.InstallVersion != "":
		return "Install " + f.InstallVersion + "." + f.onlyLimits() + f.others()
	case f.WhyNot != "":
		return f.WhyNot
	case f.PendingVersion != "":
		return f.PendingVersion + " fixes this and is being published."
	}
	return "No release fixes this yet."
}

// onlyLimits says that InstallVersion is no fix.
func (f SecurityFix) onlyLimits() string {
	if !f.Limits {
		return ""
	}
	return " It" + f.limitsOnly()
}

// limitsOnly follows the name of a version that only limits f. With a WhyNot
// there is a fix, which that names.
func (f SecurityFix) limitsOnly() string {
	if f.WhyNot != "" {
		return " limits this problem, but does not fix it."
	}
	return " limits this problem, but does not fix it: a fix is still to come."
}

// instead is WhyNot beside an InstallVersion, to go on with.
func (f SecurityFix) instead() string {
	if f.InstallVersion == "" || f.WhyNot == "" {
		return ""
	}
	return " " + f.WhyNot
}

// others says that InstallVersion does not end it all.
func (f SecurityFix) others() string {
	if !f.OthersRemain {
		return ""
	}
	return " It still has other known problems: no release is free of them all yet."
}

// limited is what comes before any advice in a version that limits f.
func (f SecurityFix) limited() string {
	if !f.Limited {
		return ""
	}
	return "This version limits the problem, but does not fix it. "
}

// WithoutNewMinor is Next for a patch beside a newer minor, with the
// command last.
func (f SecurityFix) WithoutNewMinor() string {
	does := " fixes it without a new minor version."
	if f.Limits {
		does = f.limitsOnly()
	}
	return f.limited() + f.InstallVersion + does + f.others() + " Run `sheerglass upgrade --to " + f.InstallVersion + "`." + f.instead() + f.also()
}

// Says is Short in full, for a server running running.
func (f SecurityFix) Says(running string) string { return f.says(running, false) }

// Next is Says with the command to run.
func (f SecurityFix) Next(running string) string { return f.says(running, true) }

func (f SecurityFix) says(running string, command bool) string {
	out := f.short()
	if f.InstallVersion != "" {
		run := " Run "
		switch {
		case !release.ValidVersion(running):
			// RequestUpdate refuses: a build is neither older nor newer.
			out, command = "Install "+f.InstallVersion+" by hand: this is a development build.", false
			f.PatchVersion = ""
		case f.Automatic:
			run = " To install it now, run "
		case f.ByHand:
			does := " fixes this."
			if f.Limits {
				does = f.limitsOnly()
			}
			out = f.InstallVersion + does + " It is a new minor version, so it needs a person." + f.others()
		case f.Limits:
			out = f.InstallVersion + f.limitsOnly() + f.others()
		}
		switch {
		case command && f.NotYours:
			out += run + "`sheerglass upgrade --to " + f.InstallVersion + "` as a member of the default organisation."
		case command:
			out += run + "`sheerglass upgrade --to " + f.InstallVersion + "`."
		case f.NotYours:
			out += " Only a member of the default organisation can request it."
		}
		out += f.instead() + f.patch()
		if command && f.PatchVersion != "" && !f.NotYours {
			out += " To install that instead, run `sheerglass upgrade --to " + f.PatchVersion + "`."
		}
	}
	if f.PendingVersion != "" && (f.InstallVersion != "" || f.WhyNot != "") {
		too := " too"
		if f.Limits && f.WhyNot == "" {
			too = ""
		}
		out += " " + f.PendingVersion + " fixes this" + too + " and is being published."
	}
	return f.limited() + out + f.also()
}

// TitleText is the title without its full stop, to go on in a sentence.
func (f SecurityFix) TitleText() string { return strings.TrimRight(f.Title, ". ") }

// securityCheck is what the server knows about the list.
type securityCheck struct {
	notice *release.Notice // the newest list; empty only in a broken build
	okAt   time.Time       // the last check in order; zero for none
	// fault says what keeps the check from vouching for a version, "" when
	// nothing does. quiet: only that the first check is still to come.
	fault string
	quiet bool
	// kept is the serial of the list in security.json, 0 for none. The root
	// side checked its signatures before it wrote it there.
	kept int64
	// open are the problems whose alert was sent and is not closed.
	open []string
}

// seenSerialKey is the watcher's state key for the highest serial of a list
// seen in security.json, in Data. Only that file's: the list built into a
// development build was signed by nobody, and a number that is too high
// would make every later list count as old.
const seenSerialKey = "seen/security-serial"

// seenSerial is the highest serial the watcher noted, 0 for none.
func seenSerial(ctx context.Context, sc *store.Scoped) (int64, error) {
	st, found, err := sc.NotifyStateOf(ctx, seenSerialKey)
	if err != nil || !found {
		return 0, err
	}
	return strconv.ParseInt(string(st.Data), 10, 64)
}

// openProblems lists the problems whose security.affected is open.
func openProblems(ctx context.Context, sc *store.Scoped) ([]string, error) {
	prefix := throttleKey(notify.Event{Box: true}, notify.Event{Kind: notify.SecurityAffected}.Key())
	sts, err := sc.NotifyStates(ctx, prefix)
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, st := range sts {
		if st.Open {
			ids = append(ids, strings.TrimPrefix(st.Key, prefix))
		}
	}
	return ids, nil
}

// unsettled are the open problems that c can call neither present in
// version nor gone from it. A list that lacks one counts as that too: no
// entry is ever taken out.
func (c securityCheck) unsettled(version string) []string {
	return slices.DeleteFunc(slices.Clone(c.open), func(id string) bool {
		i := slices.IndexFunc(c.notice.Fixes, func(f release.Fix) bool { return f.ID == id })
		if i < 0 {
			return false
		}
		st := c.notice.Fixes[i].Check(version)
		return st == release.Affected || st == release.NotAffected && c.fault == ""
	})
}

// wrongClockText is said of a check whose time can't be right (inFuture), by
// the security answer and the last check alike.
const wrongClockText = "The last check is dated in the future: this server's clock is wrong, or was."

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
	c := securityCheck{notice: &release.Notice{}}
	if n, err := release.ParseNotice(s.builtinNotice); err == nil {
		c.notice = n
	} else {
		logOnce("sheerglassd: update: the built-in list of security problems can't be read")
	}
	sc := s.watchScope(s.settings.DefaultOrg())
	seen, memErr := seenSerial(ctx, sc)
	var err error
	if c.open, err = openProblems(ctx, sc); err != nil {
		memErr = err
	}
	if memErr != nil {
		logOnce("sheerglassd: update: what is kept of earlier security checks can't be read")
	}
	f, err := (*upgrade.SecurityFile)(nil), os.ErrNotExist
	if s.updatePaths.Security != "" {
		f, err = upgrade.ReadSecurity(s.updatePaths.Security)
	}
	if errors.Is(err, os.ErrNotExist) {
		c.quiet = memErr == nil && seen == 0 && len(c.open) == 0 && !s.checkOverdue(ctx, now)
		switch {
		case c.quiet:
			c.fault = "The first check has not finished yet. It runs by itself, every 6 hours."
		case s.updatePaths.Security == "":
			c.fault = "Nothing checks for security problems here: that needs state_dir /var/lib/sheerglassd and the units of `sheerglassd install-units`."
		case seen > 0:
			c.fault = "What the last check found is gone. " + SecurityCheckHint
		case s.checkOverdue(ctx, now):
			c.fault = "No check has finished for a day. " + SecurityCheckHint
		default:
			c.fault = "No check has finished yet. " + SecurityCheckHint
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
	if kept != nil {
		c.kept = kept.Serial
		if kept.Serial > c.notice.Serial {
			c.notice = kept
		}
	}
	future := inFuture(f.OKAt, now)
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
	case memErr != nil:
		c.fault = "What this server remembers of earlier checks can't be read."
	case c.notice.Serial < seen:
		c.okAt = time.Time{} // it was in order for the root side, which had lost the newer list
		c.fault = problemText(upgrade.SecurityOlder)
	case future:
		c.fault = wrongClockText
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

// noteMissingCheck notes since when the running version has no first check.
// A time in the future is noted anew: the clock was wrong then.
func (s *Service) noteMissingCheck(ctx context.Context, sc *store.Scoped, now time.Time) error {
	key := checkMissingKey(s.version)
	at, err := firstSeen(ctx, sc, key, now)
	if err != nil || !at.After(now) {
		return err
	}
	return sc.PutNotifyState(ctx, store.NotifyState{Key: key, PendingSince: now})
}

// securityStateAt is the answer for the running version at now.
func (s *Service) securityStateAt(ctx context.Context, c securityCheck, now time.Time) *SecurityState {
	ans := c.notice.Check(s.version)
	out := &SecurityState{State: ans.State.String(), CheckFailed: c.fault != "" && !c.quiet, Fixes: []SecurityFix{}}
	if !c.okAt.IsZero() {
		out.CheckedAt = &c.okAt
	}
	unsettled := c.unsettled(s.version)
	defer func() {
		if len(unsettled) > 0 {
			out.Reason = strings.TrimSpace(out.Reason + " Until a check says otherwise, count on the problem this server was warned of: " + strings.Join(unsettled, ", ") + ".")
		}
	}()
	if ans.State == release.Affected {
		out.Reason = c.fault
		if c.fault == "" && len(unsettled) > 0 {
			out.Reason = "The list of security problems can't settle whether this version still has another one."
		}
		out.Fixes = s.securityFixes(ctx, c.notice, ans.Fixes, now)
		return out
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
	case len(unsettled) > 0:
		out.Reason = "The list of security problems lacks one that this server was warned of. " + SecurityCheckHint
	default:
		out.State = ans.State.String()
	}
	return out
}

// severityRank orders the notice's severities, the worst first.
var severityRank = []string{"critical", "high", "medium", "low"}

// remaining are the severities, the worst first, of the problems of n that
// version is not known to be free of: twice the rank of each, and one more
// for one that version limits, which is better than having it whole and worse
// than any of the next severity.
func remaining(n *release.Notice, version string) []int {
	var out []int
	for _, f := range n.Fixes {
		if f.Check(version) != release.NotAffected {
			r := 2 * slices.Index(severityRank, f.Severity)
			if slices.Contains(f.Limited, version) {
				r++
			}
			out = append(out, r)
		}
	}
	slices.Sort(out)
	return out
}

// fewer compares what remains in two versions: negative when a is better,
// so when its worst problem is the lesser one, or it has fewer of them.
func fewer(a, b []int) int {
	for i := range min(len(a), len(b)) {
		if a[i] != b[i] {
			return b[i] - a[i]
		}
	}
	return len(a) - len(b)
}

// securityFixes is fixes, the problems of n that the running version has, as
// they are shown: the worst first.
func (s *Service) securityFixes(ctx context.Context, n *release.Notice, fixes []release.Fix, now time.Time) []SecurityFix {
	versions, _ := s.published(ctx, false)
	auto := s.installsItself(ctx, versions, now)
	base, _, build := strings.Cut(s.version, "+")
	own := func(x string) bool { return semver.MajorMinor(x) == semver.MajorMinor(base) }
	here := remaining(n, base)
	// The published list is not signed: what it names is only offered.
	// better: p has less left than q, or as much and is of the running minor,
	// or is the newer one.
	left := map[string][]int{}
	better := func(p, q string) bool {
		if q == "" {
			return true
		}
		if c := fewer(left[p], left[q]); c != 0 {
			return c < 0
		}
		if own(p) != own(q) {
			return own(p)
		}
		return semver.Compare(p, q) > 0
	}
	// One version is advised, whatever it fixes: the best of those with less
	// left than the running one. What it does not fix it has left, so a
	// version that fixes that instead has a problem at least as bad.
	best := ""
	for _, p := range versions {
		if !release.ValidVersion(p) || semver.Compare(p, base) <= 0 {
			continue
		}
		left[p] = remaining(n, p)
		if fewer(left[p], here) < 0 && better(p, best) {
			best = p
		}
	}
	out := make([]SecurityFix, 0, len(fixes))
	for _, f := range fixes {
		v := SecurityFix{ID: f.ID, Severity: f.Severity, Title: f.Title, Allows: f.Allows, Do: f.Do, Limited: slices.Contains(f.Limited, base)}
		if f.Advisory != "" {
			v.AdvisoryURL = advisoryURL(f)
		}
		rank := slices.Index(severityRank, f.Severity)
		// leaves says what p, which fixes or limits f, leaves open beside it.
		leaves := func(p string) string {
			switch l := left[p]; {
			case len(l) > 0 && l[0]/2 < rank:
				return "has another known problem that is worse"
			case len(l) > 0 && l[0]/2 == rank:
				return "has another known problem that is as bad"
			case len(l) == 1:
				return "has another known problem that is less severe"
			}
			return "has other known problems that are less severe"
		}
		fixedIn, patch := "", ""      // the best version that fixes f, and the best patch that does
		limiter, ownLimiter := "", "" // the same of those that limit it, where this one does not
		ownFix, otherFix := false, false
		for p := range left {
			if !v.Limited && slices.Contains(f.Limited, p) {
				if better(p, limiter) {
					limiter = p
				}
				if own(p) && better(p, ownLimiter) {
					ownLimiter = p
				}
			}
			if f.Check(p) != release.NotAffected {
				continue
			}
			ownFix, otherFix = ownFix || own(p), otherFix || !own(p)
			if better(p, fixedIn) {
				fixedIn = p
			}
			if own(p) && better(p, patch) {
				patch = p
			}
		}
		// limits says what limiter, which is not advised, does and leaves.
		limits := func() string {
			return limiter + " limits this problem, but does not fix it, and " + leaves(limiter) + "."
		}
		switch {
		case fixedIn == "" && limiter == "":
		case fixedIn == "" && limiter == best:
			v.InstallVersion, v.Limits = best, true
			v.OthersRemain = len(left[best]) > 1
		case fixedIn == "":
			v.WhyNot = limits()
		case fixedIn == best:
			v.InstallVersion = best
			v.OthersRemain = len(left[best]) > 0
			if patch != "" && !own(best) && !build && patch != auto {
				v.PatchVersion, v.PatchLeaves = patch, leaves(patch)
			} else if patch == "" && ownLimiter != "" && !own(best) && !build && ownLimiter != auto {
				v.PatchVersion, v.PatchLimits = ownLimiter, true
			}
		default:
			v.WhyNot = fixedIn + " fixes this, but " + leaves(fixedIn) + "."
			if limiter != "" && limiter == best {
				v.InstallVersion, v.Limits = best, true
				v.OthersRemain = len(left[best]) > 1
			} else if limiter != "" {
				v.WhyNot += " " + limits()
			}
		}
		if auto != "" && auto != v.InstallVersion {
			v.AlsoInstalled = "Automatic updates will install " + auto + " all the same."
			switch {
			case !v.Limited && slices.Contains(f.Limited, auto):
				v.AlsoInstalled += " It limits this problem, but does not fix it."
			case f.Check(auto) != release.NotAffected:
				v.AlsoInstalled += " It does not fix this."
			case auto != fixedIn || v.WhyNot == "":
				v.AlsoInstalled += " It fixes this, but " + leaves(auto) + "."
			}
		}
		v.ByHand = v.InstallVersion != "" && (!own(v.InstallVersion) || build)
		v.Automatic = v.InstallVersion != "" && !v.ByHand && v.InstallVersion == auto
		if !ownFix {
			// The signed list names a fix that is not out: the first of the
			// running minor, else, with nothing to install, the first of all.
			for _, p := range f.Fixed {
				if semver.Compare(p, base) <= 0 || slices.Contains(versions, p) || !own(p) && otherFix {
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
	return out
}

// advisoryURL is f's advisory on GitHub; f has one.
func advisoryURL(f release.Fix) string {
	return "https://github.com/" + release.DefaultRepo + "/security/advisories/" + f.Advisory
}

// installsItself is the patch of versions that automatic updates are
// installing or will ask for, "" for none, and in any doubt: whoever is told
// so waits for it.
func (s *Service) installsItself(ctx context.Context, versions []string, now time.Time) string {
	if s.updatePaths.Request == "" {
		return ""
	}
	snap, err := s.snapshot(ctx, s.settings.DefaultOrg())
	if err != nil || !snap.AutoPatchUpdates {
		return ""
	}
	var skipped map[string]bool
	if s.updatePaths.Skipped != "" {
		if skipped, err = upgrade.SkippedSet(s.updatePaths.Skipped); err != nil {
			return "" // automatic updates are paused; AutoUpdate logs it
		}
	}
	patch := newestPatch(s.version, versions)
	last := s.lastUpgrade(now)
	if last != nil && upgrade.IsRunningState(last.State) {
		if last.To == patch {
			return patch
		}
		return ""
	}
	// The file's time is the system's, as in AutoUpdate.
	switch pending, stuck, err := s.requestState(time.Now()); {
	case err != nil || stuck:
		return "" // the automatic updater never replaces a request
	case pending:
		if r := readOptional(s.updatePaths.Request, upgrade.ReadRequest); r == nil || r.Version != patch {
			return ""
		}
	}
	v, _ := s.autoPatch(versions, last, false, true, now, skipped)
	return v
}

// securityNow is the running version's state, without asking who wants it.
func (s *Service) securityNow(ctx context.Context) (st *SecurityState, quiet bool) {
	now := s.now()
	c := s.securityCheckAt(ctx, now)
	st = s.securityStateAt(ctx, c, now)
	s.addAgents(ctx, st, c.notice, now) // st says what can't be read
	return st, c.quiet
}

// forOrg marks st's fixes for somebody in org: only the default
// organisation's members may request an update.
func (s *Service) forOrg(st *SecurityState, org string) *SecurityState {
	for i := range st.Fixes {
		st.Fixes[i].NotYours = !s.UpdatesOrg(org)
	}
	return st
}

// Security is whether the running version has a known security problem, for
// a reader of org: nil unless org is the default organisation, which the
// box's updates belong to, and nil on the public listener, which never says
// what a server is open to.
func (s *Service) Security(ctx context.Context, org string) (*SecurityState, error) {
	if IsPublic(ctx) || !s.UpdatesOrg(org) {
		return nil, nil
	}
	st, _ := s.securityNow(ctx)
	if err := s.hideNodes(ctx, st, org); err != nil {
		return nil, err
	}
	return st, nil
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
	st, _ := s.securityNow(ctx)
	return s.forOrg(st, a.Org), nil
}

// securityFor is Security or BoxSecurity, for whom a is: nil for anyone who
// may see neither. reads says that a reads its whole organisation.
func (s *Service) securityFor(ctx context.Context, a Actor, reads bool) (st *SecurityState, quiet bool, err error) {
	if IsPublic(ctx) || !a.Operator && !(reads && s.UpdatesOrg(a.Org)) {
		return nil, false, nil
	}
	st, quiet = s.securityNow(ctx)
	if !a.Operator {
		if err := s.hideNodes(ctx, st, a.Org); err != nil {
			return nil, false, err
		}
	}
	return s.forOrg(st, a.Org), quiet, nil
}

// securityWarnings is Status's: one for each known problem, one when the
// check can't be relied on, and one for each agent with a problem of its own. That the first check is still to come is
// not one.
func (s *Service) securityWarnings(ctx context.Context, a Actor, reads bool) ([]Warning, error) {
	st, quiet, err := s.securityFor(ctx, a, reads)
	if st == nil || err != nil {
		return nil, err
	}
	var out []Warning
	for _, f := range st.Fixes {
		out = append(out, Warning{Kind: WarnSecurityProblem, Key: f.ID,
			Message: "This server has a known security problem (" + f.Severity + "): " + f.TitleText() + ". " + f.Next(s.version)})
	}
	switch {
	case st.Reason == "" || quiet && (len(st.Fixes) > 0 || release.ValidVersion(s.version)):
	default:
		out = append(out, Warning{Kind: WarnSecurityCheck, Message: st.Doubt()})
	}
	for _, g := range st.Agents {
		if !g.Waiting {
			out = append(out, Warning{Kind: WarnSecurityAgent, Key: g.Node, Message: g.Message})
		}
	}
	return out, nil
}

// watchSecurity raises security.affected, a box event, for each known
// problem of the running version, or of an agent that did not follow it
// (watchAgents), and security.fixed once neither has it. It closes an alert only when a check that is in order says so: an
// answer that went from affected to unknown closes nothing, and the alert
// comes again as before. It also notes the newest list's serial, and since
// when the first check is missing.
func (s *Service) watchSecurity(ctx context.Context, now time.Time) error {
	sc := s.watchScope(s.settings.DefaultOrg())
	c := s.securityCheckAt(ctx, now)
	var errs []error
	// A number that can't be read stays: nothing tells how high it was.
	if seen, err := seenSerial(ctx, sc); err != nil {
		errs = append(errs, fmt.Errorf("the newest list seen: %w", err))
	} else if c.kept > seen {
		errs = append(errs, sc.PutNotifyState(ctx, store.NotifyState{Key: seenSerialKey, Data: strconv.AppendInt(nil, c.kept, 10)}))
	}
	if c.quiet {
		errs = append(errs, s.noteMissingCheck(ctx, sc, now))
	}
	raised := map[string]bool{} // one event for each problem
	raise := func(e notify.Event) error {
		if raised[e.Subject] {
			return nil
		}
		raised[e.Subject] = true
		return s.raiseIfDue(ctx, sc, e, now)
	}
	affected := func(id, body string) {
		errs = append(errs, raise(notify.Event{Kind: notify.SecurityAffected, Box: true, Subject: id, Body: body, Link: "/platform"}))
	}
	st := s.securityStateAt(ctx, c, now)
	agentsErr := s.addAgents(ctx, st, c.notice, now)
	for _, f := range st.Fixes {
		affected(f.ID, securityText(s.version, f))
	}
	for _, id := range c.unsettled(s.version) {
		affected(id, "It is not known whether this server, which runs SheerGlass "+s.version+", still has the problem.\n"+st.Reason)
	}
	var onAgents map[string]bool
	if agentsErr == nil {
		onAgents, agentsErr = s.watchAgents(ctx, sc, c, st, now, raise)
	}
	errs = append(errs, agentsErr)
	if c.fault == "" && agentsErr == nil {
		for _, f := range c.notice.Fixes {
			if f.Check(s.version) == release.NotAffected && !onAgents[f.ID] {
				errs = append(errs, s.raiseIfDue(ctx, sc, notify.Event{Kind: notify.SecurityFixed, Box: true, Subject: f.ID,
					Body: "This server runs " + s.version + ", which does not have the problem, and no agent has it.", Link: "/platform"}, now))
			}
		}
	}
	return errors.Join(errs...)
}

// securityText is the alert's text, with what to install near its start:
// some channels cut a long text off. It is plain text: notify escapes it for
// each channel.
func securityText(running string, f SecurityFix) string {
	lines := []string{
		"This server runs SheerGlass " + running + ", which has a known security problem (" + f.Severity + "):",
		f.Title,
		f.Next(running),
		"What it allows: " + f.Allows,
		"What to do: " + f.Do,
	}
	if f.AdvisoryURL != "" {
		lines = append(lines, "Advisory: "+f.AdvisoryURL)
	}
	return strings.Join(lines, "\n")
}
