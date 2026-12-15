package main

import (
	"context"
	"errors"
	"os"
	"reflect"
	"slices"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// noticeReleases picks the releases whose notice is read, at most three of
// published (newest first): the newest one, the newest of the minor before
// its own, and the newest of the running minor. A patch for an older minor
// can be published last, and then has the newest list.
func noticeReleases(running string, published []string) []string {
	var out []string
	add := func(match func(v string) bool) {
		if i := slices.IndexFunc(published, match); i >= 0 && !slices.Contains(out, published[i]) {
			out = append(out, published[i])
		}
	}
	add(func(string) bool { return true })
	add(func(v string) bool { return semver.MajorMinor(v) != semver.MajorMinor(published[0]) })
	add(func(v string) bool { return semver.MajorMinor(v) == semver.MajorMinor(running) })
	return out
}

// foundNotice is a list whose signatures were checked, and then parsed.
type foundNotice struct {
	version string // the release it came with
	raw     []byte
	notice  *release.Notice
}

// securityProblems orders the problems of one check, the one to report
// first. Only a failure to get an answer can pass by itself. "older" comes
// before it only for a missing running release: that every list is older
// can't be said while one could not be read (recordSecurity).
var securityProblems = []string{upgrade.SecuritySignature, upgrade.SecurityMalformed, upgrade.SecurityFormat,
	upgrade.SecurityOlder, upgrade.SecurityUnreachable}

// worse is the problem of a and b to report; "" is none.
func worse(a, b string) string {
	if a == "" || b != "" && slices.Index(securityProblems, b) < slices.Index(securityProblems, a) {
		return b
	}
	return a
}

// runsRelease reports whether this is a release, and no development build.
// Every release with this code was published, and with a list.
func (u *updater) runsRelease() bool { return release.ValidVersion(u.running) }

// lacksRunning reports whether versions, the releases offered, should name
// the running one and don't. Newer ones may then be hidden too. A full page
// can be without it because it is too old, but not if it is the newest.
func (u *updater) lacksRunning(versions []string, full bool) bool {
	return u.runsRelease() && !slices.Contains(versions, u.running) &&
		(!full || semver.Compare(u.running, versions[0]) > 0)
}

// readNotices reads the notices of the releases noticeReleases picks.
// problem is the worst of what went wrong. One release that was published
// without a list is no problem.
func (u *updater) readNotices(ctx context.Context, src releaseClient, versions []string, full bool) (found []foundNotice, problem string) {
	failed := func(v, word string, err error) {
		u.logf("release check: the security notice of %s: %s: %v", v, word, err)
		problem = worse(problem, word)
	}
	if u.lacksRunning(versions, full) {
		u.logf("release check: the releases offered (newest %s) don't include the running %s; newer ones may be missing too", versions[0], u.running)
		problem = upgrade.SecurityOlder
	}
	for _, v := range noticeReleases(u.running, versions) {
		raw, err := src.FetchNotice(ctx, v)
		switch {
		case errors.Is(err, release.ErrNotVerified):
			failed(v, upgrade.SecuritySignature, err)
			continue
		case errors.Is(err, release.ErrNoNotice):
			u.logf("release check: %s was published without a security notice", v)
			continue
		case err != nil:
			failed(v, upgrade.SecurityUnreachable, err)
			continue
		}
		n, err := release.ParseNotice(raw)
		switch {
		case errors.Is(err, release.ErrNoticeFormat):
			failed(v, upgrade.SecurityFormat, err)
		case err != nil:
			failed(v, upgrade.SecurityMalformed, err)
		default:
			found = append(found, foundNotice{v, raw, n})
		}
	}
	return found, problem
}

// recordSecurity writes security.json after a check that read the notices
// found, and returns the problem it recorded. versions is nil when the list
// of releases could not be read.
//
// The newest list found is kept if it is at least as new as the one kept
// before and the one built in. The check is a success (OKAt) only if, beside
// that, nothing went wrong: a release that could not be checked may have had
// a newer list.
func (u *updater) recordSecurity(versions []string, found []foundNotice, problem string) (string, error) {
	f, kept := u.keptSecurity()
	f.CheckedAt = u.now().UTC()
	if f.OKAt.After(f.CheckedAt) {
		f.OKAt = time.Time{} // the clock was wrong then, or is now
	}
	if versions != nil {
		f.Versions = versions
	}
	builtin, err := release.ParseNotice(u.builtin)
	if err != nil { // a build fault, which TestBuiltInNoticeParses prevents
		u.logf("release check: the built-in security notice: %v", err)
	}
	// The floor, and what a list of the same serial must be equal to.
	known := []*release.Notice{}
	for _, n := range []*release.Notice{kept, builtin} {
		if n != nil {
			known = append(known, n)
		}
	}
	var best *foundNotice
	for i := range found {
		if best == nil || found[i].notice.Serial > best.notice.Serial {
			best = &found[i]
		}
		known = append(known, found[i].notice)
	}
	switch {
	case best == nil:
		// A release with a list was published: the running one, or the one
		// the kept list came with. Only a development build that never saw a
		// list may be older than the first.
		if problem == "" && (kept != nil || u.runsRelease()) {
			u.logf("release check: no release offered has a security notice, though there are releases with one")
			problem = upgrade.SecurityOlder
		}
	case slices.ContainsFunc(known, func(n *release.Notice) bool { return n.Serial > best.notice.Serial }):
		u.logf("release check: the newest security notice found is serial %d, with %s; a newer one is known and stays", best.notice.Serial, best.version)
		// With a release that could not be checked this is the usual state:
		// the list of an older minor's newest release is often older.
		if problem == "" {
			problem = upgrade.SecurityOlder
		}
	case slices.ContainsFunc(known, func(n *release.Notice) bool {
		return n.Serial == best.notice.Serial && !reflect.DeepEqual(n, best.notice)
	}):
		// Each change raises the serial, so one of the two is wrong.
		u.logf("release check: the security notice of %s differs from another with the same serial %d", best.version, best.notice.Serial)
		problem = worse(problem, upgrade.SecurityMalformed)
	default:
		f.Notice = best.raw
		if problem == "" {
			f.OKAt = f.CheckedAt
			u.logf("release check: the security notice is serial %d, with %s", best.notice.Serial, best.version)
		}
	}
	f.Problem = problem
	if err := upgrade.WriteSecurity(u.paths.security(), f); err != nil {
		u.logf("release check: %v", err)
		return problem, err
	}
	return problem, nil
}

// keptSecurity is security.json as the last check left it, and its notice.
// A file or a notice that can't be read counts as none. The time of the last
// success then goes too: it vouched for the list that is lost.
func (u *updater) keptSecurity() (upgrade.SecurityFile, *release.Notice) {
	f, err := upgrade.ReadSecurity(u.paths.security())
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			u.logf("release check: starting %s anew: %v", securityName, err)
		}
		return upgrade.SecurityFile{}, nil
	}
	if len(f.Notice) == 0 {
		return *f, nil
	}
	n, err := release.ParseNotice(f.Notice)
	if err != nil {
		u.logf("release check: the notice kept in %s is dropped: %v", securityName, err)
		f.Notice, f.OKAt = nil, time.Time{}
		return *f, nil
	}
	return *f, n
}
