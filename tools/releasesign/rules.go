package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// What a tag must fulfil before it is built (docs/releasing.md). The rules
// read the tag, the other tags and the remote's branches from the checkout,
// never the working tree.

const (
	noticeFile  = "release/security.json" // in the repository
	noticeAsset = "security-notice.json"  // in a release
	originsFile = "release/security-origins.txt"

	// Released servers refuse a list over 256 KiB or 500 fixes, whatever
	// a later version accepts. Half of either leaves years to act.
	noticeWarnBytes = 128 << 10
	noticeWarnFixes = 250

	// SECURITY.md: from v1.0 on, the minor before the newest gets fixes this
	// long; before v1.0 it gets none.
	supportDays = 30
)

// tagCommand runs one of the commands that take a tag. A rule's warnings go
// to stderr and to the summary of the workflow's run, where whoever approves
// the release sees them.
func tagCommand(name, dir, tag string, getenv func(string) string, stdout, stderr io.Writer) error {
	var warnings []string
	var err error
	switch name {
	case "patch-rule":
		err = patchRule(dir, tag)
	case "branch-rule":
		warnings, err = branchRule(dir, tag, time.Now())
	case "notice-rule":
		warnings, err = noticeRule(dir, tag)
	case "notice-notes":
		var notes string
		if notes, err = noticeNotes(dir, tag); err == nil {
			_, err = io.WriteString(stdout, notes)
		}
	case "is-latest":
		var latest bool
		if latest, err = isLatest(dir, tag); err == nil {
			_, err = fmt.Fprintln(stdout, latest)
		}
	}
	if err != nil {
		return err
	}
	return warn(name, warnings, getenv("GITHUB_STEP_SUMMARY"), stderr)
}

func warn(rule string, warnings []string, summary string, stderr io.Writer) error {
	for _, w := range warnings {
		fmt.Fprintf(stderr, "releasesign: %s: warning: %s\n", rule, w)
	}
	if len(warnings) == 0 || summary == "" {
		return nil
	}
	f, err := os.OpenFile(summary, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintf(f, "**Warning** (%s): %s\n\n", rule, w)
	}
	return f.Close()
}

func git(dir string, args ...string) ([]byte, error) { return gitInput(dir, "", args...) }

func gitInput(dir, stdin string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", args...)
	cmd.Stdin = strings.NewReader(stdin)
	cmd.Dir = dir
	out, err := cmd.Output()
	var ee *exec.ExitError
	if errors.As(err, &ee) && len(ee.Stderr) > 0 {
		err = fmt.Errorf("%w: %s", err, bytes.TrimSpace(ee.Stderr))
	}
	if err != nil {
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	return out, nil
}

// contains reports whether ref's history has commit in it.
func contains(dir, ref, commit string) (bool, error) {
	_, err := git(dir, "merge-base", "--is-ancestor", commit, ref)
	var ee *exec.ExitError
	if errors.As(err, &ee) && ee.ExitCode() == 1 {
		return false, nil
	}
	return err == nil, err
}

// releaseTags returns the release tags, oldest version first. tag must be
// one of them.
func releaseTags(dir, tag string) ([]string, error) {
	all, err := tagNames(dir)
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, t := range all {
		if release.ValidVersion(t) {
			tags = append(tags, t)
		}
	}
	if !slices.Contains(tags, tag) {
		return nil, fmt.Errorf("there is no tag %s", tag)
	}
	semver.Sort(tags)
	return tags, nil
}

func isLatest(dir, tag string) (bool, error) {
	tags, err := releaseTags(dir, tag)
	if err != nil {
		return false, err
	}
	return tags[len(tags)-1] == tag, nil
}

// branchRule refuses a tag that is not on the branch its version is
// released from: main for the newest minor, release/vX.Y for an older one.
// Only the remote's branches count: they are the ones with rules on them.
func branchRule(dir, tag string, now time.Time) (warnings []string, err error) {
	tags, err := releaseTags(dir, tag)
	if err != nil {
		return nil, err
	}
	has, err := tagNames(dir, "--merged=refs/tags/"+tag)
	if err != nil {
		return nil, err
	}
	minor := semver.MajorMinor(tag)
	before, newer := "", []string(nil) // newer: the first release of each newer minor
	for _, t := range tags {
		switch c := semver.Compare(t, tag); {
		case c < 0 && semver.MajorMinor(t) == minor:
			before = t
		case c > 0:
			if slices.Contains(has, t) {
				return nil, fmt.Errorf("%s contains the newer release %s", tag, t)
			}
			if m := semver.MajorMinor(t); m != minor && (len(newer) == 0 || semver.MajorMinor(newer[len(newer)-1]) != m) {
				newer = append(newer, t)
			}
		}
	}
	branch := "main"
	if len(newer) > 0 {
		branch = "release/" + minor
	}
	ref := "refs/remotes/origin/" + branch
	if _, err := git(dir, "rev-parse", "--verify", "--quiet", ref+"^{commit}"); err != nil {
		return nil, fmt.Errorf("%s is released from %s, and this checkout has no origin/%s", tag, branch, branch)
	}
	on, err := contains(dir, ref, "refs/tags/"+tag)
	if err != nil {
		return nil, err
	}
	if !on {
		return nil, fmt.Errorf("%s is released from %s, and it is not on that branch", tag, branch)
	}
	if before != "" && !slices.Contains(has, before) {
		return nil, fmt.Errorf("%s does not contain %s, the release before it", tag, before)
	}
	if len(newer) == 0 {
		return nil, nil
	}
	if semver.Major(tag) == "v0" {
		return []string{fmt.Sprintf("%s is for a minor version older than the newest, %s: before v1.0 only the newest minor gets fixes (SECURITY.md).",
			tag, semver.MajorMinor(newer[len(newer)-1]))}, nil
	}
	if len(newer) > 1 {
		warnings = append(warnings, fmt.Sprintf("%s is for a minor version older than the two that get fixes: %s is out too.", tag, newer[1]))
	}
	out, err := git(dir, "for-each-ref", "--format=%(creatordate:unix)", "refs/tags/"+newer[0])
	if err != nil {
		return nil, err
	}
	sec, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		return nil, fmt.Errorf("%s has no date", newer[0])
	}
	if at := time.Unix(sec, 0); now.After(at.AddDate(0, 0, supportDays)) {
		warnings = append(warnings, fmt.Sprintf("%s comes more than %d days after %s (%s), when fixes for %s ended.",
			tag, supportDays, newer[0], at.UTC().Format(time.DateOnly), minor))
	}
	return warnings, nil
}

// filesIn returns the file name of each of tags that has it.
func filesIn(dir, name string, tags ...string) (map[string][]byte, error) {
	var ask strings.Builder
	for _, t := range tags {
		ask.WriteString("refs/tags/" + t + ":" + name + "\n")
	}
	out, err := gitInput(dir, ask.String(), "cat-file", "--batch")
	if err != nil {
		return nil, err
	}
	found := map[string][]byte{}
	for _, t := range tags {
		// "<object> blob <size>", the content and a line break; or
		// "<what was asked> missing".
		line, rest, ok := bytes.Cut(out, []byte("\n"))
		if bytes.HasSuffix(line, []byte(" missing")) {
			out = rest
			continue
		}
		f := strings.Fields(string(line))
		if !ok || len(f) != 3 || f[1] != "blob" {
			return nil, fmt.Errorf("%s: %s is not a file", t, name)
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || size < 0 || size >= len(rest) {
			return nil, fmt.Errorf("%s: reading %s failed", t, name)
		}
		found[t], out = rest[:size], rest[size+1:]
	}
	return found, nil
}

// ownNotice parses the tag's own notice, b.
func ownNotice(tag string, b []byte) (*release.Notice, error) {
	if b == nil {
		return nil, fmt.Errorf("%s has no %s", tag, noticeFile)
	}
	n, err := release.ParseNotice(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", tag, err)
	}
	return n, nil
}

// noticeRule checks the tag's security notice against the list in every
// other release tag, of any branch and whether it was released or not, and
// against the versions there are.
func noticeRule(dir, tag string) (warnings []string, err error) {
	tags, err := releaseTags(dir, tag)
	if err != nil {
		return nil, err
	}
	lists, err := filesIn(dir, noticeFile, tags...)
	if err != nil {
		return nil, err
	}
	b := lists[tag]
	n, err := ownNotice(tag, b)
	if err != nil {
		return nil, err
	}
	if err := onlyKnownKeys(b); err != nil {
		return nil, fmt.Errorf("%s: %s: %w", tag, noticeFile, err)
	}

	originFiles, err := filesIn(dir, originsFile, tags...)
	if err != nil {
		return nil, err
	}
	origins, harmless, err := parseOrigins(originFiles[tag])
	if err != nil {
		return nil, fmt.Errorf("%s: %s: %w", tag, originsFile, err)
	}
	for _, id := range slices.Concat(slices.Collect(maps.Keys(origins)), slices.Collect(maps.Keys(harmless))) {
		if fixOf(n, id) == nil {
			return nil, fmt.Errorf("%s: %s names %q, which is not in the list", tag, originsFile, id)
		}
	}

	var last *release.Notice // the one before n
	lastTag := ""
	for _, t := range tags {
		ob := lists[t]
		if t == tag || ob == nil {
			continue
		}
		o, err := release.ParseNotice(ob)
		if err != nil {
			return nil, fmt.Errorf("the list in %s cannot be compared with (delete the tag if it was never released): %w", t, err)
		}
		switch {
		case o.Serial > n.Serial:
			return nil, fmt.Errorf("%s has list %d and %s the newer %d: every release carries the newest list", tag, n.Serial, t, o.Serial)
		case o.Serial == n.Serial && !bytes.Equal(b, ob):
			return nil, fmt.Errorf("the list changed since %s without a higher serial (%d)", t, n.Serial)
		case o.Serial < n.Serial:
			for _, f := range o.Fixes {
				if fixOf(n, f.ID) == nil {
					return nil, fmt.Errorf("%s is in the list of %s and is gone from %s", f.ID, t, tag)
				}
			}
			if last == nil || o.Serial > last.Serial {
				last, lastTag = o, t
			}
		}
	}
	want := int64(1)
	if last != nil {
		want = last.Serial + 1
	}
	if n.Serial != want {
		return nil, fmt.Errorf("the list's serial is %d, want %d, one more than the list before it", n.Serial, want)
	}
	if last != nil && reflect.DeepEqual(n.Fixes, last.Fixes) {
		return nil, fmt.Errorf("the list has a new serial (%d), and nothing changed since %s", n.Serial, lastTag)
	}

	var settled map[string]map[string]harmlessMark // of the list before
	if last != nil {
		was, marks, err := parseOrigins(originFiles[lastTag])
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", lastTag, originsFile, err)
		}
		settled = marks
		for _, f := range last.Fixes {
			// A correction keeps the title or a commit.
			if fixOf(n, f.ID).Title != f.Title && !slices.ContainsFunc(was[f.ID], func(c string) bool { return slices.Contains(origins[f.ID], c) }) {
				return nil, fmt.Errorf("%s is another flaw than in the list of %s: its title and its commits are all different. Give a new flaw a new id", f.ID, lastTag)
			}
		}
	}

	if warnings, err = withoutList(dir, tags, lists); err != nil {
		return nil, err
	}
	picks, err := cherryPicks(dir)
	if err != nil {
		return nil, err
	}
	row, with := "", tagsWith(dir)
	for _, f := range n.Fixes {
		w, err := checkCopies(dir, origins[f.ID], harmless[f.ID], settled[f.ID], picks, tags, with)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", f.ID, err)
		}
		for _, w := range w {
			warnings = append(warnings, f.ID+": "+w)
		}
		if last != nil {
			w, err := checkChange(fixOf(last, f.ID), f, lastTag, origins[f.ID], tags, lists, with)
			if err != nil {
				return nil, err
			}
			warnings = append(warnings, w...)
		}
		if err := checkHistory(f, origins[f.ID], tags, with); err != nil {
			return nil, fmt.Errorf("%s: %w", f.ID, err)
		}
		if err := checkAnswers(f, tag, tags); err != nil {
			return nil, fmt.Errorf("%s: %w", f.ID, err)
		}
		warnings = append(warnings, openMinors(f, tags)...)
		if !slices.Contains(f.Fixed, tag) {
			continue
		}
		if row == "" {
			if row, err = releasingRow(dir, tag); err != nil {
				return nil, err
			}
		}
		if !regexp.MustCompile(`\b` + regexp.QuoteMeta(f.ID) + `\b`).MatchString(row) {
			return nil, fmt.Errorf("%s is fixed in %s, whose row in docs/releasing.md does not name it", f.ID, tag)
		}
		for _, v := range f.Fixed {
			if !slices.Contains(tags, v) {
				warnings = append(warnings, fmt.Sprintf("%s is also listed as fixed in %s, and there is no such tag yet.", f.ID, v))
			}
		}
	}
	if len(b) > noticeWarnBytes {
		warnings = append(warnings, fmt.Sprintf("the security notice is %d KiB. Servers refuse one over 256 KiB, and then no longer know whether they are affected.", len(b)>>10))
	}
	if len(n.Fixes) > noticeWarnFixes {
		warnings = append(warnings, fmt.Sprintf("the security notice lists %d fixes. Servers refuse one with more than 500 fixes, and then no longer know whether they are affected.", len(n.Fixes)))
	}
	return warnings, nil
}

// onlyKnownKeys refuses a key the format does not have. Servers ignore one,
// so a misspelled optional key would be lost without a word. A key added to
// the format is added here too.
func onlyKnownKeys(b []byte) error {
	var known struct {
		Format, Serial, Issued any
		Fixes                  []struct {
			ID, Advisory, Severity, Title, Allows, Do, Fixed, Limited any

			FixedFrom any `json:"fixed_from"`
			Affected  []struct{ From, To any }
		}
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	return dec.Decode(&known)
}

// covers reports whether version has f's flaw, by its ranges.
func covers(f release.Fix, version string) bool {
	return slices.ContainsFunc(f.Affected, func(r release.Range) bool {
		return semver.Compare(r.From, version) <= 0 && semver.Compare(version, r.To) <= 0
	})
}

// checkHistory compares f with the history of every release. A release has
// the flaw if it has a commit that brought it in (origins) and, after that
// commit, no version listed as fixed. A higher number proves nothing:
// v0.19.0 is older than v0.18.5. A fix that was cherry-picked is another
// commit, so the release that got it is listed as fixed itself, which nothing
// can check. with returns the release tags that have a commit or tag.
func checkHistory(f release.Fix, origins, tags []string, with func(string) ([]string, error)) error {
	if len(origins) == 0 {
		return fmt.Errorf("%s does not name the commit that brought the flaw in", originsFile)
	}
	flawed := map[string]string{} // the commit that brought it in, by release
	for _, c := range origins {
		in, err := with(c)
		if err != nil {
			return err
		}
		var cured []string
		for _, x := range f.Fixed {
			if !slices.Contains(in, x) {
				continue // older than c, or not tagged yet
			}
			has, err := with("refs/tags/" + x)
			if err != nil {
				return err
			}
			cured = append(cured, has...)
		}
		for _, v := range in {
			if !slices.Contains(cured, v) {
				flawed[v] = c
			}
		}
	}
	for _, v := range tags {
		c, has := flawed[v]
		switch {
		case has && !covers(f, v):
			return fmt.Errorf("%s has the flaw of commit %.12s and no version listed as fixed after it, and the list does not call it affected: cover it with a range, or list it as fixed if it has the fix", v, c)
		case !has && covers(f, v):
			return fmt.Errorf("the list calls %s affected, and no commit in %s brought the flaw into it, or not since its last fix", v, originsFile)
		}
	}
	return nil
}

// checkAnswers checks that servers could tell from f whether they have the
// flaw: the release being made, and those of the minors that get fixes.
func checkAnswers(f release.Fix, tag string, tags []string) error {
	// The server's own comparison, for this flaw alone: in the whole list
	// another flaw can hide that this one is unknown.
	b, err := json.Marshal(release.Notice{Format: release.NoticeFormat, Serial: 1, Issued: "2026-12-15", Fixes: []release.Fix{f}})
	if err != nil {
		return err
	}
	alone, err := release.ParseNotice(b)
	if err != nil {
		return err
	}
	state := func(v string) release.State { return alone.Check(v).State }

	supported := supportedMinors(tags)
	for _, v := range tags {
		if (v == tag || supported[semver.MajorMinor(v)] != "") && state(v) == release.Unknown {
			return fmt.Errorf("servers on %s could not tell whether they are affected: \"fixed_from\" must name the version from which on all have the fix, or \"fixed\" the first of that minor", v)
		}
	}
	if f.FixedFrom == "" {
		for _, v := range supported {
			if state(v) != release.NotAffected {
				return nil
			}
		}
		return errors.New("every supported minor has the fix, so \"fixed_from\" must name the version from which on all have it")
	}
	return nil
}

// supportedMinors is the newest release of each of the two newest minors, by
// minor.
func supportedMinors(tags []string) map[string]string {
	newest := map[string]string{}
	for _, t := range slices.Backward(tags) {
		if m := semver.MajorMinor(t); newest[m] == "" && len(newest) < 2 {
			newest[m] = t
		}
	}
	return newest
}

// openMinors warns of each supported minor whose newest release has the flaw
// and is not listed as limiting it, unless f's "do" names that minor: people
// who run it learn of the problem, and not what to do.
func openMinors(f release.Fix, tags []string) (warnings []string) {
	supported := supportedMinors(tags)
	for _, m := range slices.SortedFunc(maps.Keys(supported), semver.Compare) {
		v := supported[m]
		if !covers(f, v) || slices.Contains(f.Limited, v) || regexp.MustCompile(`\b`+regexp.QuoteMeta(m)+`\b`).MatchString(f.Do) {
			continue
		}
		warnings = append(warnings, fmt.Sprintf("%s still has %s, the newest release of a supported minor. If it limits the problem, name it in \"limited\"; if not, say in \"do\" what people on %s should do.", v, f.ID, m))
	}
	return warnings
}

func fixOf(n *release.Notice, id string) *release.Fix {
	if i := slices.IndexFunc(n.Fixes, func(f release.Fix) bool { return f.ID == id }); i >= 0 {
		return &n.Fixes[i]
	}
	return nil
}

// withoutList warns of releases made after the first one with a list, and
// without one themselves: a maintenance branch that did not get the notice.
func withoutList(dir string, tags []string, lists map[string][]byte) (warnings []string, err error) {
	// The commit's date: the first is of a plain tag, the second of an
	// annotated one.
	out, err := git(dir, "for-each-ref", "--format=%(refname:strip=2) %(committerdate:unix) %(*committerdate:unix)", "refs/tags")
	if err != nil {
		return nil, err
	}
	made := map[string]int64{}
	for _, l := range strings.Split(string(out), "\n") {
		if f := strings.Fields(l); len(f) > 1 {
			if made[f[0]], err = strconv.ParseInt(f[len(f)-1], 10, 64); err != nil {
				return nil, fmt.Errorf("%s has no date", f[0])
			}
		}
	}
	first := ""
	for _, t := range tags {
		if lists[t] != nil && (first == "" || made[t] < made[first]) {
			first = t
		}
	}
	for _, t := range tags {
		if lists[t] == nil && made[t] > made[first] {
			warnings = append(warnings, fmt.Sprintf("%s has no security notice, and was made after %s, which has one. Its branch lacks the notice and the release tools of today.", t, first))
		}
	}
	return warnings, nil
}

// checkChange warns of what nobody can prove about a change to an entry. was
// is the entry in the list before, of lastTag, or nil.
func checkChange(was *release.Fix, f release.Fix, lastTag string, origins, tags []string, lists map[string][]byte, with func(string) ([]string, error)) (warnings []string, err error) {
	if was != nil {
		var lost []string
		for _, v := range tags {
			if covers(*was, v) && !covers(f, v) {
				lost = append(lost, v)
			}
		}
		if len(lost) > 0 {
			warnings = append(warnings, fmt.Sprintf("%s no longer calls %s affected, as the list of %s did. Check that it was wrong.", f.ID, strings.Join(lost, ", "), lastTag))
		}
	}
	for _, v := range f.Fixed {
		if was != nil && slices.Contains(was.Fixed, v) || !slices.Contains(tags, v) {
			continue
		}
		// A release made as a fix names itself in its own list.
		if lists[v] != nil {
			own, err := release.ParseNotice(lists[v])
			if err != nil {
				return nil, fmt.Errorf("%s: %w", v, err)
			}
			if g := fixOf(own, f.ID); g != nil && slices.Contains(g.Fixed, v) {
				continue
			}
		}
		for _, c := range origins {
			has, err := with(c)
			if err != nil {
				return nil, err
			}
			if slices.Contains(has, v) {
				warnings = append(warnings, fmt.Sprintf("%s is said to be fixed in %s, which was out before this entry and has commit %.12s that brought the flaw in. Check that it really has the fix.", f.ID, v, c))
				break
			}
		}
	}
	return warnings, nil
}

// checkCopies wants every cherry-pick of a commit that brought the flaw in
// to be named: as one that brought it in too, or as harmless, because every
// release that has it has its correction too. Whether that commit really is
// the correction, nothing can prove, so it warns of each mark that the list
// before did not have.
func checkCopies(dir string, origins []string, harmless, settled map[string]harmlessMark, picks map[string][]string, tags []string, with func(string) ([]string, error)) (warnings []string, err error) {
	copyOf := map[string]string{}
	for _, c := range origins {
		for _, p := range picks[c] {
			copyOf[p] = c
			if _, ok := harmless[p]; !ok && !slices.Contains(origins, p) {
				return nil, fmt.Errorf("commit %s is a cherry-pick of %.12s, which brought the flaw in. Add it to %s", p, c, originsFile)
			}
		}
	}
	for _, p := range slices.Sorted(maps.Keys(harmless)) {
		m := harmless[p]
		if slices.Contains(origins, p) {
			return nil, fmt.Errorf("%s says that commit %s brought the flaw in, and that it is harmless", originsFile, p)
		}
		if copyOf[p] == "" {
			return nil, fmt.Errorf("%s calls commit %s harmless, and no release has it as a cherry-pick of a commit that brought the flaw in", originsFile, p)
		}
		if m.correction != p && (slices.Contains(origins, m.correction) || copyOf[m.correction] != "") {
			return nil, fmt.Errorf("%s names commit %s as the correction of %.12s, and it is the faulty commit or a copy of it", originsFile, m.correction, p)
		}
		has, err := with(p)
		if err != nil {
			return nil, err
		}
		has = slices.DeleteFunc(slices.Clone(tags), func(t string) bool { return !slices.Contains(has, t) })
		corrected, as, err := correctedIn(dir, p, m.correction, picks, has, with)
		if err != nil {
			return nil, err
		}
		for _, t := range has {
			if !slices.Contains(corrected, t) {
				return nil, fmt.Errorf("%s has commit %.12s, which %s calls harmless, and after it neither the correction %.12s nor a cherry-pick of that made with -x", t, p, originsFile, m.correction)
			}
		}
		if settled[p] == m {
			continue
		}
		correction := fmt.Sprintf("its correction %.12s", m.correction)
		switch {
		case m.correction == p:
			correction = "the correction that it is said to hold itself"
		case !slices.Equal(as, []string{m.correction}):
			correction += " (there as " + shortCommits(as) + ")"
		default:
			var from []string
			for _, o := range slices.Sorted(maps.Keys(picks)) {
				if slices.Contains(picks[o], m.correction) {
					from = append(from, o)
				}
			}
			if from != nil {
				correction += " (a copy of " + shortCommits(from) + ")"
			}
		}
		warnings = append(warnings, fmt.Sprintf("commit %.12s is a copy of %.12s, which brought the flaw in, and is newly marked harmless: \"%s\". It is in %s, with %s. Check that this really corrects the flaw: if not, servers on those releases are told that they are safe.",
			p, copyOf[p], plain(m.reason), strings.Join(has, ", "), correction))
	}
	return warnings, nil
}

// correctedIn returns which of tags have the correction of commit p, and as
// which commits. An older minor usually gets a correction by "git
// cherry-pick -x", so a copy recorded that way is as good as the commit
// itself. One that p was made on top of corrects nothing in p.
func correctedIn(dir, p, correction string, picks map[string][]string, tags []string, with func(string) ([]string, error)) (corrected, as []string, err error) {
	if correction == p {
		return tags, []string{p}, nil
	}
	for _, c := range append([]string{correction}, picks[correction]...) {
		in, err := with(c)
		if err != nil {
			return nil, nil, fmt.Errorf("the correction %s: %w", c, err)
		}
		in = slices.DeleteFunc(slices.Clone(tags), func(t string) bool { return !slices.Contains(in, t) })
		if len(in) == 0 {
			continue
		}
		after, err := git(dir, "rev-list", "-1", c, "^"+p)
		if err != nil {
			return nil, nil, err
		}
		if len(after) > 0 {
			corrected, as = append(corrected, in...), append(as, c)
		}
	}
	return corrected, as, nil
}

func shortCommits(commits []string) string {
	var short []string
	for _, c := range commits {
		short = append(short, fmt.Sprintf("%.12s", c))
	}
	return strings.Join(short, ", ")
}

// harmlessMark says why a copy of a faulty commit did not bring the flaw in.
type harmlessMark struct{ correction, reason string }

// parseOrigins reads release/security-origins.txt: for each flaw, a line with
// its id and the commit that brought it in. A flaw that came in more than
// once has more lines. One with "harmless", the correction and a reason
// behind the commit names a copy that did not bring the flaw in; those are
// returned by commit.
func parseOrigins(b []byte) (origins map[string][]string, harmless map[string]map[string]harmlessMark, err error) {
	origins, harmless = map[string][]string{}, map[string]map[string]harmlessMark{}
	for i, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 0 || strings.HasPrefix(l, "#") {
			continue
		}
		switch {
		case len(f) == 2 && commitRe.MatchString(f[1]):
			origins[f[0]] = append(origins[f[0]], f[1])
		case len(f) > 4 && commitRe.MatchString(f[1]) && f[2] == "harmless" && commitRe.MatchString(f[3]):
			if harmless[f[0]] == nil {
				harmless[f[0]] = map[string]harmlessMark{}
			}
			if _, ok := harmless[f[0]][f[1]]; ok {
				return nil, nil, fmt.Errorf("line %d marks a commit harmless for the second time", i+1)
			}
			harmless[f[0]][f[1]] = harmlessMark{f[3], strings.Join(f[4:], " ")}
		default:
			return nil, nil, fmt.Errorf("line %d is not an id and a full commit, or those with \"harmless\", the full commit of the correction and a reason", i+1)
		}
	}
	return origins, harmless, nil
}

var pickedRe = regexp.MustCompile(`\(cherry picked from commit ([0-9a-f]{40})\)`)

// cherryPicks returns, by commit, its copies in the history of any tag that
// git cherry-pick -x made. A copy of a copy names both.
func cherryPicks(dir string) (map[string][]string, error) {
	out, err := git(dir, "log", "--tags", "--fixed-strings", "--grep=(cherry picked from commit ", "--format=%H%n%B%x00")
	if err != nil {
		return nil, err
	}
	picks := map[string][]string{}
	for _, c := range strings.Split(string(out), "\x00") {
		commit, message, _ := strings.Cut(strings.TrimSpace(c), "\n")
		for _, m := range pickedRe.FindAllStringSubmatch(message, -1) {
			picks[m[1]] = append(picks[m[1]], commit)
		}
	}
	return picks, nil
}

// tagsWith returns a function that lists the tags that have a commit or
// another tag in their history. It asks git once for each.
func tagsWith(dir string) func(string) ([]string, error) {
	known := map[string][]string{}
	return func(of string) ([]string, error) {
		if tags, ok := known[of]; ok {
			return tags, nil
		}
		tags, err := tagNames(dir, "--contains="+of)
		if err == nil {
			known[of] = tags
		}
		return tags, err
	}
}

// tagNames returns the names of the tags that a filter of git for-each-ref
// lets through.
func tagNames(dir string, filter ...string) ([]string, error) {
	out, err := git(dir, append(append([]string{"for-each-ref", "--format=%(refname:strip=2)"}, filter...), "refs/tags")...)
	return strings.Fields(string(out)), err
}

// releasingRow is the tag's row of the table in docs/releasing.md, as it is
// in the tag, or "".
func releasingRow(dir, tag string) (string, error) {
	b, err := git(dir, "cat-file", "blob", "refs/tags/"+tag+":docs/releasing.md")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "| "+tag+" ") {
			return l, nil
		}
	}
	return "", nil
}

// noticeNotes is the security section of the tag's release notes: the
// entries it fixes, limits or still has. It is empty if there are none.
func noticeNotes(dir, tag string) (string, error) {
	lists, err := filesIn(dir, noticeFile, tag)
	if err != nil {
		return "", err
	}
	n, err := ownNotice(tag, lists[tag])
	if err != nil {
		return "", err
	}
	return notesOf(n, tag), nil
}

// notesOf is n's part in the release notes of tag.
func notesOf(n *release.Notice, tag string) string {
	var s strings.Builder
	for _, f := range n.Fixes {
		fixed := slices.Contains(f.Fixed, tag)
		if !fixed && !covers(f, tag) {
			continue
		}
		if s.Len() == 0 {
			s.WriteString("## Security\n")
		}
		still := "" // a limited version is affected too
		switch {
		case slices.Contains(f.Limited, tag):
			still = tag + " limits this problem and is still affected."
		case !fixed:
			still = tag + " does not fix this problem and is still affected."
		}
		fmt.Fprintf(&s, "\n### %s (%s): %s\n\n%s", f.ID, f.Severity, plain(f.Title), fixText(f, still))
		if f.Advisory != "" {
			fmt.Fprintf(&s, "- Advisory: https://github.com/%s/security/advisories/%s\n", release.DefaultRepo, f.Advisory)
		}
	}
	return s.String()
}

// fixText is the Markdown that the release notes and the advisory share.
// still is what the notes say of a release that is still affected.
func fixText(f release.Fix, still string) string {
	var s strings.Builder
	fmt.Fprintf(&s, "%s\n\n", plain(f.Allows))
	if still != "" {
		s.WriteString(still + "\n\n")
	}
	fmt.Fprintf(&s, "What to do: %s\n\n", plain(f.Do))
	var ranges []string
	for _, r := range f.Affected {
		if r.From == r.To {
			ranges = append(ranges, r.From)
		} else {
			ranges = append(ranges, r.From+" to "+r.To)
		}
	}
	fmt.Fprintf(&s, "- Affected: %s\n", strings.Join(ranges, ", "))
	if len(f.Limited) > 0 {
		fmt.Fprintf(&s, "- Limited, but still affected: %s\n", strings.Join(f.Limited, ", "))
	}
	if len(f.Fixed) > 0 {
		fmt.Fprintf(&s, "- Fixed in: %s\n", strings.Join(f.Fixed, ", "))
	} else {
		s.WriteString("- No release fixes it yet\n")
	}
	return s.String()
}

var commitRe = regexp.MustCompile(`^[0-9a-f]{40}$`)

var markdownRe = regexp.MustCompile("[\\\\`*_{}\\[\\]<>#|~]")

// plain makes Markdown show s as it is: the notice holds plain text.
func plain(s string) string { return markdownRe.ReplaceAllString(s, `\$0`) }
