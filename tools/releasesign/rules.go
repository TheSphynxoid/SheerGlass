package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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

	// Released servers refuse a list over 256 KiB or 500 fixes, whatever
	// a later version accepts. Half of either leaves years to act.
	noticeWarnBytes = 128 << 10
	noticeWarnFixes = 250

	// SECURITY.md: the minor before the newest gets fixes this long.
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
	out, err := git(dir, "for-each-ref", "--format=%(refname:strip=2)", "refs/tags")
	if err != nil {
		return nil, err
	}
	var tags []string
	for _, t := range strings.Fields(string(out)) {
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
	has, err := tagsWithin(dir)(tag)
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

// noticesIn returns the security notice in each of tags that has one.
func noticesIn(dir string, tags ...string) (map[string][]byte, error) {
	var ask strings.Builder
	for _, t := range tags {
		ask.WriteString("refs/tags/" + t + ":" + noticeFile + "\n")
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
			return nil, fmt.Errorf("%s: %s is not a file", t, noticeFile)
		}
		size, err := strconv.Atoi(f[2])
		if err != nil || size < 0 || size >= len(rest) {
			return nil, fmt.Errorf("%s: reading %s failed", t, noticeFile)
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
	lists, err := noticesIn(dir, tags...)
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
				if !slices.ContainsFunc(n.Fixes, func(g release.Fix) bool { return g.ID == f.ID }) {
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

	row, within := "", tagsWithin(dir)
	for _, f := range n.Fixes {
		v, err := noticeGap(f, tags, within)
		if err != nil {
			return nil, err
		}
		if v != "" {
			return nil, fmt.Errorf("%s: servers on %s would be told they are not affected, and nothing shows that it has the fix: cover it with a range, or list it as fixed if it does", f.ID, v)
		}
		if len(f.Fixed) == 0 && !covers(f, tag) {
			warnings = append(warnings, fmt.Sprintf("%s has no fix yet, and the list says that %s is older than the flaw. Check that it is.", f.ID, tag))
		}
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

			Affected []struct{ From, To any }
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

// noticeGap returns the first of released that f calls not affected without
// proof, or "". Past the end of a range a version has the flaw until a fix,
// so it must be covered, be listed as fixed, or have one of the fixed
// versions after that range in its history. A higher number proves nothing:
// v0.19.0 is older than v0.18.5. A fix that was cherry-picked, or a flaw
// that went away by itself, cannot be told from the history; the person who
// knows lists the first version without the flaw as fixed. within returns
// the release tags in a version's history.
func noticeGap(f release.Fix, released []string, within func(version string) ([]string, error)) (string, error) {
	for _, v := range released {
		if covers(f, v) || slices.Contains(f.Fixed, v) {
			continue
		}
		end := "" // of the last range before v
		for _, r := range f.Affected {
			if semver.Compare(r.To, v) < 0 && (end == "" || semver.Compare(r.To, end) > 0) {
				end = r.To
			}
		}
		if end == "" {
			continue // older than the flaw
		}
		has, err := within(v)
		if err != nil {
			return "", err
		}
		if !slices.ContainsFunc(f.Fixed, func(x string) bool { return semver.Compare(x, end) > 0 && slices.Contains(has, x) }) {
			return v, nil
		}
	}
	return "", nil
}

// tagsWithin returns a function that lists the tags in a tag's history,
// asking git once for each.
func tagsWithin(dir string) func(string) ([]string, error) {
	known := map[string][]string{}
	return func(tag string) ([]string, error) {
		if has, ok := known[tag]; ok {
			return has, nil
		}
		out, err := git(dir, "for-each-ref", "--merged=refs/tags/"+tag, "--format=%(refname:strip=2)", "refs/tags")
		if err != nil {
			return nil, err
		}
		known[tag] = strings.Fields(string(out))
		return known[tag], nil
	}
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
// entries it fixes or limits. It is empty if there are none.
func noticeNotes(dir, tag string) (string, error) {
	lists, err := noticesIn(dir, tag)
	if err != nil {
		return "", err
	}
	n, err := ownNotice(tag, lists[tag])
	if err != nil {
		return "", err
	}
	var s strings.Builder
	for _, f := range n.Fixes {
		fixed := slices.Contains(f.Fixed, tag)
		if !fixed && !slices.Contains(f.Limited, tag) {
			continue
		}
		if s.Len() == 0 {
			s.WriteString("## Security\n")
		}
		fmt.Fprintf(&s, "\n### %s (%s): %s\n\n%s\n\n", f.ID, f.Severity, plain(f.Title), plain(f.Allows))
		if !fixed {
			fmt.Fprintf(&s, "%s limits this problem and is still affected.\n\n", tag)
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
		if len(f.Fixed) > 0 {
			fmt.Fprintf(&s, "- Fixed in: %s\n", strings.Join(f.Fixed, ", "))
		}
		if f.Advisory != "" {
			fmt.Fprintf(&s, "- Advisory: https://github.com/%s/security/advisories/%s\n", release.DefaultRepo, f.Advisory)
		}
	}
	return s.String(), nil
}

var markdownRe = regexp.MustCompile("[\\\\`*_{}\\[\\]<>#|~]")

// plain makes Markdown show s as it is: the notice holds plain text.
func plain(s string) string { return markdownRe.ReplaceAllString(s, `\$0`) }
