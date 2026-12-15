package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/release"
)

// The security advisory on GitHub, made from the fix's entry in the security
// notice. scripts/advisory.sh sends it; nothing here talks to GitHub.

// advisoryPackage is the product an advisory names: the Go module, whose
// versions are the releases.
const advisoryPackage = "github.com/TheSphynxoid/sheerglass"

// advisory is a repository security advisory, as GitHub's API takes it and
// gives it back.
type advisory struct {
	GHSA            string          `json:"ghsa_id,omitempty"` // only in answers
	State           string          `json:"state,omitempty"`
	Summary         string          `json:"summary"`
	Severity        string          `json:"severity"`
	Vulnerabilities []vulnerability `json:"vulnerabilities"`
	Description     string          `json:"description"`
}

type vulnerability struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	Range   string `json:"vulnerable_version_range"`
	Patched string `json:"patched_versions,omitempty"`
}

// advisoryOf is f's advisory.
func advisoryOf(f release.Fix) advisory {
	a := advisory{Summary: f.Title, Severity: f.Severity,
		Description: "SheerGlass lists this problem as " + f.ID + ".\n\n" + fixText(f, "")}
	for _, r := range f.Affected {
		v := vulnerability{Range: githubRange(r), Patched: strings.TrimPrefix(patchedIn(f, r), "v")}
		v.Package.Ecosystem, v.Package.Name = "go", advisoryPackage
		a.Vulnerabilities = append(a.Vulnerabilities, v)
	}
	return a
}

// githubRange is r as GitHub writes a range. Both ends are included.
func githubRange(r release.Range) string {
	from, to := strings.TrimPrefix(r.From, "v"), strings.TrimPrefix(r.To, "v")
	if from == to {
		return "= " + from
	}
	return ">= " + from + ", <= " + to
}

// patchedIn is the first fixed version after r, or "" while there is none.
func patchedIn(f release.Fix, r release.Range) string {
	first := ""
	for _, v := range f.Fixed {
		if semver.Compare(v, r.To) > 0 && (first == "" || semver.Compare(v, first) < 0) {
			first = v
		}
	}
	return first
}

// text shows every value of a, for the person about to send it.
func (a advisory) text() string {
	var s strings.Builder
	fmt.Fprintf(&s, "Title:    %s\nSeverity: %s\n", a.Summary, a.Severity)
	for _, v := range a.Vulnerabilities {
		patched := v.Patched
		if patched == "" {
			patched = "none"
		}
		fmt.Fprintf(&s, "Affected: %s (%s) %s; fixed in: %s\n", v.Package.Name, v.Package.Ecosystem, v.Range, patched)
	}
	fmt.Fprintf(&s, "Text:\n\n%s\n", strings.TrimSpace(a.Description))
	return s.String()
}

// workingFix is the fix id of the notice in the checkout at dir. Unlike the
// rules it reads the working tree: the draft comes before any tag.
func workingFix(dir, id string) (*release.Notice, *release.Fix, error) {
	b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(noticeFile)))
	if err != nil {
		return nil, nil, err
	}
	n, err := release.ParseNotice(b)
	if err != nil {
		return nil, nil, err
	}
	f := fixOf(n, id)
	if f == nil {
		return nil, nil, fmt.Errorf("%s has no entry %q", noticeFile, id)
	}
	return n, f, nil
}

// printAdvisory prints one thing about the fix id.
func printAdvisory(dir, id, what string, stdout io.Writer) error {
	_, f, err := workingFix(dir, id)
	if err != nil {
		return err
	}
	a := advisoryOf(*f)
	switch what {
	case "publish":
		a.State = "published"
	case "request":
	case "text":
		_, err = io.WriteString(stdout, a.text())
		return err
	case "repo":
		_, err = fmt.Fprintln(stdout, release.DefaultRepo)
		return err
	case "ghsa":
		_, err = fmt.Fprintln(stdout, f.Advisory)
		return err
	case "fixed":
		for _, v := range f.Fixed {
			if _, err = fmt.Fprintln(stdout, v); err != nil {
				return err
			}
		}
		return nil
	default:
		return errors.New("--print is request, publish, text, repo, ghsa or fixed")
	}
	e := json.NewEncoder(stdout)
	e.SetEscapeHTML(false)
	e.SetIndent("", "  ")
	return e.Encode(a)
}

// checkAdvisory compares the entry id with what GitHub has. step is what is
// about to happen:
//
//	new      a draft is made: github holds every advisory there is
//	draft    the draft in github gets the entry's text
//	publish  the advisory in github is published
//	check    nothing; everything must agree
//
// For publish and check, releases holds GitHub's list of releases as
// releases.json, each fixed release as <tag>.json, and the notice of each of
// those and of the newest ones (see newestReleases) as
// <tag>/security-notice.json. For draft and publish the first line it prints
// is what there is to send: publish, update or nothing. More lines are for
// the person, right before the question.
//
//	lists    prints the newest releases that aren't fixed ones; only
//	         releases is read
func checkAdvisory(dir, id, step, github, releases string, stdout, stderr io.Writer) error {
	n, f, err := workingFix(dir, id)
	if err != nil {
		return err
	}
	if step == "lists" {
		withList, _, err := newestReleases(releases)
		for _, v := range withList {
			if err == nil && !slices.Contains(f.Fixed, v) {
				_, err = fmt.Fprintln(stdout, v)
			}
		}
		return err
	}
	b, err := os.ReadFile(github)
	if err != nil {
		return err
	}
	if step == "new" {
		return checkNew(id, b)
	}
	var has advisory
	if err := json.Unmarshal(b, &has); err != nil {
		return errors.New("GitHub's answer is not an advisory")
	}
	if f.Advisory == "" || has.GHSA != f.Advisory {
		return fmt.Errorf("the entry names the advisory %q, and GitHub gave %q", f.Advisory, has.GHSA)
	}
	named := fixIDs(has.Description)
	differs := has.differences(advisoryOf(*f))
	var problems []string
	switch step {
	case "draft":
		if has.State != "draft" {
			return fmt.Errorf("%s is %q on GitHub, not a draft", has.GHSA, has.State)
		}
		if len(named) > 0 && !slices.Contains(named, id) {
			return fmt.Errorf("%s on GitHub is about %s, not %s", has.GHSA, strings.Join(named, ", "), id)
		}
		if len(differs) == 0 {
			_, err = fmt.Fprintln(stdout, "nothing")
			return err
		}
		old := []rune(text(has.Description))
		_, err = fmt.Fprintf(stdout, "update\nIt replaces what %s says now. Save that first if you need it:\n  title: %q\n  text:  %q\n",
			has.GHSA, has.Summary, string(old[:min(len(old), 300)]))
		return err
	case "publish":
		if has.State != "draft" && has.State != "published" {
			return fmt.Errorf("%s is %q on GitHub, neither a draft nor published", has.GHSA, has.State)
		}
		if !slices.Contains(named, id) {
			return fmt.Errorf("%s on GitHub does not name %s: check the id in the entry, then run draft", has.GHSA, id)
		}
	case "check":
		if has.State != "published" {
			problems = append(problems, fmt.Sprintf("the advisory %s is %q, not published", has.GHSA, has.State))
		}
		for _, d := range differs {
			problems = append(problems, "the advisory's "+d+" is not what the entry says")
		}
	default:
		return errors.New("--for is new, lists, draft, publish or check")
	}
	more, notes, err := checkReleases(n, f, releases, step == "check")
	if err != nil {
		return err
	}
	for _, s := range notes {
		fmt.Fprintf(stderr, "note: %s\n", s)
	}
	if problems = append(problems, more...); len(problems) > 0 {
		return fmt.Errorf("%s:\n- %s", id, strings.Join(problems, "\n- "))
	}
	if step == "check" {
		_, err = fmt.Fprintf(stdout, "%s: the advisory, the release notes and the notice agree.\n", id)
		return err
	}
	send := "publish"
	if has.State == "published" {
		if send = "update"; len(differs) == 0 {
			send = "nothing"
		}
	}
	if _, err = fmt.Fprintln(stdout, send); err != nil || send == "nothing" {
		return err
	}
	_, newest, err := newestReleases(releases)
	if err == nil && newest != "" && f.Check(newest) != release.NotAffected {
		_, err = fmt.Fprintf(stdout, "%s, the newest version, has no fix yet. Everyone will know of the problem.\n", newest)
	}
	return err
}

// newestReleases reads GitHub's list of releases in dir. withList are the
// newest published releases with a notice of the two newest minors: each can
// have the newest list. newest is the newest published release.
func newestReleases(dir string) (withList []string, newest string, err error) {
	b, err := os.ReadFile(filepath.Join(dir, "releases.json"))
	if err != nil {
		return nil, "", err
	}
	byMinor := map[string]string{}
	for d := json.NewDecoder(bytes.NewReader(b)); ; {
		var page []struct {
			Tag        string `json:"tag_name"`
			Draft      bool   `json:"draft"`
			Prerelease bool   `json:"prerelease"`
			Assets     []struct {
				Name string `json:"name"`
			} `json:"assets"`
		}
		if err := d.Decode(&page); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			return nil, "", errors.New("GitHub's answer is not a list of releases")
		}
		for _, r := range page {
			if r.Draft || r.Prerelease || !release.ValidVersion(r.Tag) {
				continue
			}
			if newest == "" || semver.Compare(r.Tag, newest) > 0 {
				newest = r.Tag
			}
			for _, a := range r.Assets {
				if m := semver.MajorMinor(r.Tag); a.Name == noticeAsset && (byMinor[m] == "" || semver.Compare(r.Tag, byMinor[m]) > 0) {
					byMinor[m] = r.Tag
				}
			}
		}
	}
	withList = slices.Collect(maps.Values(byMinor))
	semver.Sort(withList)
	return withList[max(0, len(withList)-2):], newest, nil
}

var fixIDRe = regexp.MustCompile(`SG-[0-9]{4}-[0-9]{3,6}`)

func fixIDs(s string) []string { return fixIDRe.FindAllString(s, -1) }

// checkNew refuses a second advisory for id. b is a list of advisories, or
// several one after the other, as gh prints the pages of one.
func checkNew(id string, b []byte) error {
	for d := json.NewDecoder(bytes.NewReader(b)); ; {
		var page []advisory
		if err := d.Decode(&page); errors.Is(err, io.EOF) {
			return nil
		} else if err != nil {
			return errors.New("GitHub's answer is not a list of advisories")
		}
		for _, a := range page {
			if slices.Contains(fixIDs(a.Description), id) {
				return fmt.Errorf("GitHub already has %s for %s: put \"advisory\": %q in the entry", a.GHSA, id, a.GHSA)
			}
		}
	}
}

// differences names what in a, GitHub's, differs from want. It leaves alone
// what the entry doesn't hold, such as credits.
func (a advisory) differences(want advisory) (names []string) {
	if a.Summary != want.Summary {
		names = append(names, "title")
	}
	if a.Severity != want.Severity {
		names = append(names, "severity")
	}
	// GitHub does not promise to keep their order.
	sorted := func(v []vulnerability) []vulnerability {
		return slices.SortedFunc(slices.Values(v), func(a, b vulnerability) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
	}
	if !reflect.DeepEqual(sorted(a.Vulnerabilities), sorted(want.Vulnerabilities)) {
		names = append(names, "list of versions")
	}
	if text(a.Description) != text(want.Description) {
		names = append(names, "text")
	}
	return names
}

// text is s without what a web form changes: line ends, and space around it.
func text(s string) string { return strings.TrimSpace(strings.ReplaceAll(s, "\r\n", "\n")) }

// checkReleases checks that every release that fixes f is published, and
// that its notice, and with bodies its notes too, say the same as n. A
// release with an older list can't know of a later change; that is a note,
// as long as the newest list of them and of the newest releases holds f as it
// is: a correction is published with a later release than the fix. That an
// older list holds it proves nothing: the entry may have gone back by mistake.
func checkReleases(n *release.Notice, f *release.Fix, dir string, bodies bool) (problems, notes []string, err error) {
	if len(f.Fixed) == 0 {
		return []string{"no release fixes it yet"}, nil, nil
	}
	newestSerial, same := int64(-1), false // same: every list with that serial holds f as it is
	// notice compares the list of the release v, and returns it.
	notice := func(v string) (*release.Notice, error) {
		b, err := os.ReadFile(filepath.Join(dir, v, noticeAsset))
		if err != nil {
			return nil, err
		}
		its, err := release.ParseNotice(b)
		if err != nil {
			problems = append(problems, fmt.Sprintf("the notice of %s: %v", v, err))
			return nil, nil
		}
		g := fixOf(its, f.ID)
		equal := g != nil && reflect.DeepEqual(*g, *f)
		switch {
		case its.Serial > newestSerial:
			newestSerial, same = its.Serial, equal
		case its.Serial == newestSerial:
			same = same && equal
		}
		switch {
		case equal:
		case its.Serial < n.Serial:
			notes = append(notes, fmt.Sprintf("%s has an older list (serial %d), which says something else about %s, or nothing", v, its.Serial, f.ID))
		default:
			problems = append(problems, fmt.Sprintf("the notice of %s (serial %d) says something else than %s here (serial %d)", v, its.Serial, noticeFile, n.Serial))
		}
		return its, nil
	}
	for _, v := range f.Fixed {
		b, err := os.ReadFile(filepath.Join(dir, v+".json"))
		if err != nil {
			return nil, nil, err
		}
		var r struct {
			Tag        string `json:"tag_name"`
			Draft      *bool  `json:"draft"`
			Prerelease *bool  `json:"prerelease"`
			Body       string `json:"body"`
		}
		if err := json.Unmarshal(b, &r); err != nil || r.Tag != v || r.Draft == nil || r.Prerelease == nil {
			return nil, nil, fmt.Errorf("GitHub's answer is not the release %s", v)
		}
		if *r.Draft || *r.Prerelease {
			problems = append(problems, v+" is not published: it is a draft or a pre-release")
			continue
		}
		its, err := notice(v)
		if err != nil {
			return nil, nil, err
		}
		if its != nil && bodies && !strings.Contains(text(r.Body), text(notesOf(its, v))) {
			problems = append(problems, "the notes of "+v+" lack the security section, or it was changed")
		}
	}
	newest, _, err := newestReleases(dir)
	if err != nil {
		return nil, nil, err
	}
	for _, v := range newest {
		if !slices.Contains(f.Fixed, v) {
			if _, err := notice(v); err != nil {
				return nil, nil, err
			}
		}
	}
	if !same && len(problems) == 0 {
		problems = append(problems, fmt.Sprintf("no published release has the entry as it is here in the newest list (serial %d): release it first, or correct this checkout", newestSerial))
	}
	return problems, notes, nil
}
