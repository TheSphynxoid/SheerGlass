package ciauth

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TheSphynxoid/sheerglass/internal/store"
)

// NeverEvents never deploy: a rule may not name them, and a token from
// one never matches, whatever a rule holds. They run code a pull request
// chose (or GitHub's own dynamic workflows).
var NeverEvents = []string{"pull_request", "pull_request_target", "dynamic"}

// allowedEvents are the events a rule may name: the defaults, which a
// rule may narrow and never widen.
var allowedEvents = store.CIDefaultEvents()

const (
	maxPerHourMax = 1000
	pullRefs      = "refs/pull/"
	headRefs      = "refs/heads/"
	tagRefs       = "refs/tags/"
	githubHosted  = "github-hosted"
)

var (
	ruleNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	// A GitHub owner is letters, digits and hyphens; a repository adds . and _.
	repositoryRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9._-]{1,100}$`)
	digitsRe     = regexp.MustCompile(`^[0-9]{1,20}$`)
	shaRe        = regexp.MustCompile(`^[0-9a-f]{40}$`)
	workflowRe   = regexp.MustCompile(`^\.github/workflows/[A-Za-z0-9._-]+\.ya?ml$`)
	// A ref's text (past refs/heads/ or refs/tags/): what git allows,
	// less what reads ambiguously here.
	refTextRe = regexp.MustCompile(`^[A-Za-z0-9._/*+@-]+$`)
)

// WithDefaults fills the fields a rule may leave zero with the defaults
// the store keeps (Ruling 19): events, max_per_hour, mode and issuer. It
// is store.CIRuleWithDefaults, the one source of those defaults, so the
// rule validated is the rule PutCIRule stores.
func WithDefaults(r store.CIRule) store.CIRule { return store.CIRuleWithDefaults(r) }

// ValidateRule checks a trust rule in the form it is stored: callers take
// WithDefaults first, since a zero max_per_hour, events, mode or issuer
// is refused here and defaulted there. Each message starts with the field
// it is about, as the API and CLI name it, e.g. "refs: refs/pull/ never
// deploys".
func ValidateRule(r store.CIRule) error {
	if !ruleNameRe.MatchString(r.Name) {
		return errors.New("name: lowercase letters, digits and hyphens, starting with a letter or digit, at most 63")
	}
	if _, ok := DefaultIssuers()[r.Issuer]; !ok {
		return fmt.Errorf("issuer: only %s is trusted", GitHubIssuer)
	}
	if !repositoryRe.MatchString(r.Repository) || strings.HasSuffix(r.Repository, "/.") || strings.HasSuffix(r.Repository, "/..") {
		return errors.New("repository: give it as <owner>/<repo>")
	}
	if (r.RepositoryID == "") != (r.OwnerID == "") {
		return errors.New("repository: its id and its owner's id are given together or not at all")
	}
	if r.RepositoryID != "" && (!digitsRe.MatchString(r.RepositoryID) || !digitsRe.MatchString(r.OwnerID)) {
		return errors.New("repository: its id and its owner's id are numbers")
	}
	if len(r.Refs) == 0 {
		return errors.New("refs: name at least one, refs/heads/<branch> or refs/tags/<pattern>")
	}
	tags := false
	for _, ref := range r.Refs {
		isTag, err := validateRef(ref)
		if err != nil {
			return err
		}
		tags = tags || isTag
	}
	if tags && r.Environment == "" {
		return errors.New("environment: a rule for tags needs an environment, whose protection decides who may tag")
	}
	if len(r.Environment) > 255 || strings.ContainsFunc(r.Environment, isControl) {
		return errors.New("environment: at most 255 characters, none of them control characters")
	}
	if !workflowRe.MatchString(r.Workflow) {
		return errors.New("workflow: a file directly under .github/workflows/, ending in .yml or .yaml")
	}
	if r.JobWorkflowRef != "" && (!strings.Contains(r.JobWorkflowRef, "@") || strings.ContainsFunc(r.JobWorkflowRef, isSpaceOrControl)) {
		return errors.New("job_workflow_ref: give it as <owner>/<repo>/<path>@<ref>")
	}
	if r.JobWorkflowSHA != "" && !shaRe.MatchString(r.JobWorkflowSHA) {
		return errors.New("job_workflow_sha: a full commit sha, 40 lowercase hex digits")
	}
	if len(r.Events) == 0 {
		return fmt.Errorf("events: name at least one of %s", strings.Join(allowedEvents, ", "))
	}
	for _, ev := range r.Events {
		if slices.Contains(NeverEvents, ev) {
			return fmt.Errorf("events: %s never deploys", ev)
		}
		if !slices.Contains(allowedEvents, ev) {
			return fmt.Errorf("events: %q is not one of %s", ev, strings.Join(allowedEvents, ", "))
		}
	}
	switch {
	case r.AllApps && len(r.AppIDs) > 0:
		return errors.New("apps: every app, or a list of apps, not both")
	case !r.AllApps && len(r.AppIDs) == 0:
		return errors.New("apps: name at least one app, or every app")
	}
	for _, id := range r.AppIDs {
		if id == "" {
			return errors.New("apps: an app id is empty")
		}
	}
	if r.Mode != store.CIModeImages && r.Mode != store.CIModeSpec {
		return fmt.Errorf("mode: %s or %s", store.CIModeImages, store.CIModeSpec)
	}
	if err := validateSources(r.ImageSources); err != nil {
		return err
	}
	if r.MaxPerHour < 1 || r.MaxPerHour > maxPerHourMax {
		return fmt.Errorf("max_per_hour: from 1 to %d", maxPerHourMax)
	}
	return nil
}

// validateRef checks one of a rule's refs and says whether it is a tag
// pattern.
func validateRef(ref string) (bool, error) {
	switch {
	case strings.HasPrefix(ref, pullRefs):
		return false, errors.New("refs: refs/pull/ never deploys")
	case strings.HasPrefix(ref, headRefs):
		branch := strings.TrimPrefix(ref, headRefs)
		if strings.Contains(branch, "*") {
			return false, fmt.Errorf("refs: %s: a branch is named exactly, without *", ref)
		}
		if !validRefText(branch) {
			return false, fmt.Errorf("refs: %s is not a branch name", ref)
		}
		return false, nil
	case strings.HasPrefix(ref, tagRefs):
		pat := strings.TrimPrefix(ref, tagRefs)
		if !validRefText(pat) {
			return true, fmt.Errorf("refs: %s is not a tag pattern", ref)
		}
		if strings.Count(pat, "*") > 1 {
			return true, fmt.Errorf("refs: %s: a tag pattern has at most one *", ref)
		}
		if i := strings.Index(pat, "*"); i >= 0 && strings.Contains(pat[i:], "/") {
			return true, fmt.Errorf("refs: %s: a * matches within one segment, so no / may follow it", ref)
		}
		return true, nil
	}
	return false, fmt.Errorf("refs: %s: give refs/heads/<branch> or refs/tags/<pattern>", ref)
}

func validRefText(s string) bool {
	if s == "" || !refTextRe.MatchString(s) || strings.Contains(s, "..") || strings.Contains(s, "//") ||
		strings.HasPrefix(s, "/") || strings.HasSuffix(s, "/") || strings.HasSuffix(s, ".lock") || strings.Contains(s, "@{") {
		return false
	}
	return true
}

func validateSources(sources []string) error {
	for _, s := range sources {
		if s == "*" {
			if len(sources) != 1 {
				return errors.New("image_sources: * (any image) stands alone")
			}
			continue
		}
		if !strings.HasSuffix(s, "/") {
			return fmt.Errorf("image_sources: %s must end in /, so it names a registry path and not a name's start", s)
		}
		if !validImageName(strings.TrimSuffix(s, "/")) {
			return fmt.Errorf("image_sources: %s is not a registry path", s)
		}
	}
	return nil
}

func isControl(r rune) bool        { return r < 0x20 || r == 0x7f }
func isSpaceOrControl(r rune) bool { return r <= 0x20 || r == 0x7f }

// MatchResult is what Match decided.
type MatchResult struct {
	OK bool
	// Mismatch is the first field that failed, in this order: issuer,
	// repository, ref, workflow, environment, job_workflow, event,
	// runner, app, expired, disabled.
	Mismatch string
	// Pin: OK on names for an unpinned rule; the caller pins the token's IDs.
	Pin bool
	// Renamed: OK on the repository id, and the token's repository name
	// or owner id differs from the rule's (a rename or a transfer); the
	// caller updates the rule's shown name and owner id.
	Renamed bool
}

// mismatchOrder ranks the mismatches, for FirstMatch's nearest miss.
var mismatchOrder = []string{"issuer", "repository", "ref", "workflow", "environment", "job_workflow", "event", "runner", "app", "expired", "disabled"}

// Match decides whether rule r lets the token with claims c deploy the app
// appID at now. Every field is matched on its own; the sub claim is not
// read. A pinned rule (both IDs) matches on the repository id alone, so a
// renamed or transferred repository keeps deploying; an unpinned one on
// the repository's name, and asks to be pinned. Whatever r holds, a
// pull request's event or ref never matches, and a rule with no events,
// refs, workflow or apps matches nothing.
func Match(r store.CIRule, c Claims, appID string, now time.Time) MatchResult {
	miss := func(field string) MatchResult { return MatchResult{Mismatch: field} }
	if r.Issuer == "" || c.Issuer != r.Issuer {
		return miss("issuer")
	}

	var pin, renamed bool
	switch {
	case r.RepositoryID != "" && r.OwnerID != "":
		// The repository id alone: GitHub never reuses one, and keeps it
		// through a rename or a transfer, which changes the owner's id.
		// The owner id is the rule's record of where the repository was
		// (a token without one is refused: the record could not follow).
		if c.RepositoryID != r.RepositoryID || c.RepositoryOwnerID == "" {
			return miss("repository")
		}
		renamed = c.Repository != r.Repository || c.RepositoryOwnerID != r.OwnerID
	case r.RepositoryID == "" && r.OwnerID == "":
		if r.Repository == "" || !strings.EqualFold(c.Repository, r.Repository) ||
			c.RepositoryID == "" || c.RepositoryOwnerID == "" {
			return miss("repository")
		}
		pin = true
	default: // half a pin: never stored, never matched
		return miss("repository")
	}
	if c.Repository == "" {
		return miss("repository")
	}

	if c.Ref == "" || strings.HasPrefix(c.Ref, pullRefs) || !slices.ContainsFunc(r.Refs, func(p string) bool { return refMatches(p, c.Ref) }) {
		return miss("ref")
	}
	// The workflow comes from the deployed ref, in the token's repository
	// (its current name, for a pinned rule).
	if r.Workflow == "" || c.WorkflowRef != c.Repository+"/"+r.Workflow+"@"+c.Ref {
		return miss("workflow")
	}
	if r.Environment != "" && c.Environment != r.Environment {
		return miss("environment")
	}
	if r.Environment == "" && strings.HasPrefix(c.Ref, tagRefs) {
		return miss("environment") // a tag rule needs an environment (call 5)
	}
	if (r.JobWorkflowRef != "" && c.JobWorkflowRef != r.JobWorkflowRef) ||
		(r.JobWorkflowSHA != "" && c.JobWorkflowSHA != r.JobWorkflowSHA) {
		return miss("job_workflow")
	}
	if c.EventName == "" || slices.Contains(NeverEvents, c.EventName) || !slices.Contains(r.Events, c.EventName) {
		return miss("event")
	}
	if !r.SelfHosted && c.RunnerEnvironment != githubHosted {
		return miss("runner")
	}
	if appID == "" || (!r.AllApps && !slices.Contains(r.AppIDs, appID)) {
		return miss("app")
	}
	if !r.ExpiresAt.IsZero() && !now.Before(r.ExpiresAt) {
		return miss("expired")
	}
	if !r.Enabled {
		return miss("disabled")
	}
	return MatchResult{OK: true, Pin: pin, Renamed: renamed}
}

// refMatches reports whether ref is the rule's ref p: refs/heads/ exactly,
// refs/tags/ with p's one * standing for one or more characters other
// than /. A malformed pattern matches nothing.
func refMatches(p, ref string) bool {
	if strings.HasPrefix(p, pullRefs) {
		return false
	}
	if !strings.HasPrefix(p, tagRefs) || !strings.Contains(p, "*") {
		return p == ref
	}
	if !strings.HasPrefix(ref, tagRefs) || strings.Count(p, "*") != 1 {
		return false
	}
	prefix, suffix, _ := strings.Cut(p, "*")
	if strings.Contains(suffix, "/") || len(ref) < len(prefix)+len(suffix)+1 ||
		!strings.HasPrefix(ref, prefix) || !strings.HasSuffix(ref, suffix) {
		return false
	}
	star := ref[len(prefix) : len(ref)-len(suffix)]
	return !strings.Contains(star, "/")
}

// FirstMatch tries rules in name order (the order rules are tried in) and
// gives the first that matches. With none, it gives false and the nearest
// miss (the rule that got furthest through Match's checks), for the audit.
// rules is not reordered.
func FirstMatch(rules []store.CIRule, c Claims, appID string, now time.Time) (store.CIRule, MatchResult, bool) {
	sorted := slices.Clone(rules)
	sort.SliceStable(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	var nearest MatchResult
	best := -1
	for _, r := range sorted {
		res := Match(r, c, appID, now)
		if res.OK {
			return r, res, true
		}
		if i := slices.Index(mismatchOrder, res.Mismatch); i > best {
			best, nearest = i, res
		}
	}
	return store.CIRule{}, nearest, false
}

var (
	// A path component of an image name (the distribution spec's grammar).
	imagePathRe = regexp.MustCompile(`^[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*$`)
	// A registry host, with an optional port.
	imageHostRe = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?(?::[0-9]{1,5})?$`)
	digestRe    = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// validImageName checks an image name without tag or digest: an optional
// registry host (a first component with a dot or a port, or localhost),
// then lowercase path components.
func validImageName(name string) bool {
	comps := strings.Split(name, "/")
	first := comps[0]
	if len(comps) > 1 && (strings.ContainsAny(first, ".:") || first == "localhost") {
		if !imageHostRe.MatchString(first) {
			return false
		}
		comps = comps[1:]
	}
	for _, c := range comps {
		if !imagePathRe.MatchString(c) {
			return false
		}
	}
	return len(comps) > 0
}

// CheckImage checks ref, an image a CI deploy sets for service of app
// (Ruling 11): it must be <name>@sha256:<64 lowercase hex>, with no tag,
// and its name must be <registry>/<app>-<service> (registry being the
// organisation's registry setting), or lie under one of the rule's image
// sources (each a prefix ending in /), or sources must be ["*"].
func CheckImage(ref, registry, app, service string, sources []string) error {
	name, digest, ok := strings.Cut(ref, "@")
	if !ok || !digestRe.MatchString(digest) {
		return fmt.Errorf("image %q: name it by digest, <name>@sha256:<64 lowercase hex digits>", ref)
	}
	if !validImageName(name) {
		return fmt.Errorf("image %q: %q is not an image name (lowercase, no tag)", ref, name)
	}
	if reg := strings.TrimSuffix(registry, "/"); reg != "" && name == reg+"/"+app+"-"+service {
		return nil
	}
	for _, s := range sources {
		if s == "*" && len(sources) == 1 {
			return nil
		}
		if strings.HasSuffix(s, "/") && len(s) > 1 && strings.HasPrefix(name, s) && len(name) > len(s) {
			return nil
		}
	}
	want := app + "-" + service
	if reg := strings.TrimSuffix(registry, "/"); reg != "" {
		want = reg + "/" + want
	}
	return fmt.Errorf("image %q: service %s's image is %s, and no image source of the rule allows %s", ref, service, want, name)
}
