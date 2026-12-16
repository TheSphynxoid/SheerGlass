package audit

import (
	"fmt"
	"slices"
	"strings"
)

// State is what a check says in one word.
type State string

const (
	// Intact: every hash and every signature is right.
	Intact State = "intact"
	// Broken: something is there that no damage to a file explains by itself,
	// or something signed is gone.
	Broken State = "broken"
	// Unknown: it can't be told. The signing key is missing or stands still, an
	// entry can't be opened, the check could not finish, or (for one log) only
	// what all logs share is wrong. It never counts as intact.
	Unknown State = "unknown"
)

// unsigns reports whether r, which concerns every log, keeps the server from
// signing. That the entries written meanwhile have no signature is then no
// finding of its own.
func unsigns(r string) bool {
	return slices.Contains([]string{ReasonNoKey, ReasonOtherKey, ReasonNeverSigned, ReasonPeriods, ReasonSchema, ReasonWorded}, r)
}

// unsure reports whether r says only that something can't be read.
func unsure(r string) bool {
	return slices.Contains([]string{ReasonNoKey, ReasonStale, ReasonUnreadable, ReasonNumber, ReasonKept, ReasonWorded}, r)
}

// findings is ps without what only follows from something else: the missing
// signatures of entries written after another problem, or without a key.
func findings(ps []Problem, unsigned bool) []Problem {
	other := slices.ContainsFunc(ps, func(p Problem) bool { return p.Reason != ReasonUnsigned })
	if !other && !unsigned {
		return ps
	}
	return slices.DeleteFunc(slices.Clone(ps), func(p Problem) bool { return p.Reason == ReasonUnsigned })
}

func state(ps []Problem) State {
	switch {
	case len(ps) == 0:
		return Intact
	case slices.ContainsFunc(ps, func(p Problem) bool { return !unsure(p.Reason) }):
		return Broken
	}
	return Unknown
}

// stateOf is the state of org's log, once it is walked. What is wrong with the
// keys or the lists leaves it unknown: its own entries may all be right.
func (c *check) stateOf(org string) State {
	s := state(findings(c.of(org).ps, slices.ContainsFunc(c.box, func(p Problem) bool { return unsigns(p.Reason) })))
	if s == Intact && len(c.box) > 0 {
		return Unknown
	}
	return s
}

// Findings is what a person is told of: the problems of org's log, or with ""
// those of the keys and of the lists, without what only follows from another.
func (r BoxResult) Findings(org string) []Problem {
	var mine []Problem
	unsigned := false
	for _, p := range r.Problems {
		unsigned = unsigned || p.Org == "" && unsigns(p.Reason)
		if p.Org == org {
			mine = append(mine, p)
		}
	}
	return findings(mine, unsigned)
}

// Orgs are the logs that have findings.
func (r BoxResult) Orgs() []string {
	var out []string
	for _, p := range r.Problems {
		if p.Org != "" && !slices.Contains(out, p.Org) && len(r.Findings(p.Org)) > 0 {
			out = append(out, p.Org)
		}
	}
	slices.Sort(out)
	return out
}

// State is the state of the whole box.
func (r BoxResult) State() State {
	all := r.Findings("")
	for _, org := range r.Orgs() {
		all = append(slices.Clone(all), r.Findings(org)...)
	}
	return state(all)
}

// StateOf is the state of some findings.
func StateOf(ps []Problem) State { return state(ps) }

// Fingerprint names exactly the problems of r, so that a person accepts what
// they saw and nothing that came later. It doesn't change because entries are
// written meanwhile: only where such a problem ends, or that new entries have
// no signature, is left out.
func (r BoxResult) Fingerprint() string {
	lines := []string{r.LogID}
	for _, s := range r.Schema {
		lines = append(lines, s.String())
	}
	for _, org := range append([]string{""}, r.Orgs()...) {
		for _, p := range r.Findings(org) {
			switch p.Reason {
			case ReasonUnsigned:
				lines = append(lines, fmt.Sprintf("%s/%d/%s", p.Org, p.From, p.Reason))
			case ReasonNumber:
				lines = append(lines, fmt.Sprintf("%s/%s", p.Org, p.Reason))
			default:
				lines = append(lines, fmt.Sprintf("%s/%d-%d/%s", p.Org, p.From, p.To, p.Reason))
			}
		}
	}
	return hexSum([]byte(strings.Join(lines, "\n")))
}

// Same names a break for as long as it is the same one for a person: where each
// problem begins, or what is wrong with the keys. Another problem, at another
// entry, gives another name.
func Same(ps []Problem) string {
	var lines []string
	for _, p := range ps {
		switch {
		case p.Org == "":
			lines = append(lines, p.Reason)
		case p.Reason == ReasonNumber:
			lines = append(lines, p.Org+"/number")
		default:
			lines = append(lines, fmt.Sprintf("%s/%d", p.Org, p.From))
		}
	}
	slices.Sort(lines)
	return hexSum([]byte(strings.Join(slices.Compact(lines), "\n")))[:12]
}
