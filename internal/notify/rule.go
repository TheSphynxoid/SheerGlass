package notify

import "slices"

// Rule is the matching part of an organisation's rule: which events it
// takes. An empty list matches every value; who and where it sends to is
// the router's.
type Rule struct {
	Kinds      []Kind
	Severities []Severity
	Apps       []string // app ids
	Enabled    bool
}

// Matches reports whether the rule takes e.
//
// A disabled rule takes nothing. A recovery matches a severity list on its
// own severity or on the severity of the incident it clears (e.Clears), so
// a rule that sent the alert sends its recovery too. A rule limited to apps never takes an
// organisation's or the box's event.
func (r Rule) Matches(e Event) bool {
	if !r.Enabled {
		return false
	}
	if len(r.Kinds) > 0 && !slices.Contains(r.Kinds, e.Kind) {
		return false
	}
	if len(r.Severities) > 0 {
		own := slices.Contains(r.Severities, e.severity())
		cleared := e.Clears != "" && slices.Contains(r.Severities, e.Clears)
		if !own && !cleared {
			return false
		}
	}
	if len(r.Apps) > 0 {
		if e.Box || e.AppID == "" || !slices.Contains(r.Apps, e.AppID) {
			return false
		}
	}
	return true
}
