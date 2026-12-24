package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/audit"
)

// An upgrade stops only for a log that was intact before it and is broken now.
func TestUpgradeJudgesTheAuditLog(t *testing.T) {
	intact := &api.AuditVerifyResponse{Verified: true, State: "intact"}
	broken := &api.AuditVerifyResponse{FirstBad: 3, State: "broken"}
	unknown := &api.AuditVerifyResponse{FirstBad: 3, State: "unknown"}
	oldIntact, oldBroken := &api.AuditVerifyResponse{Verified: true}, &api.AuditVerifyResponse{FirstBad: 3} // before v0.20.0
	failed := errors.New("no answer")
	gone := &api.AuditVerifyResponse{FirstBad: 9, State: "broken", Reason: audit.ReasonGone}
	keyLost := &api.AuditVerifyResponse{FirstBad: 9, State: "unknown", Reason: audit.ReasonNoKey}
	otherKey := &api.AuditVerifyResponse{FirstBad: 9, State: "unknown", Reason: audit.ReasonOtherKey}
	for name, c := range map[string]struct {
		before, after *api.AuditVerifyResponse
		bErr, aErr    error
		rollback      bool // the rollback's own check
		stops         bool
	}{
		"intact, the key lost":             {before: intact, after: keyLost},
		"intact, another key":              {before: intact, after: otherKey},
		"intact, entries gone":             {before: intact, after: gone, stops: true},
		"rolled back, the key lost":        {before: intact, after: keyLost, rollback: true},
		"rolled back, another key":         {before: intact, after: otherKey, rollback: true},
		"rolled back, entries gone":        {before: intact, after: gone, rollback: true},
		"rolled back, an entry changed":    {before: intact, after: broken, rollback: true},
		"rolled back to an older, changed": {before: intact, after: oldBroken, rollback: true},
		"rolled back, no answer":           {before: intact, aErr: failed, rollback: true, stops: true},
		"intact, intact":                   {before: intact, after: intact},
		"intact, broken":                   {before: intact, after: broken, stops: true},
		"intact, can't be checked":         {before: intact, after: unknown},
		"intact, no answer":                {before: intact, aErr: failed, stops: true},
		"broken, broken":                   {before: broken, after: broken},
		"broken, no answer":                {before: broken, aErr: failed},
		"no answer, broken":                {bErr: failed, after: broken},
		"can't be checked, broken":         {before: unknown, after: broken},
		"an older release, intact":         {before: oldIntact, after: intact},
		"an older release, broken after":   {before: oldIntact, after: broken, stops: true},
		"an older release was broken":      {before: oldBroken, after: broken},
		"rolled back to an older one":      {before: intact, after: oldBroken, stops: true},
	} {
		var out strings.Builder
		b := &auditBefore{out: &out}
		if err := b.judge(c.before, c.bErr, false); err != nil {
			t.Errorf("%s: the first look stops it: %v", name, err)
		}
		if told := out.Len() > 0; told != !b.intact {
			t.Errorf("%s: printed %q", name, out.String())
		}
		out.Reset()
		for range 2 {
			if err := b.judge(c.after, c.aErr, c.rollback); (err != nil) != c.stops {
				t.Errorf("%s: %v", name, err)
			}
		}
		// What doesn't stop it is said, once: never a quiet pass over a log that
		// was intact.
		quiet := !b.intact || c.stops || c.aErr != nil || c.after.Verified
		if said := strings.Count(out.String(), "note:"); said != map[bool]int{true: 0, false: 1}[quiet] {
			t.Errorf("%s: said %q", name, out.String())
		}
	}
}
