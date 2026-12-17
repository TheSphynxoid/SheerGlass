package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
)

// An upgrade stops only for a log that was intact before it and is broken now.
func TestUpgradeJudgesTheAuditLog(t *testing.T) {
	intact := &api.AuditVerifyResponse{Verified: true, State: "intact"}
	broken := &api.AuditVerifyResponse{FirstBad: 3, State: "broken"}
	unknown := &api.AuditVerifyResponse{FirstBad: 3, State: "unknown"}
	oldIntact, oldBroken := &api.AuditVerifyResponse{Verified: true}, &api.AuditVerifyResponse{FirstBad: 3} // before v0.20.0
	failed := errors.New("no answer")
	for name, c := range map[string]struct {
		before, after *api.AuditVerifyResponse
		bErr, aErr    error
		stops         bool
	}{
		"intact, intact":                 {before: intact, after: intact},
		"intact, broken":                 {before: intact, after: broken, stops: true},
		"intact, can't be checked":       {before: intact, after: unknown},
		"intact, no answer":              {before: intact, aErr: failed, stops: true},
		"broken, broken":                 {before: broken, after: broken},
		"broken, no answer":              {before: broken, aErr: failed},
		"no answer, broken":              {bErr: failed, after: broken},
		"can't be checked, broken":       {before: unknown, after: broken},
		"an older release, intact":       {before: oldIntact, after: intact},
		"an older release, broken after": {before: oldIntact, after: broken, stops: true},
		"an older release was broken":    {before: oldBroken, after: broken},
		"rolled back to an older one":    {before: intact, after: oldBroken, stops: true},
	} {
		var out strings.Builder
		b := &auditBefore{out: &out}
		if err := b.judge(c.before, c.bErr); err != nil {
			t.Errorf("%s: the first look stops it: %v", name, err)
		}
		if told := out.Len() > 0; told != !b.intact {
			t.Errorf("%s: printed %q", name, out.String())
		}
		for range 2 {
			if err := b.judge(c.after, c.aErr); (err != nil) != c.stops {
				t.Errorf("%s: %v", name, err)
			}
		}
	}
}
