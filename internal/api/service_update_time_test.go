package api

import (
	"context"
	"testing"
	"time"
)

// The daily check and the server's own fetch may both name the newest
// release: the later of the two says how old that answer is, whichever it
// is. A check that found a newer release counts alone, and one from the
// future not at all.
func TestUpdateInfoTakesTheLaterCheck(t *testing.T) {
	for _, tc := range []struct {
		name, file       string
		checked, fetched time.Duration // ago
		want             time.Duration
	}{
		{"the daily check is later", "v0.4.2", time.Hour, 72 * time.Hour, time.Hour},
		{"the fetch is later", "v0.4.2", 72 * time.Hour, time.Hour, time.Hour},
		{"the daily check found a newer one", "v0.4.3", 72 * time.Hour, time.Hour, 72 * time.Hour},
		{"the fetch found a newer one", "v0.4.1", time.Hour, 72 * time.Hour, 72 * time.Hour},
		{"the daily check is from the future", "v0.4.2", -time.Hour, 72 * time.Hour, 72 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newCheckFixture(t, 200, `[]`, "")
			s := c.srv.Service()
			s.latestCache.versions, s.latestCache.okAt = []string{"v0.4.2", "v0.4.0"}, time.Now().Add(-tc.fetched)
			c.latestFile(t, tc.file, tc.checked)
			// The operator's overview reads what is known; it asks nobody.
			_, at := s.published(context.Background(), false)
			if off := time.Since(at) - tc.want; off < -time.Minute || off > time.Minute {
				t.Errorf("checked %v ago, want %v", time.Since(at).Round(time.Minute), tc.want)
			}
			if o, err := s.PlatformOverview(context.Background(), grantOp()); err != nil || !o.Release.CheckedAt.Equal(at) {
				t.Errorf("the overview says %v, want %v (%v)", o.Release.CheckedAt, at, err)
			}
		})
	}
}
