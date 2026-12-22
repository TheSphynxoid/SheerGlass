package spec

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/robfig/cron/v3"
)

// ParseBackupSchedule reads a backup schedule: a standard cron expression,
// which may begin with CRON_TZ=<zone> or TZ=<zone> and a space. It refuses,
// with a reason, what the cron parser would panic on (a zone with nothing
// after it) and a schedule that fires less than once a year (FiresYearly):
// the 30th of February never comes.
func ParseBackupSchedule(s string) (sched cron.Schedule, err error) {
	t := strings.TrimSpace(s)
	for _, p := range []string{"CRON_TZ=", "TZ="} {
		if rest, ok := strings.CutPrefix(t, p); ok && !strings.ContainsAny(rest, " \t") {
			return nil, errors.New("names a timezone with no schedule after it (like CRON_TZ=Europe/Paris 0 3 * * *)")
		}
	}
	defer func() {
		if recover() != nil {
			sched, err = nil, errors.New("is not a cron schedule")
		}
	}()
	if sched, err = cron.ParseStandard(s); err != nil {
		return nil, err
	}
	if err := FiresYearly(sched); err != nil {
		return nil, err
	}
	return sched, nil
}

// FiresYearly refuses a schedule that does not fire within a year of the
// start of a year that is not a leap year: one that never fires (the 30th of
// February) or seldom does (the 29th). A schedule that never fires would
// otherwise read as always due to a loop that waits for its next time.
func FiresYearly(sched cron.Schedule) error {
	from := time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC).Add(-time.Minute)
	next := sched.Next(from)
	if next.IsZero() || next.Sub(from) > 366*24*time.Hour {
		return fmt.Errorf("never fires, or less than once a year: give a day that every year has")
	}
	return nil
}
