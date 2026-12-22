package spec

import (
	"strings"
	"testing"
)

// A backup or job schedule that would panic the parser, or that never or
// seldom fires, is refused with a reason.
func TestSchedulesRefusedWithAReason(t *testing.T) {
	for s, want := range map[string]string{
		"TZ=x":                           "no schedule after it",
		"CRON_TZ=x":                      "no schedule after it",
		"TZ=":                            "no schedule after it",
		" TZ=UTC ":                       "no schedule after it",
		"0 0 30 2 *":                     "never fires",
		"0 0 29 2 *":                     "less than once a year",
		"0 0 31 4 *":                     "never fires",
		"0 3 * * *":                      "",
		"0 4 1 1 *":                      "",
		"0 0 28 2 *":                     "",
		"CRON_TZ=Europe/Paris 0 3 * * *": "",
	} {
		_, err := ParseBackupSchedule(s)
		switch {
		case want == "" && err != nil:
			t.Errorf("%q: %v", s, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%q: %v, want %q", s, err, want)
		}
	}
	for _, sched := range []string{`"TZ=x"`, `"0 0 30 2 *"`} {
		a, err := Parse([]byte("name: shop\nservices:\n  web: {image: a}\nresources:\n  v:\n    volume: {}\n    backup: {schedule: " + sched + "}\n"))
		if err != nil {
			t.Fatal(err)
		}
		if err := a.Validate(nil); err == nil || !strings.Contains(err.Error(), "backup schedule") {
			t.Errorf("backup schedule %s: %v", sched, err)
		}
	}
	a, err := Parse([]byte("name: shop\nservices:\n  web: {image: a}\njobs:\n  j:\n    service: web\n    command: [x]\n    schedule: \"0 0 30 2 *\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Validate(nil); err == nil || !strings.Contains(err.Error(), "never fires") {
		t.Errorf("a job's schedule of 30 February: %v", err)
	}
}
