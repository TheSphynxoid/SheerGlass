package settings

import (
	"encoding/json"
	"strings"
	"testing"
)

// backup.schedule refuses, with a reason, what would panic the cron parser
// or never fire.
func TestBackupScheduleRefusedWithAReason(t *testing.T) {
	e, _ := Lookup("backup.schedule")
	for _, s := range []string{"TZ=x", "CRON_TZ=", "0 0 30 2 *"} {
		b, _ := json.Marshal(s)
		if err := e.Validate(json.RawMessage(b)); err == nil || !strings.Contains(err.Error(), "fires") && !strings.Contains(err.Error(), "timezone") {
			t.Errorf("%q: %v", s, err)
		}
	}
	if err := e.Validate(json.RawMessage(`"0 3 * * *"`)); err != nil {
		t.Error(err)
	}
}
