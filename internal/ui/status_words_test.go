package ui

import (
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/backup"
	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
)

// TestDeployingWord keeps one word for one state: a deployment under way
// reads as its app does, and the control plane's backup as an app's.
func TestDeployingWord(t *testing.T) {
	row := deploymentRows([]api.Deployment{{State: api.DeployRunning}})[0]
	if row.Kind != components.BadgeAccent || row.Word != "Deploying" {
		t.Errorf("a deployment under way: %v %q, want Deploying in the accent", row.Kind, row.Word)
	}
	if kind, word := appStatus(api.AppStatus{LatestDeployment: &api.Deployment{State: api.DeployRunning}}, api.AppContainers{}); kind != row.Kind || word != row.Word {
		t.Errorf("its app: %v %q", kind, word)
	}
	self, _ := backupsRows(api.Status{SelfBackupState: backup.SelfProtected}, "")
	if kind, word := backupBadge(backup.StateProtectedOffbox); self.Word != "Protected off-box" || self.Word != word || self.Kind != kind {
		t.Errorf("the control plane's backup: %v %q, an app's: %v %q", self.Kind, self.Word, kind, word)
	}
}

// TestUnknownStateIsNeverFine gives every function that words a state a
// value it does not know.
func TestUnknownStateIsNeverFine(t *testing.T) {
	for name, badge := range map[string]func(string) (components.BadgeKind, string){
		"backupBadge": backupBadge, "selfBadge": selfBadge, "runBadge": runBadge, "updateState": updateState,
		"deploymentRows": func(s string) (components.BadgeKind, string) {
			r := deploymentRows([]api.Deployment{{State: s}})[0]
			return r.Kind, r.Word
		},
	} {
		for _, s := range []string{"", "a-new-state"} {
			if kind, word := badge(s); kind != components.BadgeNeutral || word != "Unknown" {
				t.Errorf("%s(%q) = %v %q, want Unknown", name, s, kind, word)
			}
		}
	}
}

// TestPlatformWordsMatchTheApps keeps the operator's pages to the words of
// the app pages. The API tells an operator less, so two of its values stand
// for two words each.
func TestPlatformWordsMatchTheApps(t *testing.T) {
	for status, want := range map[string]string{
		api.StatusNone: "Not deployed", api.StatusDeploying: "Deploying", api.StatusFailed: "Failed", api.StatusRunning: "Running",
		api.StatusDegraded: "Unhealthy or restarting", api.StatusUnknown: "Unknown or waiting", "a-new-state": "Unknown",
	} {
		if got := statusWord(status); got != want {
			t.Errorf("statusWord(%q) = %q, want %q", status, got, want)
		}
	}
}
