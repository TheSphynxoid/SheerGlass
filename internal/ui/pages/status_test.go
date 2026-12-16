package pages

import (
	"testing"

	"github.com/TheSphynxoid/sheerglass/internal/ui/components"
)

// A container's badge says what its colour says: a container that runs but
// fails its health check is Unhealthy, not a red "running".
func TestContainerStatus(t *testing.T) {
	for _, tc := range []struct {
		c    ContainerRow
		want components.Status
	}{
		{ContainerRow{State: "running"}, components.StatusRunning},
		{ContainerRow{State: "running", Health: "healthy"}, components.StatusRunning},
		{ContainerRow{State: "running", Health: "starting"}, components.StatusStarting},
		{ContainerRow{State: "running", Health: "unhealthy"}, components.StatusUnhealthy},
		{ContainerRow{State: "running", Error: "no such volume"}, components.StatusFailed},
		{ContainerRow{State: "restarting"}, components.StatusRestarting},
		{ContainerRow{State: "restarting", Health: "unhealthy"}, components.StatusRestarting},
		{ContainerRow{State: "created"}, components.StatusCreated},
		{ContainerRow{State: "paused"}, components.StatusPaused},
		{ContainerRow{State: "exited", Error: "exit 1"}, components.StatusExited},
		{ContainerRow{State: "dead"}, components.StatusDead},
		{ContainerRow{}, components.StatusUnknown},
		{ContainerRow{State: "a-new-state"}, components.StatusUnknown},
	} {
		if got := containerStatus(tc.c); got != tc.want {
			t.Errorf("%+v: %v, want %v", tc.c, got, tc.want)
		}
	}
}

// A value these pages do not know is Unknown, never one that looks fine.
func TestUnknownWordsAreNeverFine(t *testing.T) {
	for name, status := range map[string]func(string) components.Status{
		"deployChange": deployChange, "SeverityStatus": SeverityStatus, "loginStatus": loginStatus,
	} {
		if got := status("a-new-state"); got != components.StatusUnknown {
			t.Errorf("%s: %v, want Unknown", name, got)
		}
	}
}

// Who decides about an agent's request sees every change in the warning
// colour, also one that a deploy's own preview shows in green.
func TestApprovalChangesStandOut(t *testing.T) {
	for change, want := range map[string]components.Status{
		"changed": {Kind: components.BadgeWarn, Word: "Changed"}, "added": {Kind: components.BadgeWarn, Word: "Added"},
		"removed": {Kind: components.BadgeWarn, Word: "Removed"}, "same": components.StatusSame, "a-new-change": components.StatusUnknown,
	} {
		if got := askedChange(change); got != want {
			t.Errorf("%s: %v, want %v", change, got, want)
		}
	}
}
