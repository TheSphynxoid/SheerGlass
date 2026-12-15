package notify

import "testing"

func TestRuleMatchesRecoveryByClears(t *testing.T) {
	r := Rule{Severities: []Severity{Critical}, Enabled: true}
	if !r.Matches(Event{Kind: ServiceRecovered, Severity: Info, Clears: Critical, AppID: "id-a1"}) {
		t.Fatal("a critical rule does not take the recovery of a critical incident")
	}
	if r.Matches(Event{Kind: ServiceRecovered, Severity: Info, Clears: Warning, AppID: "id-a1"}) {
		t.Fatal("a critical rule takes the recovery of a warning")
	}
	if r.Matches(Event{Kind: DeploySucceeded, Severity: Info, AppID: "id-a1"}) {
		t.Fatal("a critical rule takes deploy.succeeded")
	}
}

func TestAppRuleNeverMatchesOrgEvents(t *testing.T) {
	r := Rule{Apps: []string{"id-a1"}, Enabled: true}
	for _, e := range []Event{
		{Kind: NodeDown, Node: "n1"},
		{Kind: TokenExpiring, Subject: "ci"},
		{Kind: ChannelDisabled, Subject: "ops"},
		{Kind: DiskLow, Box: true, Node: "n1"},
		{Kind: UpgradeAvailable, Box: true, Subject: "v0.18.1"},
	} {
		if r.Matches(e) {
			t.Errorf("an app rule takes %s", e.Kind)
		}
	}
	if !r.Matches(Event{Kind: DeployFailed, AppID: "id-a1"}) {
		t.Error("an app rule does not take its app's event")
	}
	if r.Matches(Event{Kind: DeployFailed, AppID: "id-a2"}) {
		t.Error("an app rule takes another app's event")
	}
}

func TestRuleMatches(t *testing.T) {
	e := Event{Kind: BackupFailed, AppID: "id-a1"}
	cases := []struct {
		name string
		r    Rule
		want bool
	}{
		{"empty rule takes everything", Rule{Enabled: true}, true},
		{"disabled takes nothing", Rule{}, false},
		{"kind listed", Rule{Kinds: []Kind{JobFailed, BackupFailed}, Enabled: true}, true},
		{"kind not listed", Rule{Kinds: []Kind{JobFailed}, Enabled: true}, false},
		{"kind's severity when the event has none", Rule{Severities: []Severity{Critical}, Enabled: true}, true},
		{"severity not listed", Rule{Severities: []Severity{Warning}, Enabled: true}, false},
		{"all three", Rule{Kinds: []Kind{BackupFailed}, Severities: []Severity{Critical}, Apps: []string{"id-a1"}, Enabled: true}, true},
	}
	for _, c := range cases {
		if got := c.r.Matches(e); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	// A disk.low raised critical matches on the event's own severity.
	if !(Rule{Severities: []Severity{Critical}, Enabled: true}).Matches(Event{Kind: DiskLow, Severity: Critical, Box: true}) {
		t.Error("a critical disk.low is not critical")
	}
}
