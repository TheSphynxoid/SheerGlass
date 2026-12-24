package notify

import (
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)

// step sends e at now against st and returns the result and next state.
func step(t *testing.T, st State, found bool, e Event, now time.Time) (bool, State) {
	t.Helper()
	return Decide(st, found, e, now)
}

func TestDecideWindows(t *testing.T) {
	cases := []struct {
		name   string
		kind   Kind
		before time.Duration // a second event this long after the first is suppressed
		at     time.Duration // and one this long after is sent; 0: never sent again
	}{
		// Fix round 2: an open incident is sent once until it closes.
		{"service.down", ServiceDown, 15 * time.Minute, 0},
		{"node.down", NodeDown, 24 * time.Hour, 0},
		{"token.expiring", TokenExpiring, 365 * 24 * time.Hour, 0},
		{"upgrade.available", UpgradeAvailable, 365 * 24 * time.Hour, 0},
		// Only these repeat while they hold, daily.
		{"backup.failed", BackupFailed, 22 * time.Hour, 24*time.Hour - time.Minute},
		{"backup.missed", BackupMissed, 22 * time.Hour, 24*time.Hour - time.Minute},
		{"cert.expiring", CertExpiring, 22 * time.Hour, 24*time.Hour - time.Minute},
		{"disk.low", DiskLow, 22 * time.Hour, 24*time.Hour - time.Minute},
		{"security.affected", SecurityAffected, 7*24*time.Hour - time.Second, 7 * 24 * time.Hour},
		// F4: happenings are throttled on LastSentAt alone.
		{"deploy.failed", DeployFailed, 15*time.Minute - time.Second, 15 * time.Minute},
		{"deploy.succeeded", DeploySucceeded, 15*time.Minute - time.Second, 15 * time.Minute},
		{"job.failed", JobFailed, 15*time.Minute - time.Second, 15 * time.Minute},
		// A cleanup runs once a day, and every check while the disk is full.
		{"cleanup.failed", CleanupFailed, 22 * time.Hour, 24*time.Hour - time.Minute},
		{"notify.channel_disabled", ChannelDisabled, 15*time.Minute - time.Second, 15 * time.Minute},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := Event{Kind: c.kind, AppID: "id-a1", Node: "n1", Subject: "web"}
			send, st := step(t, State{}, false, e, t0)
			if !send {
				t.Fatal("the first event was not sent")
			}
			if send, _ := step(t, st, true, e, t0.Add(c.before)); send {
				t.Fatalf("a second event %v later was sent", c.before)
			}
			if c.at == 0 {
				if send, _ := step(t, st, true, e, t0.Add(100*365*24*time.Hour)); send {
					t.Fatal("an open incident was sent twice")
				}
				return
			}
			send, st2 := step(t, st, true, e, t0.Add(c.at))
			if !send {
				t.Fatalf("a second event %v later was not sent", c.at)
			}
			if !st2.LastSentAt.Equal(t0.Add(c.at)) {
				t.Fatalf("LastSentAt = %v", st2.LastSentAt)
			}
		})
	}
}

// F4: a job failing every minute sends at most once per 15 minutes, and
// never opens its key (so no recovery could ever follow it).
func TestDecideNonIncidentsNeverOpen(t *testing.T) {
	e := Event{Kind: JobFailed, AppID: "id-a1", Subject: "nightly"}
	st, found, sent := State{}, false, 0
	for i := range 60 {
		var send bool
		send, st = Decide(st, found, e, t0.Add(time.Duration(i)*time.Minute))
		found = true
		if send {
			sent++
		}
		if st.Open {
			t.Fatalf("minute %d: a job.failed key was opened", i)
		}
	}
	if sent != 4 {
		t.Fatalf("sent %d messages in an hour of failures; want 4", sent)
	}
}

func TestDecideRecoveryOnlyAfterSend(t *testing.T) {
	down := Event{Kind: ServiceDown, AppID: "id-a1", Node: "n1", Subject: "web"}
	rec := Event{Kind: ServiceRecovered, AppID: "id-a1", Node: "n1", Subject: "web"}

	if send, _ := Decide(State{}, false, rec, t0); send {
		t.Fatal("a recovery with no state was sent")
	}
	send, st := Decide(State{}, false, down, t0)
	if !send || !st.Open || st.Severity != Critical {
		t.Fatalf("service.down: send %v, state %+v", send, st)
	}
	send, st = Decide(st, true, rec, t0.Add(time.Minute))
	if !send {
		t.Fatal("the recovery after a sent alert was not sent")
	}
	if st.Open {
		t.Fatal("the recovery left the key open")
	}
	if st.Severity != Critical {
		t.Fatalf("the closed key's severity = %q; the router reads it for Clears", st.Severity)
	}
	if send, _ := Decide(st, true, rec, t0.Add(2*time.Minute)); send {
		t.Fatal("a second recovery was sent")
	}
	// After the recovery, a new outage is a new incident, sent once 15
	// minutes have passed since the alert (TestDecideFlappingHeld).
	if send, _ := Decide(st, true, down, t0.Add(15*time.Minute)); !send {
		t.Fatal("a new outage after the recovery was not sent")
	}
}

func TestRecoveryKeys(t *testing.T) {
	rec := Event{Kind: ServiceRecovered, AppID: "id-a1", Node: "n1", Subject: "web"}
	want := []string{
		Event{Kind: ServiceDown, AppID: "id-a1", Node: "n1", Subject: "web"}.Key(),
		Event{Kind: ServiceRestarting, AppID: "id-a1", Node: "n1", Subject: "web"}.Key(),
		Event{Kind: ServiceUnhealthy, AppID: "id-a1", Node: "n1", Subject: "web"}.Key(),
	}
	got := rec.ClearsKeys()
	if len(got) != len(want) {
		t.Fatalf("ClearsKeys = %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ClearsKeys[%d] = %q; want %q", i, got[i], want[i])
		}
	}
	if k := (Event{Kind: ServiceDown}).ClearsKeys(); k != nil {
		t.Fatalf("an alert has ClearsKeys %v", k)
	}
	b := Event{Kind: BackupRecovered, AppID: "id-a1", Subject: "db@offsite"}.ClearsKeys()
	if len(b) != 2 || b[0] != "backup.failed/id-a1//db@offsite" || b[1] != "backup.missed/id-a1//db@offsite" {
		t.Fatalf("backup.recovered ClearsKeys = %v", b)
	}
	n := Event{Kind: NodeRecovered, Node: "n1"}.ClearsKeys()
	if len(n) != 2 || n[0] != "node.down//n1/" || n[1] != "node.apply_stuck//n1/" {
		t.Fatalf("node.recovered ClearsKeys = %v", n)
	}
}

func TestDiskLowEscalates(t *testing.T) {
	warn := Event{Kind: DiskLow, Severity: Warning, Node: "n1", Subject: "docker", Percent: 86}
	crit := Event{Kind: DiskLow, Severity: Critical, Node: "n1", Subject: "docker", Percent: 95}
	if warn.Key() == crit.Key() {
		t.Fatal("disk.low's key does not carry the severity")
	}
	send, _ := Decide(State{}, false, warn, t0)
	if !send {
		t.Fatal("the warning was not sent")
	}
	// The critical key has no state of its own yet.
	if send, _ := Decide(State{}, false, crit, t0.Add(time.Hour)); !send {
		t.Fatal("the critical one an hour later was not sent")
	}
}

func TestKindTable(t *testing.T) {
	ks := Kinds()
	if len(ks) != 32 {
		t.Fatalf("%d kinds", len(ks))
	}
	for _, k := range ks {
		if !k.Severity().Valid() {
			t.Errorf("%s: severity %q", k, k.Severity())
		}
		switch k.Scope() {
		case ScopeApp, ScopeOrg, ScopeBox:
		default:
			t.Errorf("%s: scope %q", k, k.Scope())
		}
		repeats := k == DiskLow || k == BackupMissed || k == BackupFailed || k == CertExpiring || k == CleanupFailed || k == ScrubPending ||
			k == NodeNetworkConflict || k == NodePullGivenUp
		switch {
		case k == SecurityAffected:
			if k.Window() != 7*24*time.Hour || !k.Incident() {
				t.Errorf("%s: window %v, incident %v; want 7 days, true", k, k.Window(), k.Incident())
			}
		case k.IsRecovery() || (k.Incident() && !repeats):
			if k.Window() != 0 {
				t.Errorf("%s: window %v; want none", k, k.Window())
			}
		case repeats:
			// Under a day, or what is checked at one time each day is now and
			// then early for it; over the longest a daily check is off by.
			if k.Window() != 23*time.Hour {
				t.Errorf("%s: window %v; want 23 hours", k, k.Window())
			}
		default:
			if k.Window() != 15*time.Minute {
				t.Errorf("%s: window %v; want 15m", k, k.Window())
			}
		}
	}
	for k, want := range map[Kind]Scope{UpgradeAvailable: ScopeBox, SecurityAffected: ScopeBox, SecurityFixed: ScopeBox, DiskLow: ScopeBox, NodeDown: ScopeOrg, TokenExpiring: ScopeOrg, ChannelDisabled: ScopeOrg, JobFailed: ScopeApp} {
		if k.Scope() != want {
			t.Errorf("%s: scope %q; want %q", k, k.Scope(), want)
		}
	}
	if Kind("nope").Valid() || !ChannelDisabled.Valid() || string(ChannelDisabled) != "notify.channel_disabled" {
		t.Error("Valid")
	}
	if Max(Warning, Critical) != Critical || Max(Critical, Info) != Critical || Max("", Info) != Info {
		t.Error("Max")
	}
}

// A service that goes down, recovers and goes down again within 4 minutes
// gives one alert and one recovery; the second alert waits until 15
// minutes after the first, and goes out then if the outage still holds.
func TestDecideFlappingHeld(t *testing.T) {
	down := Event{Kind: ServiceDown, AppID: "id-a1", Node: "n1", Subject: "web"}
	rec := Event{Kind: ServiceRecovered, AppID: "id-a1", Node: "n1", Subject: "web"}
	alerts, recoveries := 0, 0
	st, found := State{}, false
	do := func(e Event, at time.Duration) {
		send, next := Decide(st, found, e, t0.Add(at))
		st, found = next, true
		if send && e.Kind == ServiceDown {
			alerts++
		}
		if send && e.Kind == ServiceRecovered {
			recoveries++
		}
	}
	do(down, 0)
	do(rec, time.Minute)
	do(down, 4*time.Minute)  // re-opens: held
	do(down, 10*time.Minute) // the recheck, still inside the window: held
	do(rec, 11*time.Minute)  // the held outage was never sent: no recovery
	do(down, 12*time.Minute) // flaps again: held
	do(down, 15*time.Minute-time.Second)
	if alerts != 1 || recoveries != 1 {
		t.Fatalf("%d alerts and %d recoveries inside the window; want 1 and 1", alerts, recoveries)
	}
	do(down, 15*time.Minute) // still down when the window ends: sent
	if alerts != 2 || !st.Open {
		t.Fatalf("the outage still open at 15m was not sent (alerts %d, open %v)", alerts, st.Open)
	}
	do(rec, 16*time.Minute)
	if recoveries != 2 {
		t.Fatalf("the second incident's recovery was not sent")
	}
}

// Fix round 2: raisers raise on every check while a condition holds.
// Raised every 2 minutes for 2 hours, a non-daily incident sends once;
// disk.low, backup.missed, backup.failed and cert.expiring send once, then
// once more at 24h.
func TestDecideRepeatedRaiseSendsOnce(t *testing.T) {
	raise := func(e Event, from, to time.Duration, st State, found bool) (int, State, bool) {
		sent := 0
		for at := from; at <= to; at += 2 * time.Minute {
			var send bool
			send, st = Decide(st, found, e, t0.Add(at))
			found = true
			if send {
				sent++
			}
		}
		return sent, st, found
	}
	for _, k := range []Kind{ServiceDown, ServiceRestarting, ServiceUnhealthy, NodeDown, TokenExpiring, UpgradeAvailable} {
		e := Event{Kind: k, AppID: "id-a1", Node: "n1", Subject: "web"}
		if n, st, _ := raise(e, 0, 2*time.Hour, State{}, false); n != 1 || !st.Open {
			t.Errorf("%s: %d messages in 2h of raises (open %v); want 1", k, n, st.Open)
		}
	}
	for _, k := range []Kind{DiskLow, BackupMissed, BackupFailed, CertExpiring} {
		e := Event{Kind: k, AppID: "id-a1", Node: "n1", Subject: "docker", Percent: 90}
		n, st, found := raise(e, 0, 2*time.Hour, State{}, false)
		if n != 1 {
			t.Errorf("%s: %d messages in the first 2h; want 1", k, n)
		}
		// Still raised every 2 minutes, through the day and past it.
		n, _, _ = raise(e, 2*time.Hour+2*time.Minute, 26*time.Hour, st, found)
		if n != 1 {
			t.Errorf("%s: %d messages from 2h to 26h; want 1 (at 24h)", k, n)
		}
	}
	// A held flap is sent by a later raise once its window has passed.
	down := Event{Kind: ServiceDown, AppID: "id-a1", Subject: "web"}
	rec := Event{Kind: ServiceRecovered, AppID: "id-a1", Subject: "web"}
	_, st := Decide(State{}, false, down, t0)
	_, st = Decide(st, true, rec, t0.Add(2*time.Minute))
	n, st, _ := raise(down, 4*time.Minute, 2*time.Hour, st, true)
	if n != 1 || !st.Open || !st.LastSentAt.Equal(t0.Add(16*time.Minute)) {
		t.Fatalf("held flap: %d messages, open %v, sent at %v; want 1 at 16m", n, st.Open, st.LastSentAt.Sub(t0))
	}
}

// A key last sent "after now", by a clock that was ahead and was put right,
// holds nothing back: no window counts from a time that hasn't come.
func TestDecideAfterTheClockWentBack(t *testing.T) {
	ahead := t0.Add(365 * 24 * time.Hour)
	for _, c := range []struct {
		e    Event
		open bool
	}{
		{Event{Kind: DeployFailed, AppID: "id-a1", Subject: "web"}, false},
		{Event{Kind: ServiceDown, AppID: "id-a1", Node: "n1", Subject: "web"}, false},
		{Event{Kind: NodeDown, Node: "n1"}, false},
		{Event{Kind: BackupFailed, AppID: "id-a1", Subject: "db@local"}, true},
	} {
		if send, _ := Decide(State{Open: c.open, Severity: Critical, LastSentAt: ahead}, true, c.e, t0); !send {
			t.Errorf("%s last sent a year ahead: not sent", c.e.Kind)
		}
	}
}
