package backup

import (
	"fmt"
	"time"
)

// Resource backup states, worst first.
const (
	StateOff             = "off"
	StateFailed          = "failed"
	StateUnverified      = "unverified"
	StateProtectedOffbox = "protected-offbox"
	StateOnBoxOnly       = "on-box-only"
)

// Kinds of run.
const (
	KindBackup    = "backup"
	KindCheck     = "check"
	KindCheckFull = "check-full"
)

// CheckMaxAge is how old a resource's last successful check may be before
// it shows as unverified again.
const CheckMaxAge = 8 * 24 * time.Hour

// Result is one run of one kind for one resource on one target. Error is
// exit text only, never env or passwords. RequestID echoes an on-demand
// request.
type Result struct {
	RequestID string `json:"request_id,omitempty"`
	// Org is the organisation of the job the result is of (its
	// model.BackupJob.Org), so a node several organisations share reports
	// each result to its own; "" for the control plane's own backup and
	// from an agent older than the field.
	Org       string    `json:"org,omitempty"`
	App       string    `json:"app"`
	Resource  string    `json:"resource"`
	Target    string    `json:"target"`
	Kind      string    `json:"kind"`
	OK        bool      `json:"ok"`
	Error     string    `json:"error,omitempty"`
	SizeBytes int64     `json:"size_bytes"`
	At        time.Time `json:"at"`
}

// TargetInfo is what status needs to know of a resource's target.
type TargetInfo struct {
	Name            string
	Offbox          bool
	PricePerGBMonth float64 // 0 = unknown
	// NoKeys says that the environment restic runs in for it lacks its
	// repository's access keys (NoKeysReason), "" when it has them or needs
	// none. It is shown until a backup to the target succeeds.
	NoKeys string
}

// Status is one resource's backup state. Resource is "<app>/<resource>".
// LastOK is the latest successful backup, LastCheck the latest successful
// check. EstMonthlyCost is "" unless a target's price is configured.
type Status struct {
	Resource       string    `json:"resource"`
	State          string    `json:"state"`
	LastOK         time.Time `json:"last_ok"`
	LastCheck      time.Time `json:"last_check"`
	LastError      string    `json:"last_error,omitempty"`
	SizeBytes      int64     `json:"size_bytes"`
	EstMonthlyCost string    `json:"est_monthly_cost,omitempty"`
	// Targets are the names of the job's backup targets.
	Targets []string `json:"targets,omitempty"`
	// PreMoveSnapshots is how many successful backups of an app moved
	// here from another organisation were taken before the move: they
	// stay in that organisation's repositories, are left out of the state
	// above, and are restored only by an operator, by hand, and only from
	// an off-box target (the local repository's password is never shown).
	// PreMoveLastOK
	// is the latest of them.
	PreMoveSnapshots int       `json:"pre_move_snapshots,omitempty"`
	PreMoveLastOK    time.Time `json:"pre_move_last_ok,omitzero"`
	// NoKeys says that a target's repository needs access keys that the
	// environment restic runs in lacks, and which drop-in gives them; shown
	// until a backup there succeeds. It names variables, never a value.
	NoKeys string `json:"no_keys,omitempty"`
}

// Compute derives a resource's status from its runs on its current
// targets (runs on other targets are ignored):
//   - "off" if backups are off;
//   - "failed" if the latest run of any kind on any target failed, however
//     many older runs succeeded;
//   - "unverified" if a target has no successful check in CheckMaxAge;
//   - "protected-offbox" if an off-box target holds a successful backup;
//   - else "on-box-only".
func Compute(resource string, off bool, targets []TargetInfo, runs []Result, now time.Time) Status {
	st := Status{Resource: resource}
	if off {
		st.State = StateOff
		return st
	}
	type key struct{ target, kind string }
	latest := map[key]Result{}
	lastCheck := map[string]time.Time{}
	lastBackup := map[string]Result{}
	known := map[string]bool{}
	for _, t := range targets {
		known[t.Name] = true
	}
	for _, r := range runs {
		if !known[r.Target] {
			continue
		}
		k := key{r.Target, r.Kind}
		if cur, ok := latest[k]; !ok || !r.At.Before(cur.At) {
			latest[k] = r
		}
		if !r.OK {
			continue
		}
		switch r.Kind {
		case KindBackup:
			if cur, ok := lastBackup[r.Target]; !ok || !r.At.Before(cur.At) {
				lastBackup[r.Target] = r
			}
			if r.At.After(st.LastOK) {
				st.LastOK = r.At
			}
		case KindCheck, KindCheckFull:
			if r.At.After(lastCheck[r.Target]) {
				lastCheck[r.Target] = r.At
			}
			if r.At.After(st.LastCheck) {
				st.LastCheck = r.At
			}
		}
	}
	var failedAt time.Time
	for _, r := range latest {
		if !r.OK && (st.LastError == "" || r.At.After(failedAt)) {
			st.LastError, failedAt = r.Error, r.At
			if st.LastError == "" {
				st.LastError = r.Kind + " on " + r.Target + " failed"
			}
		}
	}
	for _, t := range targets {
		if l, ok := latest[key{t.Name, KindBackup}]; t.NoKeys != "" && st.NoKeys == "" && (!ok || !l.OK) {
			st.NoKeys = t.NoKeys
		}
	}
	var cost float64
	priced, offboxOK, verified := false, false, len(targets) > 0
	for _, t := range targets {
		b, ok := lastBackup[t.Name]
		if ok {
			st.SizeBytes = max(st.SizeBytes, b.SizeBytes)
			offboxOK = offboxOK || t.Offbox
			if t.PricePerGBMonth > 0 {
				priced = true
				cost += float64(b.SizeBytes) / 1e9 * t.PricePerGBMonth
			}
		}
		if c := lastCheck[t.Name]; c.IsZero() || now.Sub(c) > CheckMaxAge {
			verified = false
		}
	}
	if priced {
		st.EstMonthlyCost = fmt.Sprintf("%.2f/month", cost)
	}
	switch {
	case st.LastError != "":
		st.State = StateFailed
	case !verified:
		st.State = StateUnverified
	case offboxOK:
		st.State = StateProtectedOffbox
	default:
		st.State = StateOnBoxOnly
	}
	return st
}
