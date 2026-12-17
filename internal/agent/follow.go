package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/mod/semver"

	"github.com/TheSphynxoid/sheerglass/internal/api"
	"github.com/TheSphynxoid/sheerglass/internal/release"
	"github.com/TheSphynxoid/sheerglass/internal/upgrade"
)

// Files in the agent's state dir about following the server.
const (
	// LastReportFile is written after each successful report and poll: when
	// and as which version the agent last reached the server. A
	// self-upgrade waits for the new agent to write it.
	LastReportFile = "last-report"
	// UpgradeResultFile is the outcome of the last self-upgrade, written by
	// `sheerglass-agent self-upgrade` and reported by the agent once.
	UpgradeResultFile = "upgrade-result.json"
)

// UpdateUnit is the transient systemd unit an agent following its server
// starts: `sheerglass-agent self-upgrade`, as root, outside the agent's
// sandbox.
const UpdateUnit = "sheerglass-agent-update"

// followRetry is how long the agent waits before starting the self-upgrade
// to the same version again (one that failed before changing anything).
const followRetry = 5 * time.Minute

// An outcome the server refuses is offered again at the next polls, at most
// maxOutcomeRefusals times and for outcomeMaxAge.
const (
	maxOutcomeRefusals = 3
	outcomeMaxAge      = 24 * time.Hour
)

// maxStateFile bounds what the agent reads from its own state files.
const maxStateFile = 64 << 10

// LastReport is LastReportFile's content.
type LastReport struct {
	At      time.Time `json:"at"`
	Version string    `json:"version"`
}

// WriteLastReport writes p atomically (0600).
func WriteLastReport(p string, r LastReport) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return WriteFileAtomic(p, append(b, '\n'))
}

// ReadLastReport reads p.
func ReadLastReport(p string) (*LastReport, error) {
	var r LastReport
	if err := readStateJSON(p, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// UpgradeResult is UpgradeResultFile's content: the self-upgrade's outcome
// as the audit log records it, when it ended, and whether the agent has
// reported it.
type UpgradeResult struct {
	api.UpgradeRecord
	At       time.Time `json:"at"`
	Reported bool      `json:"reported,omitempty"`
	// Attempts counts the self-upgrades to To in a row that failed before
	// the box changed (no Backup); the agent backs off by it.
	Attempts int `json:"attempts,omitempty"`
	// Refused counts the reports the server refused with this outcome.
	Refused int `json:"refused,omitempty"`
}

// FailedBefore returns the result of one more self-upgrade to version that
// failed before the box changed: prev (the last result, nil for none)
// counts towards Attempts only when it is such a failure for the same
// version.
func FailedBefore(prev *UpgradeResult, rec api.UpgradeRecord, at time.Time) UpgradeResult {
	r := UpgradeResult{UpgradeRecord: rec, At: at, Attempts: 1}
	r.Event, r.Backup = "failed", ""
	if prev != nil && prev.Event == "failed" && prev.Backup == "" && prev.To == rec.To {
		r.Attempts = prev.Attempts + 1
	}
	return r
}

// FailedBackoff is how long the agent waits before trying a version again
// after attempts failures before the box changed: 1h, 6h, then 24h.
func FailedBackoff(attempts int) time.Duration {
	switch {
	case attempts <= 0:
		return 0
	case attempts == 1:
		return time.Hour
	case attempts == 2:
		return 6 * time.Hour
	default:
		return 24 * time.Hour
	}
}

// WriteUpgradeResult writes p atomically (0600).
func WriteUpgradeResult(p string, r UpgradeResult) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return WriteFileAtomic(p, append(b, '\n'))
}

// ReadUpgradeResult reads p.
func ReadUpgradeResult(p string) (*UpgradeResult, error) {
	var r UpgradeResult
	if err := readStateJSON(p, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func readStateJSON(p string, v any) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxStateFile+1))
	if err != nil {
		return err
	}
	if len(b) > maxStateFile {
		return fmt.Errorf("%s is larger than %d bytes", p, maxStateFile)
	}
	if err := json.Unmarshal(b, v); err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	return nil
}

// Follower starts the root-side self-upgrade when the server asks the
// agent to follow a newer version. The agent itself runs sandboxed (its
// unit makes the system read-only), so it only decides; `self-upgrade
// --to` in the transient unit UpdateUnit takes the box's upgrade lock,
// fetches and verifies the release and swaps the agent.
type Follower struct {
	Version       string // this agent's version
	Exe           string // this agent's binary, which runs self-upgrade --to
	ReleaseConfig string // release.yaml; absent: nothing is done
	UpdateStatus  string // the box's update status.json; a running upgrade: wait
	ResultFile    string // UpgradeResultFile
	// Start runs argv (systemd-run).
	Start func(ctx context.Context, argv []string) error
	Now   func() time.Time
	Logf  func(format string, args ...any)

	started map[string]time.Time    // target -> when self-upgrade was started
	logged  map[string]bool         // reasons already logged
	future  map[time.Time]time.Time // a result time in the future -> when first seen
}

func (f *Follower) logOnce(key, format string, args ...any) {
	if f.logged == nil {
		f.logged = map[string]bool{}
	}
	if f.logged[key] {
		return
	}
	f.logged[key] = true
	f.logf(format, args...)
}

func (f *Follower) logf(format string, args ...any) {
	if f.Logf != nil {
		f.Logf(format, args...)
	}
}

// Follow acts on a poll's target version: when it is a release newer than
// this agent's, and nothing stands in the way, it starts the self-upgrade.
// It reports whether it started one.
func (f *Follower) Follow(ctx context.Context, target string) bool {
	if target == "" || !release.ValidVersion(target) {
		return false
	}
	if !release.ValidVersion(f.Version) {
		f.logOnce("dev", "sheerglass-agent: the server runs %s; this agent has no release version (%s), so it does not follow it", target, f.Version)
		return false
	}
	if semver.Compare(target, f.Version) <= 0 {
		return false
	}
	if res, err := ReadUpgradeResult(f.ResultFile); err == nil && res.To == target && res.Event != "completed" {
		if res.Backup != "" {
			f.logOnce("skip "+target, "sheerglass-agent: not following %s again: its self-upgrade %s (%s); upgrade by hand, or remove %s to retry",
				target, res.Event, res.Backup, f.ResultFile)
			return false
		}
		// It failed before the box changed (no release for this node, a
		// download that does not verify): back off, so a broken release
		// is not fetched every few minutes.
		// A time in the future (a clock that jumped back) counts as now,
		// so the back-off cannot grow without bound.
		at := res.At
		if now := f.Now(); at.After(now) {
			if f.future == nil {
				f.future = map[time.Time]time.Time{}
			}
			if _, ok := f.future[res.At]; !ok {
				f.future[res.At] = now
			}
			at = f.future[res.At]
		}
		if wait := FailedBackoff(res.Attempts); f.Now().Sub(at) < wait {
			f.logOnce(fmt.Sprintf("backoff %s %d", target, res.Attempts), "sheerglass-agent: the self-upgrade to %s failed %d time(s) before changing anything; next try after %s",
				target, res.Attempts, at.Add(wait).Format(time.RFC3339))
			return false
		}
	}
	if t, ok := f.started[target]; ok && f.Now().Sub(t) < followRetry {
		return false
	}
	if _, err := os.Stat(f.ReleaseConfig); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			f.logOnce("no release.yaml", "sheerglass-agent: the server runs %s, but %s is missing, so this agent does not follow it; "+
				"write it with `sheerglass-agent release-config`", target, f.ReleaseConfig)
		} else {
			f.logOnce("release.yaml", "sheerglass-agent: not following %s: %v", target, err)
		}
		return false
	}
	// When its date says nothing, the box's lock decides, which the
	// self-upgrade takes.
	if s, err := upgrade.ReadStatus(f.UpdateStatus); err == nil && upgrade.RunningByDate(s, f.Now()) {
		f.logf("sheerglass-agent: an upgrade of this box is running (%s); following %s at a later poll", s.State, target)
		return false
	}
	argv := []string{"systemd-run", "--unit", UpdateUnit, "--collect", "--quiet", f.Exe, "self-upgrade", "--to", target}
	if f.started == nil {
		f.started = map[string]time.Time{}
	}
	f.started[target] = f.Now()
	if err := f.Start(ctx, argv); err != nil {
		f.logf("sheerglass-agent: starting the self-upgrade to %s: %v", target, err)
		return false
	}
	f.logf("sheerglass-agent: following the server to %s: started %s (journalctl -u %s)", target, UpdateUnit, UpdateUnit)
	return true
}

// lastReport records that the agent reached the server just now.
func (a *Agent) lastReport() {
	if a.StateDir == "" {
		return
	}
	if err := WriteLastReport(filepath.Join(a.StateDir, LastReportFile), LastReport{At: time.Now().UTC(), Version: a.Version}); err != nil {
		a.logf("sheerglass-agent: writing %s: %v", LastReportFile, err)
	}
}

// upgradeOutcome is the self-upgrade outcome not yet reported, or nil.
func (a *Agent) upgradeOutcome() (*UpgradeResult, string) {
	if a.StateDir == "" {
		return nil, ""
	}
	p := filepath.Join(a.StateDir, UpgradeResultFile)
	res, err := ReadUpgradeResult(p)
	if err != nil || res.Reported {
		return nil, ""
	}
	return res, p
}
